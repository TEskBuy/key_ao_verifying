from datetime import datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Header, Request, UploadFile
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import audit
from ..deps import get_db, get_tenant, load_verification
from ..errors import ApiError
from ..imaging import MAX_PIXELS, image_dimensions
from ..models import Asset, Review, Tenant, Verification, new_id, utcnow
from ..pipeline import run_ocr, run_pipeline
from ..face.liveness import MAX_FRAMES, new_challenge
from ..schemas import ConfirmData, CreateVerification, LivenessChallengeOut, VerificationOut, to_out
from ..state_machine import State, transition

router = APIRouter(prefix="/v1/verifications", tags=["Verificações"])


def _read_image(file: UploadFile, max_bytes: int) -> bytes:
    data = file.file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ApiError(413, "FILE_TOO_LARGE", "Ficheiro demasiado grande.")
    if not (data.startswith(b"\xff\xd8\xff") or data.startswith(b"\x89PNG\r\n\x1a\n")):
        raise ApiError(415, "UNSUPPORTED_MEDIA_TYPE", "Apenas imagens JPEG ou PNG.")
    dims = image_dimensions(data)
    if dims and dims[0] * dims[1] > MAX_PIXELS:
        raise ApiError(413, "IMAGE_TOO_LARGE", "A imagem tem dimensões excessivas. Use no máximo 40 megapíxeis.")
    return data


def _save_asset(request: Request, db: Session, tenant: Tenant, v: Verification, kind: str, data: bytes) -> None:
    store = request.app.state.store
    for old in db.scalars(select(Asset).where(Asset.verification_id == v.id, Asset.kind == kind, Asset.deleted_at.is_(None))):
        store.delete(old.path)
        old.deleted_at = utcnow()
    aid = new_id("ast")
    path, sha = store.save(tenant.id, v.id, aid, data)
    db.add(Asset(id=aid, tenant_id=tenant.id, verification_id=v.id, kind=kind, path=path, sha256=sha, size=len(data)))


def _kinds(db: Session, v: Verification) -> set[str]:
    return set(db.scalars(select(Asset.kind).where(Asset.verification_id == v.id, Asset.deleted_at.is_(None))))


@router.post("", response_model=VerificationOut, status_code=201, summary="Iniciar uma verificação")
def create_verification(body: CreateVerification, request: Request, tenant: Tenant = Depends(get_tenant),
                        db: Session = Depends(get_db), idempotency_key: str | None = Header(None)):
    if idempotency_key:
        existing = db.scalar(select(Verification).where(Verification.tenant_id == tenant.id,
                                                         Verification.idempotency_key == idempotency_key))
        if existing:
            return to_out(existing)
    month_start = utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    used = db.scalar(select(func.count()).select_from(Verification)
                     .where(Verification.tenant_id == tenant.id, Verification.created_at >= month_start))
    if used >= tenant.monthly_quota:
        raise ApiError(429, "QUOTA_EXCEEDED", "Quota mensal de verificações esgotada.")
    v = Verification(id=new_id("ver"), tenant_id=tenant.id, external_ref=body.external_ref,
                     idempotency_key=idempotency_key, environment=tenant.environment,
                     consent_biometric=body.consent_biometric,
                     consent_at=utcnow() if body.consent_biometric else None)
    db.add(v)
    try:
        db.flush()
    except IntegrityError:  # pedido simultaneo com a mesma Idempotency-Key: o outro ganhou a corrida
        db.rollback()
        existing = db.scalar(select(Verification).where(Verification.tenant_id == tenant.id,
                                                         Verification.idempotency_key == idempotency_key)) if idempotency_key else None
        if existing:
            return to_out(existing)
        raise
    audit.append(db, tenant.id, f"tenant:{tenant.id}", "verification_created", v.id,
                 {"consent_biometric": body.consent_biometric})
    db.commit()
    return to_out(v)


@router.get("", response_model=list[VerificationOut], summary="Listar verificações do cliente")
def list_verifications(state: State | None = None, limit: int = 50, tenant: Tenant = Depends(get_tenant),
                       db: Session = Depends(get_db)):
    q = select(Verification).where(Verification.tenant_id == tenant.id)
    if state:
        q = q.where(Verification.state == state.value)
    rows = db.scalars(q.order_by(Verification.created_at.desc()).limit(min(limit, 200)))
    return [to_out(v) for v in rows]


@router.get("/{verification_id}", response_model=VerificationOut, summary="Consultar estado e resultado")
def get_verification(verification_id: str, tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    return to_out(load_verification(db, tenant, verification_id))


@router.post("/{verification_id}/documents", response_model=VerificationOut, summary="Enviar frente ou verso do BI")
def upload_document(verification_id: str, request: Request, side: Literal["front", "back"] = Form(...),
                    file: UploadFile = File(...), tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    v = load_verification(db, tenant, verification_id)
    if v.state not in (State.CREATED, State.DOCUMENTS, State.BIOMETRICS):
        raise ApiError(409, "INVALID_STATE", "Nesta fase não é possível enviar documentos.")
    data = _read_image(file, request.app.state.settings.max_upload_bytes)
    report = request.app.state.providers.quality.analyze(data)
    if not report.ok:  # nada e guardado; o utilizador repete a captura
        audit.append(db, tenant.id, f"tenant:{tenant.id}", "document_rejected_quality", v.id,
                     {"side": side, "issues": report.issues})
        db.commit()
        raise ApiError(422, "IMAGE_QUALITY", "A imagem não tem qualidade suficiente. Repita a captura.",
                       {"issues": report.issues, "messages": report.messages()})
    if v.state == State.CREATED:
        transition(db, v, State.DOCUMENTS, f"tenant:{tenant.id}")
    elif v.state == State.BIOMETRICS:
        transition(db, v, State.DOCUMENTS, f"tenant:{tenant.id}", {"reason": "recapture"})
    v.ocr_data, v.ocr_confidence, v.data_confirmed = None, None, False
    _save_asset(request, db, tenant, v, f"id_{side}", data)
    audit.append(db, tenant.id, f"tenant:{tenant.id}", "document_uploaded", v.id, {"side": side})
    db.flush()
    if {"id_front", "id_back"} <= _kinds(db, v):
        run_ocr(request.app.state, db, tenant, v)
        transition(db, v, State.BIOMETRICS, "system")
    db.commit()
    return to_out(v)


@router.post("/{verification_id}/confirm-data", response_model=VerificationOut,
             summary="Utilizador confirma os dados lidos (sem valor probatório)")
def confirm_data(verification_id: str, body: ConfirmData, tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    v = load_verification(db, tenant, verification_id)
    if v.state != State.BIOMETRICS:
        raise ApiError(409, "INVALID_STATE", "Envie primeiro frente e verso do documento.")
    v.data_confirmed = body.confirmed
    audit.append(db, tenant.id, f"tenant:{tenant.id}", "data_confirmed", v.id, {"confirmed": body.confirmed})
    db.commit()
    return to_out(v)


@router.post("/{verification_id}/liveness-challenge", response_model=LivenessChallengeOut,
             summary="Pedir desafio de prova de vida (aleatório, uso único, expira)")
def liveness_challenge(verification_id: str, tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    v = load_verification(db, tenant, verification_id)
    if not v.consent_biometric:
        raise ApiError(403, "CONSENT_REQUIRED", "É necessário consentimento para tratar dados biométricos.")
    if v.state != State.BIOMETRICS:
        raise ApiError(409, "INVALID_STATE", "Envie primeiro frente e verso do documento.")
    ch = new_challenge()
    v.liveness_challenge = ch
    audit.append(db, tenant.id, f"tenant:{tenant.id}", "liveness_challenge_issued", v.id, {"challenge_id": ch["id"]})
    db.commit()
    return LivenessChallengeOut(challenge_id=ch["id"], steps=ch["steps"], expires_at=ch["expires_at"], max_frames=MAX_FRAMES)


@router.post("/{verification_id}/face", response_model=VerificationOut,
             summary="Submeter selfie e fotogramas da prova de vida")
def upload_face(verification_id: str, request: Request, selfie: UploadFile = File(...),
                frames: list[UploadFile] = File(default=[]), challenge_id: str | None = Form(None),
                tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    v = load_verification(db, tenant, verification_id)
    if not v.consent_biometric:
        raise ApiError(403, "CONSENT_REQUIRED", "É necessário consentimento para tratar dados biométricos.")
    if v.state != State.BIOMETRICS:
        raise ApiError(409, "INVALID_STATE", "Envie primeiro frente e verso do documento.")
    max_b = request.app.state.settings.max_upload_bytes
    selfie_data = _read_image(selfie, max_b)
    frame_data: list[bytes] = []
    if frames:
        ch = v.liveness_challenge
        if not ch or ch.get("used") or not challenge_id or ch["id"] != challenge_id:
            raise ApiError(409, "CHALLENGE_INVALID", "Desafio inválido ou já utilizado. Peça um novo desafio.")
        if datetime.fromisoformat(ch["expires_at"]) < utcnow():
            raise ApiError(409, "CHALLENGE_EXPIRED", "O desafio expirou. Peça um novo desafio.")
        if len(frames) > MAX_FRAMES:
            raise ApiError(413, "TOO_MANY_FRAMES", f"No máximo {MAX_FRAMES} fotogramas.")
        frame_data = [_read_image(f, request.app.state.settings.max_frame_bytes) for f in frames]
        v.liveness_challenge = {**ch, "used": True}
    _save_asset(request, db, tenant, v, "selfie", selfie_data)
    if frame_data:
        for old in db.scalars(select(Asset).where(Asset.verification_id == v.id, Asset.kind.like("liveness_frame_%"),
                                                  Asset.deleted_at.is_(None))):
            request.app.state.store.delete(old.path)
            old.deleted_at = utcnow()
        for i, data in enumerate(frame_data):
            _save_asset(request, db, tenant, v, f"liveness_frame_{i:03d}", data)
    audit.append(db, tenant.id, f"tenant:{tenant.id}", "face_uploaded", v.id, {"frames": len(frame_data)})
    db.commit()
    return to_out(v)


@router.post("/{verification_id}/submit", response_model=VerificationOut, status_code=202,
             summary="CONCLUIR VERIFICAÇÃO: inicia a validação")
def submit(verification_id: str, request: Request, background: BackgroundTasks,
           tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    v = load_verification(db, tenant, verification_id)
    if v.state != State.BIOMETRICS or "selfie" not in _kinds(db, v):
        raise ApiError(409, "INCOMPLETE", "Complete a captura do documento e a captura facial antes de submeter.")
    if not v.consent_biometric:
        raise ApiError(403, "CONSENT_REQUIRED", "É necessário consentimento para tratar dados biométricos.")
    transition(db, v, State.IN_VERIFICATION, f"tenant:{tenant.id}")
    db.commit()
    background.add_task(run_pipeline, request.app.state, v.id)
    return to_out(v)


@router.delete("/{verification_id}/data", summary="Eliminar imagens e dados pessoais (direito de eliminação)")
def erase_data(verification_id: str, request: Request, tenant: Tenant = Depends(get_tenant), db: Session = Depends(get_db)):
    """Apaga imagens e dados lidos do documento. Ficam só o estado, a decisão e os metadados (sem dados pessoais)."""
    v = load_verification(db, tenant, verification_id)
    if v.state == State.IN_VERIFICATION.value:
        raise ApiError(409, "INVALID_STATE", "A verificação está em curso. Tente quando terminar.")
    n = 0
    for a in db.scalars(select(Asset).where(Asset.verification_id == v.id, Asset.deleted_at.is_(None))):
        request.app.state.store.delete(a.path)
        a.deleted_at = utcnow()
        n += 1
    for r in db.scalars(select(Review).where(Review.verification_id == v.id, Review.status == "pending")):
        r.status, r.resolved_at, r.resolve_reason = "cancelled", utcnow(), "Dados eliminados a pedido"
    v.ocr_data, v.ocr_confidence, v.liveness_challenge, v.data_confirmed = None, None, None, False
    audit.append(db, tenant.id, f"tenant:{tenant.id}", "data_erased", v.id, {"assets": n})
    db.commit()
    return {"erased_assets": n}
