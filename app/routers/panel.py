"""API do painel administrativo (operadores). Separada da API dos clientes."""
import secrets
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit, webhooks
from ..decision import public_reasons
from ..deps import get_db, get_staff, require_roles
from ..errors import ApiError
from ..models import (Asset, AuditEvent, MfaChallenge, Review, StaffSession, StaffUser, Tenant, Verification, new_id, utcnow)
from .. import totp
from ..security import hash_key
from ..staff import ROLES, DUMMY_HASH, check_password_policy, create_staff, hash_password, verify_password
from ..state_machine import State, transition

router = APIRouter(prefix="/panel", tags=["Painel administrativo"])
REVIEWERS = ("operator", "supervisor", "admin")
APPROVERS = ("supervisor", "admin")
MAX_FAILED, LOCK_MINUTES = 5, 15


def actor(s: StaffUser) -> str:
    return f"staff:{s.id}"


def _naive(dt: datetime | None):
    if dt and dt.tzinfo:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _case(db: Session, vid: str) -> Verification:
    v = db.get(Verification, vid)
    if not v:
        raise ApiError(404, "NOT_FOUND", "Caso não encontrado.")
    return v


# ---------------- sessão ----------------
class LoginIn(BaseModel):
    email: str
    password: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


@router.post("/login", summary="Iniciar sessão")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    email, now = body.email.strip().lower(), utcnow()
    ip = request.client.host if request.client else None
    staff = db.scalar(select(StaffUser).where(StaffUser.email == email))
    if staff and staff.locked_until and staff.locked_until > now:
        raise ApiError(429, "ACCOUNT_LOCKED", "Conta temporariamente bloqueada por tentativas falhadas. Tente mais tarde.")
    ok = verify_password(body.password, staff.password_hash if staff else DUMMY_HASH) and staff is not None and staff.active
    if not ok:
        if staff:
            staff.failed_logins += 1
            if staff.failed_logins >= MAX_FAILED:
                staff.locked_until, staff.failed_logins = now + timedelta(minutes=LOCK_MINUTES), 0
        audit.append(db, None, "system", "staff_login_failed", None, {"email": email, "ip": ip})
        db.commit()
        raise ApiError(401, "INVALID_CREDENTIALS", "Email ou palavra-passe incorrectos.")
    if staff.mfa_enabled:  # palavra-passe certa; falta o segundo factor (o contador de falhas só reinicia no fim)
        mfa_token = "mfa_" + secrets.token_urlsafe(24)
        db.add(MfaChallenge(token_hash=hash_key(mfa_token), staff_id=staff.id, expires_at=now + timedelta(minutes=5)))
        db.commit()
        return {"mfa_required": True, "mfa_token": mfa_token}
    return _open_session(request, db, staff, ip)


def _user_out(request: Request, staff: StaffUser) -> dict:
    return {"id": staff.id, "name": staff.name, "role": staff.role, "email": staff.email,
            "mfa_enabled": staff.mfa_enabled, "mfa_required": request.app.state.settings.require_mfa}


def _open_session(request: Request, db: Session, staff: StaffUser, ip: str | None) -> dict:
    staff.failed_logins, staff.locked_until = 0, None
    token = "stk_" + secrets.token_urlsafe(32)
    expires = utcnow() + timedelta(hours=request.app.state.settings.session_ttl_hours)
    db.add(StaffSession(token_hash=hash_key(token), staff_id=staff.id, expires_at=expires))
    audit.append(db, None, actor(staff), "staff_login", None, {"ip": ip, "mfa": staff.mfa_enabled})
    db.commit()
    return {"token": token, "expires_at": expires.isoformat(), "user": _user_out(request, staff)}


class MfaLoginIn(BaseModel):
    mfa_token: str
    code: str = Field(description="Código de 6 dígitos da app, ou um código de recuperação.")


def _second_factor_ok(request: Request, db: Session, staff: StaffUser, code: str) -> bool:
    code = code.strip()
    if code.isdigit() and len(code) == 6:
        secret = request.app.state.store.decrypt_text("staff-" + staff.id, staff.mfa_secret_enc)
        step = totp.verify(secret, code, staff.mfa_last_step)
        if step:
            staff.mfa_last_step = step
            return True
        return False
    h = totp.hash_recovery(code)
    if h in (staff.mfa_recovery or []):
        staff.mfa_recovery = [x for x in staff.mfa_recovery if x != h]  # uso único
        audit.append(db, None, actor(staff), "staff_recovery_code_used", None, {"remaining": len(staff.mfa_recovery)})
        return True
    return False


@router.post("/login/mfa", summary="Segundo passo do login (código TOTP ou de recuperação)")
def login_mfa(body: MfaLoginIn, request: Request, db: Session = Depends(get_db)):
    now = utcnow()
    ch = db.get(MfaChallenge, hash_key(body.mfa_token))
    if not ch or ch.expires_at < now or ch.attempts >= MAX_FAILED:
        raise ApiError(401, "INVALID_CREDENTIALS", "Código inválido ou expirado. Inicie sessão novamente.")
    staff = db.get(StaffUser, ch.staff_id)
    if not staff or not staff.active or not staff.mfa_enabled:
        raise ApiError(401, "INVALID_CREDENTIALS", "Código inválido ou expirado. Inicie sessão novamente.")
    if staff.locked_until and staff.locked_until > now:
        raise ApiError(429, "ACCOUNT_LOCKED", "Conta temporariamente bloqueada por tentativas falhadas. Tente mais tarde.")
    ip = request.client.host if request.client else None
    if not _second_factor_ok(request, db, staff, body.code):
        ch.attempts += 1
        staff.failed_logins += 1
        if staff.failed_logins >= MAX_FAILED:
            staff.locked_until, staff.failed_logins = now + timedelta(minutes=LOCK_MINUTES), 0
        audit.append(db, None, "system", "staff_mfa_failed", None, {"email": staff.email, "ip": ip})
        db.commit()
        raise ApiError(401, "INVALID_CREDENTIALS", "Código inválido ou expirado. Inicie sessão novamente.")
    db.delete(ch)
    return _open_session(request, db, staff, ip)


@router.post("/logout", summary="Terminar sessão")
def logout(request: Request, staff: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    sess = db.get(StaffSession, request.state.session_hash)
    sess.revoked = True
    audit.append(db, None, actor(staff), "staff_logout")
    db.commit()
    return {"ok": True}


@router.get("/me", summary="Utilizador da sessão")
def me(request: Request, staff: StaffUser = Depends(get_staff)):
    return _user_out(request, staff)


class CodeIn(BaseModel):
    code: str


class DisableMfaIn(BaseModel):
    password: str
    code: str


@router.post("/me/mfa/setup", summary="Começar a activar a verificação em dois passos")
def mfa_setup(request: Request, staff: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    if staff.mfa_enabled:
        raise ApiError(409, "MFA_ALREADY_ENABLED", "A verificação em dois passos já está activa.")
    secret = totp.new_secret()
    staff.mfa_secret_enc = request.app.state.store.encrypt_text("staff-" + staff.id, secret)
    db.commit()
    return {"secret": secret, "otpauth_uri": totp.otpauth_uri(secret, staff.email)}


@router.post("/me/mfa/enable", summary="Confirmar o código e activar (devolve códigos de recuperação, uma só vez)")
def mfa_enable(body: CodeIn, request: Request, staff: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    if staff.mfa_enabled or not staff.mfa_secret_enc:
        raise ApiError(409, "INVALID_STATE", "Comece por pedir a configuração.")
    secret = request.app.state.store.decrypt_text("staff-" + staff.id, staff.mfa_secret_enc)
    step = totp.verify(secret, body.code.strip(), 0)
    if not step:
        raise ApiError(422, "INVALID_CODE", "Código incorrecto. Confirme a hora do telemóvel e tente de novo.")
    codes = totp.new_recovery_codes()
    staff.mfa_enabled, staff.mfa_last_step = True, step
    staff.mfa_recovery = [totp.hash_recovery(c) for c in codes]
    audit.append(db, None, actor(staff), "staff_mfa_enabled")
    db.commit()
    return {"enabled": True, "recovery_codes": codes}


@router.post("/me/mfa/disable", summary="Desactivar (não permitido quando a política o exige)")
def mfa_disable(body: DisableMfaIn, request: Request, staff: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    if request.app.state.settings.require_mfa:
        raise ApiError(403, "MFA_REQUIRED_BY_POLICY", "A verificação em dois passos é obrigatória.")
    if not verify_password(body.password, staff.password_hash) or not (staff.mfa_enabled and _second_factor_ok(request, db, staff, body.code)):
        raise ApiError(401, "INVALID_CREDENTIALS", "Palavra-passe ou código incorrectos.")
    staff.mfa_enabled, staff.mfa_secret_enc, staff.mfa_recovery, staff.mfa_last_step = False, None, None, 0
    audit.append(db, None, actor(staff), "staff_mfa_disabled")
    db.commit()
    return {"enabled": False}


@router.post("/me/password", summary="Alterar a própria palavra-passe")
def change_password(body: PasswordChange, staff: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, staff.password_hash):
        raise ApiError(401, "INVALID_CREDENTIALS", "Palavra-passe actual incorrecta.")
    check_password_policy(body.new_password, staff.email)
    staff.password_hash = hash_password(body.new_password)
    # termina as outras sessões
    for s in db.scalars(select(StaffSession).where(StaffSession.staff_id == staff.id)):
        s.revoked = True
    audit.append(db, None, actor(staff), "staff_password_changed")
    db.commit()
    return {"ok": True, "message": "Palavra-passe alterada. Inicie sessão novamente."}


# ---------------- equipa (admin) ----------------
class StaffIn(BaseModel):
    email: str
    name: str = Field(min_length=2, max_length=200)
    role: Literal["operator", "supervisor", "auditor", "admin"]
    password: str


@router.get("/staff", summary="Listar equipa")
def list_staff(_: StaffUser = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    return [{"id": u.id, "email": u.email, "name": u.name, "role": u.role, "active": u.active, "mfa_enabled": u.mfa_enabled}
            for u in db.scalars(select(StaffUser).order_by(StaffUser.created_at))]


@router.post("/staff", status_code=201, summary="Criar utilizador")
def add_staff(body: StaffIn, staff: StaffUser = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    u = create_staff(db, actor(staff), body.email, body.name, body.role, body.password)
    db.commit()
    return {"id": u.id, "email": u.email, "role": u.role}


@router.post("/staff/{staff_id}/reset-mfa", summary="Repor 2FA de um utilizador (telemóvel perdido)")
def reset_mfa(staff_id: str, staff: StaffUser = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    u = db.get(StaffUser, staff_id)
    if not u:
        raise ApiError(404, "NOT_FOUND", "Utilizador não encontrado.")
    if u.id == staff.id:
        raise ApiError(409, "SELF_RESET", "Outro administrador tem de repor o seu segundo factor.")
    u.mfa_enabled, u.mfa_secret_enc, u.mfa_recovery, u.mfa_last_step = False, None, None, 0
    for sess in db.scalars(select(StaffSession).where(StaffSession.staff_id == u.id)):
        sess.revoked = True
    audit.append(db, None, actor(staff), "staff_mfa_reset", None, {"staff_id": u.id})
    db.commit()
    return {"ok": True}


@router.post("/staff/{staff_id}/deactivate", summary="Desactivar utilizador")
def deactivate_staff(staff_id: str, staff: StaffUser = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    u = db.get(StaffUser, staff_id)
    if not u:
        raise ApiError(404, "NOT_FOUND", "Utilizador não encontrado.")
    if u.id == staff.id:
        raise ApiError(409, "SELF_DEACTIVATION", "Não pode desactivar a sua própria conta.")
    u.active = False
    for s in db.scalars(select(StaffSession).where(StaffSession.staff_id == u.id)):
        s.revoked = True
    audit.append(db, None, actor(staff), "staff_deactivated", None, {"staff_id": u.id})
    db.commit()
    return {"ok": True}


# ---------------- casos ----------------
@router.get("/tenants", summary="Instituições (para filtros)")
def tenants(_: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    return [{"id": t.id, "name": t.name, "environment": t.environment} for t in db.scalars(select(Tenant).order_by(Tenant.name))]


@router.get("/stats", summary="Contagens por estado")
def stats(_: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    by_state = {s.value: 0 for s in State}
    for st, n in db.execute(select(Verification.state, func.count()).group_by(Verification.state)):
        by_state[st] = n
    pending = db.scalar(select(func.count()).select_from(Review).where(Review.status == "pending"))
    return {"by_state": by_state, "pending_reviews": pending}


@router.get("/verifications", summary="Listar e filtrar verificações")
def list_cases(state: State | None = None, tenant_id: str | None = None, q: str | None = None,
               date_from: datetime | None = None, date_to: datetime | None = None,
               limit: int = 50, offset: int = 0, _: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    cond = []
    if state:
        cond.append(Verification.state == state.value)
    if tenant_id:
        cond.append(Verification.tenant_id == tenant_id)
    if q:
        like = f"%{q.strip()}%"
        cond.append(Verification.id.like(like) | Verification.external_ref.like(like))
    if date_from:
        cond.append(Verification.created_at >= _naive(date_from))
    if date_to:
        cond.append(Verification.created_at <= _naive(date_to))
    total = db.scalar(select(func.count()).select_from(Verification).where(*cond))
    rows = db.scalars(select(Verification).where(*cond).order_by(Verification.created_at.desc())
                      .limit(min(limit, 200)).offset(max(offset, 0))).all()
    names = {t.id: t.name for t in db.scalars(select(Tenant))}
    pending = set(db.scalars(select(Review.verification_id).where(Review.status == "pending")))
    return {"total": total, "items": [{
        "id": v.id, "tenant_id": v.tenant_id, "tenant_name": names.get(v.tenant_id), "external_ref": v.external_ref,
        "state": v.state, "environment": v.environment, "created_at": v.created_at, "updated_at": v.updated_at,
        "reason_codes": (v.decision or {}).get("reason_codes", []), "pending_review": v.id in pending} for v in rows]}


def _review_out(r: Review, names: dict) -> dict:
    return {"id": r.id, "verification_id": r.verification_id, "action": r.action, "reason": r.reason, "status": r.status,
            "proposed_by": r.proposed_by, "proposed_by_name": names.get(r.proposed_by), "created_at": r.created_at,
            "resolved_by": r.resolved_by, "resolved_by_name": names.get(r.resolved_by), "resolve_reason": r.resolve_reason,
            "resolved_at": r.resolved_at}


def _staff_names(db: Session) -> dict:
    return {u.id: u.name for u in db.scalars(select(StaffUser))}


@router.get("/verifications/{vid}", summary="Dossiê do caso (a consulta fica registada)")
def case_detail(vid: str, staff: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    v = _case(db, vid)
    tenant = db.get(Tenant, v.tenant_id)
    names = _staff_names(db)
    history = db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == v.tenant_id, AuditEvent.verification_id == v.id)
                         .order_by(AuditEvent.id)).all()
    out = {
        "id": v.id, "tenant_id": v.tenant_id, "tenant_name": tenant.name, "environment": v.environment,
        "external_ref": v.external_ref, "state": v.state, "created_at": v.created_at, "updated_at": v.updated_at,
        "consent_biometric": v.consent_biometric, "consent_at": v.consent_at,
        "extracted_data": v.ocr_data, "extraction_confidence": v.ocr_confidence, "data_confirmed_by_user": v.data_confirmed,
        "face_score": v.face_score, "liveness": v.liveness, "registry_check": v.registry_check, "decision": v.decision,
        "assets": [{"id": a.id, "kind": a.kind, "size": a.size, "created_at": a.created_at} for a in
                   db.scalars(select(Asset).where(Asset.verification_id == v.id, Asset.deleted_at.is_(None)).order_by(Asset.kind))],
        "reviews": [_review_out(r, names) for r in db.scalars(select(Review).where(Review.verification_id == v.id).order_by(Review.created_at))],
        "history": [{"id": e.id, "at": e.created_at, "actor": e.actor, "actor_name": names.get(e.actor.removeprefix("staff:")),
                     "action": e.action, "details": e.details} for e in history],
    }
    audit.append(db, v.tenant_id, actor(staff), "case_viewed", v.id)
    db.commit()
    return out


@router.get("/verifications/{vid}/assets/{aid}", summary="Ver imagem (cada visualização fica registada)")
def view_asset(vid: str, aid: str, request: Request, staff: StaffUser = Depends(require_roles(*REVIEWERS)),
               db: Session = Depends(get_db)):
    v = _case(db, vid)
    a = db.get(Asset, aid)
    if not a or a.verification_id != v.id or a.deleted_at:
        raise ApiError(404, "NOT_FOUND", "Imagem não disponível.")
    if staff.role == "operator" and v.state != State.REVIEW_REQUIRED.value:  # minimização: operadores só vêem casos em revisão
        raise ApiError(403, "FORBIDDEN", "Operadores só podem ver imagens de casos em revisão.")
    data = request.app.state.store.load(a.path, v.tenant_id)
    audit.append(db, v.tenant_id, actor(staff), "asset_viewed", v.id, {"asset_id": a.id, "kind": a.kind})
    db.commit()
    media = "image/png" if data.startswith(b"\x89PNG") else "image/jpeg"
    return Response(content=data, media_type=media, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


# ---------------- revisão humana ----------------
class ReviewIn(BaseModel):
    action: Literal["approve", "reject", "request_recapture"]
    reason: str = Field(min_length=10, max_length=1000, description="Justificação obrigatória.")


class ResolveIn(BaseModel):
    reason: str | None = Field(None, max_length=1000)


def _notify(background: BackgroundTasks, request: Request, v: Verification, event: str, extra: dict):
    payload = {"verification_id": v.id, "external_ref": v.external_ref, "state": v.state, "environment": v.environment, **extra}
    background.add_task(webhooks.deliver, request.app.state, v.tenant_id, event, payload, v.id)


@router.post("/verifications/{vid}/reviews", status_code=201, summary="Propor decisão humana ou pedir nova captura")
def propose_review(vid: str, body: ReviewIn, request: Request, background: BackgroundTasks,
                   staff: StaffUser = Depends(require_roles(*REVIEWERS)), db: Session = Depends(get_db)):
    v = _case(db, vid)
    if v.state != State.REVIEW_REQUIRED.value:
        raise ApiError(409, "INVALID_STATE", "Só casos em revisão podem ser decididos.")
    if body.action == "request_recapture":
        automated = (v.decision or {}).get("reason_codes", [])
        for a in db.scalars(select(Asset).where(Asset.verification_id == v.id, Asset.deleted_at.is_(None))):
            request.app.state.store.delete(a.path)
            a.deleted_at = utcnow()
        for r in db.scalars(select(Review).where(Review.verification_id == v.id, Review.status == "pending")):
            r.status, r.resolved_by, r.resolved_at, r.resolve_reason = "cancelled", staff.id, utcnow(), "Nova captura pedida"
        v.ocr_data = v.ocr_confidence = v.face_score = v.liveness = v.liveness_challenge = v.registry_check = v.decision = None
        v.data_confirmed = False
        transition(db, v, State.DOCUMENTS, actor(staff), {"reason": "recapture_requested", "note": body.reason, "automated_reason_codes": automated})
        db.commit()
        _notify(background, request, v, "verification.recapture_requested", {"reason_codes": ["RECAPTURE_REQUESTED"]})
        return {"action": "request_recapture", "state": v.state}
    if db.scalar(select(Review).where(Review.verification_id == v.id, Review.status == "pending")):
        raise ApiError(409, "REVIEW_PENDING", "Já existe uma proposta pendente de confirmação para este caso.")
    r = Review(id=new_id("rev"), verification_id=v.id, tenant_id=v.tenant_id, action=body.action, reason=body.reason, proposed_by=staff.id)
    db.add(r)
    audit.append(db, v.tenant_id, actor(staff), "review_proposed", v.id, {"review_id": r.id, "action": body.action, "reason": body.reason})
    db.commit()
    return _review_out(r, _staff_names(db))


@router.get("/reviews", summary="Fila de revisões")
def list_reviews(status: Literal["pending", "confirmed", "declined", "cancelled"] = "pending", limit: int = 100,
                 _: StaffUser = Depends(get_staff), db: Session = Depends(get_db)):
    names = _staff_names(db)
    rows = db.scalars(select(Review).where(Review.status == status).order_by(Review.created_at.desc()).limit(min(limit, 200)))
    return [_review_out(r, names) for r in rows]


@router.post("/reviews/{rid}/{action}", summary="Confirmar, recusar ou cancelar uma proposta")
def resolve_review(rid: str, action: Literal["confirm", "decline", "cancel"], body: ResolveIn, request: Request,
                   background: BackgroundTasks, staff: StaffUser = Depends(require_roles(*REVIEWERS)),
                   db: Session = Depends(get_db)):
    r = db.get(Review, rid)
    if not r:
        raise ApiError(404, "NOT_FOUND", "Proposta não encontrada.")
    if r.status != "pending":
        raise ApiError(409, "ALREADY_RESOLVED", "Esta proposta já foi resolvida.")
    v = _case(db, r.verification_id)
    own = r.proposed_by == staff.id

    if action == "cancel":
        if not own and staff.role not in APPROVERS:
            raise ApiError(403, "FORBIDDEN", "Só quem propôs, ou um supervisor, pode cancelar.")
        new_status = "cancelled"
    else:
        if staff.role not in APPROVERS:
            raise ApiError(403, "FORBIDDEN", "Só supervisores e administradores podem confirmar ou recusar.")
        if own:
            raise ApiError(403, "FOUR_EYES", "Regra dos quatro olhos: outra pessoa tem de confirmar ou recusar a sua proposta.")
        if action == "decline" and not (body.reason and len(body.reason) >= 10):
            raise ApiError(422, "REASON_REQUIRED", "Indique o motivo da recusa (mínimo 10 caracteres).")
        new_status = "confirmed" if action == "confirm" else "declined"

    if new_status == "confirmed" and v.state != State.REVIEW_REQUIRED.value:
        r.status, r.resolved_by, r.resolved_at, r.resolve_reason = "cancelled", staff.id, utcnow(), "O caso já não estava em revisão"
        db.commit()
        raise ApiError(409, "INVALID_STATE", "O caso já não está em revisão; a proposta foi cancelada.")

    r.status, r.resolved_by, r.resolved_at, r.resolve_reason = new_status, staff.id, utcnow(), body.reason
    audit.append(db, v.tenant_id, actor(staff), f"review_{new_status}", v.id,
                 {"review_id": r.id, "proposed_by": r.proposed_by, "reason": body.reason})
    if new_status == "confirmed":
        approved = r.action == "approve"
        prev = v.decision or {}
        v.decision = {"reason_codes": [] if approved else ["MANUAL_REJECTED"], "policy_version": prev.get("policy_version", "n/a"),
                      "official_verification": False, "manual_review": True,
                      "automated_reason_codes": prev.get("reason_codes", []), "decided_at": utcnow().isoformat()}
        transition(db, v, State.VERIFIED if approved else State.REJECTED, actor(staff),
                   {"manual": True, "proposed_by": r.proposed_by, "action": r.action})
        db.commit()
        _notify(background, request, v, "verification.completed",
                {"reason_codes": public_reasons(v.decision["reason_codes"]), "official_verification": False, "manual_review": True})
    else:
        db.commit()
    return _review_out(r, _staff_names(db))


# ---------------- auditoria ----------------
@router.get("/audit", summary="Consultar registos de auditoria")
def audit_log(tenant_id: str | None = None, verification_id: str | None = None, actor_id: str | None = None,
              action: str | None = None, date_from: datetime | None = None, date_to: datetime | None = None,
              limit: int = 100, _: StaffUser = Depends(require_roles("auditor", "supervisor", "admin")),
              db: Session = Depends(get_db)):
    cond = []
    if tenant_id:
        cond.append(AuditEvent.tenant_id == tenant_id)
    if verification_id:
        cond.append(AuditEvent.verification_id == verification_id)
    if actor_id:
        cond.append(AuditEvent.actor == actor_id)
    if action:
        cond.append(AuditEvent.action == action)
    if date_from:
        cond.append(AuditEvent.created_at >= _naive(date_from))
    if date_to:
        cond.append(AuditEvent.created_at <= _naive(date_to))
    names = _staff_names(db)
    rows = db.scalars(select(AuditEvent).where(*cond).order_by(AuditEvent.id.desc()).limit(min(limit, 500)))
    return [{"id": e.id, "at": e.created_at, "tenant_id": e.tenant_id, "verification_id": e.verification_id, "actor": e.actor,
             "actor_name": names.get(e.actor.removeprefix("staff:")), "action": e.action, "details": e.details,
             "hash": e.hash[:16]} for e in rows]


@router.get("/audit/verify", summary="Verificar integridade da cadeia de auditoria")
def audit_verify(tenant_id: str | None = None, _: StaffUser = Depends(require_roles("auditor", "admin")), db: Session = Depends(get_db)):
    ok, bad = audit.verify_chain(db, tenant_id)
    return {"tenant_id": tenant_id, "intact": ok, "first_corrupted_event": bad}
