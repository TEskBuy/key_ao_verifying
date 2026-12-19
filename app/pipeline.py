import logging

from sqlalchemy import select

from . import audit, webhooks
from .decision import Decision, DecisionInput, Thresholds, decide, public_reasons
from .matching import compare, normalize_bi
from .models import Asset, Tenant, Verification, utcnow
from .providers.base import FaceNotFound, ProviderUnavailable
from .state_machine import State, transition

log = logging.getLogger("kyc.pipeline")


def run_ocr(app_state, db, tenant: Tenant, v: Verification) -> None:
    assets = {a.kind: a for a in db.scalars(select(Asset).where(Asset.verification_id == v.id, Asset.deleted_at.is_(None)))}
    try:
        front = app_state.store.load(assets["id_front"].path, tenant.id)
        back = app_state.store.load(assets["id_back"].path, tenant.id)
        res = app_state.providers.ocr.extract(front, back)
        v.ocr_data, v.ocr_confidence = res.fields, res.confidence
        audit.append(db, tenant.id, "system", "ocr_completed", v.id, {"confidence": res.confidence})
    except Exception as e:  # falha do OCR nao bloqueia o utilizador: vai para revisao
        v.ocr_data, v.ocr_confidence = None, None
        code = "OCR_UNAVAILABLE" if isinstance(e, ProviderUnavailable) else "OCR_ERROR"
        audit.append(db, tenant.id, "system", "ocr_failed", v.id, {"code": code})


def run_pipeline(app_state, verification_id: str) -> None:
    """Face match + prova de vida + consulta ao registo + decisao. Corre em background."""
    db = app_state.SessionLocal()
    try:
        v = db.get(Verification, verification_id)
        tenant = db.get(Tenant, v.tenant_id)
        P, store = app_state.providers, app_state.store
        assets = {a.kind: a for a in db.scalars(select(Asset).where(Asset.verification_id == v.id, Asset.deleted_at.is_(None)))}
        errors: list[str] = []

        def guarded(code: str, fn):
            try:
                return fn()
            except ProviderUnavailable:
                errors.append(f"{code}_UNAVAILABLE")
            except FaceNotFound as e:
                errors.append(e.code)
            except Exception:
                log.exception("falha em %s", code)
                errors.append(f"{code}_ERROR")
            return None

        load = lambda kind: store.load(assets[kind].path, tenant.id)
        face = guarded("FACE", lambda: P.face.match(load("id_front"), load("selfie")))
        frame_kinds = sorted(k for k in assets if k.startswith("liveness_frame_"))
        live = guarded("LIVENESS", lambda: P.liveness.check(
            load("selfie"), [load(k) for k in frame_kinds], v.liveness_challenge))

        registry_found, match, reg_summary = None, None, None
        bi = normalize_bi((v.ocr_data or {}).get("bi_number"))
        if v.ocr_data and bi:
            lookup = guarded("REGISTRY", lambda: P.registry_for(v.environment).lookup(bi))
            if lookup is not None:
                registry_found = lookup.found
                match = compare(v.ocr_data, lookup.record) if lookup.found else None
                reg_summary = {"found": lookup.found, "official": lookup.official, "source": lookup.source,
                               "match": match.summary() if match else None}

        v.face_score = face.score if face else None
        if face:
            audit.append(db, tenant.id, "system", "face_compared", v.id, {"distance": face.distance, "score": round(face.score, 3)})
        v.liveness = {"passed": live.passed, "score": live.score, "signals": live.attack_signals} if live else None
        v.registry_check = reg_summary
        d: Decision = decide(DecisionInput(v.ocr_data, v.ocr_confidence, v.face_score, v.liveness,
                                           registry_found, match, errors),
                     Thresholds(face_match=app_state.settings.face_match_threshold,
                                liveness=app_state.settings.liveness_threshold,
                                ocr_confidence=app_state.settings.ocr_confidence_threshold,
                                auto_reject=app_state.settings.auto_reject))
        official = bool(reg_summary and reg_summary["official"] and d.state == State.VERIFIED)
        v.decision = {"reason_codes": d.reason_codes, "policy_version": d.policy_version,
                      "official_verification": official, "decided_at": utcnow().isoformat()}
        transition(db, v, d.state, "system", {"reason_codes": d.reason_codes, "policy": d.policy_version})
        db.commit()
        tenant_id = tenant.id
        payload = {"verification_id": v.id, "external_ref": v.external_ref, "state": v.state,
                   "reason_codes": public_reasons(d.reason_codes), "environment": v.environment,
                   "official_verification": official}
    except Exception:
        log.exception("pipeline falhou")
        db.rollback()
        # falha inesperada: nunca rejeitar; encaminhar para revisao
        v = db.get(Verification, verification_id)
        if v and v.state == State.IN_VERIFICATION.value:
            v.decision = {"reason_codes": ["PIPELINE_ERROR"], "policy_version": "n/a", "official_verification": False}
            transition(db, v, State.REVIEW_REQUIRED, "system", {"reason_codes": ["PIPELINE_ERROR"]})
            db.commit()
            tenant_id = v.tenant_id
            payload = {"verification_id": v.id, "external_ref": v.external_ref, "state": v.state,
                       "reason_codes": ["PENDING_REVIEW"], "environment": v.environment, "official_verification": False}
        else:
            return
    finally:
        db.close()
    webhooks.deliver(app_state, tenant_id, "verification.completed", payload, payload["verification_id"])
