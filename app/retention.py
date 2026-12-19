from datetime import timedelta

from sqlalchemy import select

from . import audit
from .models import Asset, MfaChallenge, StaffSession, utcnow
from .state_machine import State
from .models import Verification


def purge_expired(app_state) -> int:
    """Apaga imagens/artefactos biometricos apos o prazo de retencao (so metadados e resultados ficam).
    Verificacoes ainda em curso nao sao purgadas."""
    db = app_state.SessionLocal()
    cutoff = utcnow() - timedelta(days=app_state.settings.retention_days)
    n = 0
    try:
        rows = db.execute(select(Asset, Verification).join(Verification, Verification.id == Asset.verification_id)
                          .where(Asset.deleted_at.is_(None), Asset.created_at < cutoff)).all()
        for asset, v in rows:
            if v.state in (State.IN_VERIFICATION.value, State.REVIEW_REQUIRED.value):
                continue
            app_state.store.delete(asset.path)
            asset.deleted_at = utcnow()
            audit.append(db, asset.tenant_id, "system", "asset_purged", asset.verification_id, {"kind": asset.kind})
            n += 1
        db.commit()
    finally:
        db.close()
    return n


def run_maintenance(app_state) -> dict:
    """Retencao de imagens + limpeza de sessoes e desafios expirados (chamada periodicamente)."""
    purged = purge_expired(app_state)
    db = app_state.SessionLocal()
    try:
        cutoff = utcnow() - timedelta(days=1)
        sessions = db.query(StaffSession).filter(StaffSession.expires_at < cutoff).delete()
        challenges = db.query(MfaChallenge).filter(MfaChallenge.expires_at < cutoff).delete()
        db.commit()
    finally:
        db.close()
    return {"purged_assets": purged, "expired_sessions": sessions, "expired_mfa_challenges": challenges}
