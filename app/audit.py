import hashlib
import json

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .models import AuditEvent, utcnow

GENESIS = "0" * 64


def _payload(tenant_id, verification_id, actor, action, details, created_at) -> str:
    return json.dumps(
        {"t": tenant_id, "v": verification_id, "a": actor, "x": action, "d": details, "at": created_at.isoformat()},
        sort_keys=True, separators=(",", ":"), default=str)


def _digest(prev: str, payload: str) -> str:
    return hashlib.sha256((prev + payload).encode()).hexdigest()


def _chain_query(tenant_id):
    col = AuditEvent.tenant_id
    return select(AuditEvent).where(col == tenant_id if tenant_id else col.is_(None))


def append(db: Session, tenant_id: str | None, actor: str, action: str,
           verification_id: str | None = None, details: dict | None = None) -> AuditEvent:
    if db.get_bind().dialect.name == "postgresql":  # serializa escritas concorrentes na mesma cadeia (NAO testado aqui)
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"audit:{tenant_id or 'global'}"})
    last = db.scalar(_chain_query(tenant_id).order_by(AuditEvent.id.desc()).limit(1))
    prev = last.hash if last else GENESIS
    now = utcnow()
    ev = AuditEvent(tenant_id=tenant_id, verification_id=verification_id, actor=actor, action=action,
                    details=details, prev_hash=prev, created_at=now,
                    hash=_digest(prev, _payload(tenant_id, verification_id, actor, action, details, now)))
    db.add(ev)
    db.flush()
    return ev


def verify_chain(db: Session, tenant_id: str | None) -> tuple[bool, int | None]:
    prev = GENESIS
    for ev in db.scalars(_chain_query(tenant_id).order_by(AuditEvent.id.asc())):
        expected = _digest(prev, _payload(ev.tenant_id, ev.verification_id, ev.actor, ev.action, ev.details, ev.created_at))
        if ev.prev_hash != prev or ev.hash != expected:
            return False, ev.id
        prev = ev.hash
    return True, None
