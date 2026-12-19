import json
import time

import httpx

from . import audit
from .models import Tenant
from .netguard import check_webhook_url
from .security import sign_webhook


def deliver(app_state, tenant_id: str, event: str, data: dict, verification_id: str | None = None) -> None:
    """Envia webhook assinado (HMAC-SHA256, timestamp anti-replay). Payload sem dados pessoais."""
    db = app_state.SessionLocal()
    try:
        tenant = db.get(Tenant, tenant_id)
        if not tenant or not tenant.webhook_url:
            return
        if app_state.settings.webhook_ssrf_guard:
            try:
                check_webhook_url(tenant.webhook_url)
            except ValueError as e:
                audit.append(db, tenant.id, "system", "webhook_blocked", verification_id, {"event": event, "reason": str(e)})
                db.commit()
                return
        secret = app_state.store.decrypt_text(tenant.id, tenant.webhook_secret_enc)
        body = json.dumps({"event": event, "data": data}, separators=(",", ":")).encode()
        status = None
        for attempt in range(3):
            try:
                with httpx.Client(timeout=5, transport=app_state.http_transport) as c:
                    r = c.post(tenant.webhook_url, content=body, headers={
                        "Content-Type": "application/json",
                        "X-VPayKYC-Signature": sign_webhook(secret, body),
                        "X-VPayKYC-Event": event})
                status = r.status_code
                if 200 <= status < 300:
                    break
            except httpx.HTTPError:
                status = None
            time.sleep(0.2 * (2 ** attempt))
        audit.append(db, tenant.id, "system", "webhook_delivered" if status and 200 <= status < 300 else "webhook_failed",
                     verification_id, {"event": event, "status": status})
        db.commit()
    finally:
        db.close()
