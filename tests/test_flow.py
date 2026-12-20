import json

from app import audit
from app.models import AuditEvent
from app.security import sign_webhook, verify_webhook
from .conftest import ADMIN, PNG, db_url, new_tenant, run_flow


def state(client, h, vid):
    return client.get(f"/v1/verifications/{vid}", headers=h).json()


def test_happy_path_sandbox_is_never_official(client):
    _, h = new_tenant(client)
    vid, r = run_flow(client, h)
    assert r.status_code == 202
    v = state(client, h, vid)
    assert v["state"] == "VERIFIED"
    assert v["result"]["official_verification"] is False
    assert v["environment"] == "sandbox"
    assert v["extracted_data"]["bi_number"] == "000000001LA001"


def test_registry_not_found_rejects(client, fakes):
    fakes.ocr_fields["bi_number"] = "999999999LA999"
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)
    v = state(client, h, vid)
    assert v["state"] == "REJECTED"
    assert v["result"]["reason_codes"] == ["IDENTITY_NOT_CONFIRMED"]  # codigo publico, sem detalhes internos


def test_name_mismatch_rejects(client, fakes):
    fakes.ocr_fields["full_name"] = "Pessoa Completamente Diferente"
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)
    assert state(client, h, vid)["state"] == "REJECTED"


def test_low_face_score_goes_to_review_not_rejection(client, fakes):
    fakes.face = 0.40
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)
    v = state(client, h, vid)
    assert v["state"] == "REVIEW_REQUIRED"
    assert v["result"]["reason_codes"] == ["BIOMETRIC_CHECK_FAILED"]


def test_liveness_failure_goes_to_review(client, fakes):
    fakes.live_ok = False
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)
    assert state(client, h, vid)["state"] == "REVIEW_REQUIRED"


def test_ocr_outage_never_rejects(client, fakes):
    fakes.ocr_down = True
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)
    assert state(client, h, vid)["state"] == "REVIEW_REQUIRED"


def test_unconfigured_services_never_reject_or_verify(make_client):
    c = make_client(real_providers=True)  # nada configurado
    _, h = new_tenant(c)
    vid, _ = run_flow(c, h)
    v = state(c, h, vid)
    assert v["state"] == "REVIEW_REQUIRED"
    assert v["result"]["official_verification"] is False


def test_production_without_official_integration_is_review(client):
    _, h = new_tenant(client, "Banco X", "production")
    vid, _ = run_flow(client, h)
    v = state(client, h, vid)
    assert v["state"] == "REVIEW_REQUIRED"  # nunca usa dados ficticios nem verifica sem fonte oficial
    assert v["result"]["official_verification"] is False


def test_consent_required_for_face(client):
    _, h = new_tenant(client)
    _, r = run_flow(client, h, consent=False)
    assert r.status_code == 403 and r.json()["error"]["code"] == "CONSENT_REQUIRED"


def test_cannot_submit_incomplete(client):
    _, h = new_tenant(client)
    vid = client.post("/v1/verifications", headers=h, json={"consent_biometric": True}).json()["id"]
    assert client.post(f"/v1/verifications/{vid}/submit", headers=h).status_code == 409


def test_rejects_non_image_upload(client):
    _, h = new_tenant(client)
    vid = client.post("/v1/verifications", headers=h, json={}).json()["id"]
    r = client.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": "front"},
                    files={"file": ("a.txt", b"hello", "text/plain")})
    assert r.status_code == 415


def test_tenant_isolation(client):
    _, ha = new_tenant(client, "Tenant A")
    _, hb = new_tenant(client, "Tenant B")
    vid, _ = run_flow(client, ha)
    assert client.get(f"/v1/verifications/{vid}", headers=hb).status_code == 404
    assert client.get("/v1/verifications", headers=hb).json() == []
    assert len(client.get("/v1/verifications", headers=ha).json()) == 1


def test_auth_required(client):
    assert client.post("/v1/verifications", json={}).status_code == 401
    assert client.post("/v1/verifications", headers={"Authorization": "Bearer vpk_x_y"}, json={}).status_code == 401
    assert client.post("/admin/tenants", json={"name": "X"}).status_code == 401


def test_quota_and_idempotency(client):
    _, h = new_tenant(client, monthly_quota=2)
    a = client.post("/v1/verifications", headers={**h, "Idempotency-Key": "k1"}, json={}).json()
    b = client.post("/v1/verifications", headers={**h, "Idempotency-Key": "k1"}, json={}).json()
    assert a["id"] == b["id"]
    assert client.post("/v1/verifications", headers=h, json={}).status_code == 201
    r = client.post("/v1/verifications", headers=h, json={})
    assert r.status_code == 429 and r.json()["error"]["code"] == "QUOTA_EXCEEDED"


def test_rate_limit(make_client):
    c = make_client(rate_limit_per_minute=3)
    _, h = new_tenant(c)
    codes = [c.get("/v1/verifications", headers=h).status_code for _ in range(5)]
    assert codes[:3] == [200] * 3 and codes[3] == 429


def test_audit_chain_detects_tampering(client):
    t, h = new_tenant(client)
    run_flow(client, h)
    r = client.get("/admin/audit/verify", headers=ADMIN, params={"tenant_id": t["id"]}).json()
    assert r["intact"] is True
    db = client.app.state.SessionLocal()
    ev = db.query(AuditEvent).filter(AuditEvent.tenant_id == t["id"]).order_by(AuditEvent.id).all()[2]
    ev.details = {"tampered": True}
    db.commit()
    db.close()
    r = client.get("/admin/audit/verify", headers=ADMIN, params={"tenant_id": t["id"]}).json()
    assert r["intact"] is False


def test_images_are_encrypted_at_rest(client, tmp_path):
    _, h = new_tenant(client)
    run_flow(client, h)
    files = list((tmp_path / "assets").rglob("*.enc"))
    assert files and all(PNG not in f.read_bytes() for f in files)


def test_retention_purges_images(make_client):
    c = make_client(retention_days=0)
    t, h = new_tenant(c)
    vid, _ = run_flow(c, h)
    assert c.post("/admin/retention/run", headers=ADMIN).json()["purged_assets"] >= 3
    assert state(c, h, vid)["state"] == "VERIFIED"  # resultado mantido, imagens apagadas


def test_webhook_signature_roundtrip():
    body = json.dumps({"event": "x"}).encode()
    sig = sign_webhook("secret", body)
    assert verify_webhook("secret", body, sig)
    assert not verify_webhook("other", body, sig)
    assert not verify_webhook("secret", body + b" ", sig)
    assert not verify_webhook("secret", body, sign_webhook("secret", body, ts=1000))  # replay antigo


def test_webhook_delivered_and_signed(tmp_path, fakes):
    import httpx
    from fastapi.testclient import TestClient
    from app.config import Settings
    from app.main import create_app
    from app.providers import Providers
    from app.providers.registry import OfficialRegistry, SandboxRegistry
    received = []

    def handler(request: httpx.Request):
        received.append((request.content, request.headers["X-VPayKYC-Signature"]))
        return httpx.Response(200)

    s = Settings(require_mfa=False, database_url=db_url(tmp_path, "w.db"), master_key="m" * 40, admin_key="admin-key-for-tests",
                 storage_dir=str(tmp_path / "a"))
    c = TestClient(create_app(s, Providers(fakes, fakes, fakes, SandboxRegistry(), OfficialRegistry(), fakes),
                              http_transport=httpx.MockTransport(handler)))
    t, h = new_tenant(c, webhook_url="https://8.8.8.8/hook")
    vid, _ = run_flow(c, h)
    body, sig = received[0]
    assert verify_webhook(t["webhook_secret"], body, sig)
    payload = json.loads(body)
    assert payload["data"]["state"] == "VERIFIED" and payload["data"]["verification_id"] == vid
    assert b"UTILIZADOR" not in body.upper()  # sem dados pessoais no webhook
