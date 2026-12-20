import base64
import time
from datetime import timedelta

from app import totp
from app.models import MfaChallenge, StaffSession, utcnow
from app.retention import run_maintenance
from .conftest import ADMIN, PNG, db_url, new_tenant, run_flow
from .test_phase4 import PW, REASON, login, mk_staff

NOW = lambda: int(totp._now() // 30)


# ---------- TOTP ----------
def test_totp_matches_rfc6238_vectors():
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, 59 // 30, digits=8) == "94287082"
    assert totp.code_at(secret, 1111111109 // 30, digits=8) == "07081804"
    assert totp.code_at(secret, 2000000000 // 30, digits=8) == "69279037"


def test_totp_window_and_replay():
    s = totp.new_secret()
    now = 1_700_000_000
    step = now // 30
    assert totp.verify(s, totp.code_at(s, step), 0, now) == step
    assert totp.verify(s, totp.code_at(s, step + 1), 0, now) == step + 1      # tolerância de relógio
    assert totp.verify(s, totp.code_at(s, step + 3), 0, now) is None          # fora da janela
    assert totp.verify(s, totp.code_at(s, step), step, now) is None            # replay do mesmo passo
    assert totp.verify(s, "abcdef", 0, now) is None and totp.verify(s, "12345", 0, now) is None


# ---------- MFA no painel ----------
def enroll(c, h):
    setup = c.post("/panel/me/mfa/setup", headers=h).json()
    code = totp.code_at(setup["secret"], NOW())
    r = c.post("/panel/me/mfa/enable", headers=h, json={"code": code})
    assert r.status_code == 200, r.text
    return setup["secret"], r.json()["recovery_codes"]


def two_step(c, email, code):
    r = c.post("/panel/login", json={"email": email, "password": PW}).json()
    assert r["mfa_required"] is True and "token" not in r
    return c.post("/panel/login/mfa", json={"mfa_token": r["mfa_token"], "code": code})


def test_mfa_enrolment_and_two_step_login(client):
    email = mk_staff(client, "operator")
    h = login(client, email)
    assert client.post("/panel/me/mfa/enable", headers=h, json={"code": "123456"}).status_code == 409  # sem setup
    setup = client.post("/panel/me/mfa/setup", headers=h).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/") and setup["secret"] in setup["otpauth_uri"]
    assert client.post("/panel/me/mfa/enable", headers=h, json={"code": "000000"}).json()["error"]["code"] == "INVALID_CODE"
    codes = client.post("/panel/me/mfa/enable", headers=h, json={"code": totp.code_at(setup["secret"], NOW())}).json()["recovery_codes"]
    assert len(codes) == 8 and len(set(codes)) == 8
    # password sozinha já não abre sessão
    assert two_step(client, email, "000000").status_code == 401
    ok = two_step(client, email, totp.code_at(setup["secret"], NOW() + 1))   # passo seguinte (o actual já foi usado)
    assert ok.status_code == 200 and ok.json()["user"]["mfa_enabled"] is True
    # o mesmo código não serve duas vezes
    assert two_step(client, email, totp.code_at(setup["secret"], NOW() + 1)).status_code == 401


def test_secret_is_encrypted_at_rest(client):
    email = mk_staff(client, "operator")
    h = login(client, email)
    secret = client.post("/panel/me/mfa/setup", headers=h).json()["secret"]
    from app.models import StaffUser
    db = client.app.state.SessionLocal()
    u = db.query(StaffUser).filter_by(email=email).one()
    assert secret not in u.mfa_secret_enc
    db.close()


def test_recovery_codes_are_single_use(client):
    email = mk_staff(client, "operator")
    secret, codes = enroll(client, login(client, email))
    assert two_step(client, email, codes[0]).status_code == 200
    assert two_step(client, email, codes[0]).status_code == 401  # já usado
    assert two_step(client, email, codes[1]).status_code == 200


def test_mfa_failures_lock_the_account(client):
    email = mk_staff(client, "operator")
    secret, _ = enroll(client, login(client, email))
    for _ in range(5):
        r = client.post("/panel/login", json={"email": email, "password": PW}).json()
        assert client.post("/panel/login/mfa", json={"mfa_token": r["mfa_token"], "code": "000000"}).status_code == 401
    r = client.post("/panel/login", json={"email": email, "password": PW})
    assert r.status_code == 429 and r.json()["error"]["code"] == "ACCOUNT_LOCKED"


def test_challenge_expires_and_is_per_user(client):
    email = mk_staff(client, "operator")
    secret, _ = enroll(client, login(client, email))
    mfa_token = client.post("/panel/login", json={"email": email, "password": PW}).json()["mfa_token"]
    db = client.app.state.SessionLocal()
    for ch in db.query(MfaChallenge).all():
        ch.expires_at = utcnow() - timedelta(seconds=1)
    db.commit(); db.close()
    code = totp.code_at(secret, NOW() + 1)
    assert client.post("/panel/login/mfa", json={"mfa_token": mfa_token, "code": code}).status_code == 401
    assert client.post("/panel/login/mfa", json={"mfa_token": "mfa_inventado", "code": code}).status_code == 401


def test_policy_forces_enrolment_before_any_work(make_client):
    c = make_client(require_mfa=True)
    email = mk_staff(c, "operator")
    h = login(c, email)
    me = c.get("/panel/me", headers=h).json()
    assert me["mfa_required"] is True and me["mfa_enabled"] is False
    r = c.get("/panel/verifications", headers=h)
    assert r.status_code == 403 and r.json()["error"]["code"] == "MFA_ENROLLMENT_REQUIRED"
    assert c.get("/panel/stats", headers=h).status_code == 403
    enroll(c, h)                                                            # a mesma sessão passa a ter acesso
    assert c.get("/panel/verifications", headers=h).status_code == 200
    # com a política activa não se pode desligar
    assert c.post("/panel/me/mfa/disable", headers=h, json={"password": PW, "code": "123456"}).json()["error"]["code"] == "MFA_REQUIRED_BY_POLICY"


def test_admin_can_reset_mfa_for_lost_phone_but_not_own(make_client):
    c = make_client(require_mfa=True)
    admin_email, op_email = mk_staff(c, "admin"), mk_staff(c, "operator")
    ah = login(c, admin_email); enroll(c, ah)
    oh = login(c, op_email); enroll(c, oh)
    op_id = c.get("/panel/me", headers=oh).json()["id"]
    assert c.post(f"/panel/staff/{op_id}/reset-mfa", headers=oh).status_code == 403            # operador não repõe
    assert c.post(f"/panel/staff/{c.get('/panel/me', headers=ah).json()['id']}/reset-mfa", headers=ah).json()["error"]["code"] == "SELF_RESET"
    assert c.post(f"/panel/staff/{op_id}/reset-mfa", headers=ah).status_code == 200
    assert c.get("/panel/me", headers=oh).status_code == 401                                   # sessões revogadas
    h2 = login(c, op_email)                                                                      # entra só com palavra-passe...
    assert c.get("/panel/verifications", headers=h2).json()["error"]["code"] == "MFA_ENROLLMENT_REQUIRED"  # ...mas tem de voltar a registar


def test_disable_mfa_when_policy_allows(client):
    email = mk_staff(client, "operator")
    h = login(client, email)
    secret, codes = enroll(client, h)
    assert client.post("/panel/me/mfa/disable", headers=h, json={"password": "errada-errada-12", "code": codes[0]}).status_code == 401
    assert client.post("/panel/me/mfa/disable", headers=h, json={"password": PW, "code": codes[0]}).status_code == 200
    assert client.post("/panel/login", json={"email": email, "password": PW}).json().get("token")


# ---------- contenção e eliminação ----------
def test_rotate_key_deactivate_and_reactivate_tenant(client):
    t, old = new_tenant(client)
    assert client.get("/v1/verifications", headers=old).status_code == 200
    new_key = client.post(f"/admin/tenants/{t['id']}/rotate-key", headers=ADMIN).json()["api_key"]
    assert client.get("/v1/verifications", headers=old).status_code == 401           # a antiga morre logo
    new = {"Authorization": f"Bearer {new_key}"}
    assert client.get("/v1/verifications", headers=new).status_code == 200
    client.post(f"/admin/tenants/{t['id']}/deactivate", headers=ADMIN)
    assert client.get("/v1/verifications", headers=new).status_code == 401
    client.post(f"/admin/tenants/{t['id']}/activate", headers=ADMIN)
    assert client.get("/v1/verifications", headers=new).status_code == 200
    assert client.post("/admin/tenants/ten_x/rotate-key", headers=ADMIN).status_code == 404
    assert client.post(f"/admin/tenants/{t['id']}/rotate-key").status_code == 401


def test_erasure_removes_images_and_personal_data_keeps_outcome(client, tmp_path):
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)
    assert client.get(f"/v1/verifications/{vid}", headers=h).json()["extracted_data"]
    r = client.delete(f"/v1/verifications/{vid}/data", headers=h)
    assert r.status_code == 200 and r.json()["erased_assets"] >= 3
    assert not list((tmp_path / "assets").rglob("*.enc"))
    v = client.get(f"/v1/verifications/{vid}", headers=h).json()
    assert v["extracted_data"] is None and v["state"] == "VERIFIED"                  # resultado mantém-se, dados pessoais não
    assert client.delete(f"/v1/verifications/{vid}/data", headers=h).json()["erased_assets"] == 0  # idempotente


def test_erasure_is_tenant_scoped_and_cancels_pending_review(client, fakes):
    _, ha = new_tenant(client, "Tenant A")
    _, hb = new_tenant(client, "Tenant B")
    fakes.face = 0.3
    vid, _ = run_flow(client, ha)
    assert client.delete(f"/v1/verifications/{vid}/data", headers=hb).status_code == 404
    op = login(client, mk_staff(client, "operator"))
    rid = client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "approve", "reason": REASON}).json()["id"]
    client.delete(f"/v1/verifications/{vid}/data", headers=ha)
    sup = login(client, mk_staff(client, "supervisor"))
    assert client.post(f"/panel/reviews/{rid}/confirm", headers=sup, json={}).status_code == 409   # proposta cancelada


# ---------- cabeçalhos, limites, manutenção ----------
def test_security_headers_request_id_and_size_limit(client):
    _, h = new_tenant(client)
    r = client.get("/v1/verifications", headers={**h, "X-Request-ID": "abc-123"})
    assert r.headers["x-request-id"] == "abc-123" and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store" and "max-age" in r.headers["strict-transport-security"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["referrer-policy"] == "no-referrer"
    bad = client.get("/healthz", headers={"X-Request-ID": "x y\nz"})
    assert bad.headers["x-request-id"] != "x y\nz" and len(bad.headers["x-request-id"]) == 16     # id inválido é substituído
    big = client.post("/v1/verifications", headers={**h, "Content-Length": str(10 ** 9)}, content=b"{}")
    assert big.status_code == 413


def test_oversized_liveness_frame_is_refused(client):
    _, h = new_tenant(client)
    vid = client.post("/v1/verifications", headers=h, json={"consent_biometric": True}).json()["id"]
    for side in ("front", "back"):
        client.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": side}, files={"file": ("a.png", PNG, "image/png")})
    ch = client.post(f"/v1/verifications/{vid}/liveness-challenge", headers=h).json()
    huge = PNG + b"0" * (3 * 1024 * 1024)
    r = client.post(f"/v1/verifications/{vid}/face", headers=h, data={"challenge_id": ch["challenge_id"]},
                    files=[("selfie", ("s.png", PNG, "image/png")), ("frames", ("f.png", huge, "image/png"))])
    assert r.status_code == 413 and r.json()["error"]["code"] == "FILE_TOO_LARGE"


def test_maintenance_cleans_expired_sessions_and_challenges(client):
    email = mk_staff(client, "operator")
    login(client, email)
    db = client.app.state.SessionLocal()
    for s in db.query(StaffSession).all():
        s.expires_at = utcnow() - timedelta(days=2)
    db.commit(); db.close()
    out = run_maintenance(client.app.state)
    assert out["expired_sessions"] == 1
    assert run_maintenance(client.app.state)["expired_sessions"] == 0


# ---------- SSRF e imagens-bomba ----------
def test_webhook_url_guard_blocks_internal_targets():
    import pytest
    from app.netguard import check_webhook_url
    for bad in ("http://8.8.8.8/x", "https://127.0.0.1/x", "https://10.0.0.5/x", "https://192.168.1.1/x", "https://169.254.169.254/latest",
                "https://[::1]/x", "https://localhost/x", "https://user:pw@8.8.8.8/x", "ftp://8.8.8.8/x", "https:///x"):
        with pytest.raises(ValueError):
            check_webhook_url(bad)
    check_webhook_url("https://8.8.8.8/hook")  # público: aceite


def test_tenant_creation_refuses_internal_webhook(client):
    r = client.post("/admin/tenants", headers=ADMIN, json={"name": "Banco", "webhook_url": "https://169.254.169.254/latest/meta-data"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "INVALID_WEBHOOK_URL"
    assert client.post("/admin/tenants", headers=ADMIN, json={"name": "Banco", "webhook_url": "http://8.8.8.8/x"}).status_code == 422
    assert client.post("/admin/tenants", headers=ADMIN, json={"name": "Banco", "webhook_url": "https://8.8.8.8/x"}).status_code == 201


def test_delivery_rechecks_url_and_blocks_internal_target(tmp_path, fakes):
    import httpx
    from fastapi.testclient import TestClient
    from app.config import Settings
    from app.main import create_app
    from app.models import AuditEvent, Tenant
    from app.providers import Providers
    from app.providers.registry import OfficialRegistry, SandboxRegistry
    sent = []
    transport = httpx.MockTransport(lambda req: (sent.append(str(req.url)), httpx.Response(200))[1])
    s = Settings(require_mfa=False, database_url=db_url(tmp_path, "w.db"), master_key="m" * 40, admin_key="admin-key-for-tests", storage_dir=str(tmp_path / "a"))
    c = TestClient(create_app(s, Providers(fakes, fakes, fakes, SandboxRegistry(), OfficialRegistry(), fakes), http_transport=transport))
    t, h = new_tenant(c, webhook_url="https://8.8.8.8/hook")
    db = c.app.state.SessionLocal()
    db.get(Tenant, t["id"]).webhook_url = "https://169.254.169.254/latest"   # alterado depois (ex.: DNS/BD comprometidos)
    db.commit(); db.close()
    run_flow(c, h)
    assert sent == []
    db = c.app.state.SessionLocal()
    assert db.query(AuditEvent).filter_by(tenant_id=t["id"], action="webhook_blocked").count() == 1
    db.close()


def test_image_dimensions_parsing():
    import struct
    from app.imaging import image_dimensions
    png = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 30000, 30000) + b"\x08\x02\x00\x00\x00"
    assert image_dimensions(png) == (30000, 30000)
    jpeg = b"\xff\xd8\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00" + b"\x01\x01\x00\x00\x01\x00\x01\x00\x00" + \
           b"\xff\xc0" + struct.pack(">H", 11) + b"\x08" + struct.pack(">HH", 20000, 25000) + b"\x01\x01\x11\x00"
    assert image_dimensions(jpeg) == (25000, 20000)
    assert image_dimensions(b"\x89PNG\r\n\x1a\n" + b"0" * 200) == (0, 0) or image_dimensions(b"\x89PNG\r\n\x1a\n" + b"0" * 200) is None
    assert image_dimensions(b"lixo") is None


def test_decompression_bomb_is_refused_before_decoding(client):
    import struct
    _, h = new_tenant(client)
    vid = client.post("/v1/verifications", headers=h, json={}).json()["id"]
    bomb = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 60000, 60000) + b"\x08\x02\x00\x00\x00" + b"0" * 50
    r = client.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": "front"}, files={"file": ("a.png", bomb, "image/png")})
    assert r.status_code == 413 and r.json()["error"]["code"] == "IMAGE_TOO_LARGE"
