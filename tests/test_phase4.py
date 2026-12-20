import json

import httpx
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.providers import Providers
from app.providers.registry import OfficialRegistry, SandboxRegistry
from app.security import verify_webhook
from .conftest import ADMIN, PNG, db_url, new_tenant, run_flow

PW = "correct-horse-battery"
REASON = "Rosto não coincide claramente com a foto do documento."


def mk_staff(c, role, n=""):
    email = f"{role}{n}@vpaykyc.ao"
    r = c.post("/admin/staff", headers=ADMIN, json={"email": email, "name": f"{role} {n}".strip().title(), "role": role, "password": PW})
    assert r.status_code == 201, r.text
    return email


def login(c, email, pw=PW):
    r = c.post("/panel/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def staff(c, role, n=""):
    return login(c, mk_staff(c, role, n))


def review_case(c, fakes, tenant_name="VPay"):
    _, h = new_tenant(c, tenant_name)
    fakes.face = 0.30
    vid, _ = run_flow(c, h)
    assert c.get(f"/v1/verifications/{vid}", headers=h).json()["state"] == "REVIEW_REQUIRED"
    fakes.face = 0.93
    return vid, h


def api_state(c, h, vid):
    return c.get(f"/v1/verifications/{vid}", headers=h).json()


# ---------- sessões e contas ----------
def test_bootstrap_requires_admin_key_and_password_policy(client):
    body = {"email": "a@x.ao", "name": "Ana Admin", "role": "admin", "password": PW}
    assert client.post("/admin/staff", json=body).status_code == 401
    assert client.post("/admin/staff", headers=ADMIN, json={**body, "password": "curta"}).json()["error"]["code"] == "WEAK_PASSWORD"
    assert client.post("/admin/staff", headers=ADMIN, json={**body, "role": "chefe"}).json()["error"]["code"] == "INVALID_ROLE"
    assert client.post("/admin/staff", headers=ADMIN, json=body).status_code == 201
    assert client.post("/admin/staff", headers=ADMIN, json=body).json()["error"]["code"] == "STAFF_EXISTS"


def test_login_logout_and_session_scope(client):
    email = mk_staff(client, "operator")
    assert client.post("/panel/login", json={"email": email, "password": "errada-errada-12"}).status_code == 401
    assert client.post("/panel/login", json={"email": "ninguem@x.ao", "password": PW}).status_code == 401  # mesma resposta
    h = login(client, email)
    assert client.get("/panel/me", headers=h).json()["role"] == "operator"
    client.post("/panel/logout", headers=h)
    assert client.get("/panel/me", headers=h).status_code == 401  # sessão revogada
    # credenciais de clientes e do painel não se misturam
    _, th = new_tenant(client)
    assert client.get("/panel/me", headers=th).status_code == 401
    assert client.get("/v1/verifications", headers=login(client, email)).status_code == 401


def test_account_lockout_after_repeated_failures(client):
    email = mk_staff(client, "operator")
    for _ in range(5):
        assert client.post("/panel/login", json={"email": email, "password": "errada-errada-12"}).status_code == 401
    r = client.post("/panel/login", json={"email": email, "password": PW})  # mesmo com a palavra-passe certa
    assert r.status_code == 429 and r.json()["error"]["code"] == "ACCOUNT_LOCKED"


def test_password_change_revokes_sessions(client):
    email = mk_staff(client, "operator")
    h = login(client, email)
    r = client.post("/panel/me/password", headers=h, json={"current_password": PW, "new_password": "another-long-pass-1"})
    assert r.status_code == 200
    assert client.get("/panel/me", headers=h).status_code == 401
    assert client.post("/panel/login", json={"email": email, "password": "another-long-pass-1"}).status_code == 200


def test_deactivated_staff_loses_access(client):
    admin = staff(client, "admin")
    op_email = mk_staff(client, "operator")
    op = login(client, op_email)
    uid = client.get("/panel/me", headers=op).json()["id"]
    assert client.post(f"/panel/staff/{uid}/deactivate", headers=admin).status_code == 200
    assert client.get("/panel/me", headers=op).status_code == 401
    assert client.post("/panel/login", json={"email": op_email, "password": PW}).status_code == 401
    me = client.get("/panel/me", headers=admin).json()["id"]
    assert client.post(f"/panel/staff/{me}/deactivate", headers=admin).json()["error"]["code"] == "SELF_DEACTIVATION"


def test_role_permissions(client, fakes):
    vid, _ = review_case(client, fakes)
    op, aud, adm = staff(client, "operator"), staff(client, "auditor"), staff(client, "admin")
    assert client.get("/panel/staff", headers=op).status_code == 403
    assert client.get("/panel/audit", headers=op).status_code == 403
    assert client.get("/panel/audit", headers=aud).status_code == 200
    assert client.get("/panel/staff", headers=adm).status_code == 200
    assert client.post(f"/panel/verifications/{vid}/reviews", headers=aud, json={"action": "approve", "reason": REASON}).status_code == 403
    assert client.get("/panel/verifications").status_code == 401


# ---------- lista, dossiê, imagens ----------
def test_list_filter_stats_and_detail(client, fakes):
    vid, h = review_case(client, fakes)
    ok_vid, _ = run_flow(client, h)  # verificado
    op = staff(client, "operator")
    assert client.get("/panel/stats", headers=op).json()["by_state"]["REVIEW_REQUIRED"] == 1
    r = client.get("/panel/verifications", headers=op, params={"state": "REVIEW_REQUIRED"}).json()
    assert r["total"] == 1 and r["items"][0]["id"] == vid and r["items"][0]["tenant_name"] == "VPay"
    assert client.get("/panel/verifications", headers=op, params={"q": ok_vid[:10]}).json()["total"] == 1
    d = client.get(f"/panel/verifications/{vid}", headers=op).json()
    assert d["extracted_data"]["bi_number"] == "000000001LA001"
    assert d["decision"]["reason_codes"] == ["FACE_SCORE_LOW"]  # código interno visível ao painel
    assert {a["kind"] for a in d["assets"]} >= {"id_front", "id_back", "selfie"}
    assert any(e["action"] == "state_changed" for e in d["history"])


def test_every_case_and_image_view_is_audited(client, fakes):
    vid, _ = review_case(client, fakes)
    op, aud = staff(client, "operator"), staff(client, "auditor")
    d = client.get(f"/panel/verifications/{vid}", headers=op).json()
    asset = next(a for a in d["assets"] if a["kind"] == "selfie")
    r = client.get(f"/panel/verifications/{vid}/assets/{asset['id']}", headers=op)
    assert r.status_code == 200 and r.content == PNG and r.headers["content-type"] == "image/png"
    assert r.headers["cache-control"] == "no-store"
    log = client.get("/panel/audit", headers=aud, params={"verification_id": vid}).json()
    viewed = [e for e in log if e["action"] == "asset_viewed"]
    assert viewed and viewed[0]["actor"].startswith("staff:") and viewed[0]["details"]["kind"] == "selfie"
    assert any(e["action"] == "case_viewed" for e in log)


def test_image_access_rules(client, fakes):
    vid, h = review_case(client, fakes)
    ok_vid, _ = run_flow(client, h)  # caso já verificado
    op, aud, sup = staff(client, "operator"), staff(client, "auditor"), staff(client, "supervisor")
    ok_asset = client.get(f"/panel/verifications/{ok_vid}", headers=sup).json()["assets"][0]["id"]
    assert client.get(f"/panel/verifications/{ok_vid}/assets/{ok_asset}", headers=op).status_code == 403  # operador: só em revisão
    assert client.get(f"/panel/verifications/{ok_vid}/assets/{ok_asset}", headers=sup).status_code == 200
    assert client.get(f"/panel/verifications/{ok_vid}/assets/{ok_asset}", headers=aud).status_code == 403  # auditor nunca vê imagens
    assert client.get(f"/panel/verifications/{vid}/assets/{ok_asset}", headers=sup).status_code == 404       # id de outro caso


# ---------- quatro olhos ----------
def test_four_eyes_approval_flow(client, fakes):
    vid, h = review_case(client, fakes)
    op, sup1, sup2 = staff(client, "operator"), staff(client, "supervisor", "1"), staff(client, "supervisor", "2")
    assert client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "approve", "reason": "curto"}).status_code == 422
    r = client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "approve", "reason": REASON})
    assert r.status_code == 201
    rid = r.json()["id"]
    assert api_state(client, h, vid)["state"] == "REVIEW_REQUIRED"  # proposta não decide nada
    assert client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "reject", "reason": REASON}).json()["error"]["code"] == "REVIEW_PENDING"
    assert client.post(f"/panel/reviews/{rid}/confirm", headers=op, json={}).status_code == 403          # operador não confirma
    assert client.post(f"/panel/reviews/{rid}/confirm", headers=sup1, json={}).status_code == 200        # supervisor diferente do proponente
    res = api_state(client, h, vid)
    assert res["state"] == "VERIFIED"
    assert res["result"]["manual_review"] is True and res["result"]["official_verification"] is False
    assert client.post(f"/panel/reviews/{rid}/confirm", headers=sup2, json={}).json()["error"]["code"] == "ALREADY_RESOLVED"


def test_proposer_cannot_confirm_own_proposal(client, fakes):
    vid, h = review_case(client, fakes)
    sup1, sup2 = staff(client, "supervisor", "1"), staff(client, "supervisor", "2")
    rid = client.post(f"/panel/verifications/{vid}/reviews", headers=sup1, json={"action": "approve", "reason": REASON}).json()["id"]
    r = client.post(f"/panel/reviews/{rid}/confirm", headers=sup1, json={})
    assert r.status_code == 403 and r.json()["error"]["code"] == "FOUR_EYES"
    assert api_state(client, h, vid)["state"] == "REVIEW_REQUIRED"
    assert client.post(f"/panel/reviews/{rid}/confirm", headers=sup2, json={}).status_code == 200


def test_manual_rejection_and_decline_paths(client, fakes):
    vid, h = review_case(client, fakes)
    op, sup = staff(client, "operator"), staff(client, "supervisor")
    rid = client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "reject", "reason": REASON}).json()["id"]
    assert client.post(f"/panel/reviews/{rid}/decline", headers=sup, json={}).json()["error"]["code"] == "REASON_REQUIRED"
    assert client.post(f"/panel/reviews/{rid}/decline", headers=sup, json={"reason": "Evidência insuficiente para rejeitar."}).status_code == 200
    assert api_state(client, h, vid)["state"] == "REVIEW_REQUIRED"  # recusa mantém o caso em revisão
    rid2 = client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "reject", "reason": REASON}).json()["id"]
    assert client.post(f"/panel/reviews/{rid2}/confirm", headers=sup, json={}).status_code == 200
    res = api_state(client, h, vid)
    assert res["state"] == "REJECTED" and res["result"]["reason_codes"] == ["IDENTITY_NOT_CONFIRMED"]


def test_pending_queue_and_cancel(client, fakes):
    vid, _ = review_case(client, fakes)
    op1, op2 = staff(client, "operator", "1"), staff(client, "operator", "2")
    rid = client.post(f"/panel/verifications/{vid}/reviews", headers=op1, json={"action": "approve", "reason": REASON}).json()["id"]
    q = client.get("/panel/reviews", headers=op2).json()
    assert [x["id"] for x in q] == [rid] and q[0]["proposed_by_name"]
    assert client.post(f"/panel/reviews/{rid}/cancel", headers=op2, json={}).status_code == 403   # outro operador não cancela
    assert client.post(f"/panel/reviews/{rid}/cancel", headers=op1, json={}).status_code == 200
    assert client.get("/panel/reviews", headers=op2).json() == []


def test_only_cases_in_review_can_be_decided(client, fakes):
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)  # verificado automaticamente
    op = staff(client, "operator")
    r = client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "reject", "reason": REASON})
    assert r.status_code == 409


# ---------- nova captura ----------
def test_recapture_resets_case_deletes_images_and_cancels_pending(client, fakes, tmp_path):
    vid, h = review_case(client, fakes)
    op1, op2, sup = staff(client, "operator", "1"), staff(client, "operator", "2"), staff(client, "supervisor")
    rid = client.post(f"/panel/verifications/{vid}/reviews", headers=op1, json={"action": "approve", "reason": REASON}).json()["id"]
    r = client.post(f"/panel/verifications/{vid}/reviews", headers=op2, json={"action": "request_recapture", "reason": "Selfie com pouca luz, repetir captura."})
    assert r.status_code == 201 and r.json()["state"] == "DOCUMENTS"
    assert not list((tmp_path / "assets").rglob("*.enc"))                      # imagens antigas apagadas
    v = api_state(client, h, vid)
    assert v["state"] == "DOCUMENTS" and v["result"] is None and v["extracted_data"] is None
    assert client.post(f"/panel/reviews/{rid}/confirm", headers=sup, json={}).status_code == 409  # proposta cancelada
    # o cliente repete a captura e o fluxo completa
    for side in ("front", "back"):
        client.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": side}, files={"file": ("a.png", PNG, "image/png")})
    client.post(f"/v1/verifications/{vid}/face", headers=h, files={"selfie": ("s.png", PNG, "image/png")})
    assert client.post(f"/v1/verifications/{vid}/submit", headers=h).status_code == 202
    assert api_state(client, h, vid)["state"] == "VERIFIED"


# ---------- webhooks e auditoria ----------
def test_manual_decision_sends_signed_webhook_without_personal_data(tmp_path, fakes):
    from app.providers.base import UnconfiguredFace  # noqa
    got = []
    t = httpx.MockTransport(lambda req: (got.append((req.content, req.headers["X-VPayKYC-Signature"], req.headers["X-VPayKYC-Event"])), httpx.Response(200))[1])
    s = Settings(require_mfa=False, database_url=db_url(tmp_path, "p.db"), master_key="m" * 40, admin_key="admin-key-for-tests", storage_dir=str(tmp_path / "a"))
    c = TestClient(create_app(s, Providers(fakes, fakes, fakes, SandboxRegistry(), OfficialRegistry(), fakes), http_transport=t))
    tenant, h = new_tenant(c, webhook_url="https://8.8.8.8/hook")
    fakes.face = 0.3
    vid, _ = run_flow(c, h)
    got.clear()
    op, sup = staff(c, "operator"), staff(c, "supervisor")
    rid = c.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "approve", "reason": REASON}).json()["id"]
    c.post(f"/panel/reviews/{rid}/confirm", headers=sup, json={})
    body, sig, event = got[0]
    assert event == "verification.completed" and verify_webhook(tenant["webhook_secret"], body, sig)
    data = json.loads(body)["data"]
    assert data["state"] == "VERIFIED" and data["manual_review"] is True and data["official_verification"] is False
    assert b"UTILIZADOR" not in body.upper() and REASON.encode() not in body


def test_audit_trail_records_staff_actions_and_stays_intact(client, fakes):
    vid, h = review_case(client, fakes)
    op, sup, aud = staff(client, "operator"), staff(client, "supervisor"), staff(client, "auditor")
    tenant_id = client.get("/panel/verifications", headers=op).json()["items"][0]["tenant_id"]
    rid = client.post(f"/panel/verifications/{vid}/reviews", headers=op, json={"action": "approve", "reason": REASON}).json()["id"]
    client.post(f"/panel/reviews/{rid}/confirm", headers=sup, json={})
    log = client.get("/panel/audit", headers=aud, params={"verification_id": vid}).json()
    actions = [e["action"] for e in log]
    assert {"review_proposed", "review_confirmed"} <= set(actions)
    proposed = next(e for e in log if e["action"] == "review_proposed")
    assert proposed["details"]["reason"] == REASON and proposed["actor_name"]
    final = next(e for e in log if e["action"] == "state_changed" and e["details"].get("manual"))
    assert final["details"]["proposed_by"] != final["actor"]  # proponente e decisor são pessoas diferentes
    assert client.get("/panel/audit/verify", headers=aud, params={"tenant_id": tenant_id}).json()["intact"] is True
    assert client.get("/panel/audit/verify", headers=aud).json()["intact"] is True                  # cadeia global (sessões, equipa)
    assert any(e["action"] == "staff_login" for e in client.get("/panel/audit", headers=aud, params={"action": "staff_login"}).json())


def test_ui_is_served_with_strict_csp(client):
    r = client.get("/panel/ui")
    assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert client.get("/panel/ui/app.js").status_code == 200 and client.get("/panel/ui/style.css").status_code == 200
