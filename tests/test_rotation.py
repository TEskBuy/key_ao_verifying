import pytest
from cryptography.fernet import InvalidToken
from fastapi.testclient import TestClient

from app import totp
from app.config import Settings
from app.main import create_app
from app.models import Asset, StaffUser, Tenant
from app.providers import Providers
from app.providers.registry import OfficialRegistry, SandboxRegistry
from app.rekey import main as rekey_main, run
from app.storage import EncryptedStore
from .conftest import ADMIN, PNG, db_url, new_tenant, run_flow
from .test_phase4 import PW, REASON, login, mk_staff
from .test_phase5 import NOW, enroll, two_step

OLD, NEW = "o" * 40, "n" * 40


@pytest.fixture
def world(tmp_path, fakes):
    """Duas 'gerações' da aplicação sobre a mesma base de dados e pasta de imagens."""
    def make(master, previous=()):
        s = Settings(require_mfa=False, database_url=db_url(tmp_path, "r.db"), master_key=master, previous_master_keys=list(previous),
                     admin_key="admin-key-for-tests", storage_dir=str(tmp_path / "assets"))
        return TestClient(create_app(s, Providers(fakes, fakes, fakes, SandboxRegistry(), OfficialRegistry(), fakes)))
    return make, tmp_path


def seed(c, fakes):
    """Instituição com webhook, operador com 2FA e um caso em revisão com imagens."""
    t, th = new_tenant(c, webhook_url="https://8.8.8.8/hook")
    fakes.face = 0.3
    vid, _ = run_flow(c, th)
    op_email = mk_staff(c, "operator")
    oh = login(c, op_email)
    secret, codes = enroll(c, oh)
    return t, th, vid, op_email, secret, codes


def first_asset(c):
    db = c.app.state.SessionLocal()
    a = db.query(Asset).first()
    out = (a.id, a.tenant_id, a.path)
    db.close()
    return out


def test_old_data_stays_readable_during_transition_and_new_writes_use_new_key(world, fakes):
    make, tmp = world
    a = make(OLD)
    t, th, vid, op_email, secret, codes = seed(a, fakes)
    b = make(NEW, [OLD])
    oh = two_step(b, op_email, totp.code_at(secret, NOW() + 1)).json()   # segredo 2FA antigo continua a decifrar
    h = {"Authorization": "Bearer " + oh["token"]}
    assets = b.get(f"/panel/verifications/{vid}", headers=h).json()["assets"]
    assert b.get(f"/panel/verifications/{vid}/assets/{assets[0]['id']}", headers=h).content == PNG  # imagem antiga lê-se
    db = b.app.state.SessionLocal()
    assert b.app.state.store.decrypt_text(t["id"], db.get(Tenant, t["id"]).webhook_secret_enc) == t["webhook_secret"]
    db.close()
    # tudo o que se escreve agora já fica na chave nova
    vid2, _ = run_flow(b, th)
    db = b.app.state.SessionLocal()
    newest = db.query(Asset).filter(Asset.verification_id == vid2).first()
    db.close()
    assert b.app.state.store.is_current(newest.tenant_id, open(newest.path, "rb").read())


def test_rekey_moves_everything_and_old_key_stops_working(world, fakes):
    make, tmp = world
    a = make(OLD)
    t, th, vid, op_email, secret, codes = seed(a, fakes)
    b = make(NEW, [OLD])

    st = b.get("/admin/keys/status", headers=ADMIN).json()
    assert st["assets"]["pending"] >= 3 and st["webhook_secrets"]["pending"] == 1 and st["mfa_secrets"]["pending"] == 1
    assert st["safe_to_drop_previous_keys"] is False

    asset_id, tid, path = first_asset(b)
    before = open(path, "rb").read()
    dry = run(b.app.state, write=False)                                   # ensaio e status não escrevem
    assert open(path, "rb").read() == before and dry["assets"]["rotated"] == 0

    rep = run(b.app.state, write=True)
    assert rep["assets"]["rotated"] >= 3 and rep["webhook_secrets"]["rotated"] == 1 and rep["mfa_secrets"]["rotated"] == 1
    assert rep["failed_total"] == 0 and rep["pending_total"] == 0
    assert open(path, "rb").read() != before
    again = run(b.app.state, write=True)                                    # idempotente
    assert again["assets"]["rotated"] == 0 and again["safe_to_drop_previous_keys"] is True

    # 3.ª geração: SÓ a chave nova, sem a anterior
    c = make(NEW)
    oh = two_step(c, op_email, codes[0]).json()
    h = {"Authorization": "Bearer " + oh["token"]}
    a_ = c.get(f"/panel/verifications/{vid}", headers=h).json()["assets"][0]["id"]
    assert c.get(f"/panel/verifications/{vid}/assets/{a_}", headers=h).content == PNG
    db = c.app.state.SessionLocal()
    u = db.query(StaffUser).filter_by(email=op_email).one()
    assert c.app.state.store.decrypt_text("staff-" + u.id, u.mfa_secret_enc) == secret
    db.close()
    assert c.get("/admin/keys/status", headers=ADMIN).json()["safe_to_drop_previous_keys"] is True

    # prova da rotação: a chave ANTIGA sozinha já não decifra nada
    old_only = EncryptedStore(str(tmp / "assets"), OLD)
    with pytest.raises(InvalidToken):
        old_only.load(path, tid)


def test_rekey_survives_missing_and_corrupt_items(world, fakes):
    make, tmp = world
    a = make(OLD)
    seed(a, fakes)
    b = make(NEW, [OLD])
    db = b.app.state.SessionLocal()
    assets = db.query(Asset).order_by(Asset.id).all()
    db.close()
    import os
    os.remove(assets[0].path)                                  # ficheiro desaparecido (ex.: apagado à mão)
    open(assets[1].path, "wb").write(b"lixo que nao e um token")  # corrompido
    rep = run(b.app.state, write=True)
    assert rep["assets"]["missing"] == 1 and rep["assets"]["failed"] == 1 and rep["assets"]["failed_ids"] == [assets[1].id]
    assert rep["assets"]["rotated"] == len(assets) - 2        # os restantes foram recifrados na mesma
    assert rep["safe_to_drop_previous_keys"] is False          # há falhas: NÃO é seguro retirar as chaves antigas


def test_key_validation():
    base = dict(admin_key="admin-key-for-tests", database_url="sqlite://", storage_dir="/tmp/x")
    with pytest.raises(RuntimeError):
        Settings(master_key=NEW, previous_master_keys=[NEW], **base).validate()          # repetida
    with pytest.raises(RuntimeError):
        Settings(master_key=NEW, previous_master_keys=["curta"], **base).validate()      # fraca
    Settings(master_key=NEW, previous_master_keys=[OLD], **base).validate()


def test_cli_status_and_rekey(world, fakes, monkeypatch, capsys, tmp_path):
    make, tmp = world
    a = make(OLD)
    seed(a, fakes)
    for k, v in {"KYC_DATABASE_URL": db_url(tmp, "r.db"), "KYC_STORAGE_DIR": str(tmp / "assets"), "KYC_MASTER_KEY": NEW,
                 "KYC_MASTER_KEY_PREVIOUS": OLD, "KYC_ADMIN_KEY": "admin-key-for-tests", "KYC_REQUIRE_MFA": "false"}.items():
        monkeypatch.setenv(k, v)
    assert rekey_main(["status"]) == 1                      # há itens pendentes
    assert "Seguro retirar as chaves anteriores: NÃO" in capsys.readouterr().out
    assert rekey_main(["rekey", "--dry-run"]) == 0          # o ensaio corre bem...
    assert rekey_main(["status"]) == 1                      # ...mas não mudou nada: continua tudo pendente
    assert rekey_main(["rekey"]) == 0
    assert rekey_main(["status"]) == 0
    assert "Seguro retirar as chaves anteriores: SIM" in capsys.readouterr().out
    assert rekey_main(["generate-key"]) == 0
    assert len(capsys.readouterr().out.strip()) >= 48


def test_rekey_audited_and_admin_only(world, fakes):
    make, tmp = world
    a = make(OLD)
    seed(a, fakes)
    b = make(NEW, [OLD])
    assert b.get("/admin/keys/status").status_code == 401
    run(b.app.state, write=True)
    db = b.app.state.SessionLocal()
    from app.models import AuditEvent
    ev = db.query(AuditEvent).filter_by(action="master_key_rotation_run").one()
    assert ev.details["failed"] == 0 and ev.details["rotated"] >= 5
    db.close()
    assert b.get("/admin/audit/verify", headers=ADMIN).json()["intact"] is True
