import os
import tempfile
import uuid

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.providers import Providers
from app.providers.base import (FaceMatchResult, LivenessResult, OcrResult, ProviderUnavailable, UnconfiguredFace,
                                UnconfiguredLiveness, UnconfiguredOcr)
from app.quality import QualityReport
from app.providers.registry import OfficialRegistry, SandboxRegistry

ADMIN = {"X-Admin-Key": "admin-key-for-tests"}

# Com KYC_TEST_PG=1 toda a suite corre contra um PostgreSQL real (embebido via `pgserver`), um schema por teste.
_PG: dict = {}
_URLS: dict = {}


def pg_server():
    if "srv" not in _PG:
        import pgserver
        _PG["srv"] = pgserver.get_server(tempfile.mkdtemp())
        _PG["host"] = _PG["srv"].get_uri().split("host=")[1]
    return _PG["srv"]


def db_url(tmp_path, name: str = "t.db") -> str:
    """URL da base de dados do teste. Chamadas com o mesmo (tmp_path, name) partilham a mesma base (ex.: rotacao de chaves)."""
    if os.environ.get("KYC_TEST_PG") != "1":
        return f"sqlite:///{tmp_path}/{name}"
    key = (str(tmp_path), name)
    if key not in _URLS:
        srv = pg_server()
        schema = "t_" + uuid.uuid4().hex[:12]
        srv.psql(f"CREATE SCHEMA {schema};")
        _URLS[key] = f"postgresql+psycopg://postgres:@/postgres?host={_PG['host']}&options=-csearch_path%3D{schema}"
    return _URLS[key]
PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 200

GOOD_OCR = {"full_name": "Utilizador Teste Um", "bi_number": "000000001LA001", "birth_date": "1990-01-01",
            "birthplace": "LUANDA", "father_name": "Pai Teste Um", "mother_name": "Mae Teste Um",
            "issue_date": "2022-01-01", "expiry_date": "2099-01-01"}


class Fakes:
    """Providers controlaveis. Em testes apenas, nunca no codigo da aplicacao."""
    def __init__(self):
        self.ocr_fields, self.ocr_conf = dict(GOOD_OCR), 0.95
        self.face, self.live_ok, self.live_score = 0.93, True, 0.97
        self.ocr_down = False

    def extract(self, f, b):
        if self.ocr_down:
            raise ProviderUnavailable("down")
        return OcrResult(dict(self.ocr_fields), self.ocr_conf)

    def analyze(self, data): return QualityReport(True)
    def match(self, a, b): return FaceMatchResult(self.face)
    def check(self, s, frames, challenge): return LivenessResult(self.live_ok, self.live_score)


@pytest.fixture
def fakes():
    return Fakes()


@pytest.fixture
def make_client(tmp_path, fakes):
    made = []

    def _make(real_providers=False, **kw):
        s = Settings(**{"require_mfa": False, **kw}, database_url=db_url(tmp_path), master_key="m" * 40,
                     admin_key="admin-key-for-tests", storage_dir=str(tmp_path / "assets"))
        p = (Providers(UnconfiguredOcr(), UnconfiguredFace(), UnconfiguredLiveness(), SandboxRegistry(), OfficialRegistry(), fakes)
             if real_providers else Providers(fakes, fakes, fakes, SandboxRegistry(), OfficialRegistry(), fakes))
        c = TestClient(create_app(s, p))
        made.append(c)
        return c
    yield _make
    for c in made:
        c.app.state.engine.dispose()


@pytest.fixture
def client(make_client):
    return make_client()


def new_tenant(client, name="VPay", env="sandbox", **extra):
    r = client.post("/admin/tenants", headers=ADMIN, json={"name": name, "environment": env, **extra})
    assert r.status_code == 201, r.text
    d = r.json()
    return d, {"Authorization": f"Bearer {d['api_key']}"}


def run_flow(client, h, consent=True):
    vid = client.post("/v1/verifications", headers=h, json={"external_ref": "u1", "consent_biometric": consent}).json()["id"]
    for side in ("front", "back"):
        r = client.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": side}, files={"file": ("a.png", PNG, "image/png")})
        assert r.status_code == 200, r.text
    r = client.post(f"/v1/verifications/{vid}/face", headers=h, files={"selfie": ("s.png", PNG, "image/png")})
    if r.status_code != 200:
        return vid, r
    r = client.post(f"/v1/verifications/{vid}/submit", headers=h)
    return vid, r


@pytest.fixture(autouse=True)
def frozen_totp_clock(monkeypatch):
    """Relogio do TOTP congelado a meio de um passo de 30 s: os testes de 2FA nao dependem de quando correm."""
    from app import totp
    monkeypatch.setattr(totp, "_now", lambda: 1_700_000_015.0)
