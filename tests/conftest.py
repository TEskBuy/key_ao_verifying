import os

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
    def _make(real_providers=False, **kw):
        s = Settings(**{"require_mfa": False, **kw}, database_url=f"sqlite:///{tmp_path}/t.db", master_key="m" * 40,
                     admin_key="admin-key-for-tests", storage_dir=str(tmp_path / "assets"))
        p = (Providers(UnconfiguredOcr(), UnconfiguredFace(), UnconfiguredLiveness(), SandboxRegistry(), OfficialRegistry(), fakes)
             if real_providers else Providers(fakes, fakes, fakes, SandboxRegistry(), OfficialRegistry(), fakes))
        return TestClient(create_app(s, p))
    return _make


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
