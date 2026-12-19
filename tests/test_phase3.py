import urllib.request
from datetime import timedelta
from pathlib import Path

import cv2
import numpy as np
import pytest

from app.face.engine import DlibFaceEngine, FaceObservation, distance_to_score, yaw_proxy
from app.face.liveness import ChallengeLiveness, new_challenge, steps_satisfied
from app.face.matcher import DlibFaceMatcher
from app.models import utcnow
from app.providers.base import FaceNotFound, MultipleFaces
from . import synth
from .conftest import PNG, new_tenant

REAL = pytest.mark.skipif(not DlibFaceEngine.available(), reason="dlib nao instalado")


# ---------- funcoes puras ----------
def test_yaw_proxy_signs_and_symmetry():
    front = [(40, 50), (50, 50), (70, 50), (80, 50), (60, 80)]     # nariz ao centro
    assert abs(yaw_proxy(front)) < 0.05
    right = [(40, 50), (50, 50), (70, 50), (80, 50), (75, 80)]
    left = [(40, 50), (50, 50), (70, 50), (80, 50), (45, 80)]
    assert yaw_proxy(right) > 0.3 and yaw_proxy(left) < -0.3


def test_distance_to_score_is_monotonic_with_midpoint():
    assert distance_to_score(0.6) == pytest.approx(0.5)
    assert distance_to_score(0.2) > distance_to_score(0.5) > distance_to_score(0.8)
    assert distance_to_score(0.16) > 0.9 and distance_to_score(0.9) < 0.05


def test_steps_satisfied_requires_order():
    steps = ["right", "left", "center"]
    ok = [0, .3, .1, -.3, 0.0]
    assert steps_satisfied(ok, steps, 0.22, 0.15) == 3
    assert steps_satisfied([0, -.3, .1, .3, 0], steps, 0.22, 0.15) < 3     # ordem errada
    assert steps_satisfied([0, 0, 0, 0, 0], steps, 0.22, 0.15) == 0         # sem movimento
    assert steps_satisfied([None, .3, None, -.3, 0], steps, 0.22, 0.15) == 3


def test_challenge_is_random_single_use_shape():
    seen = {tuple(new_challenge()["steps"]) for _ in range(40)}
    assert seen == {("left", "right", "center"), ("right", "left", "center")}
    c = new_challenge()
    assert c["used"] is False and c["id"].startswith("chl_")


# ---------- logica de prova de vida com motor simulado ----------
def frame(idx):
    return cv2.imencode(".png", np.full((8, 8, 3), idx, np.uint8))[1].tobytes()


class FakeEngine:
    def __init__(self, yaws, frame_dist=0.1):
        self.yaws, self.frame_dist = yaws, frame_dist
        self.base = np.zeros(128)

    def observe(self, img, embed=True, require_single=False, max_side=1000):
        idx = int(img[0, 0, 0])
        if idx == 250:
            return FaceObservation((0, 0, 1, 1), [], 0.0, self.base)
        y = self.yaws[idx]
        if y is None:
            raise FaceNotFound("x")
        off = np.zeros(128)
        off[0] = self.frame_dist
        return FaceObservation((0, 0, 1, 1), [], y, self.base + off if embed else None)


SELFIE = frame(250)
GOOD = [0, .05, .3, .35, .1, -.3, -.28, -.1, .02, 0]


def run(yaws, steps=("right", "left", "center"), n=None, dist=0.1, frames=None):
    p = ChallengeLiveness(FakeEngine(yaws, dist))
    fr = frames if frames is not None else [frame(i) for i in range(n or len(yaws))]
    return p.check(SELFIE, fr, {"steps": list(steps), "id": "c"})


def test_liveness_passes_when_challenge_followed():
    r = run(GOOD)
    assert r.passed and r.score >= 0.9 and r.attack_signals == []


def test_liveness_fails_on_wrong_order():
    r = run(GOOD, steps=("left", "right", "center"))
    assert not r.passed and "challenge_not_completed" in r.attack_signals and r.score < 0.9


def test_liveness_fails_on_static_photo():
    r = run([0.0] * 10)
    assert not r.passed and "challenge_not_completed" in r.attack_signals


def test_liveness_fails_on_duplicated_frames():
    r = run(GOOD, frames=[frame(0)] * 10)
    assert not r.passed and "duplicate_frames" in r.attack_signals


def test_liveness_fails_when_face_differs_from_selfie():
    r = run(GOOD, dist=0.95)
    assert not r.passed and "face_changed" in r.attack_signals


def test_liveness_fails_when_face_not_tracked():
    r = run([None, None, None, None, None, None, 0, 0, 0, 0])
    assert not r.passed and "face_not_tracked" in r.attack_signals


def test_liveness_missing_evidence():
    p = ChallengeLiveness(FakeEngine(GOOD))
    assert p.check(SELFIE, [], {"steps": ["left"]}).attack_signals == ["too_few_frames"]
    assert p.check(SELFIE, [frame(0)] * 8, None).attack_signals == ["no_challenge"]


# ---------- modelos reais (dlib) com fotografias de exemplo publicas, so para teste ----------
CACHE = Path(__file__).parent / ".cache"
URL = "https://raw.githubusercontent.com/opencv/opencv/4.x/samples/data/{}"


@pytest.fixture(scope="session")
def photos():
    CACHE.mkdir(exist_ok=True)
    out = {}
    for name in ("lena.jpg", "messi5.jpg"):
        f = CACHE / name
        if not f.exists():
            try:
                urllib.request.urlretrieve(URL.format(name), f)
            except Exception:
                pytest.skip("fotografias de exemplo indisponiveis (sem rede)")
        out[name] = cv2.imread(str(f))
    return out


@pytest.fixture(scope="session")
def engine():
    return DlibFaceEngine()


def degraded(img):
    return cv2.convertScaleAbs(cv2.resize(cv2.resize(img, (180, 180)), (512, 512)), alpha=0.8, beta=20)


def card_with_face(face):
    card = synth.card(lines=["REPUBLICA DE ANGOLA", "BILHETE DE IDENTIDADE", "NOME: UTILIZADOR TESTE UM"])
    card[210:470, 900:1160] = cv2.resize(face, (260, 260))
    return card


@REAL
def test_same_person_matches_different_person_does_not(photos, engine):
    m = DlibFaceMatcher(engine)
    lena = photos["lena.jpg"]
    same = m.match(synth.jpg(card_with_face(lena)), synth.jpg(degraded(lena)))
    assert same.score >= 0.8, same
    # outra pessoa: maior rosto da foto de futebol
    other = engine.observe(photos["messi5.jpg"]).embedding
    d = float(np.linalg.norm(engine.observe(lena).embedding - other))
    assert distance_to_score(d) < 0.3


@REAL
def test_selfie_with_two_faces_and_no_face(photos, engine):
    lena = photos["lena.jpg"]
    two = np.hstack([lena, lena])
    with pytest.raises(MultipleFaces):
        engine.observe(two, require_single=True)
    with pytest.raises(FaceNotFound):
        engine.observe(np.full((400, 400, 3), 120, np.uint8))


@REAL
def test_yaw_flips_sign_when_image_is_mirrored(photos, engine):
    lena = photos["lena.jpg"]
    a, b = engine.observe(lena, embed=False).yaw, engine.observe(cv2.flip(lena, 1), embed=False).yaw
    assert abs(a + b) < 0.08


@REAL
def test_api_flow_with_real_face_matcher(photos, engine, make_client, fakes):
    from app.providers import Providers
    from app.providers.registry import OfficialRegistry, SandboxRegistry
    lena = photos["lena.jpg"]
    c = make_client()
    c.app.state.providers = Providers(fakes, DlibFaceMatcher(engine), fakes, SandboxRegistry(), OfficialRegistry(), fakes)
    _, h = new_tenant(c)
    vid = c.post("/v1/verifications", headers=h, json={"consent_biometric": True}).json()["id"]
    card = synth.jpg(card_with_face(lena))
    for side in ("front", "back"):
        assert c.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": side}, files={"file": ("a.jpg", card, "image/jpeg")}).status_code == 200
    assert c.post(f"/v1/verifications/{vid}/face", headers=h, files={"selfie": ("s.jpg", synth.jpg(degraded(lena)), "image/jpeg")}).status_code == 200
    assert c.post(f"/v1/verifications/{vid}/submit", headers=h).status_code == 202
    assert c.get(f"/v1/verifications/{vid}", headers=h).json()["state"] == "VERIFIED"
    # selfie de outra pessoa => revisao, nunca verificado
    v2 = c.post("/v1/verifications", headers=h, json={"consent_biometric": True}).json()["id"]
    for side in ("front", "back"):
        c.post(f"/v1/verifications/{v2}/documents", headers=h, data={"side": side}, files={"file": ("a.jpg", card, "image/jpeg")})
    other = photos["messi5.jpg"]
    x, y, w_, h_ = (lambda o: (o.box[0], o.box[1], o.box[2] - o.box[0], o.box[3] - o.box[1]))(engine.observe(other, embed=False, max_side=2000))
    crop = other[max(0, y - w_): y + 2 * w_, max(0, x - w_): x + 2 * w_]
    c.post(f"/v1/verifications/{v2}/face", headers=h, files={"selfie": ("s.jpg", synth.jpg(cv2.resize(crop, (480, 480))), "image/jpeg")})
    c.post(f"/v1/verifications/{v2}/submit", headers=h)
    assert c.get(f"/v1/verifications/{v2}", headers=h).json()["state"] == "REVIEW_REQUIRED"


# ---------- API: desafio de prova de vida ----------
def to_biometrics(c, h, consent=True):
    vid = c.post("/v1/verifications", headers=h, json={"consent_biometric": consent}).json()["id"]
    for side in ("front", "back"):
        c.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": side}, files={"file": ("a.png", PNG, "image/png")})
    return vid


def send_face(c, h, vid, cid, n=6):
    files = [("selfie", ("s.png", PNG, "image/png"))] + [("frames", (f"f{i}.png", PNG + bytes([i]), "image/png")) for i in range(n)]
    return c.post(f"/v1/verifications/{vid}/face", headers=h, data={"challenge_id": cid}, files=files)


def test_challenge_flow_and_single_use(client):
    _, h = new_tenant(client)
    vid = to_biometrics(client, h)
    ch = client.post(f"/v1/verifications/{vid}/liveness-challenge", headers=h).json()
    assert ch["steps"][-1] == "center" and set(ch["steps"][:2]) == {"left", "right"}
    assert send_face(client, h, vid, "chl_wrong").json()["error"]["code"] == "CHALLENGE_INVALID"
    assert send_face(client, h, vid, ch["challenge_id"]).status_code == 200
    r = send_face(client, h, vid, ch["challenge_id"])  # reutilizacao
    assert r.status_code == 409 and r.json()["error"]["code"] == "CHALLENGE_INVALID"


def test_challenge_expires(client):
    _, h = new_tenant(client)
    vid = to_biometrics(client, h)
    ch = client.post(f"/v1/verifications/{vid}/liveness-challenge", headers=h).json()
    from app.models import Verification
    db = client.app.state.SessionLocal()
    v = db.get(Verification, vid)
    v.liveness_challenge = {**v.liveness_challenge, "expires_at": (utcnow() - timedelta(seconds=1)).isoformat()}
    db.commit(); db.close()
    assert send_face(client, h, vid, ch["challenge_id"]).json()["error"]["code"] == "CHALLENGE_EXPIRED"


def test_challenge_requires_consent_and_state(client):
    _, h = new_tenant(client)
    vid = client.post("/v1/verifications", headers=h, json={"consent_biometric": False}).json()["id"]
    assert client.post(f"/v1/verifications/{vid}/liveness-challenge", headers=h).json()["error"]["code"] == "CONSENT_REQUIRED"
    vid2 = client.post("/v1/verifications", headers=h, json={"consent_biometric": True}).json()["id"]
    assert client.post(f"/v1/verifications/{vid2}/liveness-challenge", headers=h).status_code == 409


def test_challenge_is_per_verification_and_tenant(client):
    _, ha = new_tenant(client, "Tenant A")
    _, hb = new_tenant(client, "Tenant B")
    vid = to_biometrics(client, ha)
    assert client.post(f"/v1/verifications/{vid}/liveness-challenge", headers=hb).status_code == 404
