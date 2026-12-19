import cv2
import numpy as np
import pytest

from app.ocr.bi_parser import overall_confidence, parse_bi_number, parse_date, parse_lines
from app.ocr.engine import OcrLine, TesseractEngine
from app.ocr.provider import BiOcrProvider
from app.quality import DocumentQualityAnalyzer
from . import synth
from .conftest import new_tenant

Q = DocumentQualityAnalyzer()


def issues(img):
    return Q.analyze(synth.jpg(img)).issues


# ---------- qualidade da imagem ----------
def test_good_image_passes():
    r = Q.analyze(synth.jpg(synth.card()))
    assert r.ok, r.metrics
    assert len(r.metrics["corners"]) == 4


def test_rotated_card_is_still_found():
    img = synth.card()
    M = cv2.getRotationMatrix2D((800, 550), 7, 1.0)
    rot = cv2.warpAffine(img, M, (1600, 1100), borderValue=(60, 60, 60))
    assert "DOCUMENT_NOT_FOUND" not in issues(rot)


def test_blurry_detected():
    assert "BLURRY" in issues(cv2.GaussianBlur(synth.card(), (0, 0), 9))


def test_dark_detected():
    dark = (synth.card().astype(np.float32) * 0.25).astype(np.uint8)
    assert "TOO_DARK" in issues(dark)


def test_glare_detected():
    img = synth.card()
    cv2.circle(img, (800, 550), 230, (255, 255, 255), -1)
    assert "GLARE" in issues(img)


def test_cut_off_detected():
    assert "DOCUMENT_CUT_OFF" in issues(synth.card(margin=(-40, 150)))


def test_no_document_detected():
    plain = np.full((1100, 1600, 3), 120, np.uint8)
    assert "DOCUMENT_NOT_FOUND" in issues(plain)


def test_far_document_detected():
    assert "DOCUMENT_TOO_SMALL" in issues(synth.card(margin=(380, 290)))


def test_low_resolution_and_garbage():
    assert "LOW_RESOLUTION" in issues(cv2.resize(synth.card(), (640, 440)))
    assert Q.analyze(b"not an image").issues == ["IMAGE_UNREADABLE"]


# ---------- parser do BI ----------
def L(*texts, conf=0.9):
    return [OcrLine(t, conf) for t in texts]


def test_bi_number_with_ocr_confusions():
    assert parse_bi_number("N 000000001LA001") == "000000001LA001"
    assert parse_bi_number("N OOOOOOOO1 LA OO1") == "000000001LA001"   # O -> 0
    assert parse_bi_number("0000000O1LAO01") == "000000001LA001"
    assert parse_bi_number("123") is None


def test_dates():
    assert parse_date("01/03/2022") == "2022-03-01"
    assert parse_date("1 de Março de 1990") == "1990-03-01"
    assert parse_date("31/02/2020") is None  # data impossivel
    assert parse_date("sem data") is None


def test_parse_inline_and_next_line_labels():
    f, c = parse_lines(L("NOME: Utilizador Teste Um", "N 000000001LA001", "DATA DE NASCIMENTO", "01/01/1990",
                         "Naturalidade: Luanda", "Filho de Pai Teste Um e de Mãe Teste Um",
                         "Emitido em: 01/03/2022", "Válido até: 01/03/2032"))
    assert f["full_name"] == "UTILIZADOR TESTE UM"
    assert f["bi_number"] == "000000001LA001"
    assert f["birth_date"] == "1990-01-01"
    assert f["birthplace"] == "LUANDA"
    assert f["father_name"] == "PAI TESTE UM" and f["mother_name"] == "MAE TESTE UM"
    assert f["issue_date"] == "2022-03-01" and f["expiry_date"] == "2032-03-01"
    assert overall_confidence(f, c) == 0.9


def test_missing_required_field_gives_zero_confidence():
    f, c = parse_lines(L("NOME: Utilizador Teste Um", "N 000000001LA001"))  # sem data de nascimento
    assert f["birth_date"] is None and overall_confidence(f, c) == 0.0


def test_confidence_is_the_weakest_required_field():
    lines = [OcrLine("NOME: Utilizador Teste Um", 0.95), OcrLine("N 000000001LA001", 0.60),
             OcrLine("DATA DE NASCIMENTO: 01/01/1990", 0.90)]
    f, c = parse_lines(lines)
    assert overall_confidence(f, c) == 0.6


# ---------- OCR real (Tesseract) ponta a ponta sobre imagem sintetica ----------
@pytest.mark.skipif(not TesseractEngine.available(), reason="tesseract nao instalado")
def test_tesseract_end_to_end_on_synthetic_card():
    data = synth.png(synth.card())
    res = BiOcrProvider(TesseractEngine()).extract(data, data)
    assert res.fields["bi_number"] == "000000001LA001"
    assert res.fields["birth_date"] == "1990-01-01"
    assert "UTILIZADOR TESTE" in res.fields["full_name"]


# ---------- integracao na API ----------
def _real_quality_client(make_client, fakes):
    c = make_client()
    c.app.state.providers.quality = DocumentQualityAnalyzer()
    return c


def test_api_rejects_bad_capture_with_guidance_and_stores_nothing(make_client, fakes, tmp_path):
    c = _real_quality_client(make_client, fakes)
    _, h = new_tenant(c)
    vid = c.post("/v1/verifications", headers=h, json={}).json()["id"]
    blurry = synth.jpg(cv2.GaussianBlur(synth.card(), (0, 0), 9))
    r = c.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": "front"}, files={"file": ("a.jpg", blurry, "image/jpeg")})
    assert r.status_code == 422
    e = r.json()["error"]
    assert e["code"] == "IMAGE_QUALITY" and "BLURRY" in e["details"]["issues"] and e["details"]["messages"]
    assert not list((tmp_path / "assets").rglob("*.enc"))
    assert c.get(f"/v1/verifications/{vid}", headers=h).json()["state"] == "CREATED"


def test_api_accepts_good_capture(make_client, fakes):
    c = _real_quality_client(make_client, fakes)
    _, h = new_tenant(c)
    vid = c.post("/v1/verifications", headers=h, json={}).json()["id"]
    good = synth.jpg(synth.card())
    r = c.post(f"/v1/verifications/{vid}/documents", headers=h, data={"side": "front"}, files={"file": ("a.jpg", good, "image/jpeg")})
    assert r.status_code == 200 and r.json()["state"] == "DOCUMENTS"


def test_auto_reject_off_sends_mismatch_to_review(make_client, fakes):
    from .conftest import run_flow
    c = make_client(auto_reject=False)
    fakes.ocr_fields["bi_number"] = "999999999LA999"
    _, h = new_tenant(c)
    vid, _ = run_flow(c, h)
    assert c.get(f"/v1/verifications/{vid}", headers=h).json()["state"] == "REVIEW_REQUIRED"
