"""Controlo de qualidade e geometria da imagem do documento (revalidacao no servidor).
LIMIARES NAO CALIBRADOS: valores iniciais razoaveis, a ajustar com fotografias reais de telemoveis
usados em Angola (luz fraca, camaras baixas). Ver docs/calibracao.md no README."""
from dataclasses import dataclass, field

import cv2
import numpy as np

ID1_RATIO = 85.6 / 53.98  # proporcao de um cartao ID-1

MESSAGES = {
    "IMAGE_UNREADABLE": "Não foi possível ler a imagem. Tire nova fotografia.",
    "LOW_RESOLUTION": "Imagem com resolução baixa. Aproxime-se um pouco e tente de novo.",
    "BLURRY": "A imagem está desfocada. Mantenha o telemóvel firme e tente de novo.",
    "TOO_DARK": "A imagem está escura. Procure um local com mais luz.",
    "TOO_BRIGHT": "A imagem está sobre-exposta. Evite luz directa sobre o documento.",
    "GLARE": "Há reflexos no documento. Incline ligeiramente para os evitar.",
    "DOCUMENT_NOT_FOUND": "Não encontrámos o documento. Coloque-o sobre uma superfície lisa, dentro do enquadramento.",
    "DOCUMENT_TOO_SMALL": "O documento está longe. Aproxime o telemóvel.",
    "DOCUMENT_CUT_OFF": "O documento está cortado. Enquadre-o por inteiro.",
}


@dataclass
class QualityReport:
    ok: bool
    issues: list = field(default_factory=list)
    metrics: dict = field(default_factory=dict)

    def messages(self) -> list:
        return [MESSAGES[i] for i in self.issues]


def decode(data: bytes):
    arr = np.frombuffer(data, np.uint8)
    return cv2.imdecode(arr, cv2.IMREAD_COLOR)


def _order(pts: np.ndarray) -> np.ndarray:
    s, d = pts.sum(axis=1), np.diff(pts, axis=1).ravel()
    return np.array([pts[np.argmin(s)], pts[np.argmin(d)], pts[np.argmax(s)], pts[np.argmax(d)]], dtype="float32")


def find_document_quad(img):
    """Maior quadrilatero convexo da imagem. Devolve (4x2 float32 ordenado | None, fraccao da area)."""
    h, w = img.shape[:2]
    scale = 800 / max(h, w)
    small = cv2.resize(img, None, fx=scale, fy=scale) if scale < 1 else img
    gray = cv2.GaussianBlur(cv2.cvtColor(small, cv2.COLOR_BGR2GRAY), (5, 5), 0)
    edges = cv2.dilate(cv2.Canny(gray, 40, 120), np.ones((3, 3), np.uint8), iterations=1)
    cnts, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    best, best_area = None, 0.0
    img_area = small.shape[0] * small.shape[1]
    for c in cnts:
        area = cv2.contourArea(c)
        if area < 0.05 * img_area or area <= best_area:
            continue
        approx = cv2.approxPolyDP(c, 0.02 * cv2.arcLength(c, True), True)
        if len(approx) == 4 and cv2.isContourConvex(approx):
            best, best_area = approx.reshape(4, 2).astype("float32"), area
    if best is None:
        return None, 0.0
    return _order(best / (scale if scale < 1 else 1)), best_area / img_area


def _partial_document(img) -> bool:
    """Sem quadrilatero fechado: ha uma grande regiao clara a tocar na margem (documento cortado)?"""
    h, w = img.shape[:2]
    scale = 600 / max(h, w)
    gray = cv2.cvtColor(cv2.resize(img, None, fx=scale, fy=scale) if scale < 1 else img, cv2.COLOR_BGR2GRAY)
    if gray.std() < 15:  # imagem quase uniforme: nao ha documento
        return False
    _, bw = cv2.threshold(cv2.GaussianBlur(gray, (5, 5), 0), 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    cnts, _ = cv2.findContours(bw, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if not cnts:
        return False
    c = max(cnts, key=cv2.contourArea)
    x, y, bw_, bh = cv2.boundingRect(c)
    gh, gw = gray.shape
    big = cv2.contourArea(c) >= 0.30 * gh * gw
    touches = x <= 1 or y <= 1 or x + bw_ >= gw - 1 or y + bh >= gh - 1
    return big and touches


def rectify(img, quad, width: int = 1400):
    """Correccao de perspectiva para um rectangulo ID-1 (melhora o OCR)."""
    height = int(width / ID1_RATIO)
    dst = np.array([[0, 0], [width - 1, 0], [width - 1, height - 1], [0, height - 1]], dtype="float32")
    q = quad
    if np.linalg.norm(q[1] - q[0]) < np.linalg.norm(q[3] - q[0]):  # esta na vertical: rodar a ordem
        q = np.roll(q, -1, axis=0)
    return cv2.warpPerspective(img, cv2.getPerspectiveTransform(q, dst), (width, height))


class DocumentQualityAnalyzer:
    def __init__(self, min_long_side=1000, blur_min=60.0, dark_max=70.0, bright_min=215.0,
                 glare_max=0.04, doc_min_area=0.20, doc_good_area=0.40, border_margin=0.01):
        self.min_long_side, self.blur_min, self.dark_max, self.bright_min = min_long_side, blur_min, dark_max, bright_min
        self.glare_max, self.doc_min_area, self.doc_good_area, self.border_margin = glare_max, doc_min_area, doc_good_area, border_margin

    def analyze(self, data: bytes) -> QualityReport:
        img = decode(data)
        if img is None:
            return QualityReport(False, ["IMAGE_UNREADABLE"])
        h, w = img.shape[:2]
        issues, m = [], {"width": w, "height": h}
        if max(h, w) < self.min_long_side:
            issues.append("LOW_RESOLUTION")

        quad, area = find_document_quad(img)
        m["document_area"] = round(area, 3)
        if quad is None or area < self.doc_min_area:
            issues.append("DOCUMENT_CUT_OFF" if _partial_document(img) else "DOCUMENT_NOT_FOUND")
            region = img
        else:
            if area < self.doc_good_area:
                issues.append("DOCUMENT_TOO_SMALL")
            mx, my = self.border_margin * w, self.border_margin * h
            if (quad[:, 0] < mx).any() or (quad[:, 0] > w - mx).any() or (quad[:, 1] < my).any() or (quad[:, 1] > h - my).any():
                issues.append("DOCUMENT_CUT_OFF")
            m["corners"] = quad.round(1).tolist()
            region = rectify(img, quad)

        # metricas sobre o documento rectificado (ou a imagem inteira se nao encontrado)
        gray = cv2.cvtColor(cv2.resize(region, (1000, int(1000 * region.shape[0] / region.shape[1]))), cv2.COLOR_BGR2GRAY)
        blur = float(cv2.Laplacian(gray, cv2.CV_64F).var())
        mean = float(gray.mean())
        glare = float((gray >= 250).mean())
        m.update(blur=round(blur, 1), brightness=round(mean, 1), glare=round(glare, 3))
        if blur < self.blur_min:
            issues.append("BLURRY")
        if mean < self.dark_max:
            issues.append("TOO_DARK")
        elif mean > self.bright_min:
            issues.append("TOO_BRIGHT")
        if glare > self.glare_max:
            issues.append("GLARE")
        return QualityReport(not issues, issues, m)
