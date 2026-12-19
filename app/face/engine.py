"""Motor facial LOCAL (sem servicos externos): dlib. Deteccao HOG, 5 pontos faciais e embeddings ResNet de 128-d.

Licencas: biblioteca dlib (Boost); modelo de reconhecimento de Davis King (dominio publico, CC0); preditor de 5
pontos (nao e o de 68, treinado em dados iBUG com restricao de uso comercial, por isso NAO e usado).
Verifique as licencas dos pesos antes de comercializar."""
import math
import threading
from dataclasses import dataclass

import cv2
import numpy as np

from ..providers.base import FaceNotFound, MultipleFaces


@dataclass
class FaceObservation:
    box: tuple                    # left, top, right, bottom
    landmarks: list               # 5 pontos (x, y)
    yaw: float                    # proxy de rotacao horizontal da cabeca (ver yaw_proxy)
    embedding: "np.ndarray | None"


def yaw_proxy(landmarks) -> float:
    """(x do nariz - ponto medio dos olhos) / distancia entre olhos. ~0 de frente; negativo = nariz para a
    esquerda da imagem; positivo = para a direita. Coordenadas da imagem como enviada (sem espelho)."""
    pts = np.asarray(landmarks, dtype=float)
    a, b = pts[0:2].mean(axis=0), pts[2:4].mean(axis=0)
    left, right = (a, b) if a[0] <= b[0] else (b, a)
    iod = right[0] - left[0]
    if iod < 1e-6:
        return 0.0
    return float((pts[4][0] - (left[0] + right[0]) / 2) / iod)


def distance_to_score(d: float, midpoint: float = 0.6, k: float = 12.0) -> float:
    """Distancia -> pontuacao 0..1. 0.6 e o limiar de referencia do dlib (=0.5). MAPEAMENTO NAO CALIBRADO para
    fotografias de BI angolanos: ajustar com dados reais (ver README)."""
    return float(1.0 / (1.0 + math.exp(k * (d - midpoint))))


class DlibFaceEngine:
    @staticmethod
    def available() -> bool:
        try:
            import dlib  # noqa: F401
            import face_recognition_models  # noqa: F401
            return True
        except ImportError:
            return False

    def __init__(self):
        import dlib
        import face_recognition_models as m
        self._det = dlib.get_frontal_face_detector()
        self._sp = dlib.shape_predictor(m.pose_predictor_five_point_model_location())
        self._rec = dlib.face_recognition_model_v1(m.face_recognition_model_location())
        self._lock = threading.Lock()

    def observe(self, img_bgr, embed: bool = True, require_single: bool = False, max_side: int = 1000) -> FaceObservation:
        if img_bgr is None:
            raise FaceNotFound("imagem ilegível")
        h, w = img_bgr.shape[:2]
        if max(h, w) > max_side:
            f = max_side / max(h, w)
            img_bgr = cv2.resize(img_bgr, None, fx=f, fy=f, interpolation=cv2.INTER_AREA)
        rgb = np.ascontiguousarray(cv2.cvtColor(img_bgr, cv2.COLOR_BGR2RGB))
        with self._lock:
            rects = self._det(rgb, 1)
            if not rects:
                rects = self._det(rgb, 2)  # rostos pequenos (ex.: foto do BI)
            if not rects:
                raise FaceNotFound("nenhum rosto detectado")
            rects = sorted(rects, key=lambda r: r.width() * r.height(), reverse=True)
            if require_single and len(rects) > 1 and \
                    rects[1].width() * rects[1].height() >= 0.5 * rects[0].width() * rects[0].height():
                raise MultipleFaces("mais de um rosto na imagem")
            r = rects[0]
            shape = self._sp(rgb, r)
            pts = [(shape.part(i).x, shape.part(i).y) for i in range(5)]
            emb = np.array(self._rec.compute_face_descriptor(rgb, shape, 1)) if embed else None
        return FaceObservation((r.left(), r.top(), r.right(), r.bottom()), pts, yaw_proxy(pts), emb)
