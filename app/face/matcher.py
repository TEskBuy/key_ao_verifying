import numpy as np

from ..providers.base import FaceMatchResult, FaceNotFound
from ..quality import decode, find_document_quad, rectify
from .engine import distance_to_score


class DlibFaceMatcher:
    """FaceProvider: compara o rosto impresso no BI com a selfie."""

    def __init__(self, engine):
        self.engine = engine

    def _card(self, data: bytes):
        img = decode(data)
        if img is None:
            raise FaceNotFound("imagem do BI ilegível")
        quad, area = find_document_quad(img)
        return rectify(img, quad, 1400) if quad is not None and area >= 0.2 else img

    def match(self, id_front: bytes, selfie: bytes) -> FaceMatchResult:
        doc = self.engine.observe(self._card(id_front), max_side=1400)      # varios rostos (fantasma): usa o maior
        me = self.engine.observe(decode(selfie), require_single=True)       # selfie: um so rosto
        d = float(np.linalg.norm(doc.embedding - me.embedding))
        return FaceMatchResult(score=distance_to_score(d), distance=round(d, 4))
