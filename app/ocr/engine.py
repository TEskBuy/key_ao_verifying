import shutil
from dataclasses import dataclass

import cv2

from ..providers.base import ProviderUnavailable
from ..quality import decode, find_document_quad, rectify


@dataclass
class OcrLine:
    text: str
    conf: float  # 0..1


class TesseractEngine:
    """Motor de texto (Tesseract). Pre-processa: correccao de perspectiva, ampliacao e CLAHE.
    Substituivel (ex.: PaddleOCR) implementando read(image_bytes) -> list[OcrLine]."""

    def __init__(self, lang: str | None = None, psm: int = 6, timeout: int = 30):
        self.psm, self.timeout, self._lang = psm, timeout, lang

    @staticmethod
    def available() -> bool:
        return shutil.which("tesseract") is not None

    def _language(self, pytesseract) -> str:
        if self._lang:
            return self._lang
        langs = set(pytesseract.get_languages())
        return "por+eng" if "por" in langs else "eng"

    def preprocess(self, data: bytes):
        img = decode(data)
        if img is None:
            raise ProviderUnavailable("imagem ilegível")
        quad, area = find_document_quad(img)
        if quad is not None and area >= 0.2:
            img = rectify(img, quad, 1600)
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        if gray.shape[1] < 1600:
            gray = cv2.resize(gray, None, fx=1600 / gray.shape[1], fy=1600 / gray.shape[1], interpolation=cv2.INTER_CUBIC)
        return cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(gray)

    def read(self, data: bytes) -> list[OcrLine]:
        try:
            import pytesseract
            img = self.preprocess(data)
            d = pytesseract.image_to_data(img, lang=self._language(pytesseract), config=f"--psm {self.psm}",
                                          output_type=pytesseract.Output.DICT, timeout=self.timeout)
        except ProviderUnavailable:
            raise
        except Exception as e:  # binario em falta, timeout, etc.
            raise ProviderUnavailable(f"Tesseract indisponível: {type(e).__name__}") from e
        lines: dict = {}
        for i, word in enumerate(d["text"]):
            word, conf = word.strip(), float(d["conf"][i])
            if not word or conf < 0:
                continue
            lines.setdefault((d["block_num"][i], d["par_num"][i], d["line_num"][i]), []).append((word, conf / 100))
        return [OcrLine(" ".join(w for w, _ in ws), sum(c for _, c in ws) / len(ws)) for ws in lines.values()]
