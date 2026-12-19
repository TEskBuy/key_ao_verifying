from ..providers.base import OcrResult
from .bi_parser import overall_confidence, parse_lines


class BiOcrProvider:
    """OcrProvider para o BI angolano: motor de texto + parser por rotulos + validacoes."""

    def __init__(self, engine):
        self.engine = engine

    def extract(self, front: bytes, back: bytes) -> OcrResult:
        lines = self.engine.read(front) + self.engine.read(back)
        fields, conf = parse_lines(lines)
        return OcrResult(fields=fields, confidence=overall_confidence(fields, conf))
