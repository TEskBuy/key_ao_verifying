from dataclasses import dataclass

from .base import UnconfiguredFace, UnconfiguredLiveness, UnconfiguredOcr
from .registry import OfficialRegistry, SandboxRegistry


@dataclass
class Providers:
    ocr: object
    face: object
    liveness: object
    registry_sandbox: object
    registry_official: object
    quality: object = None

    def __post_init__(self):
        if self.quality is None:
            from ..quality import DocumentQualityAnalyzer
            self.quality = DocumentQualityAnalyzer()

    @classmethod
    def default(cls) -> "Providers":
        from ..ocr.engine import TesseractEngine
        from ..ocr.provider import BiOcrProvider
        ocr = BiOcrProvider(TesseractEngine()) if TesseractEngine.available() else UnconfiguredOcr()
        face, live = UnconfiguredFace(), UnconfiguredLiveness()
        from ..face.engine import DlibFaceEngine
        if DlibFaceEngine.available():
            from ..face.liveness import ChallengeLiveness
            from ..face.matcher import DlibFaceMatcher
            engine = DlibFaceEngine()
            face, live = DlibFaceMatcher(engine), ChallengeLiveness(engine)
        return cls(ocr, face, live, SandboxRegistry(), OfficialRegistry())

    def registry_for(self, environment: str):
        # Producao nunca usa dados ficticios.
        return self.registry_sandbox if environment == "sandbox" else self.registry_official
