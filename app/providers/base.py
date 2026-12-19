"""Interfaces (ports) dos servicos externos. O nucleo nunca depende de uma implementacao concreta.
Por defeito nada esta configurado: o sistema NAO inventa resultados, e falha para REVIEW_REQUIRED."""
from dataclasses import dataclass, field
from typing import Protocol


class ProviderUnavailable(Exception):
    """Servico inexistente, indisponivel ou nao configurado."""


class FaceNotFound(Exception):
    """Nao foi possivel detectar exactamente um rosto utilizavel na imagem."""
    code = "FACE_NOT_DETECTED"


class MultipleFaces(FaceNotFound):
    code = "MULTIPLE_FACES"


@dataclass
class OcrResult:
    fields: dict            # full_name, bi_number, birth_date(ISO), birthplace, father_name, mother_name, issue_date, expiry_date
    confidence: float       # 0..1


@dataclass
class FaceMatchResult:
    score: float            # 0..1 similaridade foto do BI vs selfie (mapeamento NAO calibrado)
    distance: float | None = None  # distancia euclidiana entre embeddings (menor = mais parecido)


@dataclass
class LivenessResult:
    passed: bool
    score: float
    attack_signals: list = field(default_factory=list)  # ex.: screen_replay, printed_photo, virtual_camera


@dataclass
class RegistryLookup:
    found: bool
    record: dict | None     # name, birth_date, father_name, mother_name (nunca persistido)
    official: bool          # True so para a fonte governamental real
    source: str


class OcrProvider(Protocol):
    def extract(self, front: bytes, back: bytes) -> OcrResult: ...


class FaceProvider(Protocol):
    def match(self, id_front: bytes, selfie: bytes) -> FaceMatchResult: ...


class LivenessProvider(Protocol):
    def check(self, selfie: bytes, frames: list[bytes], challenge: dict | None) -> LivenessResult: ...


class RegistryProvider(Protocol):
    def lookup(self, bi_number: str) -> RegistryLookup: ...


class _Unconfigured:
    name = "provider"

    def _fail(self):
        raise ProviderUnavailable(f"{self.name} não configurado")


class UnconfiguredOcr(_Unconfigured):
    name = "OCR"
    def extract(self, front, back): self._fail()


class UnconfiguredFace(_Unconfigured):
    name = "Reconhecimento facial"
    def match(self, id_front, selfie): self._fail()


class UnconfiguredLiveness(_Unconfigured):
    name = "Prova de vida"
    def check(self, selfie, frames, challenge): self._fail()
