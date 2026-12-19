from dataclasses import dataclass, field
from datetime import date

from .matching import BI_PATTERN, MatchResult, normalize_bi
from .state_machine import State

POLICY_VERSION = "2026-12-v1"


@dataclass
class Thresholds:
    face_match: float = 0.80
    liveness: float = 0.90
    ocr_confidence: float = 0.85
    auto_reject: bool = True


@dataclass
class DecisionInput:
    ocr: dict | None
    ocr_confidence: float | None
    face_score: float | None
    liveness: dict | None              # {"passed": bool, "score": float}
    registry_found: bool | None        # None = consulta nao concluida
    match: MatchResult | None
    technical_errors: list = field(default_factory=list)


@dataclass
class Decision:
    state: State
    reason_codes: list
    policy_version: str = POLICY_VERSION


# Codigos internos -> codigos publicos (nao expor detalhes da integracao governamental)
PUBLIC_REASONS = {
    "REGISTRY_NOT_FOUND": "IDENTITY_NOT_CONFIRMED", "REGISTRY_MISMATCH": "IDENTITY_NOT_CONFIRMED",
    "REGISTRY_UNAVAILABLE": "PENDING_REVIEW", "REGISTRY_ERROR": "PENDING_REVIEW",
    "FACE_UNAVAILABLE": "PENDING_REVIEW", "FACE_ERROR": "PENDING_REVIEW",
    "LIVENESS_UNAVAILABLE": "PENDING_REVIEW", "LIVENESS_ERROR": "PENDING_REVIEW",
    "OCR_UNAVAILABLE": "PENDING_REVIEW", "OCR_MISSING": "DOCUMENT_UNREADABLE",
    "OCR_LOW_CONFIDENCE": "DOCUMENT_UNREADABLE", "DOCUMENT_NUMBER_INVALID": "DOCUMENT_UNREADABLE",
    "DOCUMENT_EXPIRED": "DOCUMENT_EXPIRED", "MANUAL_REJECTED": "IDENTITY_NOT_CONFIRMED",
    "FACE_NOT_DETECTED": "BIOMETRIC_CHECK_FAILED", "MULTIPLE_FACES": "BIOMETRIC_CHECK_FAILED",
    "FACE_SCORE_LOW": "BIOMETRIC_CHECK_FAILED", "LIVENESS_FAILED": "BIOMETRIC_CHECK_FAILED",
}


def public_reasons(codes: list) -> list:
    return sorted({PUBLIC_REASONS.get(c, "PENDING_REVIEW") for c in codes})


def decide(i: DecisionInput, t: Thresholds | None = None, today: date | None = None) -> Decision:
    t = t or Thresholds()
    today = today or date.today()
    review = list(i.technical_errors)  # falha tecnica => revisao, nunca rejeicao

    if not i.ocr:
        if "OCR_UNAVAILABLE" not in review:
            review.append("OCR_MISSING")
    else:
        if not BI_PATTERN.match(normalize_bi(i.ocr.get("bi_number"))):
            review.append("DOCUMENT_NUMBER_INVALID")
        if (i.ocr_confidence or 0) < t.ocr_confidence:
            review.append("OCR_LOW_CONFIDENCE")
        exp = i.ocr.get("expiry_date")
        try:
            if exp and date.fromisoformat(exp) < today:
                review.append("DOCUMENT_EXPIRED")
        except ValueError:
            review.append("OCR_LOW_CONFIDENCE")

    if i.face_score is not None and i.face_score < t.face_match:
        review.append("FACE_SCORE_LOW")
    if i.liveness is not None and (not i.liveness.get("passed") or i.liveness.get("score", 0) < t.liveness):
        review.append("LIVENESS_FAILED")

    if review:
        return Decision(State.REVIEW_REQUIRED, sorted(set(review)))
    if i.registry_found is None or i.face_score is None or i.liveness is None:
        return Decision(State.REVIEW_REQUIRED, ["REGISTRY_UNAVAILABLE"])
    rejection = None
    if not i.registry_found:
        rejection = "REGISTRY_NOT_FOUND"
    elif i.match is None or i.match.relevant_mismatch:
        rejection = "REGISTRY_MISMATCH"
    if rejection:
        return Decision(State.REJECTED if t.auto_reject else State.REVIEW_REQUIRED, [rejection])
    return Decision(State.VERIFIED, [])
