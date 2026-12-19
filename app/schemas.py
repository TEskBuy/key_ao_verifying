from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from .decision import public_reasons
from .models import Verification
from .state_machine import USER_MESSAGES, State


class CreateVerification(BaseModel):
    external_ref: str | None = Field(None, max_length=200, description="Referência do utilizador no sistema do cliente.")
    consent_biometric: bool = Field(False, description="Consentimento informado para tratamento de dados biométricos.")


class ConfirmData(BaseModel):
    confirmed: bool


class ResultOut(BaseModel):
    reason_codes: list[str]
    policy_version: str
    official_verification: bool = Field(description="True apenas se confirmado pela fonte oficial. Sandbox é sempre False.")
    manual_review: bool = Field(False, description="True se a decisão final foi tomada por revisão humana (quatro olhos).")


class VerificationOut(BaseModel):
    id: str
    external_ref: str | None
    state: str
    environment: Literal["sandbox", "production"]
    user_message: str
    consent_biometric: bool
    extracted_data: dict | None = Field(None, description="Dados lidos por OCR, para confirmação do utilizador. Sem valor probatório.")
    extraction_confidence: float | None
    data_confirmed: bool
    result: ResultOut | None
    created_at: datetime
    updated_at: datetime


def to_out(v: Verification) -> VerificationOut:
    result = None
    if v.decision:
        result = ResultOut(reason_codes=public_reasons(v.decision["reason_codes"]),
                           policy_version=v.decision["policy_version"],
                           official_verification=v.decision["official_verification"],
                           manual_review=v.decision.get("manual_review", False))
    return VerificationOut(
        id=v.id, external_ref=v.external_ref, state=v.state, environment=v.environment,
        user_message=USER_MESSAGES[State(v.state)], consent_biometric=v.consent_biometric,
        extracted_data=v.ocr_data, extraction_confidence=v.ocr_confidence, data_confirmed=v.data_confirmed,
        result=result, created_at=v.created_at, updated_at=v.updated_at)


class TenantCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    environment: Literal["sandbox", "production"] = "sandbox"
    webhook_url: str | None = None
    monthly_quota: int = Field(1000, ge=1)


class TenantCreated(BaseModel):
    id: str
    name: str
    environment: str
    api_key: str = Field(description="Mostrada UMA única vez.")
    webhook_secret: str = Field(description="Mostrado UMA única vez. Usado para validar assinaturas dos webhooks.")


class LivenessChallengeOut(BaseModel):
    challenge_id: str
    steps: list[str] = Field(description="Movimentos da cabeça, por ordem: left, right, center. Direcções no referencial da imagem enviada (sem espelho).")
    expires_at: str
    min_frames: int = 6
    max_frames: int = 40
