from enum import Enum

from sqlalchemy.orm import Session

from . import audit
from .errors import ApiError
from .models import Verification, utcnow


class State(str, Enum):
    CREATED = "CREATED"
    DOCUMENTS = "DOCUMENTS"            # captura de documentos
    BIOMETRICS = "BIOMETRICS"          # reconhecimento facial / prova de vida
    IN_VERIFICATION = "IN_VERIFICATION"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


ALLOWED = {
    State.CREATED: {State.DOCUMENTS},
    State.DOCUMENTS: {State.BIOMETRICS},
    State.BIOMETRICS: {State.DOCUMENTS, State.IN_VERIFICATION},
    State.IN_VERIFICATION: {State.VERIFIED, State.REJECTED, State.REVIEW_REQUIRED},
    State.REVIEW_REQUIRED: {State.VERIFIED, State.REJECTED, State.DOCUMENTS},
    State.VERIFIED: set(),
    State.REJECTED: set(),
}

USER_MESSAGES = {
    State.CREATED: "Pronto para iniciar a verificação.",
    State.DOCUMENTS: "Capture a frente e o verso do Bilhete de Identidade.",
    State.BIOMETRICS: "Agora vamos fazer o reconhecimento facial.",
    State.IN_VERIFICATION: "A sua verificação está em curso.",
    State.VERIFIED: "A sua identidade foi verificada com sucesso.",
    State.REJECTED: "Não foi possível confirmar a sua identidade. Verifique os seus documentos ou contacte o suporte.",
    State.REVIEW_REQUIRED: "A sua verificação necessita de análise adicional. Será notificado do resultado.",
}


def transition(db: Session, v: Verification, new: State, actor: str, details: dict | None = None) -> None:
    old = State(v.state)
    if new == old:
        return
    if new not in ALLOWED[old]:
        raise ApiError(409, "INVALID_STATE", f"Transição não permitida: {old.value} -> {new.value}")
    v.state = new.value
    v.updated_at = utcnow()
    audit.append(db, v.tenant_id, actor, "state_changed", v.id, {"from": old.value, "to": new.value, **(details or {})})
