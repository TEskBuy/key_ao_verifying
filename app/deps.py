import hmac

from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .errors import ApiError
from .models import StaffSession, StaffUser, Tenant, Verification, utcnow
from .security import hash_key, parse_key_prefix


def get_db(request: Request):
    db = request.app.state.SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_tenant(request: Request, authorization: str | None = Header(None), db: Session = Depends(get_db)) -> Tenant:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise ApiError(401, "UNAUTHENTICATED", "Credenciais em falta. Use 'Authorization: Bearer <api_key>'.")
    key = authorization[7:].strip()
    prefix = parse_key_prefix(key)
    tenant = db.scalar(select(Tenant).where(Tenant.api_key_prefix == prefix)) if prefix else None
    if not tenant or not tenant.active or not hmac.compare_digest(tenant.api_key_hash, hash_key(key)):
        raise ApiError(401, "UNAUTHENTICATED", "Credenciais inválidas.")
    if not request.app.state.limiter.allow(tenant.id):
        raise ApiError(429, "RATE_LIMITED", "Limite de pedidos excedido. Tente novamente em instantes.")
    return tenant


def require_admin(request: Request, x_admin_key: str | None = Header(None)) -> None:
    expected = request.app.state.settings.admin_key
    if not x_admin_key or not hmac.compare_digest(x_admin_key, expected):
        raise ApiError(401, "UNAUTHENTICATED", "Chave administrativa inválida.")


def load_verification(db: Session, tenant: Tenant, verification_id: str) -> Verification:
    v = db.get(Verification, verification_id)
    if not v or v.tenant_id != tenant.id:  # isolamento: outro tenant => 404, nunca 403
        raise ApiError(404, "NOT_FOUND", "Verificação não encontrada.")
    return v


def get_staff(request: Request, authorization: str | None = Header(None), db: Session = Depends(get_db)) -> StaffUser:
    if not authorization or not authorization.lower().startswith("bearer stk_"):
        raise ApiError(401, "UNAUTHENTICATED", "Sessão em falta. Inicie sessão.")
    sess = db.get(StaffSession, hash_key(authorization[7:].strip()))
    if not sess or sess.revoked or sess.expires_at < utcnow():
        raise ApiError(401, "UNAUTHENTICATED", "Sessão inválida ou expirada. Inicie sessão novamente.")
    staff = db.get(StaffUser, sess.staff_id)
    if not staff or not staff.active:
        raise ApiError(401, "UNAUTHENTICATED", "Conta desactivada.")
    request.state.session_hash = sess.token_hash
    path = request.url.path
    if request.app.state.settings.require_mfa and not staff.mfa_enabled and not (path.startswith("/panel/me") or path == "/panel/logout"):
        raise ApiError(403, "MFA_ENROLLMENT_REQUIRED", "Active a verificação em dois passos para continuar.")
    return staff


def require_roles(*roles: str):
    def dep(staff: StaffUser = Depends(get_staff)) -> StaffUser:
        if staff.role not in roles:
            raise ApiError(403, "FORBIDDEN", "O seu perfil não tem permissão para esta acção.")
        return staff
    return dep
