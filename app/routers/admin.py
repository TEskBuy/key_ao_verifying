from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..deps import get_db, require_admin
from ..models import Tenant, new_id
from ..retention import purge_expired
from ..schemas import TenantCreate, TenantCreated
from ..errors import ApiError
from ..netguard import check_webhook_url
from ..security import generate_api_key
import secrets
from pydantic import BaseModel
from ..staff import create_staff

router = APIRouter(prefix="/admin", tags=["Administração (interno)"], dependencies=[Depends(require_admin)])


@router.post("/tenants", response_model=TenantCreated, status_code=201, summary="Registar instituição cliente")
def create_tenant(body: TenantCreate, request: Request, db: Session = Depends(get_db)):
    if body.webhook_url and request.app.state.settings.webhook_ssrf_guard:
        try:
            check_webhook_url(body.webhook_url)
        except ValueError as e:
            raise ApiError(422, "INVALID_WEBHOOK_URL", str(e))
    tid = new_id("ten")
    key, prefix, key_hash = generate_api_key()
    secret = "whsec_" + secrets.token_urlsafe(32)
    t = Tenant(id=tid, name=body.name, environment=body.environment, api_key_prefix=prefix, api_key_hash=key_hash,
               webhook_url=body.webhook_url, webhook_secret_enc=request.app.state.store.encrypt_text(tid, secret),
               monthly_quota=body.monthly_quota)
    db.add(t)
    audit.append(db, None, "admin", "tenant_created", None, {"tenant_id": tid, "environment": body.environment})
    db.commit()
    return TenantCreated(id=tid, name=t.name, environment=t.environment, api_key=key, webhook_secret=secret)


@router.get("/tenants", summary="Listar instituições")
def list_tenants(db: Session = Depends(get_db)):
    return [{"id": t.id, "name": t.name, "environment": t.environment, "active": t.active,
             "monthly_quota": t.monthly_quota} for t in db.scalars(select(Tenant))]


@router.get("/audit/verify", summary="Verificar integridade da cadeia de auditoria")
def verify_audit(tenant_id: str | None = None, db: Session = Depends(get_db)):
    ok, bad = audit.verify_chain(db, tenant_id)
    return {"tenant_id": tenant_id, "intact": ok, "first_corrupted_event": bad}


@router.post("/retention/run", summary="Executar eliminação de imagens expiradas")
def run_retention(request: Request):
    return {"purged_assets": purge_expired(request.app.state)}


class BootstrapStaff(BaseModel):
    email: str
    name: str
    role: str = "admin"
    password: str


@router.post("/staff", status_code=201, summary="Criar utilizador do painel (arranque; use para o 1.º administrador)")
def bootstrap_staff(body: BootstrapStaff, db: Session = Depends(get_db)):
    u = create_staff(db, "admin-key", body.email, body.name, body.role, body.password)
    db.commit()
    return {"id": u.id, "email": u.email, "role": u.role}


def _tenant(db: Session, tid: str) -> Tenant:
    t = db.get(Tenant, tid)
    if not t:
        raise ApiError(404, "NOT_FOUND", "Instituição não encontrada.")
    return t


@router.post("/tenants/{tid}/rotate-key", summary="Rodar a API key (a anterior deixa de funcionar de imediato)")
def rotate_key(tid: str, db: Session = Depends(get_db)):
    t = _tenant(db, tid)
    key, prefix, key_hash = generate_api_key()
    t.api_key_prefix, t.api_key_hash = prefix, key_hash
    audit.append(db, None, "admin", "tenant_key_rotated", None, {"tenant_id": tid})
    db.commit()
    return {"id": t.id, "api_key": key}


@router.post("/tenants/{tid}/deactivate", summary="Suspender uma instituição (incidente ou fim de contrato)")
def deactivate_tenant(tid: str, db: Session = Depends(get_db)):
    t = _tenant(db, tid)
    t.active = False
    audit.append(db, None, "admin", "tenant_deactivated", None, {"tenant_id": tid})
    db.commit()
    return {"id": t.id, "active": False}


@router.post("/tenants/{tid}/activate", summary="Reactivar uma instituição")
def activate_tenant(tid: str, db: Session = Depends(get_db)):
    t = _tenant(db, tid)
    t.active = True
    audit.append(db, None, "admin", "tenant_activated", None, {"tenant_id": tid})
    db.commit()
    return {"id": t.id, "active": True}


@router.get("/keys/status", summary="Estado da rotação da chave mestra (só leitura)")
def keys_status(request: Request):
    """Quantos itens ainda dependem de uma chave anterior. A recifragem faz-se por linha de comandos: `python -m app.rekey rekey`."""
    from ..rekey import run
    return run(request.app.state, write=False)
