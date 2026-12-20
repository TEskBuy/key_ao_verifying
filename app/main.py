import asyncio
import logging
import re
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from .config import Settings
from .errors import ApiError
from .models import Base
from .providers import Providers
from .schema import check_schema_current
from .ratelimit import RateLimiter
from .retention import run_maintenance
from .routers import admin, panel, verifications
from .storage import EncryptedStore

DESCRIPTION = """
API independente de verificação de identidade (KYC) para Angola.
Cada instituição cliente (ex.: VPay) tem credenciais, quotas e dados isolados.

**Ambientes:** `sandbox` usa registos FICTÍCIOS e nunca devolve `official_verification: true`.
`production` só confirma identidade através da fonte oficial, quando a integração estiver aprovada e configurada.
"""


def create_app(settings: Settings | None = None, providers: Providers | None = None, http_transport=None) -> FastAPI:
    settings = settings or Settings()
    settings.validate()
    log = logging.getLogger("kyc.access")

    @asynccontextmanager
    async def lifespan(a: FastAPI):
        task = None
        if settings.retention_interval_minutes > 0:
            async def loop():
                while True:
                    await asyncio.sleep(settings.retention_interval_minutes * 60)
                    try:
                        log.info("manutencao: %s", await asyncio.to_thread(run_maintenance, a.state))
                    except Exception:
                        log.exception("manutencao falhou")
            task = asyncio.create_task(loop())
        yield
        if task:
            task.cancel()

    app = FastAPI(title="VPay KYC API", version="0.1.0", description=DESCRIPTION, lifespan=lifespan)

    kwargs = ({"connect_args": {"check_same_thread": False}} if settings.database_url.startswith("sqlite")
              else {"pool_pre_ping": True, "pool_size": 5, "max_overflow": 5})
    engine = create_engine(settings.database_url, **kwargs)
    app.state.engine = engine
    if settings.auto_create_tables:
        Base.metadata.create_all(engine)       # desenvolvimento e testes
    else:
        check_schema_current(engine)           # producao: recusa arrancar se faltarem migracoes

    app.state.settings = settings
    app.state.SessionLocal = sessionmaker(engine, expire_on_commit=False)
    app.state.store = EncryptedStore(settings.storage_dir, settings.master_key, settings.previous_master_keys)
    app.state.providers = providers or Providers.default()
    app.state.limiter = RateLimiter(settings.rate_limit_per_minute)
    app.state.http_transport = http_transport

    @app.middleware("http")
    async def hardening(request: Request, call_next):
        rid = request.headers.get("X-Request-ID", "")
        rid = rid if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", rid) else uuid.uuid4().hex[:16]
        cl = request.headers.get("content-length", "")
        if cl.isdigit() and int(cl) > settings.max_request_bytes:  # (pedidos em chunks sao limitados pelo proxy; ver docs/operations.md)
            return JSONResponse(status_code=413, headers={"X-Request-ID": rid},
                                content={"error": {"code": "REQUEST_TOO_LARGE", "message": "Pedido demasiado grande."}})
        t0 = time.perf_counter()
        resp = await call_next(request)
        h = resp.headers
        h["X-Request-ID"] = rid
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        h.setdefault("X-Frame-Options", "DENY")
        if request.url.path.startswith(("/v1", "/panel", "/admin")):
            h.setdefault("Cache-Control", "no-store")
        log.info("%s %s %s %dms rid=%s", request.method, request.url.path, resp.status_code, (time.perf_counter() - t0) * 1000, rid)
        return resp

    @app.exception_handler(ApiError)
    async def api_error(_: Request, e: ApiError):
        err = {"code": e.code, "message": e.message}
        if e.details:
            err["details"] = e.details
        return JSONResponse(status_code=e.status, content={"error": err})

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, e: RequestValidationError):
        return JSONResponse(status_code=422, content={"error": {"code": "VALIDATION_ERROR", "message": "Pedido inválido.",
                                                                "details": [{"loc": x["loc"], "msg": x["msg"]} for x in e.errors()]}})

    @app.get("/healthz", tags=["Infra"])
    def healthz():
        return {"status": "ok"}

    ui_dir = Path(__file__).parent / "panel_ui"
    csp = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; "
           "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

    def ui_file(name: str, media: str):
        return FileResponse(ui_dir / name, media_type=media, headers={"Content-Security-Policy": csp, "Cache-Control": "no-store",
                                                                  "X-Content-Type-Options": "nosniff"})

    @app.get("/panel/ui", include_in_schema=False)
    def ui_index():
        return ui_file("index.html", "text/html")

    @app.get("/panel/ui/app.js", include_in_schema=False)
    def ui_js():
        return ui_file("app.js", "text/javascript")

    @app.get("/panel/ui/style.css", include_in_schema=False)
    def ui_css():
        return ui_file("style.css", "text/css")

    app.include_router(verifications.router)
    app.include_router(panel.router)
    app.include_router(admin.router)
    return app




