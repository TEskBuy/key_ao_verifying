import os
from dataclasses import dataclass, field


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: _env("KYC_DATABASE_URL", "sqlite:///./kyc.db"))
    master_key: str = field(default_factory=lambda: _env("KYC_MASTER_KEY"))
    # Chaves mestras anteriores (separadas por virgula), so para decifrar durante a rotacao
    previous_master_keys: list = field(default_factory=lambda: [k.strip() for k in _env("KYC_MASTER_KEY_PREVIOUS").split(",") if k.strip()])
    admin_key: str = field(default_factory=lambda: _env("KYC_ADMIN_KEY"))
    storage_dir: str = field(default_factory=lambda: _env("KYC_STORAGE_DIR", "./data/assets"))
    retention_days: int = field(default_factory=lambda: int(_env("KYC_RETENTION_DAYS", "30")))
    rate_limit_per_minute: int = field(default_factory=lambda: int(_env("KYC_RATE_LIMIT_PER_MINUTE", "120")))
    # Rejeicao automatica. Recomenda-se false ate o OCR estar calibrado com BIs reais:
    # uma leitura errada com confianca alta nao deve rejeitar uma pessoa real.
    auto_reject: bool = field(default_factory=lambda: _env("KYC_AUTO_REJECT", "true").lower() == "true")
    face_match_threshold: float = field(default_factory=lambda: float(_env("KYC_FACE_MATCH_THRESHOLD", "0.80")))
    liveness_threshold: float = field(default_factory=lambda: float(_env("KYC_LIVENESS_THRESHOLD", "0.90")))
    ocr_confidence_threshold: float = field(default_factory=lambda: float(_env("KYC_OCR_CONFIDENCE_THRESHOLD", "0.85")))
    session_ttl_hours: int = field(default_factory=lambda: int(_env("KYC_SESSION_TTL_HOURS", "8")))
    require_mfa: bool = field(default_factory=lambda: _env("KYC_REQUIRE_MFA", "true").lower() == "true")
    retention_interval_minutes: int = field(default_factory=lambda: int(_env("KYC_RETENTION_INTERVAL_MINUTES", "60")))
    webhook_ssrf_guard: bool = field(default_factory=lambda: _env("KYC_WEBHOOK_SSRF_GUARD", "true").lower() == "true")
    # true (desenvolvimento): cria as tabelas ao arrancar. Em producao use false + `alembic upgrade head`.
    auto_create_tables: bool = field(default_factory=lambda: _env("KYC_AUTO_CREATE_TABLES", "true").lower() == "true")
    max_request_bytes: int = 64 * 1024 * 1024
    max_frame_bytes: int = 2 * 1024 * 1024
    max_upload_bytes: int = 8 * 1024 * 1024

    def validate(self) -> None:
        if len(self.master_key) < 32:
            raise RuntimeError("KYC_MASTER_KEY em falta ou com menos de 32 caracteres")
        keys = [self.master_key, *self.previous_master_keys]
        if any(len(k) < 32 for k in keys):
            raise RuntimeError("Todas as chaves mestras (actual e anteriores) têm de ter pelo menos 32 caracteres")
        if len(set(keys)) != len(keys):
            raise RuntimeError("A chave mestra actual não pode repetir uma anterior (nem haver repetidas nas anteriores)")
        if len(self.admin_key) < 8:
            raise RuntimeError("KYC_ADMIN_KEY em falta ou demasiado curta")
