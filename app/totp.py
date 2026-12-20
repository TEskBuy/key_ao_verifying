"""TOTP (RFC 6238, HMAC-SHA1) com a biblioteca padrao: sem dependencias nem servicos externos."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def _now() -> float:
    return time.time()   # ponto unico para os testes congelarem o relogio


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def code_at(secret: str, step: int, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    n = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return f"{n:0{digits}d}"


def verify(secret: str, code: str, last_step: int = 0, now: float | None = None, window: int = 1, period: int = 30) -> int | None:
    """Devolve o passo aceite, ou None. Rejeita passos ja usados (anti-replay)."""
    if not (code.isdigit() and len(code) == 6):
        return None
    current = int((now if now is not None else _now()) // period)
    for step in range(current - window, current + window + 1):
        if step > last_step and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, email: str, issuer: str = "VPay KYC") -> str:
    return f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


def new_recovery_codes(n: int = 8) -> list[str]:
    return [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(n)]


def hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().replace("-", "").encode()).hexdigest()
