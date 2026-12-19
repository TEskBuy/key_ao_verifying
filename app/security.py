import hashlib
import hmac
import secrets
import time


def hash_key(key: str) -> str:
    # API keys tem alta entropia (256 bits), SHA-256 e suficiente (nao sao passwords).
    return hashlib.sha256(key.encode()).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    prefix = secrets.token_hex(4)
    key = f"vpk_{prefix}_{secrets.token_urlsafe(32)}"
    return key, prefix, hash_key(key)


def parse_key_prefix(key: str) -> str | None:
    parts = key.split("_", 2)
    if len(parts) == 3 and parts[0] == "vpk" and parts[1]:
        return parts[1]
    return None


def sign_webhook(secret: str, body: bytes, ts: int | None = None) -> str:
    ts = ts or int(time.time())
    mac = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"


def verify_webhook(secret: str, body: bytes, header: str, tolerance: int = 300) -> bool:
    """Para os clientes: valida assinatura e rejeita replays fora da janela de tolerancia."""
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        ts = int(parts["t"])
    except Exception:
        return False
    if abs(time.time() - ts) > tolerance:
        return False
    expected = sign_webhook(secret, body, ts).split("v1=")[1]
    return hmac.compare_digest(expected, parts.get("v1", ""))
