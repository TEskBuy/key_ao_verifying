import base64
import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class EncryptedStore:
    """Armazenamento cifrado com chave derivada por tenant (HKDF a partir da chave mestra).
    Em producao a chave mestra vem de KMS/Vault e o backend pode ser S3 com SSE."""

    def __init__(self, base_dir: str, master_key: str, previous_keys=()):
        self.base = Path(base_dir)
        # a primeira cifra e decifra; as seguintes (anteriores) so decifram, ate a recifragem terminar
        self.keys = [master_key.encode(), *[k.encode() for k in previous_keys]]

    @staticmethod
    def _derive(master: bytes, tenant_id: str) -> Fernet:
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=f"vpay-kyc/tenant/{tenant_id}".encode()).derive(master)
        return Fernet(base64.urlsafe_b64encode(key))

    def _fernet(self, tenant_id: str) -> MultiFernet:
        return MultiFernet([self._derive(k, tenant_id) for k in self.keys])

    def is_current(self, tenant_id: str, token: bytes) -> bool:
        """True se o token ja esta cifrado com a chave actual (a primeira)."""
        try:
            self._derive(self.keys[0], tenant_id).decrypt(token)
            return True
        except InvalidToken:
            return False

    def rotate(self, tenant_id: str, token: bytes) -> bytes:
        """Recifra com a chave actual. Levanta InvalidToken se nenhuma chave conhecida decifra."""
        return self._fernet(tenant_id).rotate(token)

    def encrypt_text(self, tenant_id: str, text: str) -> str:
        return self._fernet(tenant_id).encrypt(text.encode()).decode()

    def decrypt_text(self, tenant_id: str, token: str) -> str:
        return self._fernet(tenant_id).decrypt(token.encode()).decode()

    def save(self, tenant_id: str, verification_id: str, asset_id: str, data: bytes) -> tuple[str, str]:
        folder = self.base / tenant_id / verification_id
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{asset_id}.enc"
        path.write_bytes(self._fernet(tenant_id).encrypt(data))
        return str(path), hashlib.sha256(data).hexdigest()

    def load(self, path: str, tenant_id: str) -> bytes:
        return self._fernet(tenant_id).decrypt(Path(path).read_bytes())

    def delete(self, path: str) -> None:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
