import base64
import hashlib
import hmac
import os
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .errors import ApiError
from .models import StaffUser, new_id

ROLES = ("operator", "supervisor", "auditor", "admin")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_N, _R, _P = 2 ** 14, 8, 1


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=_N, r=_R, p=_P)
    return "scrypt${}${}${}${}${}".format(_N, _R, _P, base64.b64encode(salt).decode(), base64.b64encode(h).decode())


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p))
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


DUMMY_HASH = hash_password("dummy-password-for-timing")


def check_password_policy(pw: str, email: str = "") -> None:
    if len(pw) < 12:
        raise ApiError(422, "WEAK_PASSWORD", "A palavra-passe deve ter pelo menos 12 caracteres.")
    if email and pw.lower() == email.lower():
        raise ApiError(422, "WEAK_PASSWORD", "A palavra-passe não pode ser igual ao email.")


def create_staff(db: Session, actor: str, email: str, name: str, role: str, password: str) -> StaffUser:
    email = email.strip().lower()
    if role not in ROLES:
        raise ApiError(422, "INVALID_ROLE", f"Perfil inválido. Use: {', '.join(ROLES)}.")
    if not EMAIL.match(email):
        raise ApiError(422, "INVALID_EMAIL", "Email inválido.")
    check_password_policy(password, email)
    if db.scalar(select(StaffUser).where(StaffUser.email == email)):
        raise ApiError(409, "STAFF_EXISTS", "Já existe um utilizador com este email.")
    u = StaffUser(id=new_id("stf"), email=email, name=name.strip(), role=role, password_hash=hash_password(password))
    db.add(u)
    db.flush()
    audit.append(db, None, actor, "staff_created", None, {"staff_id": u.id, "role": role})
    return u
