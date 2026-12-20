"""Rotacao da chave mestra: recifra imagens, segredos de webhook e segredos 2FA com a chave actual.

Procedimento (ver docs/operations.md):
  1. python -m app.rekey generate-key           -> gerar a nova chave
  2. KYC_MASTER_KEY=<nova>  KYC_MASTER_KEY_PREVIOUS=<antiga>   (tudo continua legivel)
  3. python -m app.rekey status                 -> quantos itens ainda estao na chave antiga
  4. python -m app.rekey rekey --dry-run        -> ensaio sem escrever
  5. python -m app.rekey rekey                  -> recifra (idempotente e retomavel)
  6. python -m app.rekey status                 -> 0 pendentes e 0 falhas => retirar KYC_MASTER_KEY_PREVIOUS
"""
import argparse
import os
import secrets
import sys
import tempfile
from collections import Counter
from pathlib import Path

from cryptography.fernet import InvalidToken

from . import audit
from .models import Asset, StaffUser, Tenant


def _blank() -> dict:
    return {"current": 0, "pending": 0, "rotated": 0, "missing": 0, "failed": 0, "failed_ids": []}


def _note_failure(rep: dict, ident: str) -> None:
    rep["failed"] += 1
    if len(rep["failed_ids"]) < 20:
        rep["failed_ids"].append(ident)


def run(app_state, write: bool = False) -> dict:
    """write=False: so inspecciona (status / dry-run). write=True: recifra o que estiver na chave antiga."""
    store = app_state.store
    rep = {"assets": _blank(), "webhook_secrets": _blank(), "mfa_secrets": _blank()}
    db = app_state.SessionLocal()
    try:
        for a in db.query(Asset).filter(Asset.deleted_at.is_(None)):
            r, path = rep["assets"], Path(a.path)
            if not path.exists():
                r["missing"] += 1
                continue
            token = path.read_bytes()
            try:
                if store.is_current(a.tenant_id, token):
                    r["current"] += 1
                elif not write:
                    store.rotate(a.tenant_id, token)      # confirma que alguma chave conhecida decifra
                    r["pending"] += 1
                else:
                    new = store.rotate(a.tenant_id, token)
                    fd, tmp = tempfile.mkstemp(dir=path.parent)   # escrita atomica: nunca fica um ficheiro a meio
                    with os.fdopen(fd, "wb") as f:
                        f.write(new)
                    os.replace(tmp, path)
                    r["rotated"] += 1
            except InvalidToken:
                _note_failure(r, a.id)

        def texts(rows, r, ctx, attr):
            for row in rows:
                token = getattr(row, attr)
                if token is None:
                    continue
                c = ctx(row)
                try:
                    if store.is_current(c, token.encode()):
                        r["current"] += 1
                    elif not write:
                        store.rotate(c, token.encode())
                        r["pending"] += 1
                    else:
                        setattr(row, attr, store.rotate(c, token.encode()).decode())
                        r["rotated"] += 1
                except InvalidToken:
                    _note_failure(r, row.id)

        texts(db.query(Tenant), rep["webhook_secrets"], lambda t: t.id, "webhook_secret_enc")
        texts(db.query(StaffUser), rep["mfa_secrets"], lambda u: "staff-" + u.id, "mfa_secret_enc")
        if write:
            total = Counter()
            for r in rep.values():
                total.update({k: r[k] for k in ("rotated", "failed")})
            audit.append(db, None, "system", "master_key_rotation_run", None, dict(total))
        db.commit()
    finally:
        db.close()
    rep["pending_total"] = sum(r["pending"] for r in rep.values() if isinstance(r, dict))
    rep["failed_total"] = sum(r["failed"] for r in rep.values() if isinstance(r, dict))
    rep["safe_to_drop_previous_keys"] = rep["pending_total"] == 0 and rep["failed_total"] == 0
    return rep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.rekey", description="Rotação da chave mestra")
    ap.add_argument("command", choices=["generate-key", "status", "rekey"])
    ap.add_argument("--dry-run", action="store_true", help="(rekey) ensaio: não escreve nada")
    args = ap.parse_args(argv)
    if args.command == "generate-key":
        print(secrets.token_urlsafe(48))
        return 0
    from .main import create_app
    app = create_app()
    rep = run(app.state, write=(args.command == "rekey" and not args.dry_run))
    for name in ("assets", "webhook_secrets", "mfa_secrets"):
        r = rep[name]
        print(f"{name:16} actuais={r['current']} pendentes={r['pending']} recifrados={r['rotated']} em falta={r['missing']} falhas={r['failed']}")
        if r["failed_ids"]:
            print("   ids com falha:", ", ".join(r["failed_ids"]))
    print("Seguro retirar as chaves anteriores:", "SIM" if rep["safe_to_drop_previous_keys"] else "NÃO")
    if rep["failed_total"]:
        return 2
    return 1 if (args.command == "status" and rep["pending_total"]) else 0


if __name__ == "__main__":
    sys.exit(main())
