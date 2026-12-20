"""Testes que so fazem sentido em PostgreSQL real (concorrencia). Correr com: KYC_TEST_PG=1 pytest tests/test_postgres.py"""
import os
import threading

import pytest
from sqlalchemy import select, text

from app import audit
from app.models import AuditEvent, Verification
from .conftest import new_tenant

pytestmark = pytest.mark.skipif(os.environ.get("KYC_TEST_PG") != "1", reason="requer PostgreSQL (KYC_TEST_PG=1)")


def hammer(client, tenant_id, threads=8, per_thread=12):
    """Varias sessoes a acrescentar eventos de auditoria ao mesmo tempo."""
    barrier, errors = threading.Barrier(threads), []

    def work(n):
        try:
            barrier.wait()
            for i in range(per_thread):
                db = client.app.state.SessionLocal()
                try:
                    audit.append(db, tenant_id, f"worker-{n}", "stress", None, {"i": i})
                    db.commit()
                finally:
                    db.close()
        except Exception as e:  # noqa
            errors.append(repr(e))

    ts = [threading.Thread(target=work, args=(n,)) for n in range(threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return errors


def chain_state(client, tenant_id):
    db = client.app.state.SessionLocal()
    try:
        n = db.query(AuditEvent).filter_by(tenant_id=tenant_id, action="stress").count()
        return audit.verify_chain(db, tenant_id)[0], n
    finally:
        db.close()


def test_running_on_postgresql(client):
    assert client.app.state.engine.dialect.name == "postgresql"


def test_concurrent_audit_appends_keep_the_chain_intact(client):
    t, _ = new_tenant(client)
    assert hammer(client, t["id"]) == []
    intact, n = chain_state(client, t["id"])
    assert n == 96 and intact is True


def test_the_lock_is_what_keeps_the_chain_intact(client, monkeypatch):
    """Prova de sensibilidade: sem o bloqueio consultivo a cadeia bifurca, portanto o teste acima nao e vazio."""
    monkeypatch.setattr(audit, "text", lambda _sql: text("SELECT CAST(:k AS text)"))   # bloqueio desligado
    broke = False
    for _ in range(6):
        t, _ = new_tenant(client, "Teste")
        hammer(client, t["id"])
        if not chain_state(client, t["id"])[0]:
            broke = True
            break
    assert broke, "sem bloqueio a cadeia devia ter bifurcado; o teste de concorrencia nao esta a exercitar a corrida"


def test_different_tenants_do_not_block_each_other(client):
    a, _ = new_tenant(client, "Tenant A")
    b, _ = new_tenant(client, "Tenant B")
    done = []
    ts = [threading.Thread(target=lambda tid=tid: (hammer(client, tid, threads=3, per_thread=5), done.append(tid))) for tid in (a["id"], b["id"])]
    [t.start() for t in ts]
    [t.join(timeout=30) for t in ts]
    assert sorted(done) == sorted([a["id"], b["id"]])
    assert chain_state(client, a["id"]) == (True, 15) and chain_state(client, b["id"]) == (True, 15)


def test_parallel_requests_with_same_idempotency_key_create_one_verification(client):
    _, h = new_tenant(client)
    barrier, out = threading.Barrier(8), []

    def post():
        barrier.wait()
        try:
            r = client.post("/v1/verifications", headers={**h, "Idempotency-Key": "chave-unica-1"}, json={"external_ref": "u"})
            out.append((r.status_code, r.json().get("id")))
        except Exception as e:  # uma excepcao nao tratada no servidor (500) conta como falha
            out.append(("EXC", repr(e)[:80]))

    ts = [threading.Thread(target=post) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(out) == 8 and all(code in (200, 201) for code, _ in out), out   # nenhum 500, todos responderam
    assert len({vid for _, vid in out}) == 1                                   # todos devolvem o mesmo caso
    db = client.app.state.SessionLocal()
    assert db.scalar(select(__import__("sqlalchemy").func.count()).select_from(Verification)) == 1
    db.close()


def test_json_columns_roundtrip_on_postgres(client, fakes):
    from .conftest import run_flow
    _, h = new_tenant(client)
    vid, _ = run_flow(client, h)
    v = client.get(f"/v1/verifications/{vid}", headers=h).json()
    assert v["state"] == "VERIFIED" and v["extracted_data"]["bi_number"] == "000000001LA001" and v["result"]["official_verification"] is False
