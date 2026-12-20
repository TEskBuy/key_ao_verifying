import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text

from app.config import Settings
from app.main import create_app
from app.models import Base
from app.providers import Providers
from app.providers.registry import OfficialRegistry, SandboxRegistry
from app.schema import alembic_config, head_revision
from .conftest import db_url, new_tenant, run_flow


def cfg_for(url):
    cfg = alembic_config()
    cfg.attributes["url"] = url
    return cfg


def tables(url):
    e = create_engine(url)
    try:
        return set(inspect(e).get_table_names())
    finally:
        e.dispose()


def test_upgrade_creates_every_model_table_and_models_match_migrations(tmp_path):
    url = db_url(tmp_path, "m1.db")
    command.upgrade(cfg_for(url), "head")
    assert set(Base.metadata.tables) <= tables(url)
    e = create_engine(url)
    with e.connect() as conn:
        diffs = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    e.dispose()
    # se alguem alterar os modelos sem criar a migracao correspondente, este teste falha
    assert diffs == [], f"modelos e migracoes divergem: {diffs}"


def test_upgrade_is_repeatable_and_downgrade_removes_everything(tmp_path):
    url = db_url(tmp_path, "m2.db")
    cfg = cfg_for(url)
    command.upgrade(cfg, "head")
    command.upgrade(cfg, "head")                         # repetir nao faz mal
    command.downgrade(cfg, "base")
    assert not (set(Base.metadata.tables) & tables(url))


def settings(url, **kw):
    return Settings(require_mfa=False, database_url=url, master_key="m" * 40, admin_key="admin-key-for-tests",
                    storage_dir=kw.pop("storage_dir"), **kw)


def test_service_refuses_to_start_on_empty_or_outdated_schema(tmp_path):
    url = db_url(tmp_path, "m3.db")
    s = settings(url, storage_dir=str(tmp_path / "a"), auto_create_tables=False)
    with pytest.raises(RuntimeError, match="alembic upgrade head"):
        create_app(s)                                    # base vazia
    command.upgrade(cfg_for(url), "head")
    create_app(s).state.engine.dispose()                 # actualizada: arranca
    e = create_engine(url)
    with e.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num = '0000'"))
    e.dispose()
    with pytest.raises(RuntimeError, match="desactualizado"):
        create_app(s)                                    # versao diferente da esperada


def test_full_flow_on_a_database_built_only_by_migrations(tmp_path, fakes):
    url = db_url(tmp_path, "m4.db")
    command.upgrade(cfg_for(url), "head")
    s = settings(url, storage_dir=str(tmp_path / "a"), auto_create_tables=False)
    c = TestClient(create_app(s, Providers(fakes, fakes, fakes, SandboxRegistry(), OfficialRegistry(), fakes)))
    _, h = new_tenant(c)
    vid, _ = run_flow(c, h)
    assert c.get(f"/v1/verifications/{vid}", headers=h).json()["state"] == "VERIFIED"
    c.app.state.engine.dispose()


def test_head_revision_is_a_single_known_value():
    assert head_revision() == "0001"
