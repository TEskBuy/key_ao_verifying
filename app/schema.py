"""Garante que a base de dados esta na versao de esquema que este codigo espera."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def alembic_config():
    from alembic.config import Config
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    return cfg


def head_revision() -> str:
    from alembic.script import ScriptDirectory
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def check_schema_current(engine) -> None:
    from alembic.runtime.migration import MigrationContext
    with engine.connect() as conn:
        current = MigrationContext.configure(conn).get_current_revision()
    head = head_revision()
    if current != head:
        raise RuntimeError(f"Esquema da base de dados desactualizado (actual: {current}, esperado: {head}). "
                           "Execute: alembic upgrade head")
