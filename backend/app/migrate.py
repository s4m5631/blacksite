"""Programmatic Alembic runner. `init_db()` calls this on every start.

* Fresh database: runs all migrations.
* Database created by v0.1.0 (tables exist, no alembic_version): stamped as revision 0001, then upgraded.
* Already-migrated database: upgraded to head (no-op when current).
"""
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect
from sqlalchemy.engine import Engine

SCRIPTS = Path(__file__).parent / "migrations"


def _config(connection) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(SCRIPTS))
    cfg.attributes["connection"] = connection
    return cfg


def upgrade(engine: Engine) -> str:
    """Bring the schema to head and return the resulting revision."""
    with engine.begin() as conn:
        cfg = _config(conn)
        tables = set(inspect(conn).get_table_names())
        if "alembic_version" not in tables and "users" in tables:
            command.stamp(cfg, "0001")          # legacy v0.1.0 database
        command.upgrade(cfg, "head")
    return current_revision(engine)


def current_revision(engine: Engine) -> str | None:
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()
