"""Database engine and session handling."""
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

_url = make_url(settings.database_url)
_connect_args = {}
if _url.get_backend_name() == "sqlite":
    _connect_args["check_same_thread"] = False
    if _url.database and _url.database != ":memory:":
        from pathlib import Path
        Path(_url.database).parent.mkdir(parents=True, exist_ok=True)

engine = create_engine(settings.database_url, connect_args=_connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    """FastAPI dependency: one session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create or upgrade the schema with Alembic migrations."""
    from . import migrate, models  # noqa: F401  (register tables)
    migrate.upgrade(engine)
