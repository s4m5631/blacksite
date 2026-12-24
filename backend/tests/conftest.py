"""Test fixtures.

By default tests run on in-memory SQLite. To run the same suite against PostgreSQL:
    BLACKSITE_TEST_DATABASE_URL=postgresql+psycopg://user:pw@localhost/dbname python -m pytest
(the schema in that database is dropped and recreated for every test, so use a throwaway database).
"""
import os

# Test-only values; set before the app is imported.
os.environ["BLACKSITE_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["BLACKSITE_SECRET_KEY"] = "test-only-secret-not-for-real-use-0123456789"
os.environ["BLACKSITE_ALLOW_REGISTRATION"] = "true"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import db as dbmod
from app import models  # noqa: F401  (register tables)
from app import services
from app.main import app
from app.routers import auth as auth_router

TEST_DB = os.environ.get("BLACKSITE_TEST_DATABASE_URL")


@pytest.fixture()
def engine(tmp_path):
    """A fresh database per test, built by running the real Alembic migrations (file-backed SQLite so that scan
    threads and test servers can use their own connections, or PostgreSQL when BLACKSITE_TEST_DATABASE_URL is set)."""
    from sqlalchemy import text
    if TEST_DB:
        eng = create_engine(TEST_DB, pool_size=10)
        dbmod.Base.metadata.drop_all(eng)
        with eng.begin() as c:
            c.execute(text("DROP TABLE IF EXISTS alembic_version"))
    else:
        eng = create_engine(f"sqlite:///{tmp_path}/test.db", connect_args={"timeout": 30})
    from app import migrate
    migrate.upgrade(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def session(engine):
    s = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def _reset_global_state():
    auth_router.throttle._fails.clear()
    services._chain_cache.clear()
    yield


@pytest.fixture()
def client(engine):
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[dbmod.get_db] = override
    yield TestClient(app)
    app.dependency_overrides.clear()


def register_and_login(client, username="analyst", password="correct-horse-1"):
    client.post("/api/auth/register", json={"username": username, "password": password})
    tok = client.post("/api/auth/login", data={"username": username, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture()
def auth(client):
    return register_and_login(client)


@pytest.fixture()
def other(client, auth):
    """A second operator (depends on `auth` so the first user exists)."""
    return register_and_login(client, "mallory_x", "another-long-pw-2")
