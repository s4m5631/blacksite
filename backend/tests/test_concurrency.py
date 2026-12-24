"""Audit-chain integrity under concurrent writers. Meaningful on PostgreSQL (advisory lock); on SQLite the
database serialises writers anyway, so this still must pass."""
import os
import threading

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import audit
from app import db as dbmod


def test_concurrent_audit_writes_keep_chain_valid(tmp_path):
    url = os.environ.get("BLACKSITE_TEST_DATABASE_URL") or f"sqlite:///{tmp_path}/c.db"
    engine = create_engine(url, connect_args={"timeout": 30} if url.startswith("sqlite") else {})
    dbmod.Base.metadata.drop_all(engine)
    dbmod.Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    errors = []

    def worker(n):
        try:
            s = Session()
            for i in range(10):
                audit.record(s, "load.test", detail=f"thread {n} entry {i}")
            s.close()
        except Exception as e:   # pragma: no cover
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors, errors
    s = Session()
    try:
        assert audit.verify_chain(s) == (True, None)
        from app.models import AuditLog
        assert s.query(AuditLog).count() == 60
    finally:
        s.close()
        engine.dispose()


_CHILD = """
import os, sys
os.environ['BLACKSITE_SECRET_KEY'] = 'test-only-secret-not-for-real-use-0123456789'
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app import audit
url, n = sys.argv[1], sys.argv[2]
eng = create_engine(url, connect_args={'timeout': 30} if url.startswith('sqlite') else {})
s = sessionmaker(bind=eng, expire_on_commit=False)()
for i in range(15):
    audit.record(s, 'proc.test', detail=f'proc {n} entry {i}')
"""


def test_concurrent_processes_keep_chain_valid(tmp_path):
    """Simulates the CLI and the API writing to the same database at the same time."""
    import subprocess
    import sys
    url = os.environ.get("BLACKSITE_TEST_DATABASE_URL") or f"sqlite:///{tmp_path}/p.db"
    engine = create_engine(url)
    dbmod.Base.metadata.drop_all(engine)
    dbmod.Base.metadata.create_all(engine)
    procs = [subprocess.Popen([sys.executable, "-c", _CHILD, url, str(n)], stderr=subprocess.PIPE) for n in range(4)]
    for p in procs:
        _, err = p.communicate(timeout=120)
        assert p.returncode == 0, err.decode()
    s = sessionmaker(bind=engine)()
    try:
        from app.models import AuditLog
        assert s.query(AuditLog).count() == 60
        assert audit.verify_chain(s) == (True, None)
    finally:
        s.close()
        engine.dispose()
