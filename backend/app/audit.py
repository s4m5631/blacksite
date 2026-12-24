"""Tamper-evident audit logging.

entry_hash = SHA256(prev_hash | timestamp | user | workspace | action | detail | outcome)
`verify_chain` recomputes every hash; any edited or deleted row breaks the chain.

On PostgreSQL a transaction-scoped advisory lock serialises writers so two concurrent requests cannot both
chain onto the same previous row (which would fork the chain and make verification fail).
"""
import hashlib
import threading
import time
from datetime import timezone

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import AuditLog, utcnow

MAX_DETAIL = 2000
_LOCK_ID = 727001


def _digest(prev: str, e: AuditLog) -> str:
    stamp = e.created_at.astimezone(timezone.utc).isoformat()  # always aware UTC (see models.UTCDateTime)
    raw = "|".join([prev, stamp, str(e.user_id), str(e.workspace_id), e.action, e.detail, e.outcome])
    return hashlib.sha256(raw.encode()).hexdigest()


_process_lock = threading.Lock()
_RETRIES = 8


def record(db: Session, action: str, *, user_id: int | None = None, workspace_id: int | None = None,
           detail: str = "", outcome: str = "ok") -> AuditLog:
    """Append one entry. Callers must have committed their own changes first (a retry rolls back the session).

    Three layers keep the chain linear: a process lock (threads), a PostgreSQL advisory lock (processes), and a
    UNIQUE constraint on prev_hash as the final guarantee. If two writers still race, the loser gets an
    IntegrityError and retries on top of the winner's entry.
    """
    for attempt in range(_RETRIES):
        with _process_lock:
            if db.get_bind().dialect.name == "postgresql":
                db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_ID})
            last = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
            entry = AuditLog(action=action, user_id=user_id, workspace_id=workspace_id, detail=detail[:MAX_DETAIL],
                             outcome=outcome, prev_hash=last.entry_hash if last else "", created_at=utcnow())
            entry.entry_hash = _digest(entry.prev_hash, entry)
            db.add(entry)
            try:
                db.commit()  # also releases the advisory lock
                return entry
            except IntegrityError:
                db.rollback()
        time.sleep(0.01 * (attempt + 1))
    raise RuntimeError("Could not append to the audit log (too much write contention)")


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Return (ok, first_bad_id). Streams rows, so memory stays flat on large logs."""
    prev = ""
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).yield_per(1000)
    try:
        for e in rows:
            if e.prev_hash != prev or e.entry_hash != _digest(prev, e):
                return False, e.id
            prev = e.entry_hash
        return True, None
    finally:
        rows.close()   # release the server-side cursor even when we stop early
