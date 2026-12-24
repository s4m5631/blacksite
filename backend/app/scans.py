"""Scan lifecycle: validation, simulation mode, background execution, cancellation, history.

Simulation mode (the workspace default) never sends traffic: the scan is recorded with status "simulated" and a
plan of what *would* have been done. No assets, findings or evidence are created from a simulation.
"""
import logging
import threading
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from . import audit
from .config import settings
from .models import Scan, User, Workspace, utcnow
from .net import NetError
from .opctx import OpContext, OperationStopped
from .scope import ScopeError, authorise_operation

log = logging.getLogger("blacksite.scans")


class ScanRefused(ValueError):
    """The scan cannot be started (message is shown to the user)."""


@dataclass
class ScanKind:
    name: str
    validate: Callable      # (db, ws, target, params) -> (canonical_target, canonical_params, scope_probe_host)
    plan: Callable          # (canonical_target, params, ws) -> list[str]
    run: Callable           # (ctx, session, scan, params) -> summary dict


KINDS: dict[str, ScanKind] = {}
_ACTIVE: dict[int, OpContext] = {}
_LOCK = threading.Lock()


def register(kind: ScanKind) -> None:
    KINDS[kind.name] = kind


def _active_scan(db: Session, ws_id: int) -> Scan | None:
    return db.scalars(select(Scan).where(Scan.workspace_id == ws_id, Scan.status.in_(("queued", "running")))).first()


def start_scan(db: Session, user: User, ws: Workspace, kind: str, target: str, params: dict | None = None,
               *, inline: bool | None = None) -> Scan:
    if ws.is_sample:
        raise ScanRefused("This is a sample-data workspace; scans are disabled. Create your own workspace to scan.")
    if kind not in KINDS:
        raise ScanRefused(f"Unknown scan kind '{kind}'. Available: {', '.join(sorted(KINDS))}.")
    k = KINDS[kind]
    target, params, probe = k.validate(db, ws, target, dict(params or {}))   # may raise ScopeError / ScanRefused
    authorise_operation(db, ws, probe, user_id=user.id, operation=f"{kind} scan")  # emergency stop + scope + audit
    if _active_scan(db, ws.id):
        raise ScanRefused("Another scan is already running in this workspace. Wait for it to finish or stop it.")

    scan = Scan(workspace_id=ws.id, kind=kind, target=target, params=params, created_by=user.id,
                simulated=ws.simulation_mode, status="queued")
    db.add(scan)
    db.commit()
    audit.record(db, "scan.created", user_id=user.id, workspace_id=ws.id,
                 detail=f"#{scan.id} {kind} {target} ({'simulation' if scan.simulated else 'live'})")

    if scan.simulated:
        scan.summary = {"simulated": True, "plan": k.plan(target, params, ws),
                        "note": "Simulation mode is on: no traffic was sent and nothing was stored. "
                                "Turn it off in Workspaces to run this scan for real."}
        scan.status, scan.started_at, scan.finished_at = "simulated", utcnow(), utcnow()
        db.commit()
        audit.record(db, "scan.simulated", user_id=user.id, workspace_id=ws.id, detail=f"#{scan.id} {kind} {target}")
        return scan

    factory = sessionmaker(bind=db.get_bind(), autoflush=False, expire_on_commit=False)
    ctx = OpContext(factory, ws.id, user.id, scan.id, ws.max_rps, ws.timeout_seconds)
    with _LOCK:
        _ACTIVE[scan.id] = ctx
    args = (factory, scan.id, ctx, k, params, user.id, ws.id)
    if settings.scan_inline if inline is None else inline:
        _execute(*args)
        db.refresh(scan)
    else:
        threading.Thread(target=_execute, args=args, daemon=True, name=f"scan-{scan.id}").start()
    return scan


def _execute(factory, scan_id: int, ctx: OpContext, k: ScanKind, params: dict, user_id: int, ws_id: int) -> None:
    status, error, summary = "completed", "", {}
    with factory() as s:
        try:
            scan = s.get(Scan, scan_id)
            scan.status, scan.started_at = "running", utcnow()
            s.commit()
            audit.record(s, "scan.started", user_id=user_id, workspace_id=ws_id, detail=f"#{scan_id} {k.name} {scan.target}")
            try:
                summary = k.run(ctx, s, scan, params)
                s.commit()
            except OperationStopped as e:
                s.commit()                       # keep what was collected before the stop
                status, error, summary = "stopped", str(e), dict(ctx.stats)
            except (ScopeError, NetError, ScanRefused) as e:
                s.rollback()
                status, error, summary = "failed", str(e), dict(ctx.stats)
            except Exception:                    # a bug in a module must not take the worker down or leak internals
                s.rollback()
                log.exception("scan %s crashed", scan_id)
                status, error, summary = "failed", "Internal error while scanning (details are in the server log).", dict(ctx.stats)
            summary = {**summary, "requests": ctx.requests}
            scan = s.get(Scan, scan_id)
            scan.status, scan.error, scan.summary, scan.finished_at = status, error[:1000], summary, utcnow()
            s.commit()
            audit.record(s, "scan.finished", user_id=user_id, workspace_id=ws_id,
                         detail=f"#{scan_id} {status}" + (f": {error}" if error else ""),
                         outcome="ok" if status == "completed" else "error" if status == "failed" else "denied")
        finally:
            with _LOCK:
                _ACTIVE.pop(scan_id, None)


def cancel_scan(db: Session, user: User, ws: Workspace, scan_id: int) -> bool:
    scan = db.get(Scan, scan_id)
    if not scan or scan.workspace_id != ws.id:
        return False
    with _LOCK:
        ctx = _ACTIVE.get(scan_id)
    if ctx is None:
        return False
    ctx.cancelled.set()
    audit.record(db, "scan.cancel_requested", user_id=user.id, workspace_id=ws.id, detail=f"#{scan_id}")
    return True


def reap_interrupted(factory) -> int:
    """At startup, scans left 'queued/running' by a previous process can never finish: mark them failed."""
    with factory() as s:
        stale = list(s.scalars(select(Scan).where(Scan.status.in_(("queued", "running")))))
        for sc in stale:
            sc.status, sc.error, sc.finished_at = "failed", "Interrupted by a server restart.", utcnow()
        s.commit()
        return len(stale)
