"""Business logic shared by the REST API and the CLI (so both behave identically)."""
import time

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import audit
from .config import settings
from .models import AuditLog, SystemState, Target, User, Workspace, utcnow
from .scope import ScopeError, normalise_target
from .security import DUMMY_HASH, hash_password, verify_password


def registration_open(db: Session) -> bool:
    """The first operator can always register; after that only if BLACKSITE_ALLOW_REGISTRATION=true."""
    return settings.allow_registration or db.scalar(select(func.count()).select_from(User)) == 0


def create_user(db: Session, username: str, password: str) -> User:
    username = username.strip().lower()
    if db.scalars(select(User).where(User.username == username)).first():
        raise ValueError("Username already exists.")
    user = User(username=username, password_hash=hash_password(password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:          # two simultaneous registrations of the same name
        db.rollback()
        raise ValueError("Username already exists.")
    audit.record(db, "user.created", user_id=user.id, detail=username)
    return user


def authenticate(db: Session, username: str, password: str) -> User | None:
    username = username.strip().lower()
    user = db.scalars(select(User).where(User.username == username)).first()
    # Always run one bcrypt check so unknown users and wrong passwords take the same time.
    ok = verify_password(password, user.password_hash if user else DUMMY_HASH) and user is not None
    audit.record(db, "auth.login", user_id=user.id if user else None, detail=username,
                 outcome="ok" if ok else "denied")
    return user if ok else None


def create_workspace(db: Session, user: User, name: str, description: str = "") -> Workspace:
    ws = Workspace(owner_id=user.id, name=name, description=description, max_rps=settings.default_max_rps,
                   timeout_seconds=settings.default_timeout_seconds, simulation_mode=True)
    db.add(ws)
    db.commit()
    audit.record(db, "workspace.created", user_id=user.id, workspace_id=ws.id, detail=name)
    return ws


def get_workspace(db: Session, user: User, workspace_id: int) -> Workspace | None:
    ws = db.get(Workspace, workspace_id)
    return ws if ws and ws.owner_id == user.id else None


def register_target(db: Session, user: User, ws: Workspace, value: str, note: str, confirmed: bool) -> Target:
    if not confirmed:
        audit.record(db, "target.rejected", user_id=user.id, workspace_id=ws.id,
                     detail=f"{value}: permission not confirmed", outcome="denied")
        raise ScopeError("You must confirm you are authorised to test this target.")
    try:
        kind, norm = normalise_target(value)
    except ScopeError as e:
        audit.record(db, "target.rejected", user_id=user.id, workspace_id=ws.id,
                     detail=f"{value}: {e}", outcome="denied")
        raise
    if any(t.value == norm for t in ws.targets):
        raise ScopeError(f"{norm} is already registered in this workspace.")
    target = Target(workspace_id=ws.id, kind=kind, value=norm, authorization_note=note, confirmed_by=user.id)
    db.add(target)
    db.commit()
    audit.record(db, "target.registered", user_id=user.id, workspace_id=ws.id, detail=f"{kind} {norm}")
    return target


def set_emergency_stop(db: Session, user: User, active: bool) -> SystemState:
    state = db.scalars(select(SystemState)).first() or SystemState()
    state.emergency_stop, state.changed_by, state.changed_at = active, user.id, utcnow()
    db.add(state)
    db.commit()
    audit.record(db, "emergency_stop.engaged" if active else "emergency_stop.released", user_id=user.id)
    return state


_CHAIN_TTL = 30  # seconds
_chain_cache: dict[int, tuple[float, int, bool]] = {}


def _chain_intact(db: Session) -> bool:
    """Full chain verification is O(n); the dashboard polls often, so reuse a result for 30 s unless new
    entries were added. `blacksite audit verify` (CLI) always does a fresh full check."""
    key = id(db.get_bind())
    last = db.scalar(select(func.max(AuditLog.id))) or 0
    cached = _chain_cache.get(key)
    if cached and cached[1] == last and time.monotonic() - cached[0] < _CHAIN_TTL:
        return cached[2]
    ok, _ = audit.verify_chain(db)
    _chain_cache[key] = (time.monotonic(), last, ok)
    return ok


def dashboard(db: Session, user: User) -> dict:
    """Command Center data: everything is read from the database (nothing is estimated)."""
    from . import __version__, migrate
    from .models import Asset, Finding, Scan, Service
    from .modules import lab
    from .rules import SEVERITY_ORDER
    workspaces = list(db.scalars(select(Workspace).where(Workspace.owner_id == user.id).order_by(Workspace.id)))
    ws_ids = [w.id for w in workspaces]
    kinds = dict(db.execute(select(Target.kind, func.count()).where(Target.workspace_id.in_(ws_ids)).group_by(Target.kind)).all()) if ws_ids else {}
    recent = list(db.scalars(select(AuditLog).where(AuditLog.workspace_id.in_(ws_ids)).order_by(AuditLog.id.desc()).limit(15))) if ws_ids else []
    outcomes = dict(db.execute(select(AuditLog.outcome, func.count()).where(AuditLog.workspace_id.in_(ws_ids)).group_by(AuditLog.outcome)).all()) if ws_ids else {}
    state = db.scalars(select(SystemState)).first()
    open_findings = list(db.scalars(select(Finding).where(Finding.workspace_id.in_(ws_ids), Finding.status == "open"))) if ws_ids else []
    sev = {s: 0 for s in SEVERITY_ORDER}
    for f in open_findings:
        sev[f.severity] += 1
    bins = {"0-2.5": 0, "2.5-5": 0, "5-7.5": 0, "7.5-10": 0}
    for f in open_findings:
        bins["0-2.5" if f.risk_score < 2.5 else "2.5-5" if f.risk_score < 5 else "5-7.5" if f.risk_score < 7.5 else "7.5-10"] += 1
    assets = list(db.scalars(select(Asset).where(Asset.workspace_id.in_(ws_ids)))) if ws_ids else []
    scans = list(db.scalars(select(Scan).where(Scan.workspace_id.in_(ws_ids)).order_by(Scan.id.desc()).limit(8))) if ws_ids else []
    per_ws = []
    for w in workspaces:
        last = db.scalars(select(Scan).where(Scan.workspace_id == w.id).order_by(Scan.id.desc())).first()
        per_ws.append({"id": w.id, "name": w.name, "is_sample": w.is_sample, "simulation_mode": w.simulation_mode,
                       "assets": sum(1 for a in assets if a.workspace_id == w.id),
                       "open_findings": sum(1 for f in open_findings if f.workspace_id == w.id),
                       "last_scan": {"kind": last.kind, "status": last.status, "at": (last.finished_at or last.created_at).isoformat()} if last else None})
    try:
        db.execute(select(1))
        db_ok = True
    except Exception:
        db_ok = False
    return {
        "version": __version__,
        "workspaces": len(ws_ids),
        "targets": {"total": sum(kinds.values()), "by_kind": kinds},
        "assets": {"total": len(assets), "by_category": {c: sum(1 for a in assets if a.category == c) for c in sorted({a.category for a in assets})},
                   "services": db.scalar(select(func.count()).select_from(Service).where(Service.asset_id.in_([a.id for a in assets] or [0])))},
        "findings": {"open": len(open_findings), "by_severity": sev, "verified": sum(1 for f in open_findings if f.verified), "risk_distribution": bins},
        "assessments": per_ws,
        "recent_scans": [{"id": s.id, "workspace_id": s.workspace_id, "kind": s.kind, "target": s.target, "status": s.status, "simulated": s.simulated,
                          "at": (s.finished_at or s.created_at).isoformat()} for s in scans],
        "audit": {"outcomes": outcomes, "chain_intact": _chain_intact(db)},
        "emergency_stop": bool(state and state.emergency_stop),
        "recent_activity": [{"id": e.id, "time": e.created_at.isoformat(), "action": e.action, "detail": e.detail, "outcome": e.outcome} for e in recent],
        "health": {"database": db_ok, "schema_revision": migrate.current_revision(db.get_bind()), "scans_running":
                   db.scalar(select(func.count()).select_from(Scan).where(Scan.status.in_(("queued", "running")))) or 0,
                   "lab": lab.status()["running"]},
    }
