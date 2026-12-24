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
    """Command Center data. Only reports what exists today; later stages add assets/findings."""
    ws_ids = [w.id for w in db.scalars(select(Workspace).where(Workspace.owner_id == user.id))]
    kinds = dict(db.execute(select(Target.kind, func.count()).where(Target.workspace_id.in_(ws_ids))
                            .group_by(Target.kind)).all()) if ws_ids else {}
    recent = list(db.scalars(select(AuditLog).where(AuditLog.workspace_id.in_(ws_ids))
                             .order_by(AuditLog.id.desc()).limit(15))) if ws_ids else []
    outcomes = dict(db.execute(select(AuditLog.outcome, func.count()).where(AuditLog.workspace_id.in_(ws_ids))
                               .group_by(AuditLog.outcome)).all()) if ws_ids else {}
    ok = _chain_intact(db)
    state = db.scalars(select(SystemState)).first()
    return {
        "workspaces": len(ws_ids),
        "targets": {"total": sum(kinds.values()), "by_kind": kinds},
        "audit": {"outcomes": outcomes, "chain_intact": ok},
        "emergency_stop": bool(state and state.emergency_stop),
        "recent_activity": [{"id": e.id, "time": e.created_at.isoformat(), "action": e.action,
                             "detail": e.detail, "outcome": e.outcome} for e in recent],
        "modules_pending": ["intel", "recon", "vulnerabilities", "lab", "attack_paths", "reports"],
    }
