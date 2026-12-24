from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, schemas, services
from ..db import get_db
from ..deps import current_user
from ..models import AuditLog, Workspace, User
from ..scope import ScopeError, check_scope

router = APIRouter(prefix="/api/workspaces", tags=["workspaces"])


def _ws(db: Session, user: User, ws_id: int) -> Workspace:
    ws = services.get_workspace(db, user, ws_id)
    if not ws:
        raise HTTPException(404, "Workspace not found")
    return ws


@router.get("", response_model=list[schemas.WorkspaceOut])
def list_workspaces(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(Workspace).where(Workspace.owner_id == user.id).order_by(Workspace.id)))


@router.post("", response_model=schemas.WorkspaceOut, status_code=201)
def create_workspace(body: schemas.WorkspaceCreate, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return services.create_workspace(db, user, body.name, body.description)


@router.patch("/{ws_id}", response_model=schemas.WorkspaceOut)
def update_workspace(ws_id: int, body: schemas.WorkspaceUpdate, user: User = Depends(current_user),
                     db: Session = Depends(get_db)):
    ws = _ws(db, user, ws_id)
    changes = body.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(422, "Nothing to update.")
    for k, v in changes.items():
        setattr(ws, k, v)
    db.commit()
    audit.record(db, "workspace.updated", user_id=user.id, workspace_id=ws.id, detail=str(changes))
    return ws


@router.get("/{ws_id}/targets", response_model=list[schemas.TargetOut])
def list_targets(ws_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _ws(db, user, ws_id).targets


@router.post("/{ws_id}/targets", response_model=schemas.TargetOut, status_code=201)
def add_target(ws_id: int, body: schemas.TargetCreate, user: User = Depends(current_user),
               db: Session = Depends(get_db)):
    ws = _ws(db, user, ws_id)
    try:
        return services.register_target(db, user, ws, body.value, body.authorization_note, body.confirm_authorised)
    except ScopeError as e:
        raise HTTPException(422, str(e))


@router.delete("/{ws_id}/targets/{target_id}", status_code=204)
def remove_target(ws_id: int, target_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ws = _ws(db, user, ws_id)
    target = next((t for t in ws.targets if t.id == target_id), None)
    if not target:
        raise HTTPException(404, "Target not found")
    value = target.value
    db.delete(target)
    db.commit()
    audit.record(db, "target.removed", user_id=user.id, workspace_id=ws.id, detail=value)


@router.post("/{ws_id}/scope-check", response_model=schemas.ScopeCheckOut)
def scope_check(ws_id: int, body: schemas.ScopeCheckIn, user: User = Depends(current_user),
                db: Session = Depends(get_db)):
    """Dry-run: is this candidate in scope? Contacts nothing."""
    ws = _ws(db, user, ws_id)
    d = check_scope(list(ws.targets), body.candidate)
    audit.record(db, "scope.checked", user_id=user.id, workspace_id=ws.id,
                 detail=f"{body.candidate}: {d.reason}", outcome="ok" if d.allowed else "denied")
    return schemas.ScopeCheckOut(allowed=d.allowed, reason=d.reason)


@router.get("/{ws_id}/audit", response_model=list[schemas.AuditOut])
def workspace_audit(ws_id: int, limit: int = 100, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ws = _ws(db, user, ws_id)
    return list(db.scalars(select(AuditLog).where(AuditLog.workspace_id == ws.id)
                           .order_by(AuditLog.id.desc()).limit(min(limit, 500))))
