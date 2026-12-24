"""Exploit lab, identities/permissions/links, attack paths, reports, sample data."""
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import attackpaths, audit, reports, sample_data
from ..db import get_db
from ..deps import current_user
from ..models import Asset, AssetLink, Finding, Identity, LabRun, Permission, Report, User, Workspace
from ..modules import lab
from ..scope import emergency_stop_active
from .common import workspace

router = APIRouter(prefix="/api/workspaces/{ws_id}", tags=["analysis"])
sample_router = APIRouter(prefix="/api/sample", tags=["sample"])


# ----------------------------------------------------------------------------------------------- lab
def _lab_guard(db: Session) -> None:
    if emergency_stop_active(db):
        raise HTTPException(409, "Emergency stop is engaged. The lab cannot be used until it is released.")


@router.get("/lab")
def lab_status(ws: Workspace = Depends(workspace)):
    return {**lab.status(), "catalog": [{"id": k, **{f: v[f] for f in ("title", "cwe", "owasp", "what", "impact", "fix", "poc", "poc_note")}}
                                         for k, v in lab.CATALOG.items()]}


class LabStart(BaseModel):
    port: int = Field(default=lab.DEFAULT_PORT, ge=1024, le=65535)


@router.post("/lab/start")
def lab_start(body: LabStart, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    _lab_guard(db)
    try:
        st = lab.start(body.port)
    except lab.LabError as e:
        raise HTTPException(409, str(e))
    audit.record(db, "lab.started", user_id=user.id, workspace_id=ws.id, detail=f"127.0.0.1:{body.port}")
    return st


@router.post("/lab/stop")
def lab_stop(user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    st = lab.stop()
    audit.record(db, "lab.stopped", user_id=user.id, workspace_id=ws.id)
    return st


@router.post("/lab/reset")
def lab_reset(user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    try:
        st = lab.reset()
    except lab.LabError as e:
        raise HTTPException(409, str(e))
    audit.record(db, "lab.reset", user_id=user.id, workspace_id=ws.id)
    return st


class LabRunIn(BaseModel):
    lab_id: str = Field(max_length=32)


@router.post("/lab/run")
def lab_run(body: LabRunIn, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    _lab_guard(db)
    try:
        result = lab.run_lab(body.lab_id)
    except lab.LabError as e:
        raise HTTPException(409 if "first" in str(e) else 422, str(e))
    db.add(LabRun(workspace_id=ws.id, lab_id=body.lab_id, result=result, created_by=user.id))
    db.commit()
    audit.record(db, "lab.run", user_id=user.id, workspace_id=ws.id, detail=f"{body.lab_id}: {result['verdict']}")
    return result


@router.get("/lab/runs")
def lab_runs(ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    return [{"id": r.id, "lab_id": r.lab_id, "created_at": r.created_at, "verdict": r.result.get("verdict"), "result": r.result}
            for r in db.scalars(select(LabRun).where(LabRun.workspace_id == ws.id).order_by(LabRun.id.desc()).limit(50))]


# ----------------------------------------------------------------------------------------------- identities / links
class IdentityIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(default="user", pattern="^(user|service_account|role)$")
    description: str = Field(default="", max_length=2000)
    exposed_via_finding_id: int | None = None
    exposure_note: str = Field(default="", max_length=1000)


class PermissionIn(BaseModel):
    asset_id: int
    level: str = Field(pattern="^(read|write|admin)$")
    note: str = Field(min_length=10, max_length=1000, description="Evidence or basis for this permission")
    verified: bool = False


class LinkIn(BaseModel):
    src_asset_id: int
    dst_asset_id: int
    kind: str = Field(default="network_reach", pattern="^(network_reach|trust)$")
    note: str = Field(min_length=10, max_length=1000)
    verified: bool = False


def _own_asset(db, ws, asset_id) -> Asset:
    a = db.get(Asset, asset_id)
    if not a or a.workspace_id != ws.id:
        raise HTTPException(422, f"Asset {asset_id} does not exist in this workspace.")
    return a


def _identity_out(db, i: Identity) -> dict:
    perms = db.scalars(select(Permission).where(Permission.identity_id == i.id))
    return {"id": i.id, "name": i.name, "kind": i.kind, "description": i.description, "source": i.source,
            "exposed_via_finding_id": i.exposed_via_finding_id, "exposure_note": i.exposure_note,
            "permissions": [{"id": p.id, "asset_id": p.asset_id, "level": p.level, "note": p.note, "verified": p.verified, "source": p.source} for p in perms]}


@router.get("/identities")
def list_identities(ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    return [_identity_out(db, i) for i in db.scalars(select(Identity).where(Identity.workspace_id == ws.id).order_by(Identity.name))]


@router.post("/identities", status_code=201)
def create_identity(body: IdentityIn, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    if db.scalars(select(Identity).where(Identity.workspace_id == ws.id, Identity.name == body.name)).first():
        raise HTTPException(409, "An identity with this name already exists.")
    if body.exposed_via_finding_id is not None:
        f = db.get(Finding, body.exposed_via_finding_id)
        if not f or f.workspace_id != ws.id:
            raise HTTPException(422, "exposed_via_finding_id does not exist in this workspace.")
        if len(body.exposure_note) < 10:
            raise HTTPException(422, "Explain in exposure_note (10+ characters) how the finding exposes this identity.")
    i = Identity(workspace_id=ws.id, **body.model_dump())
    db.add(i)
    db.commit()
    audit.record(db, "identity.created", user_id=user.id, workspace_id=ws.id, detail=i.name)
    return _identity_out(db, i)


def _identity(db, ws, iid) -> Identity:
    i = db.get(Identity, iid)
    if not i or i.workspace_id != ws.id:
        raise HTTPException(404, "Identity not found")
    return i


@router.delete("/identities/{identity_id}", status_code=204)
def delete_identity(identity_id: int, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    i = _identity(db, ws, identity_id)
    for p in db.scalars(select(Permission).where(Permission.identity_id == i.id)):
        db.delete(p)
    name = i.name
    db.delete(i)
    db.commit()
    audit.record(db, "identity.deleted", user_id=user.id, workspace_id=ws.id, detail=name)


@router.post("/identities/{identity_id}/permissions", status_code=201)
def add_permission(identity_id: int, body: PermissionIn, user: User = Depends(current_user), ws: Workspace = Depends(workspace),
                   db: Session = Depends(get_db)):
    i = _identity(db, ws, identity_id)
    a = _own_asset(db, ws, body.asset_id)
    p = Permission(identity_id=i.id, asset_id=a.id, level=body.level, note=body.note, verified=body.verified)
    db.add(p)
    db.commit()
    audit.record(db, "permission.created", user_id=user.id, workspace_id=ws.id, detail=f"{i.name} {body.level} {a.value}")
    return _identity_out(db, i)


@router.delete("/permissions/{permission_id}", status_code=204)
def delete_permission(permission_id: int, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    p = db.get(Permission, permission_id)
    i = db.get(Identity, p.identity_id) if p else None
    if not p or not i or i.workspace_id != ws.id:
        raise HTTPException(404, "Permission not found")
    db.delete(p)
    db.commit()
    audit.record(db, "permission.deleted", user_id=user.id, workspace_id=ws.id, detail=f"#{permission_id}")


@router.get("/links")
def list_links(ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    return [{"id": l.id, "src_asset_id": l.src_asset_id, "dst_asset_id": l.dst_asset_id, "kind": l.kind, "note": l.note,
             "verified": l.verified, "source": l.source} for l in db.scalars(select(AssetLink).where(AssetLink.workspace_id == ws.id))]


@router.post("/links", status_code=201)
def add_link(body: LinkIn, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    if body.src_asset_id == body.dst_asset_id:
        raise HTTPException(422, "A link needs two different assets.")
    s, d = _own_asset(db, ws, body.src_asset_id), _own_asset(db, ws, body.dst_asset_id)
    l = AssetLink(workspace_id=ws.id, **body.model_dump())
    db.add(l)
    db.commit()
    audit.record(db, "link.created", user_id=user.id, workspace_id=ws.id, detail=f"{s.value} -> {d.value} ({body.kind})")
    return {"id": l.id}


@router.delete("/links/{link_id}", status_code=204)
def delete_link(link_id: int, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    l = db.get(AssetLink, link_id)
    if not l or l.workspace_id != ws.id:
        raise HTTPException(404, "Link not found")
    db.delete(l)
    db.commit()
    audit.record(db, "link.deleted", user_id=user.id, workspace_id=ws.id, detail=f"#{link_id}")


# ----------------------------------------------------------------------------------------------- attack paths
@router.get("/attack-paths")
def attack_paths(limit: int = 10, min_criticality: int = 1, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    return {**attackpaths.analyse(db, ws.id, limit=min(max(limit, 1), 50), min_criticality=min(max(min_criticality, 1), 5)),
            "sample": ws.is_sample}


# ----------------------------------------------------------------------------------------------- reports
class ReportIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)


def _report_out(r: Report) -> dict:
    return {"id": r.id, "title": r.title, "created_at": r.created_at, "summary": r.summary, "sha256": r.sha256, "includes_sample": r.includes_sample}


@router.post("/reports", status_code=201)
def generate_report(body: ReportIn, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    r = reports.build_report(db, ws, user, body.title)
    audit.record(db, "report.generated", user_id=user.id, workspace_id=ws.id, detail=f"#{r.id} {r.title} sha256={r.sha256[:12]}")
    return _report_out(r)


@router.get("/reports")
def list_reports(ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    return [_report_out(r) for r in db.scalars(select(Report).where(Report.workspace_id == ws.id).order_by(Report.id.desc()))]


@router.get("/reports/{report_id}/download")
def download_report(report_id: int, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    r = db.get(Report, report_id)
    if not r or r.workspace_id != ws.id:
        raise HTTPException(404, "Report not found")
    return Response(r.pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="blacksite-report-{r.id}.pdf"', "X-Content-Type-Options": "nosniff"})


# ----------------------------------------------------------------------------------------------- sample data
@sample_router.post("/load", status_code=201)
def load_sample(user: User = Depends(current_user), db: Session = Depends(get_db)):
    ws = sample_data.load_sample(db, user)
    return {"id": ws.id, "name": ws.name, "is_sample": True}
