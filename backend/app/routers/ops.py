"""Scans, assets, topology, intelligence reports, findings and evidence."""
import io
import ipaddress

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, scans
from ..db import get_db
from ..deps import current_user
from ..models import Asset, Evidence, Finding, IntelReport, Scan, Service, User, Workspace
from ..rules import SEVERITY_ORDER
from ..scans import ScanRefused
from ..scope import ScopeError
from ..store import add_evidence
from .common import asset_out, finding_out, scan_out, service_out, workspace

router = APIRouter(prefix="/api/workspaces/{ws_id}", tags=["operations"])


# ----------------------------------------------------------------------------------------------- scans
class ScanCreate(BaseModel):
    kind: str = Field(max_length=16)
    target: str = Field(min_length=1, max_length=512)
    params: dict = Field(default_factory=dict)


@router.post("/scans", status_code=202)
def create_scan(body: ScanCreate, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    try:
        return scan_out(scans.start_scan(db, user, ws, body.kind, body.target, body.params))
    except ScopeError as e:
        raise HTTPException(422, str(e))
    except ScanRefused as e:
        raise HTTPException(409 if "already running" in str(e) else 422, str(e))


@router.get("/scans")
def list_scans(limit: int = 50, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    q = select(Scan).where(Scan.workspace_id == ws.id).order_by(Scan.id.desc()).limit(min(max(limit, 1), 200))
    return [scan_out(s) for s in db.scalars(q)]


def _scan(db, ws, scan_id) -> Scan:
    s = db.get(Scan, scan_id)
    if not s or s.workspace_id != ws.id:
        raise HTTPException(404, "Scan not found")
    return s


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    return scan_out(_scan(db, ws, scan_id))


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    _scan(db, ws, scan_id)
    if not scans.cancel_scan(db, user, ws, scan_id):
        raise HTTPException(409, "This scan is not running.")
    return {"cancelling": True}


# ----------------------------------------------------------------------------------------------- assets
class AssetCreate(BaseModel):
    kind: str = Field(pattern="^(host|domain)$")
    value: str = Field(min_length=1, max_length=255)
    hostname: str = Field(default="", max_length=255)
    category: str = Field(default="unknown", max_length=32)
    criticality: int = Field(default=3, ge=1, le=5)


class AssetPatch(BaseModel):
    hostname: str | None = Field(default=None, max_length=255)
    category: str | None = Field(default=None, max_length=32)
    criticality: int | None = Field(default=None, ge=1, le=5)


def _asset(db, ws, asset_id) -> Asset:
    a = db.get(Asset, asset_id)
    if not a or a.workspace_id != ws.id:
        raise HTTPException(404, "Asset not found")
    return a


@router.get("/assets")
def list_assets(ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    assets = list(db.scalars(select(Asset).where(Asset.workspace_id == ws.id).order_by(Asset.kind, Asset.value)))
    svc_count, worst = {}, {}
    for sv in db.scalars(select(Service).where(Service.asset_id.in_([a.id for a in assets] or [0]))):
        svc_count[sv.asset_id] = svc_count.get(sv.asset_id, 0) + 1
    for f in db.scalars(select(Finding).where(Finding.workspace_id == ws.id, Finding.status == "open")):
        if f.asset_id and (f.asset_id not in worst or SEVERITY_ORDER.index(f.severity) < SEVERITY_ORDER.index(worst[f.asset_id][0])):
            worst[f.asset_id] = (f.severity, 0)
        if f.asset_id:
            worst[f.asset_id] = (worst[f.asset_id][0], worst[f.asset_id][1] + 1)
    return [{**asset_out(a), "services": svc_count.get(a.id, 0), "open_findings": worst.get(a.id, (None, 0))[1],
             "worst_severity": worst.get(a.id, (None, 0))[0]} for a in assets]


@router.post("/assets", status_code=201)
def create_asset(body: AssetCreate, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    from ..store import upsert_asset
    value = body.value.strip().lower()
    if body.kind == "host":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise HTTPException(422, "A host asset needs an IP address.")
    if db.scalars(select(Asset).where(Asset.workspace_id == ws.id, Asset.kind == body.kind, Asset.value == value)).first():
        raise HTTPException(409, "This asset already exists.")
    a = upsert_asset(db, ws.id, body.kind, value, source="manual", hostname=body.hostname, category=body.category)
    a.criticality = body.criticality
    db.commit()
    audit.record(db, "asset.created", user_id=user.id, workspace_id=ws.id, detail=f"{body.kind} {value}")
    return asset_out(a)


@router.patch("/assets/{asset_id}")
def patch_asset(asset_id: int, body: AssetPatch, user: User = Depends(current_user), ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    a = _asset(db, ws, asset_id)
    changes = body.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(422, "Nothing to update.")
    for k, v in changes.items():
        setattr(a, k, v)
    db.commit()
    audit.record(db, "asset.updated", user_id=user.id, workspace_id=ws.id, detail=f"{a.value}: {changes}")
    return asset_out(a)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: int, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    a = _asset(db, ws, asset_id)
    return {**asset_out(a), "services": [service_out(s) for s in db.scalars(select(Service).where(Service.asset_id == a.id).order_by(Service.port))],
            "findings": [finding_out(f) for f in db.scalars(select(Finding).where(Finding.asset_id == a.id).order_by(Finding.risk_score.desc()))]}


@router.get("/topology")
def topology(ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    """Cytoscape elements: subnet -> host -> service (hosts of the same IPv4 /24 share a subnet node)."""
    assets = [a for a in db.scalars(select(Asset).where(Asset.workspace_id == ws.id, Asset.kind == "host"))]
    svcs = list(db.scalars(select(Service).where(Service.asset_id.in_([a.id for a in assets] or [0]))))
    worst: dict[int, str] = {}
    for f in db.scalars(select(Finding).where(Finding.workspace_id == ws.id, Finding.status == "open")):
        if f.asset_id and (f.asset_id not in worst or SEVERITY_ORDER.index(f.severity) < SEVERITY_ORDER.index(worst[f.asset_id])):
            worst[f.asset_id] = f.severity
    nodes, edges, subnets = [], [], set()
    for a in assets:
        ip = ipaddress.ip_address(a.value)
        net = str(ipaddress.ip_network(f"{a.value}/24", strict=False)) if ip.version == 4 else str(ipaddress.ip_network(f"{a.value}/64", strict=False))
        if net not in subnets:
            subnets.add(net)
            nodes.append({"id": f"net:{net}", "type": "subnet", "label": net})
        nodes.append({"id": f"asset:{a.id}", "type": "host", "label": a.hostname or a.value,
                      "category": a.category, "criticality": a.criticality, "severity": worst.get(a.id), "source": a.source})
        edges.append({"id": f"n{a.id}", "source": f"net:{net}", "target": f"asset:{a.id}"})
    for sv in svcs:
        nodes.append({"id": f"service:{sv.id}", "type": "service", "label": f"{sv.name}/{sv.port}"})
        edges.append({"id": f"s{sv.id}", "source": f"asset:{sv.asset_id}", "target": f"service:{sv.id}"})
    return {"nodes": nodes, "edges": edges}


# ----------------------------------------------------------------------------------------------- intel
@router.get("/intel")
def list_intel(ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    return [{"id": r.id, "domain": r.domain, "created_at": r.created_at, "scan_id": r.scan_id, "summary": (r.data or {}).get("summary", {}),
             "sample": bool((r.data or {}).get("sample"))}
            for r in db.scalars(select(IntelReport).where(IntelReport.workspace_id == ws.id).order_by(IntelReport.id.desc()))]


@router.get("/intel/{report_id}")
def get_intel(report_id: int, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    r = db.get(IntelReport, report_id)
    if not r or r.workspace_id != ws.id:
        raise HTTPException(404, "Report not found")
    return {"id": r.id, "domain": r.domain, "created_at": r.created_at, "scan_id": r.scan_id, "data": r.data}


# ----------------------------------------------------------------------------------------------- findings
def _finding(db, ws, fid) -> Finding:
    f = db.get(Finding, fid)
    if not f or f.workspace_id != ws.id:
        raise HTTPException(404, "Finding not found")
    return f


def _evidence_out(e: Evidence) -> dict:
    return {"id": e.id, "kind": e.kind, "title": e.title, "content": e.content, "content_type": e.content_type, "sha256": e.sha256,
            "source": e.source, "collected_at": e.collected_at, "has_image": e.data is not None}


@router.get("/findings")
def list_findings(severity: str | None = None, status: str | None = None, asset_id: int | None = None,
                  ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    q = select(Finding).where(Finding.workspace_id == ws.id)
    if severity:
        q = q.where(Finding.severity == severity)
    if status:
        q = q.where(Finding.status == status)
    if asset_id:
        q = q.where(Finding.asset_id == asset_id)
    fs = sorted(db.scalars(q), key=lambda f: (SEVERITY_ORDER.index(f.severity), -f.risk_score, f.id))
    assets = {a.id: a.value for a in db.scalars(select(Asset).where(Asset.workspace_id == ws.id))}
    return [{**finding_out(f), "asset": assets.get(f.asset_id)} for f in fs]


@router.get("/findings/{finding_id}")
def get_finding(finding_id: int, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    f = _finding(db, ws, finding_id)
    a = db.get(Asset, f.asset_id) if f.asset_id else None
    ev = db.scalars(select(Evidence).where(Evidence.finding_id == f.id).order_by(Evidence.id))
    return {**finding_out(f), "asset": a.value if a else None, "evidence": [_evidence_out(e) for e in ev]}


class FindingPatch(BaseModel):
    status: str = Field(pattern="^(open|accepted|false_positive|fixed)$")


@router.patch("/findings/{finding_id}")
def patch_finding(finding_id: int, body: FindingPatch, user: User = Depends(current_user), ws: Workspace = Depends(workspace),
                  db: Session = Depends(get_db)):
    f = _finding(db, ws, finding_id)
    old, f.status = f.status, body.status
    db.commit()
    audit.record(db, "finding.status", user_id=user.id, workspace_id=ws.id, detail=f"#{f.id} {f.rule_id}: {old} -> {f.status}")
    return finding_out(f)


class NoteEvidence(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=10_000)


@router.post("/findings/{finding_id}/evidence", status_code=201)
def add_note(finding_id: int, body: NoteEvidence, user: User = Depends(current_user), ws: Workspace = Depends(workspace),
             db: Session = Depends(get_db)):
    f = _finding(db, ws, finding_id)
    e = add_evidence(db, f, "note", body.title, body.content, source="manual")
    if e is None:
        raise HTTPException(409, "Identical evidence already exists.")
    db.commit()
    audit.record(db, "evidence.added", user_id=user.id, workspace_id=ws.id, detail=f"#{f.id} note")
    return _evidence_out(e)


MAX_IMAGE_BYTES = 2_000_000


@router.post("/findings/{finding_id}/screenshot", status_code=201)
async def add_screenshot(finding_id: int, file: UploadFile = File(...), title: str = "Screenshot", user: User = Depends(current_user),
                         ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    f = _finding(db, ws, finding_id)
    data = await file.read(MAX_IMAGE_BYTES + 1)
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(413, "Screenshot too large (limit 2 MB).")
    from PIL import Image
    try:
        im = Image.open(io.BytesIO(data), formats=["PNG"])      # only the PNG decoder is ever used on uploads
        if im.format != "PNG" or im.width * im.height > 25_000_000:
            raise ValueError
        im.verify()
    except Exception:
        raise HTTPException(422, "Only valid PNG images up to 25 megapixels are accepted.")
    e = add_evidence(db, f, "screenshot", title[:200] or "Screenshot", "", data=data, content_type="image/png", source="manual")
    if e is None:
        raise HTTPException(409, "This screenshot is already attached.")
    db.commit()
    audit.record(db, "evidence.added", user_id=user.id, workspace_id=ws.id, detail=f"#{f.id} screenshot {len(data)} bytes")
    return _evidence_out(e)


@router.get("/evidence/{evidence_id}/image")
def evidence_image(evidence_id: int, ws: Workspace = Depends(workspace), db: Session = Depends(get_db)):
    e = db.get(Evidence, evidence_id)
    f = db.get(Finding, e.finding_id) if e else None
    if not e or not f or f.workspace_id != ws.id or e.data is None:
        raise HTTPException(404, "Image not found")
    return Response(e.data, media_type="image/png", headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'"})
