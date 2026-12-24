from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session

from .. import services
from ..db import get_db
from ..deps import current_user
from ..models import User, Workspace


def workspace(ws_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)) -> Workspace:
    """Resolve {ws_id} for the signed-in operator; other operators' workspaces look like they do not exist."""
    ws = services.get_workspace(db, user, ws_id)
    if not ws:
        raise HTTPException(404, "Workspace not found")
    return ws


def scan_out(s) -> dict:
    return {"id": s.id, "kind": s.kind, "target": s.target, "params": s.params, "status": s.status, "simulated": s.simulated,
            "created_at": s.created_at, "started_at": s.started_at, "finished_at": s.finished_at, "summary": s.summary, "error": s.error}


def asset_out(a) -> dict:
    return {"id": a.id, "kind": a.kind, "value": a.value, "hostname": a.hostname, "category": a.category, "criticality": a.criticality,
            "source": a.source, "first_seen": a.first_seen, "last_seen": a.last_seen, "meta": a.meta}


def service_out(s) -> dict:
    return {"id": s.id, "port": s.port, "proto": s.proto, "name": s.name, "banner": s.banner, "is_http": s.is_http, "tls": s.tls, "source": s.source}


def finding_out(f) -> dict:
    return {"id": f.id, "asset_id": f.asset_id, "service_id": f.service_id, "scan_id": f.scan_id, "rule_id": f.rule_id, "title": f.title,
            "severity": f.severity, "confidence": f.confidence, "risk_score": f.risk_score, "location": f.location,
            "description": f.description, "remediation": f.remediation, "path_role": f.path_role, "verified": f.verified,
            "status": f.status, "source": f.source, "first_seen": f.first_seen, "last_seen": f.last_seen}
