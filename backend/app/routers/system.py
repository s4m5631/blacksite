from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import services
from ..db import get_db
from ..deps import current_user
from ..models import User
from ..scope import emergency_stop_active

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return services.dashboard(db, user)


@router.get("/emergency-stop")
def stop_status(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return {"active": emergency_stop_active(db)}


@router.post("/emergency-stop/engage")
def engage(user: User = Depends(current_user), db: Session = Depends(get_db)):
    services.set_emergency_stop(db, user, True)
    return {"active": True}


@router.post("/emergency-stop/release")
def release(user: User = Depends(current_user), db: Session = Depends(get_db)):
    services.set_emergency_stop(db, user, False)
    return {"active": False}


@router.get("/health")
def health(db: Session = Depends(get_db)):
    """Liveness + database connectivity (used by the Docker healthcheck)."""
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(503, "database unavailable")
    return {"status": "ok"}


@router.get("/capabilities")
def capabilities(user: User = Depends(current_user)):
    """Optional external tools the scan engine can use (shown in the UI so it can explain what is missing)."""
    from ..modules import nmapscan
    return {"nmap": nmapscan.capabilities()}
