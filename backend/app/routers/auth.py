from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from .. import audit, schemas, services
from ..config import settings
from ..db import get_db
from ..deps import current_user
from ..models import User
from ..security import create_token
from ..throttle import LoginThrottle

router = APIRouter(prefix="/api/auth", tags=["auth"])
throttle = LoginThrottle(settings.login_max_failures, settings.login_lockout_seconds)


@router.get("/status", response_model=schemas.AuthStatus)
def status(db: Session = Depends(get_db)):
    """Lets the login page know whether it should offer account creation."""
    return schemas.AuthStatus(registration_open=services.registration_open(db))


@router.post("/register", response_model=schemas.UserOut, status_code=201)
def register(body: schemas.UserCreate, db: Session = Depends(get_db)):
    if not services.registration_open(db):
        raise HTTPException(403, "Registration is closed. Ask an existing operator to create your account "
                                 "(CLI: blacksite user create) or set BLACKSITE_ALLOW_REGISTRATION=true.")
    try:
        return services.create_user(db, body.username, body.password)
    except ValueError as e:
        raise HTTPException(409, str(e))


@router.post("/login", response_model=schemas.TokenOut)
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    key = f"{request.client.host if request.client else '?'}|{form.username.strip().lower()}"
    wait = throttle.retry_after(key)
    if wait:
        audit.record(db, "auth.locked", detail=form.username[:64], outcome="denied")
        raise HTTPException(429, f"Too many failed logins. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})
    user = services.authenticate(db, form.username, form.password)
    if not user:
        throttle.fail(key)
        raise HTTPException(401, "Incorrect username or password")
    throttle.reset(key)
    return schemas.TokenOut(access_token=create_token(user.id))


@router.get("/me", response_model=schemas.UserOut)
def me(user: User = Depends(current_user)):
    return user
