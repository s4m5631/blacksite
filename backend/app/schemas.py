"""Pydantic request/response models."""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .security import MAX_PASSWORD_BYTES


class Orm(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=128)

    @field_validator("password")
    @classmethod
    def _bcrypt_limit(cls, v: str) -> str:
        if len(v.encode()) > MAX_PASSWORD_BYTES:
            raise ValueError(f"Password must be at most {MAX_PASSWORD_BYTES} bytes")
        return v


class UserOut(Orm):
    id: int
    username: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class AuthStatus(BaseModel):
    registration_open: bool


class WorkspaceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)


class WorkspaceUpdate(BaseModel):
    simulation_mode: bool | None = None
    max_rps: float | None = Field(default=None, gt=0, le=20)
    timeout_seconds: int | None = Field(default=None, ge=1, le=60)


class WorkspaceOut(Orm):
    id: int
    name: str
    description: str
    simulation_mode: bool
    max_rps: float
    timeout_seconds: int
    is_sample: bool = False
    created_at: datetime


class TargetCreate(BaseModel):
    value: str = Field(min_length=1, max_length=255)
    authorization_note: str = Field(min_length=10, max_length=1000, description="Who authorised testing and on what basis")
    confirm_authorised: bool = Field(description="Must be true: you attest you have permission")


class TargetOut(Orm):
    id: int
    kind: str
    value: str
    authorization_note: str
    confirmed_at: datetime


class ScopeCheckIn(BaseModel):
    candidate: str = Field(min_length=1, max_length=2048)


class ScopeCheckOut(BaseModel):
    allowed: bool
    reason: str


class AuditOut(Orm):
    id: int
    created_at: datetime
    action: str
    detail: str
    outcome: str
    workspace_id: int | None
    entry_hash: str
