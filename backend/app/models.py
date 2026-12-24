"""Database schema.

User ──< Workspace ──< Target (scope entries)
                  └──< AuditLog (hash-chained, append-only)
SystemState: single row holding the global emergency-stop flag.
"""
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Always store and return timezone-aware UTC.

    SQLite drops time zones, which would make the API emit "2026-12-17T08:45:41" (no Z) and browsers
    would read that as local time. This type makes SQLite and PostgreSQL behave identically.
    """
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # stored lower-case
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    workspaces: Mapped[list["Workspace"]] = relationship(back_populates="owner")


class Workspace(Base):
    """An assessment engagement. Everything else hangs off a workspace."""
    __tablename__ = "workspaces"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    # Safety controls, per workspace
    simulation_mode: Mapped[bool] = mapped_column(Boolean, default=True)
    max_rps: Mapped[float] = mapped_column(Float, default=2.0)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    owner: Mapped[User] = relationship(back_populates="workspaces")
    targets: Mapped[list["Target"]] = relationship(back_populates="workspace", cascade="all, delete-orphan")


class Target(Base):
    """A registered, explicitly authorised scope entry (domain, IP, or small CIDR)."""
    __tablename__ = "targets"
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))       # domain | ip | cidr
    value: Mapped[str] = mapped_column(String(255))     # normalised
    authorization_note: Mapped[str] = mapped_column(Text)  # who authorised it / basis (required)
    confirmed_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    confirmed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    workspace: Mapped[Workspace] = relationship(back_populates="targets")


class AuditLog(Base):
    """Append-only log. Each row stores the hash of the previous row, so edits are detectable."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    workspace_id: Mapped[int | None] = mapped_column(ForeignKey("workspaces.id"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    outcome: Mapped[str] = mapped_column(String(16), default="ok")  # ok | denied | error
    prev_hash: Mapped[str] = mapped_column(String(64), default="", unique=True)  # one successor per entry: forks are impossible
    entry_hash: Mapped[str] = mapped_column(String(64), default="")


class SystemState(Base):
    __tablename__ = "system_state"
    id: Mapped[int] = mapped_column(primary_key=True)
    emergency_stop: Mapped[bool] = mapped_column(Boolean, default=False)
    changed_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    changed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
