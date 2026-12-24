"""Database schema.

User ──< Workspace ──< Target (scope entries)
                  └──< AuditLog (hash-chained, append-only)
SystemState: single row holding the global emergency-stop flag.
"""
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint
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
    is_sample: Mapped[bool] = mapped_column(Boolean, default=False)  # demo-data workspace: scans are refused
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


# ---------------------------------------------------------------------------------------------------------------
# Stage 2-7 tables. `source` is always one of: "scan" (collected by a BLACKSITE module), "manual" (typed in by an
# operator) or "sample" (bundled demonstration data, always labelled as such in the UI and in reports).
# ---------------------------------------------------------------------------------------------------------------
class Scan(Base):
    """One module run (intel / recon / vuln). Also the assessment history."""
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(512))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|completed|failed|stopped|simulated
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str] = mapped_column(Text, default="")


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("workspace_id", "kind", "value", name="uq_asset_identity"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))              # host | domain
    value: Mapped[str] = mapped_column(String(255))            # IP address or domain name
    hostname: Mapped[str] = mapped_column(String(255), default="")
    category: Mapped[str] = mapped_column(String(32), default="unknown")
    criticality: Mapped[int] = mapped_column(Integer, default=3)   # 1 (low) .. 5 (crown jewel)
    source: Mapped[str] = mapped_column(String(16), default="scan")
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (UniqueConstraint("asset_id", "port", "proto", name="uq_service_identity"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    proto: Mapped[str] = mapped_column(String(8), default="tcp")
    name: Mapped[str] = mapped_column(String(64), default="unknown")
    banner: Mapped[str] = mapped_column(Text, default="")
    is_http: Mapped[bool] = mapped_column(Boolean, default=False)
    tls: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(16), default="scan")
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class IntelReport(Base):
    """Structured output of one domain-intelligence run."""
    __tablename__ = "intel_reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id"), nullable=True)
    domain: Mapped[str] = mapped_column(String(255))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("workspace_id", "fingerprint", name="uq_finding_fingerprint"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True, index=True)
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id"), nullable=True)
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id"), nullable=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16))          # info | low | medium | high | critical
    confidence: Mapped[int] = mapped_column(Integer, default=50)  # 0-100: how sure we are this is a true positive
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)  # 0-10 = severity weight x confidence
    location: Mapped[str] = mapped_column(String(1000), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    path_role: Mapped[str] = mapped_column(String(16), default="none")  # none | foothold | disclosure
    verified: Mapped[bool] = mapped_column(Boolean, default=False)  # weakness directly observed (not merely inferred)
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | accepted | false_positive | fixed
    source: Mapped[str] = mapped_column(String(16), default="scan")
    fingerprint: Mapped[str] = mapped_column(String(64))
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    kind: Mapped[str] = mapped_column(String(24))              # http_exchange | tls | dns | note | screenshot
    title: Mapped[str] = mapped_column(String(200))
    content: Mapped[str] = mapped_column(Text, default="")
    data: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)   # screenshots (PNG)
    content_type: Mapped[str] = mapped_column(String(64), default="text/plain")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    source: Mapped[str] = mapped_column(String(16), default="scan")
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Identity(Base):
    """A user, service account or role relevant to attack paths (entered by an operator)."""
    __tablename__ = "identities"
    __table_args__ = (UniqueConstraint("workspace_id", "name", name="uq_identity_name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(32), default="user")
    description: Mapped[str] = mapped_column(Text, default="")
    exposed_via_finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), nullable=True)
    exposure_note: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(16), default="manual")


class Permission(Base):
    __tablename__ = "permissions"
    id: Mapped[int] = mapped_column(primary_key=True)
    identity_id: Mapped[int] = mapped_column(ForeignKey("identities.id"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    level: Mapped[str] = mapped_column(String(16), default="read")   # read | write | admin
    note: Mapped[str] = mapped_column(Text)                          # evidence / basis (required)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(16), default="manual")


class AssetLink(Base):
    """Declared relationship between two assets (network reachability or trust), with its basis."""
    __tablename__ = "asset_links"
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    src_asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    dst_asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    kind: Mapped[str] = mapped_column(String(24), default="network_reach")   # network_reach | trust
    note: Mapped[str] = mapped_column(Text)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(16), default="manual")


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    pdf: Mapped[bytes] = mapped_column(LargeBinary)
    sha256: Mapped[str] = mapped_column(String(64))
    includes_sample: Mapped[bool] = mapped_column(Boolean, default=False)


class LabRun(Base):
    __tablename__ = "lab_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    lab_id: Mapped[str] = mapped_column(String(32))
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
