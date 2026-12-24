"""Persistence helpers shared by the scan modules: assets, services, findings (deduplicated) and evidence."""
import hashlib
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset, Evidence, Finding, Service, utcnow
from .rules import RULES, risk_score

MAX_EVIDENCE_CHARS = 20_000
_SECRET_LINE = re.compile(r"^(\s*[A-Za-z_][A-Za-z0-9_.\-]*\s*[=:]\s*)(.+)$")


def redact_env(text: str) -> str:
    """Mask the value of KEY=VALUE / key: value lines so evidence never stores a target's secrets."""
    return "\n".join(_SECRET_LINE.sub(r"\1[REDACTED]", line) for line in text.splitlines())


def redact_cookie(set_cookie: str) -> str:
    name, _, rest = set_cookie.partition("=")
    value, _, attrs = rest.partition(";")
    return f"{name}=[REDACTED]" + (";" + attrs if attrs else "")


def printable(data: bytes, limit: int = 600) -> str:
    text = data[:limit].decode("utf-8", "replace")
    return "".join(c if c.isprintable() or c in "\n\t" else "\ufffd" for c in text)


def upsert_asset(s: Session, ws_id: int, kind: str, value: str, *, source: str = "scan", hostname: str = "",
                 category: str | None = None, meta: dict | None = None) -> Asset:
    value = value.lower() if kind == "domain" else value
    a = s.scalars(select(Asset).where(Asset.workspace_id == ws_id, Asset.kind == kind, Asset.value == value)).first()
    if a is None:
        a = Asset(workspace_id=ws_id, kind=kind, value=value, hostname=hostname, source=source,
                  category=category or "unknown", meta=meta or {})
        s.add(a)
    else:
        a.last_seen = utcnow()
        if hostname and not a.hostname:
            a.hostname = hostname
        if category and a.category == "unknown":
            a.category = category
        if meta:
            a.meta = {**(a.meta or {}), **meta}
    s.flush()
    return a


def upsert_service(s: Session, asset: Asset, port: int, *, proto: str = "tcp", name: str = "unknown", banner: str = "",
                   is_http: bool = False, tls: bool = False, source: str = "scan") -> Service:
    svc = s.scalars(select(Service).where(Service.asset_id == asset.id, Service.port == port, Service.proto == proto)).first()
    if svc is None:
        svc = Service(asset_id=asset.id, port=port, proto=proto, name=name, banner=banner[:1000], is_http=is_http, tls=tls, source=source)
        s.add(svc)
    else:
        svc.last_seen = utcnow()
        if name != "unknown":
            svc.name = name
        if banner:
            svc.banner = banner[:1000]
        svc.is_http = svc.is_http or is_http
        svc.tls = svc.tls or tls
    s.flush()
    return svc


def add_finding(s: Session, ws_id: int, rule_id: str, *, asset: Asset | None, service: Service | None = None,
                scan_id: int | None = None, location: str = "", severity: str | None = None, confidence: int | None = None,
                detail: str = "", verified: bool = False, evidence: list[tuple[str, str, str]] | None = None,
                source: str = "scan") -> tuple[Finding, bool]:
    """Create a finding, or refresh an existing one with the same (rule, asset, location). Returns (finding, created)."""
    rule = RULES[rule_id]
    sev = severity or rule.severity
    conf = rule.confidence if confidence is None else confidence
    fp = hashlib.sha256(f"{rule_id}|{asset.id if asset else 0}|{location}".encode()).hexdigest()
    f = s.scalars(select(Finding).where(Finding.workspace_id == ws_id, Finding.fingerprint == fp)).first()
    created = f is None
    if created:
        f = Finding(workspace_id=ws_id, asset_id=asset.id if asset else None, service_id=service.id if service else None,
                    scan_id=scan_id, rule_id=rule_id, title=rule.title, severity=sev, confidence=conf,
                    risk_score=risk_score(sev, conf), location=location[:1000],
                    description=rule.description + (f"\n\n{detail}" if detail else ""), remediation=rule.remediation,
                    path_role=rule.path_role, verified=verified, source=source, fingerprint=fp)
        s.add(f)
    else:
        f.last_seen, f.scan_id = utcnow(), scan_id or f.scan_id
        f.confidence = max(f.confidence, conf)
        f.risk_score = risk_score(f.severity, f.confidence)
        f.verified = f.verified or verified
        if f.status == "fixed":          # it came back
            f.status = "open"
    s.flush()
    for kind, title, content in evidence or []:
        add_evidence(s, f, kind, title, content, source=source)
    return f, created


def add_evidence(s: Session, f: Finding, kind: str, title: str, content: str, *, data: bytes | None = None,
                 content_type: str = "text/plain", source: str = "scan") -> Evidence | None:
    content = content[:MAX_EVIDENCE_CHARS]
    digest = hashlib.sha256(data if data is not None else content.encode()).hexdigest()
    if s.scalars(select(Evidence).where(Evidence.finding_id == f.id, Evidence.sha256 == digest)).first():
        return None                      # identical evidence already stored
    e = Evidence(finding_id=f.id, kind=kind, title=title[:200], content=content, data=data, content_type=content_type,
                 sha256=digest, source=source)
    s.add(e)
    s.flush()
    return e
