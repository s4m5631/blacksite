"""Bundled demonstration dataset. Everything created here has source="sample" and is labelled as sample data in the UI
and in reports. Hosts use the reserved documentation ranges 192.0.2.0/24 and 198.51.100.0/24 (never routable). This is NOT scan output."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .models import (Asset, AssetLink, Identity, IntelReport, Permission, Scan, Service, User, Workspace, utcnow)
from .store import add_finding, upsert_asset, upsert_service

SAMPLE_NAME = "Sample: ACME Lab (demo data)"
NOTE = "Sample evidence (illustrative; not collected from a real system)."

ASSETS = [  # value, hostname, category, criticality, [(port, name, banner, http, tls)]
    ("192.0.2.10", "web01.acme.example", "web_server", 3, [(80, "http", "HTTP 200 Server: nginx/1.18.0", True, False), (443, "https", "HTTP 200 Server: nginx/1.18.0", True, True)]),
    ("192.0.2.11", "app01.acme.example", "web_server", 3, [(8080, "http", "HTTP 200 Server: Apache-Coyote/1.1", True, False)]),
    ("192.0.2.20", "db01.acme.example", "database", 5, [(5432, "postgresql", "", False, False)]),
    ("192.0.2.30", "files01.acme.example", "windows_host", 4, [(445, "smb", "", False, False)]),
    ("192.0.2.40", "jump01.acme.example", "remote_access", 2, [(22, "ssh", "SSH-2.0-OpenSSH_8.9p1", False, False)]),
]
# rule, asset value, port, location, verified, severity override, confidence override, detail, evidence text
FINDINGS = [
    ("headers.hsts.missing", "192.0.2.10", 443, "https://web01.acme.example", True, None, None, "", "< HTTP/1.1 200 OK\n< Server: nginx/1.18.0\n< Content-Type: text/html\n(no Strict-Transport-Security header)"),
    ("headers.csp.missing", "192.0.2.10", 443, "https://web01.acme.example", True, None, None, "", "< HTTP/1.1 200 OK\n< Content-Type: text/html\n(no Content-Security-Policy header)"),
    ("exposure.git", "192.0.2.10", 80, "http://web01.acme.example/.git/HEAD", True, None, None, "", "> GET /.git/HEAD HTTP/1.1\n< HTTP/1.1 200 OK\n<\nref: refs/heads/main"),
    ("tls.protocol.legacy", "192.0.2.10", 443, "https://web01.acme.example", True, None, None, "Accepted: TLSv1", "Protocols: TLSv1=accepted, TLSv1.1=not_accepted, TLSv1.2=accepted, TLSv1.3=accepted"),
    ("input.sql_error", "192.0.2.11", 8080, "http://app01.acme.example/search (parameter q)", False, None, None, "", "> GET /search?q=test' HTTP/1.1\n< HTTP/1.1 500\nDatabase error: syntax error at or near \"'\""),
    ("cookie.httponly.missing", "192.0.2.11", 8080, "http://app01.acme.example (cookie JSESSIONID)", True, "medium", None, "", "< Set-Cookie: JSESSIONID=[REDACTED]; Path=/"),
]


def load_sample(db: Session, user: User) -> Workspace:
    existing = db.scalars(select(Workspace).where(Workspace.owner_id == user.id, Workspace.is_sample.is_(True))).first()
    if existing:
        return existing
    ws = Workspace(owner_id=user.id, name=SAMPLE_NAME, is_sample=True, simulation_mode=True,
                   description="Bundled demonstration data (fictional hosts in documentation address ranges). Not scan output. Scans are disabled here.")
    db.add(ws)
    db.flush()
    by_value: dict[str, Asset] = {}
    svc: dict[tuple, Service] = {}
    for value, host, cat, crit, services in ASSETS:
        a = upsert_asset(db, ws.id, "host", value, source="sample", hostname=host, category=cat)
        a.criticality = crit
        by_value[value] = a
        for port, name, banner, http, tls in services:
            svc[(value, port)] = upsert_service(db, a, port, name=name, banner=banner, is_http=http, tls=tls, source="sample")
    scans = []
    for kind, target in (("intel", "acme.example"), ("recon", "192.0.2.0/24"), ("vuln", "https://web01.acme.example/")):
        sc = Scan(workspace_id=ws.id, kind=kind, target=target, params={"sample": True}, status="completed", simulated=False,
                  created_by=user.id, started_at=utcnow(), finished_at=utcnow(), summary={"sample": True, "note": "Sample history entry"})
        db.add(sc)
        scans.append(sc)
    db.flush()
    git_finding = None
    for rule, value, port, loc, verified, sev, conf, detail, ev in FINDINGS:
        f, _ = add_finding(db, ws.id, rule, asset=by_value[value], service=svc[(value, port)], scan_id=scans[2].id, location=loc,
                           severity=sev, confidence=conf, detail=detail, verified=verified, source="sample",
                           evidence=[("http_exchange" if ev.startswith((">", "<")) else "note", "Sample evidence", f"{NOTE}\n\n{ev}")])
        if rule == "exposure.git":
            git_finding = f
    deploy = Identity(workspace_id=ws.id, name="svc-deploy", kind="service_account", source="sample",
                      description="CI/CD deployment account", exposed_via_finding_id=git_finding.id,
                      exposure_note="Sample: the exposed repository history contains this account's deployment key.")
    backup = Identity(workspace_id=ws.id, name="svc-backup", kind="service_account", source="sample", description="Nightly backup account")
    db.add_all([deploy, backup])
    db.flush()
    db.add_all([
        Permission(identity_id=deploy.id, asset_id=by_value["192.0.2.11"].id, level="write", verified=False, source="sample",
                   note="Sample: deployment pipeline pushes releases to app01 (declared by the operator, not verified)."),
        Permission(identity_id=backup.id, asset_id=by_value["192.0.2.20"].id, level="read", verified=True, source="sample",
                   note="Sample: backup job reads db01 nightly (verified from the sample access review)."),
        AssetLink(workspace_id=ws.id, src_asset_id=by_value["192.0.2.11"].id, dst_asset_id=by_value["192.0.2.20"].id, kind="network_reach",
                  verified=True, source="sample", note="Sample: the application server connects to the database on port 5432."),
        AssetLink(workspace_id=ws.id, src_asset_id=by_value["192.0.2.10"].id, dst_asset_id=by_value["192.0.2.11"].id, kind="network_reach",
                  verified=True, source="sample", note="Sample: the web tier proxies requests to the application server."),
    ])
    db.add(IntelReport(workspace_id=ws.id, scan_id=scans[0].id, domain="acme.example", data={
        "sample": True, "domain": "acme.example", "dns": {"A": ["192.0.2.10"], "MX": ["10 mail.acme.example."], "NS": ["ns1.acme.example.", "ns2.acme.example."],
                                                         "TXT": ["v=spf1 include:_spf.acme.example -all"]},
        "email_security": {"spf": "v=spf1 include:_spf.acme.example -all", "dmarc": None, "mail_domain": True},
        "ct": {"status": "ok", "names": ["acme.example", "www.acme.example", "vpn.acme.example"], "certificates": 12},
        "infrastructure": [{"address": "192.0.2.10", "reverse_dns": "web01.acme.example"}],
        "technology": {"technologies": [{"name": "nginx", "version": "1.18.0", "evidence": "Server header"}]},
        "summary": {"sample": True}}))
    db.commit()
    audit.record(db, "sample.loaded", user_id=user.id, workspace_id=ws.id, detail=SAMPLE_NAME)
    return ws
