"""BLACKSITE CLI. Uses the same service layer as the API, so rules are identical.

Stage 1 commands: user, workspace, target, scope, stop, audit, history.
Later stages add: intel, assets, vulnerabilities, attackpaths, lab, report.
"""
import os
import secrets
import sys
from pathlib import Path

os.environ.setdefault("BLACKSITE_SECRET_KEY", secrets.token_urlsafe(48))   # the CLI never issues tokens; avoids a pointless warning

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

import typer
from rich.console import Console
from rich.table import Table
from sqlalchemy import select

from app import attackpaths, audit, modules, reports, sample_data, scans as scan_engine, services  # noqa: F401
from app.db import SessionLocal, init_db
from app.models import Asset, AuditLog, Finding, LabRun, Scan, User, Workspace
from app.scope import ScopeError, check_scope, emergency_stop_active

app = typer.Typer(help="BLACKSITE — authorised cyber intelligence & red-team research.", no_args_is_help=False)
user_app, ws_app, target_app, audit_app = (typer.Typer(help=h) for h in
    ("Manage operators.", "Manage assessment workspaces.", "Manage authorised scope.", "Audit log tools."))
app.add_typer(user_app, name="user")
app.add_typer(ws_app, name="workspace")
app.add_typer(target_app, name="target")
app.add_typer(audit_app, name="audit")
intel_app, recon_app, vuln_app, assets_app, paths_app, lab_app, report_app, sample_app, scans_app = (typer.Typer(help=h) for h in (
    "Digital intelligence (DNS, certificate transparency, technology).", "Infrastructure reconnaissance in lab ranges.",
    "Vulnerability intelligence: scan and list findings.", "Discovered assets.", "Attack path analysis.",
    "Exploit research lab (local, loopback only).", "PDF reports.", "Bundled sample data.", "Scan history."))
for _app, _name in ((intel_app, "intel"), (recon_app, "recon"), (vuln_app, "vulnerabilities"), (assets_app, "assets"), (paths_app, "attackpaths"),
                    (lab_app, "lab"), (report_app, "report"), (sample_app, "sample"), (scans_app, "scans")):
    app.add_typer(_app, name=_name)
con = Console()
AS = typer.Option("operator", "--as", envvar="BLACKSITE_USER", help="Operator username")


def _db():
    init_db()
    return SessionLocal()


def _user(db, name: str) -> User:
    u = db.scalars(select(User).where(User.username == name)).first()
    if not u:
        con.print(f"[red]Unknown operator '{name}'. Create one with: blacksite user create {name}[/red]")
        raise typer.Exit(1)
    return u


def _ws(db, user: User, ws_id: int) -> Workspace:
    ws = services.get_workspace(db, user, ws_id)
    if not ws:
        con.print(f"[red]Workspace {ws_id} not found for operator {user.username}.[/red]")
        raise typer.Exit(1)
    return ws


@app.callback(invoke_without_command=True)
def root(ctx: typer.Context):
    """Show system status when run with no command."""
    if ctx.invoked_subcommand:
        return
    db = _db()
    ok, _ = audit.verify_chain(db)
    con.print("[bold green]BLACKSITE[/bold green] 0.1.0 — authorised security research platform")
    con.print(f"Emergency stop : {'[red]ENGAGED[/red]' if emergency_stop_active(db) else '[green]clear[/green]'}")
    con.print(f"Audit chain    : {'[green]intact[/green]' if ok else '[red]BROKEN[/red]'}")
    con.print(f"Workspaces     : {db.query(Workspace).count()}")
    con.print("Run [bold]blacksite --help[/bold] for commands.")


@user_app.command("create")
def user_create(username: str, password: str = typer.Option(..., prompt=True, hide_input=True, confirmation_prompt=True)):
    if len(password) < 10:
        con.print("[red]Password must be at least 10 characters.[/red]"); raise typer.Exit(1)
    db = _db()
    try:
        u = services.create_user(db, username, password)
    except ValueError as e:
        con.print(f"[red]{e}[/red]"); raise typer.Exit(1)
    con.print(f"[green]Created operator {u.username} (id {u.id})[/green]")


@ws_app.command("create")
def ws_create(name: str, description: str = "", user: str = AS):
    db = _db()
    ws = services.create_workspace(db, _user(db, user), name, description)
    con.print(f"[green]Workspace {ws.id} '{ws.name}' created[/green] (simulation mode ON, {ws.max_rps} req/s)")


@ws_app.command("list")
def ws_list(user: str = AS):
    db = _db()
    u = _user(db, user)
    t = Table("ID", "Name", "Targets", "Simulation", "Max rps")
    for w in db.scalars(select(Workspace).where(Workspace.owner_id == u.id)):
        t.add_row(str(w.id), w.name, str(len(w.targets)), "on" if w.simulation_mode else "OFF", str(w.max_rps))
    con.print(t)


@ws_app.command("set")
def ws_set(workspace_id: int, simulation: str = typer.Option(None, help="on | off"), max_rps: float = typer.Option(None, help="0.1 - 20"),
           timeout: int = typer.Option(None, help="seconds, 1 - 60"), user: str = AS):
    """Change a workspace's safety settings. Turning simulation off lets scans send real traffic to in-scope targets."""
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    changes = {}
    if simulation is not None:
        if simulation not in ("on", "off"):
            con.print("[red]--simulation must be 'on' or 'off'[/red]"); raise typer.Exit(1)
        changes["simulation_mode"] = simulation == "on"
    if max_rps is not None:
        if not 0 < max_rps <= 20:
            con.print("[red]--max-rps must be above 0 and at most 20[/red]"); raise typer.Exit(1)
        changes["max_rps"] = max_rps
    if timeout is not None:
        if not 1 <= timeout <= 60:
            con.print("[red]--timeout must be 1-60[/red]"); raise typer.Exit(1)
        changes["timeout_seconds"] = timeout
    if not changes:
        con.print("[red]Nothing to change.[/red]"); raise typer.Exit(1)
    for k, v in changes.items():
        setattr(ws, k, v)
    db.commit()
    audit.record(db, "workspace.updated", user_id=u.id, workspace_id=ws.id, detail=f"{changes} (cli)")
    con.print(f"[green]Workspace {ws.id} updated:[/green] simulation={'on' if ws.simulation_mode else 'OFF'}, {ws.max_rps} req/s, {ws.timeout_seconds}s timeout")


@target_app.command("add")
def target_add(workspace_id: int, value: str,
               note: str = typer.Option(..., help="Who authorised this and on what basis"),
               confirm: bool = typer.Option(False, "--i-am-authorised", help="Attest you have permission"),
               user: str = AS):
    db = _db()
    u = _user(db, user)
    try:
        t = services.register_target(db, u, _ws(db, u, workspace_id), value, note, confirm)
    except ScopeError as e:
        con.print(f"[red]Refused:[/red] {e}"); raise typer.Exit(1)
    con.print(f"[green]Registered {t.kind} {t.value}[/green]")


@target_app.command("list")
def target_list(workspace_id: int, user: str = AS):
    db = _db()
    u = _user(db, user)
    t = Table("ID", "Kind", "Value", "Authorisation")
    for x in _ws(db, u, workspace_id).targets:
        t.add_row(str(x.id), x.kind, x.value, x.authorization_note)
    con.print(t)


@app.command("scope-check")
def scope_check(workspace_id: int, candidate: str, user: str = AS):
    """Dry-run: is CANDIDATE inside the workspace scope? Contacts nothing."""
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    d = check_scope(list(ws.targets), candidate)
    audit.record(db, "scope.checked", user_id=u.id, workspace_id=ws.id, detail=f"{candidate}: {d.reason}",
                 outcome="ok" if d.allowed else "denied")
    con.print(("[green]IN SCOPE[/green] " if d.allowed else "[red]OUT OF SCOPE[/red] ") + d.reason)
    raise typer.Exit(0 if d.allowed else 2)


@app.command("stop")
def stop(release: bool = typer.Option(False, "--release", help="Release the emergency stop"), user: str = AS):
    db = _db()
    services.set_emergency_stop(db, _user(db, user), not release)
    con.print("[green]Emergency stop released[/green]" if release else "[red bold]EMERGENCY STOP ENGAGED[/red bold]")


@app.command("history")
def history(workspace_id: int = typer.Option(None, "--workspace", "-w"), limit: int = 25, user: str = AS):
    """Recent audit events."""
    db = _db()
    u = _user(db, user)
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if workspace_id:
        q = q.where(AuditLog.workspace_id == _ws(db, u, workspace_id).id)
    else:
        ids = [w.id for w in db.scalars(select(Workspace).where(Workspace.owner_id == u.id))]
        q = q.where(AuditLog.workspace_id.in_(ids))
    t = Table("ID", "Time (UTC)", "Action", "Outcome", "Detail")
    for e in db.scalars(q):
        t.add_row(str(e.id), e.created_at.strftime("%Y-%m-%d %H:%M:%S"), e.action,
                  "[red]denied[/red]" if e.outcome == "denied" else e.outcome, e.detail)
    con.print(t)


@audit_app.command("verify")
def audit_verify():
    """Recompute the hash chain; detects edited or deleted log rows."""
    ok, bad = audit.verify_chain(_db())
    if ok:
        con.print("[green]Audit chain intact[/green]")
    else:
        con.print(f"[red]Audit chain BROKEN at entry {bad}[/red]"); raise typer.Exit(1)


# ------------------------------------------------------------------------------------------------ scans
SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "dim"}


def _run_scan(workspace_id: int, kind: str, target: str, params: dict, user: str):
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    try:
        sc = scan_engine.start_scan(db, u, ws, kind, target, params, inline=True)
    except (ScopeError, scan_engine.ScanRefused) as e:
        con.print(f"[red]Refused:[/red] {e}")
        raise typer.Exit(1)
    if sc.status == "simulated":
        con.print("[yellow]Simulation mode is ON for this workspace: nothing was sent.[/yellow] The scan would:")
        for step in sc.summary["plan"]:
            con.print(f"  - {step}")
        con.print("Turn simulation mode off (API or UI: Workspaces) to run it for real.")
        return sc, db
    colour = {"completed": "green", "stopped": "yellow", "failed": "red"}.get(sc.status, "white")
    con.print(f"Scan #{sc.id} [{colour}]{sc.status}[/{colour}]" + (f": {sc.error}" if sc.error else ""))
    return sc, db


def _print_summary(sc):
    s = {k: v for k, v in (sc.summary or {}).items() if k != "notes"}
    con.print("  " + ", ".join(f"{k}={v}" for k, v in s.items()))
    for n in (sc.summary or {}).get("notes", []):
        con.print(f"  [dim]note: {n}[/dim]")


@intel_app.command("domain")
def intel_domain(workspace_id: int, domain: str, no_ct: bool = typer.Option(False, "--no-ct", help="Skip the certificate-transparency lookup"),
                 no_http: bool = typer.Option(False, "--no-http", help="Skip technology fingerprinting and TLS"), user: str = AS):
    """Gather public information about DOMAIN (must be registered in the workspace scope)."""
    sc, db = _run_scan(workspace_id, "intel", domain, {"ct": not no_ct, "http": not no_http}, user)
    if sc.status in ("completed", "stopped"):
        _print_summary(sc)
        from app.models import IntelReport
        r = db.query(IntelReport).filter(IntelReport.scan_id == sc.id).first()
        if r:
            d = r.data
            con.print(f"  A: {', '.join(d['dns'].get('A', [])) or '-'}   MX: {len(d['dns'].get('MX', []))}   NS: {len(d['dns'].get('NS', []))}")
            con.print(f"  SPF: {d['email_security']['spf'] or 'none'}   DMARC: {d['email_security']['dmarc'] or 'none'}")
            if d.get("ct") and d["ct"].get("names"):
                con.print(f"  Certificate transparency: {len(d['ct']['names'])} name(s)")
            for t in (d.get("technology") or {}).get("technologies", []):
                con.print(f"  tech: {t['name']} {t.get('version') or ''}")
    raise typer.Exit(0 if sc.status in ("completed", "simulated") else 1)


@recon_app.command("scan")
def recon_scan(workspace_id: int, target: str, ports: str = typer.Option("top", help="Comma-separated ports or 'top'"),
               no_discovery: bool = typer.Option(False, "--no-discovery"), user: str = AS):
    """Discover hosts and services in an authorised private/loopback range."""
    sc, _ = _run_scan(workspace_id, "recon", target, {"ports": ports, "discovery": not no_discovery}, user)
    if sc.status != "simulated":
        _print_summary(sc)
    raise typer.Exit(0 if sc.status in ("completed", "simulated") else 1)


@vuln_app.command("scan")
def vuln_scan(workspace_id: int, url: str, checks: str = typer.Option("", help="Comma-separated: headers,cookies,cors,methods,exposure,tls,input"),
              user: str = AS):
    """Run safe vulnerability checks against URL (input checks only run against lab targets and only when requested)."""
    sc, _ = _run_scan(workspace_id, "vuln", url, {"checks": [c for c in checks.split(",") if c]} if checks else {}, user)
    if sc.status != "simulated":
        _print_summary(sc)
    raise typer.Exit(0 if sc.status in ("completed", "simulated") else 1)


@vuln_app.command("nmap")
def vuln_nmap(workspace_id: int, target: str, ports: str = typer.Option("top", help="Comma-separated ports or 'top'"),
              no_scripts: bool = typer.Option(False, "--no-scripts", help="Version detection only, no NSE scripts"),
              no_discovery: bool = typer.Option(False, "--no-discovery"), user: str = AS):
    """Nmap service/version detection plus allow-listed SAFE scripts on an authorised private/loopback range (TCP connects only)."""
    params = {"ports": ports, "discovery": not no_discovery}
    if no_scripts:
        params["scripts"] = []
    sc, _ = _run_scan(workspace_id, "nmap", target, params, user)
    if sc.status != "simulated":
        _print_summary(sc)
    raise typer.Exit(0 if sc.status in ("completed", "simulated") else 1)


@vuln_app.command("list")
def vuln_list(workspace_id: int, severity: str = typer.Option(None), status: str = typer.Option("open"), user: str = AS):
    """List findings, most severe first."""
    from app.rules import SEVERITY_ORDER
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    q = db.query(Finding).filter(Finding.workspace_id == ws.id)
    if status != "all":
        q = q.filter(Finding.status == status)
    if severity:
        q = q.filter(Finding.severity == severity)
    t = Table("ID", "Severity", "Conf.", "Risk", "Verified", "Finding", "Location")
    for f in sorted(q, key=lambda f: (SEVERITY_ORDER.index(f.severity), -f.risk_score)):
        t.add_row(str(f.id), f"[{SEV_STYLE[f.severity]}]{f.severity}[/]", f"{f.confidence}%", str(f.risk_score), "yes" if f.verified else "no", f.title, f.location)
    con.print(t)
    if ws.is_sample:
        con.print("[yellow]Sample-data workspace: these are demonstration findings, not scan results.[/yellow]")


@assets_app.command("list")
def assets_list(workspace_id: int, user: str = AS):
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    from app.models import Service
    t = Table("ID", "Kind", "Value", "Host name", "Category", "Crit.", "Services", "Source")
    for a in db.query(Asset).filter(Asset.workspace_id == ws.id).order_by(Asset.kind, Asset.value):
        svcs = ", ".join(f"{s.port}/{s.name}" for s in db.query(Service).filter(Service.asset_id == a.id).order_by(Service.port))
        t.add_row(str(a.id), a.kind, a.value, a.hostname, a.category, str(a.criticality), svcs, a.source)
    con.print(t)


@paths_app.command("show")
def paths_show(workspace_id: int, limit: int = 10, min_criticality: int = 1, user: str = AS):
    """Ranked attack paths with the evidence behind every step."""
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    r = attackpaths.analyse(db, ws.id, limit=limit, min_criticality=min_criticality)
    if not r["paths"]:
        con.print("No attack paths can be derived from the recorded data (an exposed service alone is not a path).")
    for i, p in enumerate(r["paths"], 1):
        con.print(f"[bold]Path {i}[/bold] to {p['target_label']}: risk {p['risk']}/10, [{'green' if p['status'] == 'verified' else 'yellow'}]{p['status']}[/]")
        for st in p["steps"]:
            con.print(f"   {st['from']} -> [italic]{st['label']}[/italic] -> {st['to']}  [{st['status']}] {st['evidence'][0]['text'][:90]}")
    con.print(f"{r['stats']['nodes']} nodes, {r['stats']['edges']} edges" + ("  [yellow](sample data)[/yellow]" if ws.is_sample else ""))


@scans_app.command("list")
def scans_list(workspace_id: int, limit: int = 20, user: str = AS):
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    t = Table("ID", "Kind", "Target", "Status", "Mode", "Requests", "Finished")
    for s in db.query(Scan).filter(Scan.workspace_id == ws.id).order_by(Scan.id.desc()).limit(limit):
        t.add_row(str(s.id), s.kind, s.target, s.status, "simulation" if s.simulated else "live", str((s.summary or {}).get("requests", "")),
                  s.finished_at.strftime("%Y-%m-%d %H:%M:%S") if s.finished_at else "")
    con.print(t)


# ------------------------------------------------------------------------------------------------ lab
@lab_app.command("start")
def lab_start(workspace_id: int, port: int = 8099, user: str = AS):
    """Run the vulnerable lab on 127.0.0.1:PORT in the foreground (Ctrl-C to stop). Scan it with `vulnerabilities scan`."""
    import time
    from app.modules import lab
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    if emergency_stop_active(db):
        con.print("[red]Emergency stop is engaged.[/red]"); raise typer.Exit(1)
    try:
        st = lab.start(port)
    except lab.LabError as e:
        con.print(f"[red]{e}[/red]"); raise typer.Exit(1)
    audit.record(db, "lab.started", user_id=u.id, workspace_id=ws.id, detail=f"127.0.0.1:{port} (cli)")
    con.print(f"[green]Lab running at {st['url']}[/green]  (loopback only, fake data). Press Ctrl-C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        lab.stop()
        audit.record(db, "lab.stopped", user_id=u.id, workspace_id=ws.id, detail="cli")
        con.print("Lab stopped.")


@lab_app.command("list")
def lab_list():
    from app.modules import lab
    t = Table("ID", "Weakness", "CWE", "OWASP")
    for k, v in lab.CATALOG.items():
        t.add_row(k, v["title"], v["cwe"], v["owasp"])
    con.print(t)


@lab_app.command("run")
def lab_run(workspace_id: int, lab_id: str = typer.Argument("all"), user: str = AS):
    """Start a temporary lab, run the vulnerable-versus-patched proof of concept(s), print the comparison, stop the lab."""
    import socket
    from app.modules import lab
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    if emergency_stop_active(db):
        con.print("[red]Emergency stop is engaged.[/red]"); raise typer.Exit(1)
    ids = list(lab.CATALOG) if lab_id == "all" else [lab_id]
    if any(i not in lab.CATALOG for i in ids):
        con.print(f"[red]Unknown lab. Choose from: {', '.join(lab.CATALOG)}[/red]"); raise typer.Exit(1)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    lab.start(port)
    try:
        t = Table("Lab", "Vulnerable version", "Patched version", "Verdict")
        for i in ids:
            r = lab.run_lab(i)
            db.add(LabRun(workspace_id=ws.id, lab_id=i, result=r, created_by=u.id))
            t.add_row(r["title"], "[red]exploited[/red]" if r["vulnerable"]["exploited"] else "not exploited",
                      "[red]exploited[/red]" if r["patched"]["exploited"] else "[green]blocked[/green]", r["verdict"])
            if lab_id != "all":
                con.print(f"[bold]{r['title']}[/bold] ({r['explanation']['cwe']})\n  What: {r['explanation']['what']}\n  Impact: {r['explanation']['impact']}\n"
                          f"  Fix: {r['explanation']['fix']}\n  PoC: {r['explanation']['poc']}\n  Vulnerable evidence: {r['vulnerable']['evidence'][:160]!r}")
        db.commit()
        audit.record(db, "lab.run", user_id=u.id, workspace_id=ws.id, detail=f"{lab_id} (cli)")
        con.print(t)
    finally:
        lab.stop()


# ------------------------------------------------------------------------------------------------ reports & sample
@report_app.command("generate")
def report_generate(workspace_id: int, title: str = typer.Option("Security assessment report", "--title"),
                    out: Path = typer.Option(None, "--out", help="Write the PDF here (default: ./blacksite-report-<id>.pdf)"), user: str = AS):
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    r = reports.build_report(db, ws, u, title)
    path = out or Path(f"blacksite-report-{r.id}.pdf")
    path.write_bytes(r.pdf)
    audit.record(db, "report.generated", user_id=u.id, workspace_id=ws.id, detail=f"#{r.id} {title} sha256={r.sha256[:12]} (cli)")
    con.print(f"[green]Report #{r.id} written to {path}[/green]  rating: {r.summary['rating']}, sha256 {r.sha256[:16]}..." + ("  [yellow](contains SAMPLE DATA)[/yellow]" if r.includes_sample else ""))


@report_app.command("list")
def report_list(workspace_id: int, user: str = AS):
    from app.models import Report
    db = _db()
    u = _user(db, user)
    ws = _ws(db, u, workspace_id)
    t = Table("ID", "Title", "Created", "Rating", "SHA-256")
    for r in db.query(Report).filter(Report.workspace_id == ws.id).order_by(Report.id.desc()):
        t.add_row(str(r.id), r.title, r.created_at.strftime("%Y-%m-%d %H:%M"), r.summary.get("rating", ""), r.sha256[:16])
    con.print(t)


@sample_app.command("load")
def sample_load(user: str = AS):
    """Create the labelled demonstration workspace (fictional hosts, not scan output)."""
    db = _db()
    ws = sample_data.load_sample(db, _user(db, user))
    con.print(f"[green]Sample workspace {ws.id} '{ws.name}' ready[/green] (scans are disabled in it).")


if __name__ == "__main__":
    app()
