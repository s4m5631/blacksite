"""BLACKSITE CLI. Uses the same service layer as the API, so rules are identical.

Stage 1 commands: user, workspace, target, scope, stop, audit, history.
Later stages add: intel, assets, vulnerabilities, attackpaths, lab, report.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

import typer
from rich.console import Console
from rich.table import Table
from sqlalchemy import select

from app import audit, services
from app.db import SessionLocal, init_db
from app.models import AuditLog, User, Workspace
from app.scope import ScopeError, check_scope, emergency_stop_active

app = typer.Typer(help="BLACKSITE — authorised cyber intelligence & red-team research.", no_args_is_help=False)
user_app, ws_app, target_app, audit_app = (typer.Typer(help=h) for h in
    ("Manage operators.", "Manage assessment workspaces.", "Manage authorised scope.", "Audit log tools."))
app.add_typer(user_app, name="user")
app.add_typer(ws_app, name="workspace")
app.add_typer(target_app, name="target")
app.add_typer(audit_app, name="audit")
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


if __name__ == "__main__":
    app()
