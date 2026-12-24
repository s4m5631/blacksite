"""Runs the real CLI in a subprocess against a throwaway SQLite database."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

CLI = Path(__file__).resolve().parents[2] / "cli" / "blacksite"


@pytest.fixture()
def bs(tmp_path):
    env = {**os.environ, "BLACKSITE_DATABASE_URL": f"sqlite:///{tmp_path}/cli.db", "BLACKSITE_USER": "analyst",
           "BLACKSITE_SECRET_KEY": "test-only-secret-not-for-real-use-0123456789", "COLUMNS": "200", "NO_COLOR": "1"}

    def run(*args, code=0):
        r = subprocess.run([sys.executable, str(CLI), *args], capture_output=True, text=True, env=env, cwd=tmp_path, timeout=60)
        assert r.returncode == code, f"{args}: rc={r.returncode}\n{r.stdout}\n{r.stderr}"
        return r.stdout + r.stderr
    return run


def test_full_cli_workflow(bs):
    assert "Unknown operator" in bs("workspace", "list", code=1)
    assert "Created operator analyst" in bs("user", "create", "analyst", "--password", "correct-horse-1")
    assert "already exists" in bs("user", "create", "ANALYST", "--password", "correct-horse-1", code=1)
    assert "at least 10" in bs("user", "create", "bob", "--password", "short", code=1)
    assert "created" in bs("workspace", "create", "Home Lab")
    assert "Home Lab" in bs("workspace", "list")

    assert "must confirm" in bs("target", "add", "1", "192.168.56.0/24", "--note", "My own lab", code=1)
    assert "too broad" in bs("target", "add", "1", "10.0.0.0/8", "--note", "My own lab", "--i-am-authorised", code=1)
    assert "Registered cidr 192.168.56.0/24" in bs("target", "add", "1", "192.168.56.0/24", "--note", "My own lab", "--i-am-authorised")
    assert "192.168.56.0/24" in bs("target", "list", "1")

    assert "IN SCOPE" in bs("scope-check", "1", "http://192.168.56.20:3000")
    assert "OUT OF SCOPE" in bs("scope-check", "1", "8.8.8.8", code=2)       # exit code 2 so scripts can branch on it
    assert "OUT OF SCOPE" in bs("scope-check", "1", "http://evil.com\\@192.168.56.20", code=2)
    assert "Workspace 99 not found" in bs("scope-check", "99", "1.2.3.4", code=1)

    assert "ENGAGED" in bs("stop")
    assert "released" in bs("stop", "--release")
    assert "intact" in bs("audit", "verify")
    hist = bs("history", "-w", "1")
    assert "target.registered" in hist and "denied" in hist
    status = bs()
    assert "BLACKSITE" in status and "intact" in status and "Workspaces     : 1" in status


def test_cli_detects_tampered_audit_log(bs, tmp_path):
    bs("user", "create", "analyst", "--password", "correct-horse-1")
    bs("workspace", "create", "X")
    import sqlite3
    con = sqlite3.connect(tmp_path / "cli.db")
    con.execute("UPDATE audit_log SET detail='tampered' WHERE action='workspace.created'")
    con.commit(); con.close()
    assert "BROKEN" in bs("audit", "verify", code=1)


def test_cli_operator_isolation(bs):
    bs("user", "create", "analyst", "--password", "correct-horse-1")
    bs("user", "create", "bob", "--password", "another-long-pw")
    bs("workspace", "create", "Private")
    assert "not found" in bs("target", "list", "1", "--as", "bob", code=1)


def test_cli_modules_end_to_end(bs, tmp_path):
    """Sample data, listings, lab comparison, report PDF, and a real (non-simulated) scan against a local server."""
    from .fixtures import start_web
    assert "Sample workspace 1" in bs("user", "create", "analyst", "--password", "correct-horse-1") + bs("sample", "load")
    out = bs("vulnerabilities", "list", "1")
    assert "Git repository" in out and "Sample-data workspace" in out
    assert "Path 1 to db01.acme.example" in bs("attackpaths", "show", "1") and "svc-deploy" in bs("attackpaths", "show", "1")
    assert "192.0.2.20" in bs("assets", "list", "1")
    lab = bs("lab", "run", "1")
    assert lab.count("as_expected") == 6 and "exploited" in lab and "blocked" in lab
    assert "Refused" in bs("intel", "domain", "1", "acme.example", code=1)                         # sample workspaces cannot scan
    pdf = tmp_path / "r.pdf"
    assert "SAMPLE DATA" in bs("report", "generate", "1", "--title", "CLI report", "--out", str(pdf))
    assert pdf.read_bytes().startswith(b"%PDF-") and "CLI report" in bs("report", "list", "1")

    srv = start_web({"headers": {"Server": "nginx/1.18.0"}, "paths": {"/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n")}})
    try:
        bs("workspace", "create", "Live")
        bs("target", "add", "2", "127.0.0.1", "--note", "my own local fixtures", "--i-am-authorised")
        sim = bs("vulnerabilities", "scan", "2", srv.url + "/")                                      # default: simulation mode
        assert "Simulation mode is ON" in sim and srv.hits == []
        assert "simulation=OFF" in bs("workspace", "set", "2", "--simulation", "off", "--max-rps", "20", "--timeout", "3")
        assert "must be" in bs("workspace", "set", "2", "--max-rps", "99", code=1)
        live = bs("vulnerabilities", "scan", "2", srv.url + "/", "--checks", "headers,exposure")
        assert "completed" in live and "findings_new" in live and srv.hits
        listing = bs("vulnerabilities", "list", "2")
        assert "Git repository" in listing and "Content-Security" in listing.replace("\n", " ").replace("  ", " ") or "Content" in listing
        assert "completed" in bs("scans", "list", "2") and "simulation" in bs("scans", "list", "2")
        assert "refused" not in bs("recon", "scan", "2", "127.0.0.1", "--ports", str(srv.port), "--no-discovery").lower()
        assert "web_server" in bs("assets", "list", "2") or "127.0.0.1" in bs("assets", "list", "2")
        bs("stop")
        assert "Emergency stop" in bs("vulnerabilities", "scan", "2", srv.url + "/", code=1)
    finally:
        srv.close()
