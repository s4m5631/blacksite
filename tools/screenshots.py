"""Creates a demo engagement through the real UI and captures the README screenshots.

* Command Center, Recon, Vulnerabilities and Exploit Lab show REAL results: live scans of a local test server and the lab app.
* Intelligence, Attack Paths and Reports use the bundled, clearly labelled SAMPLE workspace (fictional hosts).
"""
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from tests.fixtures import free_port, start_web  # noqa: E402

BASE = "http://127.0.0.1:8080"
OUT = ROOT / "docs" / "screenshots"


def shot(page, name, full=False):
    page.evaluate("document.fonts.ready")
    page.wait_for_timeout(700)
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=full)
    print("saved", name)


web = start_web({"headers": {"Server": "nginx/1.18.0"}, "cookies": ["PHPSESSID=demo; Path=/"], "cors": "credentials", "allow": "GET, POST, TRACE",
                 "paths": {"/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n"), "/.env": (200, "text/plain", "DB_PASSWORD=demo-value\nAPI_KEY=demo-value\n")}})
with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1.5, locale="en-GB", timezone_id="UTC")
    page = ctx.new_page()
    page.on("dialog", lambda d: d.accept())

    def nav(name): page.get_by_role("button", name=name, exact=True).click()
    def choose(name): page.get_by_label("Workspace", exact=True).select_option(label=name)
    def wait_scan(word): expect(page.get_by_role("status").filter(has_text="Scan #").filter(has_text=word)).to_be_visible(timeout=40000)

    page.goto(BASE)
    expect(page.get_by_role("button", name="Sign in")).to_be_visible()
    page.get_by_label("Username").fill("analyst"); page.get_by_label("Password").fill("demo-password-123")
    shot(page, "01-login")
    page.get_by_role("button", name="Create an operator account").click()
    page.get_by_role("button", name="Create operator and sign in").click()
    expect(page.get_by_role("heading", name="Command Center")).to_be_visible()

    # ---- workspaces, scope, a few refusals (these also fill the audit log)
    def make_ws(name, desc):
        nav("Workspaces")
        page.get_by_label("Workspace name").fill(name); page.get_by_label("Description").fill(desc)
        page.get_by_role("button", name="Create workspace").click()
        expect(page.get_by_text(f'Workspace "{name}" created')).to_be_visible()

    def add_target(value, note, confirm=True):
        page.get_by_label("Target", exact=True).fill(value); page.get_by_label("Authorisation note").fill(note)
        cb = page.get_by_role("checkbox"); cb.check() if confirm else cb.uncheck()
        page.get_by_role("button", name="Register target").click(); page.wait_for_timeout(350)

    make_ws("Course Lab", "Intentionally vulnerable VMs I run for my cybersecurity course")
    make_ws("Local Lab", "Test server and the BLACKSITE exploit lab on this machine")
    nav("Scope")
    add_target("127.0.0.1", "My own machine: local test server and lab app")
    add_target("dvwa.lab.example", "DVWA VM that I run myself on my laptop")
    add_target("10.0.0.0/8", "Too broad on purpose")
    add_target("203.0.113.9", "No confirmation given", confirm=False)
    for cand in ["http://127.0.0.1:3000/login", "8.8.8.8", "http://evil.com\\@127.0.0.1", "app.dvwa.lab.example"]:
        page.get_by_label("Candidate to check").fill(cand); page.get_by_role("button", name="Check").click(); page.wait_for_timeout(300)
    shot(page, "04-scope-management")

    # ---- live scans (real traffic to the local test server)
    nav("Workspaces")
    page.get_by_role("button", name="Local Lab").click()
    page.get_by_label("Simulation mode").uncheck()
    expect(page.get_by_text("Workspace updated.")).to_be_visible()
    rps = page.get_by_label("Max requests/s"); rps.fill("20"); rps.blur(); page.wait_for_timeout(500)
    shot(page, "03-workspaces")

    nav("Recon"); choose("Local Lab")
    page.get_by_label("Target range").fill("127.0.0.1"); page.get_by_label("Ports").fill(f"{web.port},22,3306")
    page.get_by_role("button", name="Run reconnaissance").click(); wait_scan("completed")
    expect(page.get_by_role("cell", name="web_server")).to_be_visible(); page.wait_for_timeout(1200)
    shot(page, "07-recon")

    nav("Vulnerabilities"); choose("Local Lab")
    page.get_by_label("URL to assess").fill(web.url + "/")
    page.get_by_role("button", name="Run checks").click()
    expect(page.get_by_role("status", name="Vulnerability scan result").filter(has_text="completed")).to_be_visible(timeout=40000)
    page.get_by_label("Nmap target range").fill("127.0.0.1"); page.get_by_label("Nmap ports").fill(f"{web.port},22,3306")
    page.get_by_role("button", name="Run Nmap scan").click()
    expect(page.get_by_role("status", name="Nmap scan result").filter(has_text="completed")).to_be_visible(timeout=60000)
    page.get_by_role("button", name="Git repository metadata exposed").click()
    expect(page.get_by_text("ref: refs/heads/main").first).to_be_visible()
    shot(page, "08-vulnerabilities")

    nav("Exploit Lab"); choose("Local Lab")
    port = free_port()
    page.get_by_label("Port").fill(str(port)); page.get_by_role("button", name="Start lab").click()
    expect(page.get_by_text(f"running at http://127.0.0.1:{port}")).to_be_visible()
    runs = page.get_by_role("button", name="Run proof of concept")
    for i in range(4):
        runs.nth(i).click()
    expect(page.get_by_text("exploited", exact=True)).to_have_count(4, timeout=15000)
    shot(page, "09-exploit-lab")
    page.get_by_role("button", name="Stop lab").click(); page.wait_for_timeout(400)

    # ---- sample workspace
    nav("Workspaces"); page.get_by_role("button", name="Load sample data").click()
    expect(page.get_by_text("Sample workspace ready")).to_be_visible()
    nav("Intelligence"); choose("Sample: ACME Lab (demo data)")
    expect(page.get_by_role("heading", name="DNS records")).to_be_visible(); shot(page, "06-intelligence")
    nav("Attack Paths"); choose("Sample: ACME Lab (demo data)")
    expect(page.get_by_text("→ db01.acme.example").first).to_be_visible(); page.wait_for_timeout(1500)
    shot(page, "10-attack-paths", full=True)
    nav("Reports"); choose("Sample: ACME Lab (demo data)")
    page.get_by_role("button", name="Generate PDF report").click(); expect(page.get_by_text("generated (High)")).to_be_visible(timeout=20000)
    shot(page, "11-reports")

    nav("Command Center"); expect(page.get_by_role("heading", name="Vulnerabilities by severity")).to_be_visible(); shot(page, "02-command-center", full=True)
    nav("Audit Log"); page.get_by_label("Workspace", exact=True).select_option(label="Local Lab"); expect(page.get_by_role("cell", name="scan.finished").first).to_be_visible(); shot(page, "05-audit-log")

    m = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, locale="en-GB", timezone_id="UTC")
    mp = m.new_page(); mp.goto(BASE)
    mp.get_by_label("Username").fill("analyst"); mp.get_by_label("Password").fill("demo-password-123")
    mp.get_by_role("button", name="Sign in").click(); expect(mp.get_by_role("heading", name="Command Center")).to_be_visible()
    mp.wait_for_timeout(800); mp.screenshot(path=str(OUT / "12-mobile-command-center.png")); print("saved mobile")
    b.close()
web.close()
