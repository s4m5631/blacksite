"""Creates a small demo engagement through the real UI and captures the README screenshots."""
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = "http://127.0.0.1:8080"
OUT = Path(__file__).resolve().parents[1] / "docs" / "screenshots"


def shot(page, name):
    page.evaluate("document.fonts.ready")
    page.wait_for_timeout(400)
    page.screenshot(path=str(OUT / f"{name}.png"))
    print("saved", name)


with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1.5, locale="en-GB", timezone_id="UTC")
    page = ctx.new_page()
    page.on("dialog", lambda d: d.accept())

    page.goto(BASE)
    expect(page.get_by_role("button", name="Sign in")).to_be_visible()
    page.get_by_label("Username").fill("analyst")
    page.get_by_label("Password").fill("demo-password-123")
    shot(page, "01-login")

    page.get_by_role("button", name="Create an operator account").click()
    page.get_by_role("button", name="Create operator and sign in").click()
    expect(page.get_by_role("heading", name="Command Center")).to_be_visible()

    def nav(name): page.get_by_role("button", name=name, exact=True).click()

    def make_ws(name, desc):
        nav("Workspaces")
        page.get_by_label("Workspace name").fill(name); page.get_by_label("Description").fill(desc)
        page.get_by_role("button", name="Create workspace").click()
        expect(page.get_by_text(f'Workspace "{name}" created')).to_be_visible()

    def add_target(value, note, confirm=True):
        page.get_by_label("Target", exact=True).fill(value); page.get_by_label("Authorisation note").fill(note)
        cb = page.get_by_role("checkbox")
        cb.check() if confirm else cb.uncheck()
        page.get_by_role("button", name="Register target").click()
        page.wait_for_timeout(350)

    make_ws("Course Lab", "Intentionally vulnerable VMs I run for my cybersecurity course")
    make_ws("Home Lab", "Own VirtualBox host-only network for practice")
    nav("Scope")
    add_target("192.168.56.0/24", "Own VirtualBox host-only lab network")
    add_target("dvwa.lab.example", "DVWA VM that I run myself on my laptop")
    add_target("10.0.0.0/8", "Too broad on purpose")          # refused
    add_target("203.0.113.9", "No confirmation given", confirm=False)  # refused
    for cand in ["http://192.168.56.20:3000/login", "8.8.8.8", "http://evil.com\\@192.168.56.20", "app.dvwa.lab.example"]:
        page.get_by_label("Candidate to check").fill(cand); page.get_by_role("button", name="Check").click(); page.wait_for_timeout(300)
    page.get_by_role("button", name="Emergency stop").click(); page.wait_for_timeout(300)
    page.get_by_role("button", name="STOPPED — release").click(); page.wait_for_timeout(300)

    nav("Command Center"); expect(page.get_by_role("heading", name="Activity timeline")).to_be_visible(); shot(page, "02-command-center")

    nav("Workspaces")
    page.get_by_role("button", name="Home Lab").click()
    page.wait_for_timeout(300); shot(page, "03-workspaces")

    nav("Scope")
    page.get_by_label("Workspace").select_option(label="Home Lab")
    page.get_by_label("Candidate to check").fill("http://192.168.56.20:3000/login"); page.get_by_role("button", name="Check").click()
    expect(page.get_by_role("status").filter(has_text="In scope")).to_be_visible(); shot(page, "04-scope-management")

    nav("Audit Log"); expect(page.get_by_role("cell", name="target.registered").first).to_be_visible(); shot(page, "05-audit-log")

    m = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, locale="en-GB", timezone_id="UTC")
    mp = m.new_page(); mp.goto(BASE)
    mp.get_by_label("Username").fill("analyst"); mp.get_by_label("Password").fill("demo-password-123")
    mp.get_by_role("button", name="Sign in").click(); expect(mp.get_by_role("heading", name="Command Center")).to_be_visible()
    mp.wait_for_timeout(500); mp.screenshot(path=str(OUT / "06-mobile-command-center.png")); print("saved mobile")
    b.close()
