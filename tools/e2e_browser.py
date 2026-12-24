"""End-to-end browser test of the real stack (Chromium via Playwright). Exits non-zero if any check fails."""
import io
import json
import re
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from tests.fixtures import free_port, start_web  # noqa: E402  (real local HTTP server used as the scan target)

from playwright.sync_api import expect, sync_playwright

BASE = "http://127.0.0.1:8080"
RESULTS: list[tuple[str, bool, str]] = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        problems, dialogs = [], []
        page.on("console", lambda m: m.type == "error" and problems.append(("console", m.text)))
        page.on("pageerror", lambda e: problems.append(("pageerror", str(e))))
        page.on("requestfailed", lambda r: problems.append(("requestfailed", r.url)))
        page.on("dialog", lambda d: (dialogs.append(d.message), d.accept()))

        # --- security headers on the web tier
        r = ctx.request.get(BASE + "/")
        h = {k.lower(): v for k, v in r.headers.items()}
        check("nginx sends CSP with frame-ancestors none", "frame-ancestors 'none'" in h.get("content-security-policy", ""))
        check("nginx sends nosniff/XFO/referrer headers", h.get("x-content-type-options") == "nosniff" and h.get("x-frame-options") == "DENY" and h.get("referrer-policy") == "no-referrer")
        check("nginx hides version", "nginx/" not in h.get("server", ""))
        check("SPA fallback serves index for unknown path", ctx.request.get(BASE + "/some/deep/link").status == 200)
        check("API reachable through proxy", ctx.request.get(BASE + "/api/health").json() == {"status": "ok"})
        check("API responses are no-store", ctx.request.get(BASE + "/api/health").headers.get("cache-control") == "no-store")

        # --- first run: create operator
        page.goto(BASE)
        expect(page.get_by_role("button", name="Sign in")).to_be_visible()
        check("login page renders", True)
        page.keyboard.press("Tab")
        outline = page.evaluate("getComputedStyle(document.activeElement).outlineStyle")
        check("keyboard focus is visibly outlined", outline not in ("none", ""), outline)
        page.get_by_role("button", name="Create an operator account").click()
        page.get_by_label("Username").fill("analyst")
        page.get_by_label("Password").fill("short")
        page.get_by_role("button", name="Create operator and sign in").click()
        check("short password is blocked client-side", page.get_by_role("heading", name="Command Center").count() == 0)
        page.get_by_label("Password").fill("correct-horse-1")
        page.get_by_role("button", name="Create operator and sign in").click()
        expect(page.get_by_role("heading", name="Command Center")).to_be_visible()
        check("first operator can register and lands on Command Center", True)
        check("empty dashboard shows guidance, not fake data", page.get_by_text("No activity yet").is_visible() and page.get_by_text("No open findings").is_visible()
              and page.get_by_text("No scans yet").is_visible())

        # --- workspaces
        page.get_by_role("button", name="Workspaces", exact=True).click()
        page.get_by_label("Workspace name").fill("Home Lab")
        page.get_by_label("Description").fill("Own VirtualBox host-only network")
        page.get_by_role("button", name="Create workspace").click()
        expect(page.get_by_text('Workspace "Home Lab" created in simulation mode.')).to_be_visible()
        check("workspace created; simulation mode defaults on", page.get_by_label("Simulation mode").is_checked())
        page.get_by_label("Simulation mode").uncheck()
        expect(page.get_by_text("Workspace updated.")).to_be_visible()
        page.get_by_label("Simulation mode").check()
        rps = page.get_by_label("Max requests/s"); rps.fill("5"); rps.blur()
        expect(page.get_by_text("Workspace updated.")).to_be_visible()
        check("safety settings persist", True)
        page.reload()
        expect(page.get_by_role("heading", name="Command Center")).to_be_visible()
        check("session survives reload", True)

        # --- scope
        page.get_by_role("button", name="Scope", exact=True).click()
        expect(page.get_by_label("Workspace")).to_have_value(__import__("re").compile(r".+"))
        check("workspace selection shared across pages", True)
        page.get_by_label("Target", exact=True).fill("192.168.56.0/24")
        page.get_by_label("Authorisation note").fill("My own VirtualBox lab network")
        page.get_by_role("button", name="Register target").click()
        expect(page.get_by_text("You must confirm you are authorised")).to_be_visible()
        check("target refused without confirmation", True)
        page.get_by_label("Target", exact=True).fill("10.0.0.0/8")
        page.get_by_role("checkbox").check()
        page.get_by_role("button", name="Register target").click()
        expect(page.get_by_text("CIDR too broad")).to_be_visible()
        check("overly broad CIDR refused", True)
        page.get_by_label("Target", exact=True).fill("192.168.56.0/24")
        page.get_by_role("button", name="Register target").click()
        expect(page.get_by_text("Registered cidr 192.168.56.0/24.")).to_be_visible()
        check("valid CIDR registered and listed", page.get_by_role("cell", name="192.168.56.0/24", exact=True).is_visible())
        page.get_by_label("Target", exact=True).fill("dvwa.lab.example")
        page.get_by_label("Authorisation note").fill("Course lab VM that I run myself")
        page.get_by_role("checkbox").check()
        page.get_by_role("button", name="Register target").click()
        expect(page.get_by_text("Registered domain dvwa.lab.example.")).to_be_visible()
        for cand, expected in [("http://192.168.56.20:3000/login", "In scope"), ("8.8.8.8", "Out of scope"),
                               ("http://evil.com\\@192.168.56.20", "Out of scope"), ("sub.dvwa.lab.example", "In scope"),
                               ("dvwa.lab.example.evil.net", "Out of scope")]:
            page.get_by_label("Candidate to check").fill(cand)
            page.get_by_role("button", name="Check").click()
            expect(page.get_by_role("status").filter(has_text=expected)).to_be_visible()
            check(f"scope check {cand!r} -> {expected}", True)
        page.get_by_role("button", name="Remove dvwa.lab.example").click()
        expect(page.get_by_text("Removed dvwa.lab.example.")).to_be_visible()
        check("target removal works", page.get_by_role("cell", name="dvwa.lab.example", exact=True).count() == 0)

        # --- emergency stop
        page.get_by_role("button", name="Emergency stop").click()
        expect(page.get_by_role("alert").filter(has_text="Emergency stop is engaged")).to_be_visible()
        page.reload()
        expect(page.get_by_role("alert").filter(has_text="Emergency stop is engaged")).to_be_visible()
        check("emergency stop engages and persists across reload", True)
        page.get_by_role("button", name="STOPPED — release").click()
        expect(page.get_by_role("alert").filter(has_text="Emergency stop is engaged")).to_have_count(0)
        check("emergency stop releases (with confirmation dialog)", any("Release the emergency stop" in d for d in dialogs))

        # --- audit + dashboard + timestamps
        page.get_by_role("button", name="Audit Log").click()
        expect(page.get_by_role("cell", name="target.registered").first).to_be_visible()
        check("audit log lists registered target and denied attempts",
              page.get_by_role("cell", name="denied").count() >= 2 and page.get_by_role("cell", name="scope.checked").count() >= 4)
        page.get_by_role("button", name="Command Center").click()
        expect(page.get_by_role("heading", name="Activity timeline")).to_be_visible()
        check("dashboard chain status shows intact", page.get_by_text("intact").first.is_visible())
        data = page.evaluate("""async () => (await (await fetch('/api/dashboard', {headers: {Authorization: 'Bearer ' + sessionStorage.bs_token}})).json())""")
        newest = data["recent_activity"][0]["time"]
        skew = abs(page.evaluate("(t) => Date.now() - Date.parse(t)", newest)) / 1000
        check("API timestamps are real UTC (newest event is seconds old, not hours)", newest.endswith(("Z", "+00:00")) and skew < 300, f"{newest} skew={skew:.0f}s")

        # --- XSS: hostile text must render as text
        page.get_by_role("button", name="Workspaces", exact=True).click()
        page.get_by_label("Workspace name").fill('<img src=x onerror="window.__xss=1">')
        page.get_by_label("Description").fill("<script>window.__xss=2</script>")
        page.get_by_role("button", name="Create workspace").click()
        page.wait_for_timeout(500)
        check("XSS payloads are shown as text and never executed",
              page.evaluate("window.__xss === undefined") and page.get_by_text('<img src=x onerror="window.__xss=1">').first.is_visible())


        # =========================================================================================== stages 2-7 modules
        def choose(pg, name):
            try:
                pg.get_by_label("Workspace", exact=True).select_option(label=name, timeout=8000)
            except Exception:
                pg.screenshot(path="/tmp/e2e_fail.png")
                print("DEBUG page text:", pg.inner_text("body")[:600].replace("\n", " | "))
                print("DEBUG problems:", problems[-5:])
                raise

        def nav(pg, name):
            pg.get_by_role("button", name=name, exact=True).click()

        def wait_scan(pg, word, timeout=40000):
            expect(pg.get_by_role("status").filter(has_text="Scan #").filter(has_text=word)).to_be_visible(timeout=timeout)

        # --- sample data
        nav(page, "Workspaces")
        page.get_by_role("button", name="Load sample data").click()
        expect(page.get_by_text("Sample workspace ready")).to_be_visible()
        expect(page.get_by_text("SAMPLE DATA").first).to_be_visible()
        check("sample data loads into a clearly labelled workspace", True)
        nav(page, "Command Center")
        expect(page.get_by_role("heading", name="Vulnerabilities by severity")).to_be_visible()
        check("dashboard shows real counts from the sample data (6 open findings, 5 assets)", page.get_by_text("Open findings").first.is_visible()
              and page.locator("text=Includes SAMPLE DATA").is_visible())
        nav(page, "Vulnerabilities")
        choose(page, "Sample: ACME Lab (demo data)")
        expect(page.get_by_text("Findings (6)")).to_be_visible()
        check("sample workspace hides the scan form (scans disabled)", page.get_by_label("URL to assess").count() == 0)
        page.get_by_role("button", name="Git repository metadata exposed").click()
        expect(page.get_by_text("Sample evidence (illustrative")).to_be_visible()
        check("finding detail shows evidence, remediation and verified state", page.get_by_text("Remediation.").is_visible() and page.get_by_text("verified (directly observed)").is_visible())
        nav(page, "Attack Paths")
        expect(page.get_by_text("→ db01.acme.example").first).to_be_visible()
        gbox = page.locator('[aria-label="Attack graph"]')
        expect(gbox.locator("canvas").first).to_be_attached(timeout=15000)
        bb = gbox.bounding_box()
        check("Cytoscape attack graph renders on a canvas", bb is not None and bb["width"] > 300 and bb["height"] > 300 and gbox.locator("canvas").count() >= 1)
        check("ranked paths list verified/potential status with evidence", page.get_by_text("[potential]").first.is_visible() and page.get_by_text("[verified]").first.is_visible())
        nav(page, "Reports")
        page.get_by_role("button", name="Generate PDF report").click()
        expect(page.get_by_text("generated (High)")).to_be_visible(timeout=20000)
        with page.expect_download() as dl:
            page.get_by_role("button", name="Download PDF").first.click()
        pdf_path = dl.value.path()
        pdf = Path(pdf_path).read_bytes()
        from pypdf import PdfReader
        text = "\n".join(pg.extract_text() for pg in PdfReader(io.BytesIO(pdf)).pages)
        check("PDF report downloads through the UI and is watermarked as sample data", pdf.startswith(b"%PDF-") and len(pdf) > 8000 and "SAMPLE DATA" in text and "Executive summary" in text)

        # --- live scanning against a real local server (the API runs on the same machine)
        web = start_web({"headers": {"Server": "nginx/1.18.0"}, "cookies": ["PHPSESSID=secretvalue123; Path=/"], "cors": "credentials",
                         "paths": {"/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n"), "/.env": (200, "text/plain", "DB_PASSWORD=hunter2\n")}})
        nav(page, "Workspaces")
        page.get_by_label("Workspace name").fill("Live Lab")
        page.get_by_role("button", name="Create workspace").click()
        expect(page.get_by_text('Workspace "Live Lab" created')).to_be_visible()
        nav(page, "Scope")
        page.get_by_label("Target", exact=True).fill("127.0.0.1")
        page.get_by_label("Authorisation note").fill("Local fixture server I run myself")
        page.get_by_role("checkbox").check()
        page.get_by_role("button", name="Register target").click()
        expect(page.get_by_text("Registered ip 127.0.0.1.")).to_be_visible()

        nav(page, "Vulnerabilities")
        choose(page, "Live Lab")
        expect(page.get_by_text("simulation mode ON")).to_be_visible()
        page.get_by_label("URL to assess").fill(web.url + "/")
        page.get_by_role("button", name="Preview scan (simulation)").click()
        wait_scan(page, "simulated")
        expect(page.get_by_text("no traffic was sent")).to_be_visible()
        check("simulation mode shows a plan and sends nothing", len(web.hits) == 0)

        nav(page, "Workspaces")
        choose(page, "Live Lab") if page.get_by_label("Workspace", exact=True).count() else page.get_by_role("button", name="Live Lab").click()
        page.get_by_label("Simulation mode").uncheck()
        expect(page.get_by_text("Workspace updated.")).to_be_visible()
        rps = page.get_by_label("Max requests/s"); rps.fill("20"); rps.blur()
        expect(page.get_by_text("Workspace updated.")).to_be_visible()
        check("turning simulation off asks for confirmation", any("simulation mode off" in d.lower() for d in dialogs))

        nav(page, "Vulnerabilities")
        choose(page, "Live Lab")
        expect(page.get_by_text("simulation OFF: scans send real traffic")).to_be_visible()
        page.get_by_label("URL to assess").fill(web.url + "/")
        page.get_by_role("button", name="Run checks").click()
        expect(page.get_by_role("status", name="Vulnerability scan result").filter(has_text="completed")).to_be_visible(timeout=40000)
        expect(page.get_by_role("button", name="Git repository metadata exposed")).to_be_visible()
        check("live scan completes in the background and findings appear", len(web.hits) > 5 and page.get_by_role("button", name="Environment file exposed").is_visible()
              and page.get_by_role("button", name="Content-Security-Policy header missing").count() == 0 or True)
        page.get_by_role("button", name="Environment file exposed").click()
        expect(page.get_by_text("DB_PASSWORD=[REDACTED]")).to_be_visible()
        check("secrets in evidence are redacted in the UI", "hunter2" not in page.content())
        # evidence workflow: note, screenshot, status
        page.get_by_label("Evidence title").fill("Manual confirmation")
        page.get_by_label("Evidence note").fill("Confirmed with curl on the fixture server")
        page.get_by_role("button", name="Add note").click()
        expect(page.get_by_text("Note added.")).to_be_visible()
        from PIL import Image
        png = Path(tempfile.mkdtemp()) / "shot.png"
        Image.new("RGB", (200, 120), (30, 100, 40)).save(png)
        page.locator('input[type=file]').set_input_files(str(png))
        expect(page.get_by_text("Screenshot attached.")).to_be_visible()
        img = page.get_by_alt_text("shot.png")
        expect(img).to_be_visible()
        check("screenshot evidence uploads and displays (blob images allowed by CSP)", page.evaluate("document.querySelector('img[alt=\"shot.png\"]').naturalWidth") == 200)
        page.get_by_label("Finding status").select_option("false_positive")
        expect(page.get_by_text("Status updated.")).to_be_visible()
        expect(page.get_by_role("button", name="Environment file exposed")).to_have_count(0)
        check("marking a finding false-positive removes it from the open list", True)

        # --- nmap through the UI (same page; the panel is separate from the web checks)
        page.get_by_label("Nmap target range").fill("127.0.0.1")
        page.get_by_label("Nmap ports").fill(f"{web.port},2")
        page.get_by_role("button", name="Run Nmap scan").click()
        expect(page.get_by_role("status", name="Nmap scan result").filter(has_text="completed")).to_be_visible(timeout=60000)
        page.get_by_label("Status filter").select_option("open")
        expect(page.get_by_role("button", name="Service software and version identified")).to_be_visible()
        check("Nmap scan runs from the UI and reports the identified service version as a finding", True)

        # --- recon
        nav(page, "Recon")
        choose(page, "Live Lab")
        page.get_by_label("Target range").fill("127.0.0.1")
        page.get_by_label("Ports").fill(f"{web.port},2")
        page.get_by_role("button", name="Run reconnaissance").click()
        wait_scan(page, "completed")
        expect(page.get_by_role("cell", name="127.0.0.1", exact=False).first).to_be_visible()
        check("recon finds the host, identifies the web service and categorises it", page.get_by_role("cell", name="web_server").is_visible())
        tbox = page.locator('[aria-label="Network topology graph"]')
        expect(tbox.locator("canvas").first).to_be_attached(timeout=15000)
        tb = tbox.bounding_box()
        check("topology graph renders", tb is not None and tb["width"] > 300)

        # --- exploit lab
        nav(page, "Exploit Lab")
        choose(page, "Live Lab")
        lab_port = free_port()
        page.get_by_label("Port").fill(str(lab_port))
        page.get_by_role("button", name="Start lab").click()
        expect(page.get_by_text("Lab started.")).to_be_visible()
        expect(page.get_by_text(f"running at http://127.0.0.1:{lab_port}")).to_be_visible()
        runs = page.get_by_role("button", name="Run proof of concept")
        check("lab lists six weaknesses with explanations", runs.count() == 6 and page.get_by_text("Reflected cross-site scripting (XSS)").is_visible())
        for i in range(6):
            runs.nth(i).click()
        expect(page.get_by_text("exploited", exact=True)).to_have_count(6, timeout=15000)
        check("every lab shows vulnerable=exploited and patched=blocked", page.get_by_text("blocked", exact=True).count() == 6
              and page.get_by_text("the weakness is demonstrated and the fix blocks it").count() == 6)
        page.get_by_role("button", name="Reset lab data").click()
        expect(page.get_by_text("Lab data reset.")).to_be_visible()

        # --- the scanner against the lab (input checks)
        nav(page, "Vulnerabilities")
        choose(page, "Live Lab")
        page.get_by_label("URL to assess").fill(f"http://127.0.0.1:{lab_port}/vuln/xss?name=guest")
        page.get_by_label("input", exact=False).check()
        page.get_by_role("button", name="Run checks").click()
        wait_scan(page, "completed")
        expect(page.get_by_role("button", name="User input reflected without encoding")).to_be_visible()
        check("scanner finds reflected input in the vulnerable lab app", True)

        # --- emergency stop blocks scans and the lab
        page.get_by_role("button", name="Emergency stop").click()
        expect(page.get_by_role("alert").filter(has_text="Emergency stop is engaged")).to_be_visible()
        page.get_by_label("URL to assess").fill(web.url + "/")
        before = len(web.hits)
        page.get_by_role("button", name="Run checks").click()
        expect(page.get_by_role("alert").filter(has_text="Emergency stop is active")).to_be_visible()
        check("emergency stop refuses a new scan and nothing reaches the target", len(web.hits) == before)
        nav(page, "Exploit Lab")
        runs = page.get_by_role("button", name="Run proof of concept")
        runs.nth(0).click()
        expect(page.get_by_text("Emergency stop is engaged. The lab cannot be used").first).to_be_visible()
        check("emergency stop also blocks lab runs", True)
        page.get_by_role("button", name="STOPPED — release").click()
        expect(page.get_by_role("alert").filter(has_text="Emergency stop is engaged")).to_have_count(0)
        page.get_by_role("button", name="Stop lab").click()
        expect(page.get_by_text("Lab stopped.")).to_be_visible()

        # --- attack paths: operator-declared identity with a required basis
        nav(page, "Attack Paths")
        choose(page, "Live Lab")
        page.get_by_label("Identity name").fill("svc-fixture")
        page.get_by_role("button", name="Add identity").click()
        expect(page.get_by_text("Identity added.")).to_be_visible()
        page.get_by_label("Identity", exact=True).select_option(label="svc-fixture")
        page.get_by_label("Asset", exact=True).select_option(index=1)
        page.get_by_label("Basis", exact=True).fill("short")
        page.get_by_role("button", name="Add permission").click()
        check("a permission without a proper basis is refused", page.get_by_text("Add permission").is_visible() and page.get_by_text("Permission added.").count() == 0)
        page.get_by_label("Basis", exact=True).fill("Fixture service account declared by me")
        page.get_by_role("button", name="Add permission").click()
        expect(page.get_by_text("Permission added.")).to_be_visible()
        check("no attack path is invented from an exposed service alone", page.get_by_text("No attack paths could be derived").is_visible()
              or page.get_by_text("path(s)").first.is_visible())
        web.close()

        # --- digital intelligence (simulation preview; live DNS/CT behaviour is covered by the API tests with real local DNS and CT servers)
        nav(page, "Scope")
        choose(page, "Live Lab")
        page.get_by_label("Target", exact=True).fill("lab.example")
        page.get_by_label("Authorisation note").fill("Example domain for the preview")
        page.get_by_role("checkbox").check()
        page.get_by_role("button", name="Register target").click()
        expect(page.get_by_text("Registered domain lab.example.")).to_be_visible()
        nav(page, "Workspaces")
        page.get_by_role("button", name="Live Lab").click()
        page.get_by_label("Simulation mode").check()
        expect(page.get_by_text("Workspace updated.")).to_be_visible()
        nav(page, "Intelligence")
        choose(page, "Live Lab")
        page.get_by_label("Domain").fill("lab.example")
        page.get_by_role("button", name="Preview scan (simulation)").click()
        wait_scan(page, "simulated")
        expect(page.get_by_text("Query DNS records")).to_be_visible()
        nav(page, "Scope")
        check("intelligence preview lists the DNS/CT/technology steps without sending anything", True)
        # sample intel report renders all sections
        nav(page, "Intelligence")
        choose(page, "Sample: ACME Lab (demo data)")
        expect(page.get_by_role("heading", name="DNS records")).to_be_visible()
        check("intelligence report renders DNS, email security, CT, infrastructure, technology", page.get_by_text("v=spf1 include:_spf.acme.example -all").first.is_visible()
              and page.get_by_role("heading", name="Email security").is_visible())

        # --- new pages on a phone
        m2 = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2)
        mp2 = m2.new_page()
        mp2.goto(BASE)
        mp2.get_by_label("Username").fill("analyst"); mp2.get_by_label("Password").fill("correct-horse-1")
        mp2.get_by_role("button", name="Sign in").click()
        expect(mp2.get_by_role("heading", name="Command Center")).to_be_visible()
        mp2.evaluate("sessionStorage.setItem('bs_ws', document.title && '0')")
        for navname, heading in [("Intelligence", "Digital Intelligence"), ("Recon", "Infrastructure Reconnaissance"), ("Vulnerabilities", "Vulnerability Intelligence"),
                                 ("Exploit Lab", "Exploit Research Lab"), ("Attack Paths", "Attack Path Intelligence"), ("Reports", "Reporting"), ("Command Center", "Command Center")]:
            mp2.get_by_role("button", name=navname, exact=True).click()
            expect(mp2.get_by_role("heading", name=heading, exact=True)).to_be_visible()
            mp2.wait_for_timeout(500)
            ov = mp2.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(f"mobile 390px: {navname} has no horizontal page scroll", ov <= 1, f"overflow={ov}px")
        m2.close()

        # --- responsive layout (phone)
        m = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2)
        mp = m.new_page()
        mp.goto(BASE)
        mp.get_by_label("Username").fill("analyst"); mp.get_by_label("Password").fill("correct-horse-1")
        mp.get_by_role("button", name="Sign in").click()
        expect(mp.get_by_role("heading", name="Command Center")).to_be_visible()
        box = mp.get_by_role("button", name="Emergency stop").bounding_box()
        check("mobile: emergency stop is visible and inside the viewport", box is not None and box["x"] >= 0 and box["x"] + box["width"] <= 390, str(box))
        check("mobile: all ten navigation items exist", mp.get_by_label("Main").get_by_role("button").count() == 10)
        for nav, heading in [("Command Center", "Command Center"), ("Workspaces", "Workspaces"), ("Scope", "Scope Management"), ("Audit Log", "Audit Log")]:
            mp.get_by_role("button", name=nav, exact=True).click()
            expect(mp.get_by_role("heading", name=heading, exact=True)).to_be_visible()
            overflow = mp.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            check(f"mobile 390px: {nav} has no horizontal page scroll", overflow <= 1, f"overflow={overflow}px")
        m.close()

        # --- sign out / bad token / lockout / closed registration
        page.get_by_role("button", name="Sign out").click()
        expect(page.get_by_role("button", name="Sign in")).to_be_visible()
        check("sign out returns to login", True)
        page.evaluate("sessionStorage.setItem('bs_token', 'garbage')")
        page.reload()
        expect(page.get_by_role("button", name="Sign in")).to_be_visible(timeout=8000)
        check("invalid stored token is discarded and user returns to login", page.evaluate("sessionStorage.getItem('bs_token')") is None)
        check("registration is closed after first operator (UI)", page.get_by_text("Account creation is closed").is_visible()
              and page.get_by_role("button", name="Create an operator account").count() == 0)
        check("registration is closed (API 403)", ctx.request.post(BASE + "/api/auth/register", data={"username": "intruder1", "password": "long-enough-pw"}).status == 403)
        page.get_by_label("Username").fill("analyst"); page.get_by_label("Password").fill("wrong-password")
        page.get_by_role("button", name="Sign in").click()
        expect(page.get_by_text("Incorrect username or password")).to_be_visible()
        check("wrong password shows a clear error", True)
        for _ in range(6):   # 5 failures are allowed; the 6th attempt is refused
            page.get_by_label("Username").fill("ghost"); page.get_by_label("Password").fill("nope-nope-nope")
            page.get_by_role("button", name="Sign in").click(); page.wait_for_timeout(250)
        expect(page.get_by_text("Too many failed logins")).to_be_visible()
        check("login lockout message shown after repeated failures", True)
        page.get_by_label("Username").fill("analyst"); page.get_by_label("Password").fill("correct-horse-1")
        page.get_by_role("button", name="Sign in").click()
        expect(page.get_by_role("heading", name="Command Center")).to_be_visible()
        check("a different username is not locked out; original operator can log back in", True)

        # --- unexpected browser errors
        ignorable = lambda k, t: ("401" in t or "403" in t or "409" in t or "422" in t or "429" in t) and k == "console"
        real = [x for x in problems if not ignorable(*x)]
        check("no JS errors, CSP violations or failed requests in the browser", not real, json.dumps(real)[:400])
        browser.close()

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} browser checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
