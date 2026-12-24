"""Nmap integration, tested with the real nmap binary against local servers."""
import socket
import subprocess
import threading
import time

import pytest

from app import config
from app.models import SystemState, Target
from app.modules import nmapscan
from .fixtures import start_web
from .test_scans import findings, rules, run_scan, setup_ws, web  # noqa: F401  (web is a fixture)

pytestmark = pytest.mark.skipif(not nmapscan.capabilities()["available"], reason="nmap is not installed")


@pytest.fixture(autouse=True)
def inline(monkeypatch):
    monkeypatch.setattr(config.settings, "scan_inline", True)


@pytest.fixture()
def ftp_server():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(10)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.sendall(b"220 ProFTPD 1.3.5 Server (fixture) [127.0.0.1]\r\n")
                c.settimeout(1)
                try:
                    c.recv(100)
                except OSError:
                    pass
            finally:
                c.close()

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    srv.close()


def nmap_procs() -> bool:
    """True if an nmap process started by BLACKSITE is still alive (matches the executable name, not any command that merely mentions it)."""
    out = subprocess.run(["ps", "-axww", "-o", "args="], capture_output=True, text=True).stdout
    return any(line.split() and line.split()[0].endswith("nmap") and "blacksite-nmap-" in line for line in out.splitlines())


# ------------------------------------------------------------------------------------------------ unit
def test_command_line_is_safe_by_construction():
    args = nmapscan.build_args("/usr/bin/nmap", ["10.0.0.1", "10.0.0.2"], [22, 80], ["banner", "http-title"], 7, 120, "/tmp/x.xml")
    assert args[:4] == ["/usr/bin/nmap", "-sT", "-sV", "--version-light"] and "-Pn" in args and "-n" in args
    assert args[args.index("--max-rate") + 1] == "7" and args[args.index("--script") + 1] == "banner,http-title" and args[args.index("-p") + 1] == "22,80"
    for banned in ("-A", "-O", "-sS", "-sU", "-sN", "-sF", "-sX", "--traceroute", "-T5", "-sC", "--script=vuln", "--script-args"):
        assert banned not in args
    assert not any(a in ("vuln", "exploit", "intrusive", "brute", "dos", "auth", "default") for a in args)
    assert args[-2:] == ["10.0.0.1", "10.0.0.2"]
    assert "--script" not in nmapscan.build_args("n", ["10.0.0.1"], [80], [], 1, 60, "/tmp/x.xml")


def test_safe_script_list_contains_no_dangerous_scripts():
    assert not {s for s in nmapscan.SAFE_SCRIPTS if any(w in s for w in ("brute", "exploit", "vuln", "dos", "enum", "smb-", "ftp-anon"))}


XML = """<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun version="7.94">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4" conf="10"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="Apache httpd" version="2.4.49" conf="8"/>
<script id="sslv2" output="SSLv2 supported&#10;  ciphers:"/><script id="http-methods" output="Supported Methods: GET HEAD&#10;Potentially risky methods: TRACE"/></port>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port></ports></host>
<host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host></nmaprun>"""


def test_parse_and_analyse_crafted_output():
    version, hosts = nmapscan.parse_xml(XML)
    assert version == "7.94" and len(hosts) == 1 and [s["port"] for s in hosts[0]["services"]] == [21, 443]
    ftp, https = hosts[0]["services"]
    assert [f["rule"] for f in nmapscan.analyse_service(ftp)] == ["nmap.version.disclosed", "nmap.service.cleartext"]
    assert nmapscan.analyse_service(ftp)[0]["confidence"] == 100 and "vsftpd 2.3.4" in nmapscan.analyse_service(ftp)[0]["detail"]
    got = {f["rule"] for f in nmapscan.analyse_service(https)}
    assert got == {"nmap.version.disclosed", "nmap.tls.sslv2", "http.methods.unsafe"}       # tunnel=ssl: no cleartext finding


def test_hostile_xml_is_rejected():
    for bad in ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><nmaprun>&b;</nmaprun>',
                '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>', "not xml at all", ""):
        with pytest.raises(nmapscan.NetError):
            nmapscan.parse_xml(bad)


# ------------------------------------------------------------------------------------------------ API behaviour
def test_capabilities_endpoint(client, auth):
    r = client.get("/api/capabilities", headers=auth).json()["nmap"]
    assert r["available"] and "Nmap" in r["version"] and "banner" in r["safe_scripts"]
    assert client.get("/api/capabilities").status_code == 401


def test_simulation_shows_exact_command_and_sends_nothing(client, auth, web):
    srv = web({})
    ws = setup_ws(client, auth, ["127.0.0.1"], sim=True, rps=5)
    s = run_scan(client, auth, ws, "nmap", "127.0.0.1", ports=[srv.port])
    plan = " ".join(s["summary"]["plan"])
    assert s["status"] == "simulated" and "-sT" in plan and "--max-rate 5" in plan and f"-p {srv.port}" in plan and "no raw packets" in plan
    assert srv.hits == []


def test_refusals(client, auth, monkeypatch):
    ws = setup_ws(client, auth, ["127.0.0.1", "8.8.8.0/24", "10.0.0.0/24"])
    assert "safe Nmap scripts" in run_scan(client, auth, ws, "nmap", "127.0.0.1", expect=422, scripts=["vuln"])["detail"]
    assert "safe Nmap scripts" in run_scan(client, auth, ws, "nmap", "127.0.0.1", expect=422, scripts=["http-title", "http-brute"])["detail"]
    assert "safe Nmap scripts" in run_scan(client, auth, ws, "nmap", "127.0.0.1", expect=422, scripts="banner")["detail"]
    assert "private and loopback" in run_scan(client, auth, ws, "nmap", "8.8.8.0/24", expect=422)["detail"]
    assert "not inside a registered scope" in run_scan(client, auth, ws, "nmap", "10.0.1.0/24", expect=422)["detail"]
    assert "domains" in run_scan(client, auth, ws, "nmap", "example.com", expect=422)["detail"]
    monkeypatch.setattr(config.settings, "nmap_path", "/nonexistent/nmap")
    assert "not installed" in run_scan(client, auth, ws, "nmap", "127.0.0.1", expect=422)["detail"]


def test_live_scan_identifies_web_service_and_version(client, auth, web):
    srv = web({"headers": {"Server": "nginx/1.18.0"}})
    ws = setup_ws(client, auth, ["127.0.0.1"], rps=20, timeout=5)
    s = run_scan(client, auth, ws, "nmap", "127.0.0.1", ports=[srv.port, 2])
    assert s["status"] == "completed", s
    assert s["summary"]["hosts_up"] == 1 and s["summary"]["open_ports"] == 1 and "Nmap" in s["summary"]["nmap"] or s["summary"]["nmap"]
    a = client.get(f"/api/workspaces/{ws}/assets", headers=auth).json()[0]
    d = client.get(f"/api/workspaces/{ws}/assets/{a['id']}", headers=auth).json()
    svc = d["services"][0]
    assert a["category"] == "web_server" and svc["port"] == srv.port and svc["is_http"] and "nginx" in svc["banner"].lower()
    f = [x for x in findings(client, auth, ws) if x["rule_id"] == "nmap.version.disclosed"][0]
    full = client.get(f"/api/workspaces/{ws}/findings/{f['id']}", headers=auth).json()
    assert "nginx" in f["location"] + full["description"].lower() and full["evidence"][0]["kind"] == "nmap" and "open" in full["evidence"][0]["content"]
    assert f["verified"] and f["severity"] == "info"
    again = run_scan(client, auth, ws, "nmap", "127.0.0.1", ports=[srv.port, 2])
    assert again["summary"]["findings_new"] == 0                       # deduplicated like every other scan


def test_nmap_and_web_checks_do_not_duplicate_the_same_weakness(client, auth, web):
    srv = web({"allow": "GET, HEAD, OPTIONS, TRACE"})
    ws = setup_ws(client, auth, ["127.0.0.1"], rps=20, timeout=5)
    run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["methods"])
    run_scan(client, auth, ws, "nmap", "127.0.0.1", ports=[srv.port], scripts=["http-methods"])
    methods = [f for f in findings(client, auth, ws) if f["rule_id"] == "http.methods.unsafe"]
    assert len(methods) == 1 and methods[0]["location"] == srv.url          # one finding, recorded by both tools


def test_cleartext_ftp_is_reported(client, auth, ftp_server):
    ws = setup_ws(client, auth, ["127.0.0.1"], rps=20, timeout=5)
    s = run_scan(client, auth, ws, "nmap", "127.0.0.1", ports=[ftp_server], scripts=["banner"])
    assert s["status"] == "completed", s
    assert {"nmap.service.cleartext", "nmap.version.disclosed"} <= rules(client, auth, ws)
    f = [x for x in findings(client, auth, ws) if x["rule_id"] == "nmap.service.cleartext"][0]
    assert f["severity"] == "medium" and f["verified"]


def test_no_live_hosts_completes_without_running_nmap(client, auth, monkeypatch):
    ws = setup_ws(client, auth, ["127.0.0.1"], rps=20)
    called = []
    monkeypatch.setattr(nmapscan.subprocess, "Popen", lambda *a, **k: called.append(1))
    monkeypatch.setattr(nmapscan.recon, "DISCOVERY_PORTS", [])          # nothing to probe -> nobody is "alive"
    s = run_scan(client, auth, ws, "nmap", "127.0.0.1", ports=[80])
    assert s["status"] == "completed" and s["summary"]["hosts_up"] == 0 and called == []


# ------------------------------------------------------------------------------------------------ enforcement while nmap runs
def _slow(client, auth, rps=1):
    ws = setup_ws(client, auth, ["127.0.0.1"], rps=rps, timeout=5)
    return ws, dict(ports=list(range(2000, 2100)), scripts=[], discovery=False)      # 100 closed ports at --max-rate 1 ~ 100 s


def test_emergency_stop_kills_a_running_nmap(client, auth, engine):
    from sqlalchemy.orm import sessionmaker
    ws, params = _slow(client, auth)

    def stop_soon():
        time.sleep(2.5)
        with sessionmaker(bind=engine)() as s:
            s.add(SystemState(emergency_stop=True)); s.commit()

    threading.Thread(target=stop_soon, daemon=True).start()
    t0 = time.monotonic()
    s = run_scan(client, auth, ws, "nmap", "127.0.0.1", **params)
    assert s["status"] == "stopped" and "Emergency stop" in s["error"] and time.monotonic() - t0 < 15
    time.sleep(0.5)
    assert not nmap_procs(), "nmap must not keep running after the emergency stop"


def test_removing_scope_kills_a_running_nmap(client, auth, engine):
    from sqlalchemy.orm import sessionmaker
    ws, params = _slow(client, auth)

    def drop_scope():
        time.sleep(2.5)
        with sessionmaker(bind=engine)() as s:
            s.query(Target).delete(); s.commit()

    threading.Thread(target=drop_scope, daemon=True).start()
    t0 = time.monotonic()
    s = run_scan(client, auth, ws, "nmap", "127.0.0.1", **params)
    assert s["status"] == "failed" and "no longer in the authorised scope" in s["error"] and time.monotonic() - t0 < 15
    time.sleep(0.5)
    assert not nmap_procs()


def test_wall_clock_limit_kills_nmap(client, auth, monkeypatch):
    monkeypatch.setattr(config.settings, "nmap_max_seconds", 2)
    ws, params = _slow(client, auth)
    s = run_scan(client, auth, ws, "nmap", "127.0.0.1", **params)
    assert s["status"] == "failed" and "time limit" in s["error"]
    time.sleep(0.5)
    assert not nmap_procs()
