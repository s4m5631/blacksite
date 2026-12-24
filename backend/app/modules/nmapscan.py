"""Nmap integration: service/version detection plus a short allow-list of SAFE scripts, inside the same guardrails as every other scan.

What is (and is not) allowed:
* always `-sT -Pn`: ordinary TCP connects, never raw packets or stealth scans, whatever privileges the server has;
* BLACKSITE's own guarded discovery finds live hosts first (when requested) and only those are given to Nmap;
* only scripts from SAFE_SCRIPTS can be selected; the `vuln`, `exploit`, `intrusive`, `brute`, `dos` and `auth` categories can never be used;
* no OS detection, no `-A`, no traceroute, no UDP, no DNS lookups (`-n`);
* the command is built from validated values and run without a shell; the workspace rate limit becomes `--max-rate`;
* while Nmap runs, the emergency stop and the scope are re-checked every ~2 s and Nmap is killed if either fails.
Nmap itself must be installed on the server (it is not bundled).
"""
import ipaddress
import os
import shlex
import shutil
# subprocess runs one fixed binary with a validated argument list and never through a shell
import subprocess  # nosec B404
import tempfile
import time
from functools import lru_cache

from defusedxml import ElementTree as ET

from ..config import settings
from ..net import NetError, tcp_probe
from ..opctx import OperationStopped
from ..scans import ScanKind, ScanRefused, register
from ..scope import ScopeError, check_scope
from ..store import add_finding, printable, upsert_asset, upsert_service
from . import recon

SAFE_SCRIPTS = ["banner", "http-title", "http-methods", "http-server-header", "ssl-cert", "sslv2", "ssh-hostkey"]
CLEARTEXT = {"telnet", "ftp", "tftp", "login", "shell", "exec"}      # Nmap names for telnet/ftp/tftp/rlogin/rsh/rexec
MAX_XML_BYTES = 8_000_000


def binary() -> str | None:
    return settings.nmap_path or shutil.which("nmap")


@lru_cache(maxsize=8)
def _version(path: str) -> str | None:
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)  # nosec B603
        return out.stdout.splitlines()[0].strip() if out.returncode == 0 and out.stdout else None
    except (OSError, subprocess.SubprocessError):
        return None


def capabilities() -> dict:
    path = binary()
    ver = _version(path) if path else None
    return {"available": ver is not None, "version": ver, "safe_scripts": SAFE_SCRIPTS}


def build_args(exe: str, hosts: list[str], ports: list[int], scripts: list[str], max_rate: int, host_timeout: int, xml_path: str) -> list[str]:
    """Every value comes from validation: IP addresses, integers and allow-listed script names."""
    args = [exe, "-sT", "-sV", "--version-light", "-Pn", "-n", "--max-rate", str(max_rate), "--max-retries", "1",
            "--host-timeout", f"{host_timeout}s", "-p", ",".join(str(p) for p in ports)]
    if scripts:
        args += ["--script", ",".join(scripts)]
    return args + ["-oX", xml_path] + hosts


def validate(db, ws, target: str, params: dict):
    if not capabilities()["available"]:
        raise ScanRefused("Nmap is not installed on the server (macOS: brew install nmap; Debian/Ubuntu: apt install nmap). Install it or set BLACKSITE_NMAP_PATH.")
    scripts = params.get("scripts", SAFE_SCRIPTS)
    if not isinstance(scripts, list) or not set(scripts) <= set(SAFE_SCRIPTS):
        raise ScanRefused(f"Only these safe Nmap scripts are allowed: {', '.join(SAFE_SCRIPTS)}.")
    value, rp, probe = recon.validate(db, ws, target, {"ports": params.get("ports"), "discovery": params.get("discovery", True)})
    return value, {"ports": rp["ports"], "discovery": rp["discovery"], "scripts": list(dict.fromkeys(scripts))}, probe


def plan(target: str, params: dict, ws) -> list[str]:
    cmd = shlex.join(build_args("nmap", [target], params["ports"], params["scripts"], max(1, int(ws.max_rps)), settings.nmap_host_timeout_seconds, "<result.xml>"))
    steps = []
    if params["discovery"]:
        steps.append("Find live hosts with BLACKSITE's own guarded TCP-connect discovery (only live hosts are passed to Nmap)")
    steps += [f"Run: {cmd}", "Safe scripts only (no vuln/exploit/brute/dos categories); TCP connects only, no raw packets or OS detection",
              f"Re-check the emergency stop and the scope every 2 seconds while Nmap runs; stop it after at most {settings.nmap_max_seconds}s",
              "Store hosts, services, versions and findings with the Nmap output as evidence; BLACKSITE does not match CVEs itself"]
    return steps


def parse_xml(text: str) -> tuple[str, list[dict]]:
    """Return (nmap version, hosts). Entity expansion and external entities are rejected by defusedxml."""
    if len(text) > MAX_XML_BYTES:
        raise NetError("Nmap output is too large to process.")
    try:
        root = ET.fromstring(text)
    except Exception as e:
        raise NetError(f"Could not read Nmap's output ({type(e).__name__}).") from e
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if addr is None or st is None or st.get("state") != "up":
            continue
        services = []
        for p in h.findall("./ports/port"):
            if (p.find("state").get("state") if p.find("state") is not None else "") != "open":
                continue
            sv = p.find("service")
            services.append({"port": int(p.get("portid")), "proto": p.get("protocol", "tcp"),
                             "name": sv.get("name", "unknown") if sv is not None else "unknown",
                             "product": sv.get("product", "") if sv is not None else "",
                             "version": sv.get("version", "") if sv is not None else "",
                             "extrainfo": sv.get("extrainfo", "") if sv is not None else "",
                             "tls": (sv.get("tunnel") == "ssl") if sv is not None else False,
                             "conf": int(sv.get("conf", "3")) if sv is not None else 3,
                             "scripts": [(sc.get("id", ""), sc.get("output", "")) for sc in p.findall("script")]})
        hosts.append({"address": addr, "services": services})
    return root.get("version", ""), hosts


def analyse_service(svc: dict) -> list[dict]:
    """Findings implied by one open service (pure function, easy to test)."""
    out = []
    if svc["product"] or svc["version"]:
        out.append({"rule": "nmap.version.disclosed", "detail": f"{svc['product']} {svc['version']}".strip() + (f" ({svc['extrainfo']})" if svc["extrainfo"] else ""),
                    "confidence": min(100, svc["conf"] * 10), "verified": True})
    if svc["name"] in CLEARTEXT and not svc["tls"]:
        out.append({"rule": "nmap.service.cleartext", "detail": f"Service: {svc['name']}", "confidence": None, "verified": True})
    for sid, output in svc["scripts"]:
        if sid == "sslv2" and "SSLv2 supported" in output:
            out.append({"rule": "nmap.tls.sslv2", "detail": "", "confidence": None, "verified": True})
        if sid == "http-methods" and "risky methods" in output.lower():
            risky = output.split(":", 1)[-1].strip()[:120]
            out.append({"rule": "http.methods.unsafe", "detail": f"Nmap http-methods: {risky}", "confidence": 50, "verified": False})
    return out


def _kill(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(3)


def run(ctx, s, scan, params: dict) -> dict:
    net = ipaddress.ip_network(scan.target, strict=False)
    all_hosts = recon._hosts(net)
    ctx.stats.update(hosts_total=len(all_hosts), hosts_alive=0, open_ports=0)
    for h in all_hosts:
        ctx.check(h, rate=False)                                      # scope + emergency stop before anything starts
    if params["discovery"]:
        alive = sorted(filter(None, recon._pmap(lambda ip: ip if any(tcp_probe(ctx, ip, p) in ("open", "closed") for p in recon.DISCOVERY_PORTS[:3]) else None,
                                                  all_hosts)), key=ipaddress.ip_address)
    else:
        alive = all_hosts
    ctx.stats["hosts_alive"] = len(alive)
    if not alive:
        return {"hosts_up": 0, "open_ports": 0, "findings_new": 0, "nmap": capabilities()["version"]}
    s.commit()

    fd, xml_path = tempfile.mkstemp(prefix="blacksite-nmap-", suffix=".xml")
    os.close(fd)
    errf = tempfile.TemporaryFile()
    args = build_args(binary(), alive, params["ports"], params["scripts"], max(1, int(ctx.limiter.rate)), settings.nmap_host_timeout_seconds, xml_path)
    ctx.requests += len(alive) * len(params["ports"])                 # planned connection attempts (Nmap does the pacing)
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errf,  # nosec B603
                            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"})
    try:
        deadline, last_scope = time.monotonic() + settings.nmap_max_seconds, time.monotonic()
        while proc.poll() is None:
            ctx.check_stop()
            if time.monotonic() - last_scope > 2:
                targets = ctx.targets()
                for h in alive:
                    if not check_scope(targets, h).allowed:
                        raise ScopeError(f"{h} is no longer in the authorised scope; Nmap was stopped.")
                last_scope = time.monotonic()
            if time.monotonic() > deadline:
                raise NetError("Nmap exceeded the time limit and was stopped.")
            time.sleep(0.25)
        if proc.returncode != 0:
            errf.seek(0)
            raise NetError("Nmap failed: " + printable(errf.read(400)).strip().replace("\n", " "))
        with open(xml_path, "rb") as f:
            version, hosts = parse_xml(f.read(MAX_XML_BYTES + 1).decode("utf-8", "replace"))
    except BaseException:
        _kill(proc)
        raise
    finally:
        errf.close()
        try:
            os.unlink(xml_path)
        except OSError:
            pass

    new = 0
    for host in hosts:
        asset = upsert_asset(s, scan.workspace_id, "host", host["address"], meta={"nmap_scan": scan.id})
        names = set()
        for sv in host["services"]:
            name = "https" if sv["name"] == "http" and sv["tls"] else sv["name"]
            banner = " ".join(x for x in (sv["product"], sv["version"], sv["extrainfo"]) if x)
            svc = upsert_service(s, asset, sv["port"], proto=sv["proto"], name=name, banner=banner, is_http=name.startswith("http"), tls=sv["tls"])
            names.add(name)
            text = f"{sv['port']}/{sv['proto']} open {name} {banner}".strip() + "".join(f"\n|_{i}: {printable(o.encode(), 400)}" for i, o in sv["scripts"])
            default_port = 443 if sv["tls"] else 80
            origin = f"{'https' if sv['tls'] else 'http'}://{host['address']}" + ("" if sv["port"] == default_port else f":{sv['port']}")
            for f in analyse_service(sv):
                # web findings use the same location format as the web checks so one weakness is not recorded twice
                loc = origin if f["rule"] == "http.methods.unsafe" else f"{host['address']}:{sv['port']}/{sv['proto']}"
                _, created = add_finding(s, scan.workspace_id, f["rule"], asset=asset, service=svc, scan_id=scan.id, location=loc,
                                         detail=f["detail"], verified=f["verified"], confidence=f["confidence"], evidence=[("nmap", f"Nmap {version} result", text)])
                new += created
            s.commit()
        if names and asset.category == "unknown":
            asset.category = recon.categorize(names)
        s.commit()
    opened = sum(len(h["services"]) for h in hosts)
    return {"hosts_up": len(hosts), "open_ports": opened, "findings_new": new, "nmap": version}


register(ScanKind("nmap", validate, plan, run))
