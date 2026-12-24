"""Infrastructure Reconnaissance: host discovery, port/service identification and categorisation.

Restricted by design:
* targets must lie inside an explicitly registered IP / CIDR scope entry,
* and inside a private or loopback ("lab") range: active probing of public address space is not allowed in this release,
* plain TCP connects only (no raw packets, no stealth techniques), paced by the workspace rate limit.
"""
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..config import settings
from ..models import Scan
from ..net import NetError, grab_banner, http_request, tcp_probe, is_lab_address
from ..scans import ScanKind, ScanRefused, register
from ..scope import ScopeError, normalise_target
from ..store import printable, upsert_asset, upsert_service

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 3000, 3306, 3389, 5432, 5900, 6379,
             8000, 8080, 8443, 8888, 9200, 27017]
DISCOVERY_PORTS = [80, 443, 22, 445, 3389, 8080]
WELL_KNOWN = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
              139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb", 465: "smtps", 587: "submission", 993: "imaps",
              995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
              5900: "vnc", 6379: "redis", 8000: "http", 8080: "http", 8443: "https", 8888: "http", 9200: "elasticsearch",
              27017: "mongodb"}
HTTP_PORTS = {80, 8000, 8080, 8888, 3000, 5000}
TLS_PORTS = {443, 8443}
CATEGORY_RULES = [("database", {"mysql", "postgresql", "mssql", "oracle", "mongodb", "redis", "elasticsearch"}),
                  ("windows_host", {"smb", "rdp", "msrpc", "netbios-ssn"}),
                  ("web_server", {"http", "https"}), ("mail_server", {"smtp", "smtps", "submission", "imap", "imaps", "pop3", "pop3s"}),
                  ("remote_access", {"ssh", "telnet", "vnc"}), ("file_transfer", {"ftp", "nfs"}), ("dns_server", {"dns"})]
BANNERS = [(re.compile(rb"^SSH-\d"), "ssh"), (re.compile(rb"^220[ -].*FTP", re.I), "ftp"), (re.compile(rb"^220[ -].*(SMTP|ESMTP)", re.I), "smtp"),
           (re.compile(rb"^\+OK"), "pop3"), (re.compile(rb"^\* OK.*IMAP", re.I), "imap"), (re.compile(rb"^RFB \d"), "vnc"),
           (re.compile(rb"^HTTP/\d"), "http")]


def categorize(service_names: set[str]) -> str:
    for cat, names in CATEGORY_RULES:
        if service_names & names:
            return cat
    return "other" if service_names else "unknown"


def _parse_ports(raw) -> list[int]:
    if raw in (None, "", "top"):
        return list(TOP_PORTS)
    try:
        ports = sorted({int(p) for p in (raw if isinstance(raw, list) else str(raw).split(","))})
    except (TypeError, ValueError):
        raise ScanRefused("Ports must be a comma-separated list of numbers, or 'top'.")
    if not ports or ports[0] < 1 or ports[-1] > 65535:
        raise ScanRefused("Ports must be between 1 and 65535.")
    if len(ports) > settings.max_scan_ports:
        raise ScanRefused(f"At most {settings.max_scan_ports} ports per scan.")
    return ports


def _hosts(net) -> list[str]:
    return [str(net.network_address)] if net.num_addresses == 1 else [str(h) for h in net.hosts()]


def validate(db, ws, target: str, params: dict):
    try:
        kind, value = normalise_target(target)
    except ScopeError as e:
        raise ScanRefused(str(e))
    if kind == "domain":
        raise ScanRefused("Reconnaissance needs an IP address or CIDR range. Use Digital Intelligence for domains.")
    net = ipaddress.ip_network(value, strict=False)
    if not (net.is_private or net.is_loopback):
        raise ScanRefused("Active reconnaissance is limited to private and loopback (lab) ranges in this release. "
                          "Public address space cannot be port-scanned.")
    covered = any((t.kind == "ip" and net.num_addresses == 1 and ipaddress.ip_address(t.value) == net.network_address)
                  or (t.kind == "cidr" and net.version == ipaddress.ip_network(t.value).version
                      and net.subnet_of(ipaddress.ip_network(t.value))) for t in ws.targets)
    if not covered:
        raise ScopeError(f"{value} is not inside a registered scope entry of this workspace.")
    ports, discovery = _parse_ports(params.get("ports")), bool(params.get("discovery", True))
    hosts = _hosts(net)
    if len(hosts) > settings.max_scan_hosts:
        raise ScanRefused(f"At most {settings.max_scan_hosts} hosts per scan.")
    # Worst case of the phase that always runs: discovery on every address, or (without discovery) every port on every address.
    # With discovery on, the port phase is re-checked against the same limit once the number of live hosts is known.
    budget = len(hosts) * len(DISCOVERY_PORTS) if discovery else len(hosts) * len(ports)
    if budget > settings.max_scan_connections:
        raise ScanRefused(f"This scan could need {budget} connections (limit {settings.max_scan_connections}). Narrow the range or the ports.")
    return value, {"ports": ports, "discovery": discovery}, hosts[0]


def plan(target: str, params: dict, ws) -> list[str]:
    net = ipaddress.ip_network(target, strict=False)
    n, ports = len(_hosts(net)), params["ports"]
    worst = n * (len(DISCOVERY_PORTS) if params["discovery"] else 0) + n * len(ports)   # upper bound: every host alive
    steps = []
    if params["discovery"]:
        steps.append(f"Host discovery: TCP connect to up to {len(DISCOVERY_PORTS)} common ports on each of {n} address(es) "
                     "(a reply or a reset means the host is alive)")
    steps += [f"Port scan: TCP connect to {len(ports)} port(s) on each live host",
              "Service identification: read banners, send one HTTP request to web ports, detect TLS",
              "Categorise each asset (web server, database, ...) and store hosts and services",
              f"Worst case about {worst} connections; at {ws.max_rps} requests/second that is up to ~{int(worst / ws.max_rps)} seconds"]
    return steps


def _pmap(fn, items, workers=8):
    """Run fn over items in threads; the first exception cancels the rest and is re-raised."""
    results = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(fn, i) for i in items]
        try:
            for f in as_completed(futures):
                results.append(f.result())
        except BaseException:
            for f in futures:
                f.cancel()
            raise
    return results


def identify(ctx, ip: str, port: int) -> dict:
    """Best-effort service identification for one open port."""
    name, banner, is_http, tls = WELL_KNOWN.get(port, "unknown"), "", False, False
    if port not in HTTP_PORTS and port not in TLS_PORTS:
        raw = grab_banner(ctx, ip, port)
        if raw:
            for rx, n in BANNERS:
                if rx.match(raw):
                    name = n
                    break
            else:
                if len(raw) > 5 and raw[4] == 0x0A and re.match(rb"\d+\.\d+", raw[5:]):
                    name = "mysql"
            banner = printable(raw, 200).strip()
            if name != "http":
                return {"name": name, "banner": banner, "is_http": False, "tls": False}
    scheme = "https" if port in TLS_PORTS else "http"
    for sch in ([scheme] if port in TLS_PORTS else ["http", "https"]):
        try:
            res = http_request(ctx, f"{sch}://{ip}:{port}/", max_bytes=4096)
        except (NetError, ScopeError):
            continue
        server = res.header("server")
        return {"name": sch, "banner": f"HTTP {res.status}" + (f" Server: {server}" if server else ""), "is_http": True,
                "tls": sch == "https"}
    return {"name": name, "banner": banner, "is_http": False, "tls": False}


def run(ctx, s, scan: Scan, params: dict) -> dict:
    net = ipaddress.ip_network(scan.target, strict=False)
    hosts, ports = _hosts(net), params["ports"]
    ctx.stats.update(hosts_total=len(hosts), hosts_alive=0, open_ports=0)

    # -- phase 1: host discovery
    def discover(ip):
        for p in DISCOVERY_PORTS:
            if tcp_probe(ctx, ip, p) in ("open", "closed"):
                return ip
        return None

    alive = sorted(filter(None, _pmap(discover, hosts)), key=ipaddress.ip_address) if params["discovery"] else hosts
    ctx.stats["hosts_alive"] = len(alive)

    # -- phase 2: port scan of live hosts (limit re-checked now that the live-host count is known)
    if len(alive) * len(ports) > settings.max_scan_connections:
        for ip in alive:                       # keep the discovery result
            upsert_asset(s, scan.workspace_id, "host", ip, meta={"discovered_by_scan": scan.id})
        s.commit()
        raise ScanRefused(f"{len(alive)} live hosts x {len(ports)} ports exceeds the limit of {settings.max_scan_connections} connections. "
                          "The live hosts were saved; rescan with fewer ports.")
    open_ports = _pmap(lambda t: (t, tcp_probe(ctx, *t) == "open"), [(ip, p) for ip in alive for p in ports])
    by_host: dict[str, list[int]] = {}
    for (ip, port), is_open in open_ports:
        if is_open:
            by_host.setdefault(ip, []).append(port)
    ctx.stats["open_ports"] = sum(len(v) for v in by_host.values())

    # -- phase 3: service identification, then persistence
    ident = dict(_pmap(lambda t: (t, identify(ctx, *t)), [(ip, p) for ip, ps in by_host.items() for p in ps]))
    for ip in alive:
        asset = upsert_asset(s, scan.workspace_id, "host", ip, meta={"discovered_by_scan": scan.id})
        names = set()
        for port in sorted(by_host.get(ip, [])):
            i = ident[(ip, port)]
            upsert_service(s, asset, port, name=i["name"], banner=i["banner"], is_http=i["is_http"], tls=i["tls"])
            names.add(i["name"])
        if names:
            asset.category = categorize(names)
        elif asset.category == "unknown":
            asset.category = "other"
        s.commit()
    return {"hosts_scanned": len(hosts), "hosts_alive": len(alive), "open_ports": ctx.stats["open_ports"],
            "services": len(ident), "assets": len(alive)}


register(ScanKind("recon", validate, plan, run))
