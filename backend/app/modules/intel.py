"""Digital Intelligence: public information about a domain (DNS, certificate transparency, technology, TLS)."""
import http.client
import json
import re
import ssl
from collections import Counter
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import dns.reversename

from .. import store
from ..config import settings
from ..models import IntelReport, Scan, utcnow
from ..net import NetError, http_request, make_resolver, tls_probe
from ..fingerprint import fingerprint
from ..scans import ScanKind, ScanRefused, register
from ..scope import ScopeError, normalise_target
from ..store import add_finding, upsert_asset, upsert_service

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]
MAX_CT_BYTES = 5_000_000
MAX_SUBDOMAINS = 500


def validate(db, ws, target: str, params: dict):
    try:
        kind, value = normalise_target(target)
    except ScopeError as e:
        raise ScanRefused(str(e))
    if kind != "domain":
        raise ScanRefused("Domain intelligence needs a domain name (for example example.com), not an IP address.")
    return value, {"ct": bool(params.get("ct", True)), "http": bool(params.get("http", True))}, value


def plan(target: str, params: dict, ws) -> list[str]:
    steps = [f"Query DNS records ({', '.join(RECORD_TYPES)}) plus _dmarc TXT for {target}",
             "Analyse SPF, DMARC, CAA and name-server redundancy and record findings"]
    if params.get("ct", True):
        steps.append(f"Query the certificate-transparency log ({urlparse(settings.ct_url).netloc}) for names under {target}")
    steps.append("Resolve addresses and look up reverse DNS (PTR) for each address")
    if params.get("http", True):
        steps += [f"GET https://{target}/ (fallback http://) once and fingerprint technology from headers and HTML",
                  f"Read the TLS certificate and supported protocol versions on {target}:443"]
    steps.append(f"Pace every request at {ws.max_rps} requests/second with a {ws.timeout_seconds}s timeout")
    return steps


def _query(ctx, resolver, name: str, rtype: str, scope_name: str | None = None) -> list[str]:
    ctx.check(scope_name or name)
    try:
        return [r.to_text() for r in resolver.resolve(name, rtype)]
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.resolver.NXDOMAIN:
        raise
    except dns.exception.DNSException as e:
        raise NetError(f"DNS query {rtype} {name} failed: {type(e).__name__}") from e


def _txt_values(records: list[str]) -> list[str]:
    """dnspython renders TXT as '"chunk1" "chunk2"'; join the chunks of each record."""
    return ["".join(re.findall(r'"((?:[^"\\]|\\.)*)"', r)) or r for r in records]


def fetch_ct(ctx, domain: str) -> dict:
    """Certificate-transparency names for `domain` (public data; only the domain name is sent)."""
    ctx.pace()
    u = urlparse(settings.ct_url)
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    kwargs = {"context": ssl.create_default_context()} if u.scheme == "https" else {}
    conn = conn_cls(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=max(ctx.timeout, 10), **kwargs)
    try:
        conn.request("GET", f"{u.path.rstrip('/')}/?q=%25.{domain}&output=json", headers={"User-Agent": settings.user_agent})
        resp = conn.getresponse()
        raw = resp.read(MAX_CT_BYTES + 1)
        if resp.status != 200:
            raise NetError(f"CT service answered HTTP {resp.status}")
        if len(raw) > MAX_CT_BYTES:
            raise NetError("CT response too large")
        entries = json.loads(raw)
        if not isinstance(entries, list):
            raise NetError("Unexpected CT response format")
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise NetError(f"Certificate-transparency lookup failed ({type(e).__name__})") from e
    finally:
        conn.close()
    names, wildcards, issuers = set(), set(), Counter()
    for e in entries:
        if not isinstance(e, dict):
            continue
        issuers[str(e.get("issuer_name", "unknown"))[:120]] += 1
        for n in str(e.get("name_value", "")).splitlines():
            n = n.strip().lower()
            if n.startswith("*."):
                wildcards.add(n)
                n = n[2:]
            if n == domain or n.endswith("." + domain):
                names.add(n)
    return {"status": "ok", "certificates": len(entries), "names": sorted(names)[:MAX_SUBDOMAINS],
            "truncated": len(names) > MAX_SUBDOMAINS, "wildcards": sorted(wildcards)[:50],
            "top_issuers": [{"issuer": i, "certificates": c} for i, c in issuers.most_common(5)]}


def run(ctx, s, scan: Scan, params: dict) -> dict:
    domain, ws_id = scan.target, scan.workspace_id
    asset = upsert_asset(s, ws_id, "domain", domain)
    s.commit()
    report: dict = {"domain": domain, "generated_at": utcnow().isoformat(), "dns": {}, "email_security": {}, "ct": None,
                    "infrastructure": [], "technology": None, "tls": None, "notes": []}
    new_findings = 0

    # ---- 1. DNS records
    resolver = make_resolver(ctx.timeout)
    records: dict[str, list[str]] = {}
    for rtype in RECORD_TYPES:
        try:
            records[rtype] = _query(ctx, resolver, domain, rtype)
        except dns.resolver.NXDOMAIN:
            raise NetError(f"{domain} does not exist (NXDOMAIN).")
    report["dns"] = records
    ctx.stats["dns_records"] = sum(len(v) for v in records.values())
    s.commit()

    # ---- 2. email / DNS hygiene analysis
    txt = _txt_values(records["TXT"])
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    try:
        dmarc_txt = _txt_values(_query(ctx, resolver, f"_dmarc.{domain}", "TXT", scope_name=domain))
    except dns.resolver.NXDOMAIN:
        dmarc_txt = []
    dmarc = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]
    es = report["email_security"] = {"spf": spf[0] if spf else None, "dmarc": dmarc[0] if dmarc else None,
                                     "mail_domain": bool(records["MX"])}

    def finding(rule, detail="", evidence=None, verified=True, severity=None):
        nonlocal new_findings
        _, created = add_finding(s, ws_id, rule, asset=asset, scan_id=scan.id, location=domain, detail=detail,
                                 verified=verified, severity=severity, evidence=evidence)
        new_findings += created
        s.commit()

    dns_ev = [("dns", "DNS answers", json.dumps({k: v for k, v in records.items() if v}, indent=2)[:4000])]
    if not spf:
        finding("dns.spf.missing", evidence=[("dns", "TXT records (no v=spf1 found)", "\n".join(txt) or "(no TXT records)")],
                severity="medium" if records["MX"] else None)
    elif spf[0].lower().rstrip().endswith(("+all", "?all")) or spf[0].lower().split()[-1] == "all":
        finding("dns.spf.weak", evidence=[("dns", "SPF record", spf[0])])
    if not dmarc:
        finding("dns.dmarc.missing", evidence=[("dns", f"TXT _dmarc.{domain} (no v=DMARC1 found)", "\n".join(dmarc_txt) or "(no record)")],
                severity="medium" if records["MX"] else None)
    elif "p=none" in dmarc[0].lower().replace(" ", ""):
        finding("dns.dmarc.weak", evidence=[("dns", "DMARC record", dmarc[0])])
    if not records["CAA"]:
        finding("dns.caa.missing", evidence=dns_ev)
    if 0 < len(records["NS"]) < 2:
        finding("dns.ns.single", evidence=[("dns", "NS records", "\n".join(records["NS"]))])
    s.commit()

    # ---- 3. certificate transparency
    if params.get("ct", True):
        try:
            report["ct"] = fetch_ct(ctx, domain)
            for name in report["ct"]["names"][:200]:
                if name != domain:
                    upsert_asset(s, ws_id, "domain", name, meta={"discovered_via": "certificate_transparency"})
            ctx.stats["ct_names"] = len(report["ct"]["names"])
        except NetError as e:
            report["ct"] = {"status": "unavailable", "error": str(e)}
        s.commit()

    # ---- 4. infrastructure metadata: addresses and reverse DNS
    addresses = list(dict.fromkeys(records["A"] + records["AAAA"]))
    for ip in addresses:
        host_asset = upsert_asset(s, ws_id, "host", ip, meta={"resolved_from": domain})
        s.commit()
        ptr = ""
        try:
            ctx.pace()
            ptr = str(resolver.resolve(dns.reversename.from_address(ip), "PTR")[0]).rstrip(".")
        except dns.exception.DNSException:
            pass
        if ptr:
            host_asset.hostname = host_asset.hostname or ptr
        report["infrastructure"].append({"address": ip, "reverse_dns": ptr or None})
    ctx.stats["addresses"] = len(addresses)
    s.commit()

    # ---- 5. technology + TLS (only if the name resolves to something we are allowed to contact)
    if params.get("http", True) and addresses:
        res, scheme = None, None
        for sch in ("https", "http"):
            try:
                res, scheme = http_request(ctx, f"{sch}://{domain}/"), sch
                break
            except (NetError, ScopeError) as e:
                report["notes"].append(f"{sch}://{domain}/ not fetched: {e}")
        if res is not None:
            techs = fingerprint(res.headers, res.text)
            report["technology"] = {"url": res.url, "status": res.status, "technologies": techs,
                                    "server": res.header("server"), "title": _title(res.text)}
            host_asset = upsert_asset(s, ws_id, "host", res.ip)
            svc = upsert_service(s, host_asset, 443 if scheme == "https" else 80, name=scheme, is_http=True, tls=scheme == "https")
            ctx.stats["technologies"] = len(techs)
            s.commit()
            if scheme == "https":
                try:
                    report["tls"] = tls_probe(ctx, domain, 443)
                except (NetError, ScopeError) as e:
                    report["tls"] = {"error": str(e)}
        s.commit()

    report["summary"] = {"dns_records": ctx.stats.get("dns_records", 0), "subdomains": len((report["ct"] or {}).get("names", [])),
                         "addresses": len(addresses), "new_findings": new_findings}
    s.add(IntelReport(workspace_id=ws_id, scan_id=scan.id, domain=domain, data=report))
    s.commit()
    return report["summary"]


def _title(html: str) -> str | None:
    m = re.search(r"<title[^>]*>(.*?)</title>", html[:100_000], re.I | re.S)
    return " ".join(m.group(1).split())[:200] if m else None


register(ScanKind("intel", validate, plan, run))
