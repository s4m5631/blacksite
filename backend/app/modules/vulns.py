"""Vulnerability Intelligence: safe, non-destructive checks of one web service.

All requests are plain GET/OPTIONS with a fixed, small set of paths. Nothing is brute-forced, nothing is exploited.
The input-validation checks (benign marker strings in query parameters) run only against private/loopback lab
targets, and only when explicitly requested.
"""
import ipaddress
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..models import Scan
from ..net import NetError, format_exchange, http_request, is_lab_address, parse_url, tls_probe
from ..scans import ScanKind, ScanRefused, register
from ..store import add_finding, redact_env, upsert_asset, upsert_service

ALL_CHECKS = ["headers", "cookies", "cors", "methods", "exposure", "tls", "input"]
DEFAULT_CHECKS = ["headers", "cookies", "cors", "methods", "exposure", "tls"]
SESSION_LIKE = re.compile(r"sess|sid|auth|token|jwt|login", re.I)
SQL_ERRORS = re.compile(r"sqlite3\.OperationalError|SQLITE_ERROR|You have an error in your SQL syntax|PostgreSQL.{0,40}ERROR|"
                        r"psycopg2?\.errors|ORA-\d{5}|Unclosed quotation mark|SQLSTATE\[|mysql_fetch", re.I)
EXPOSURES = [  # (path, rule, predicate(result) -> bool, redaction)
    ("/.git/HEAD", "exposure.git", lambda r: r.text.lstrip().startswith("ref:"), None),
    ("/.env", "exposure.env", lambda r: "html" not in (r.header("content-type") or "").lower()
        and len(re.findall(r"^[A-Za-z_][A-Za-z0-9_]*=.+$", r.text, re.M)) >= 1, redact_env),
    ("/phpinfo.php", "exposure.phpinfo", lambda r: "phpinfo()" in r.text or "PHP Version" in r.text, None),
    ("/server-status", "exposure.server_status", lambda r: "Apache Server Status" in r.text, None),
    ("/actuator/env", "exposure.actuator_env", lambda r: '"propertySources"' in r.text or '"activeProfiles"' in r.text, redact_env),
]


def validate(db, ws, target: str, params: dict):
    t = target.strip()
    if "://" not in t:
        t = "https://" + t
    try:
        scheme, host, port, path = parse_url(t)
    except NetError as e:
        raise ScanRefused(str(e))
    checks = params.get("checks") or DEFAULT_CHECKS
    if not isinstance(checks, list) or not set(checks) <= set(ALL_CHECKS):
        raise ScanRefused(f"checks must be a list drawn from: {', '.join(ALL_CHECKS)}")
    p = urlparse(t)
    canonical = urlunparse((scheme, p.netloc.lower(), p.path or "/", "", p.query, ""))
    return canonical, {"checks": checks, "bare": "://" not in target}, host


def plan(target: str, params: dict, ws) -> list[str]:
    c = params["checks"]
    steps = [f"GET {target} once as the baseline (and one request to a random path to detect 'soft 404' pages)"]
    if "headers" in c: steps.append("Analyse security headers (HSTS, CSP, X-Frame-Options, nosniff, Referrer/Permissions-Policy, version disclosure)")
    if "cookies" in c: steps.append("Check Set-Cookie flags (HttpOnly, Secure, SameSite)")
    if "cors" in c: steps.append("Send one request with a foreign Origin header and inspect the CORS response")
    if "methods" in c: steps.append("Send OPTIONS and read the Allow header")
    if "exposure" in c: steps.append(f"GET {len(EXPOSURES)} well-known sensitive paths and the site root (directory listing)")
    if "tls" in c: steps.append("TLS assessment: certificate validity, key and signature strength, trust, supported protocol versions (about 7 handshakes)")
    if "input" in c: steps.append("Input validation (lab ranges only): send benign marker strings in each query parameter and look for unencoded reflection or database errors")
    steps.append(f"Pace every request at {ws.max_rps} requests/second with a {ws.timeout_seconds}s timeout")
    return steps


def _cookie_parts(raw: str):
    name = raw.split("=", 1)[0].strip()
    attrs = {a.strip().split("=")[0].lower(): a.strip() for a in raw.split(";")[1:] if a.strip()}
    return name, attrs


def _cert_matches(host: str, san: list[str], subject: str) -> bool:
    names = san or re.findall(r"CN=([^,]+)", subject)
    for n in names:
        n = n.lower()
        if n == host or (n.startswith("*.") and host.split(".", 1)[-1] == n[2:] and "." in host):
            return True
    return False


def run(ctx, s, scan: Scan, params: dict) -> dict:
    ws_id, checks = scan.workspace_id, set(params["checks"])
    url = scan.target
    scheme, host, port, path = parse_url(url)
    notes: list[str] = []
    touched: list[tuple] = []

    # ---- baseline (a bare host with https that is not reachable falls back to http)
    try:
        base = http_request(ctx, url)
    except NetError as e:
        if params.get("bare") and scheme == "https":
            url = url.replace("https://", "http://", 1)
            scheme, host, port, path = parse_url(url)
            notes.append(f"HTTPS was not reachable ({e}); fell back to HTTP.")
            base = http_request(ctx, url)
        else:
            raise
    asset = upsert_asset(s, ws_id, "host", base.ip, hostname="" if host == base.ip else host)
    svc = upsert_service(s, asset, port, name=scheme, is_http=True, tls=scheme == "https")
    origin = f"{scheme}://{host}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}")
    s.commit()

    def add(rule, *, location=None, detail="", evidence=None, verified=True, severity=None, confidence=None):
        f, created = add_finding(s, ws_id, rule, asset=asset, service=svc, scan_id=scan.id, location=location or origin,
                                 detail=detail, verified=verified, severity=severity, confidence=confidence, evidence=evidence)
        touched.append((f.id, created))
        s.commit()      # never hold a write transaction open while doing network I/O

    ex = lambda title, method, res, **kw: ("http_exchange", title, format_exchange(method, res, **kw))
    ctype = (base.header("content-type") or "").lower()
    is_html = "html" in ctype

    # ---- headers
    if "headers" in checks:
        if scheme == "https":
            hsts = base.header("strict-transport-security")
            if not hsts:
                add("headers.hsts.missing", evidence=[ex("Response without Strict-Transport-Security", "GET", base)])
            else:
                m = re.search(r"max-age=(\d+)", hsts, re.I)
                if not m or int(m.group(1)) < 15552000:
                    add("headers.hsts.weak", evidence=[ex("Response with short HSTS max-age", "GET", base)])
        csp = base.header("content-security-policy")
        if is_html:
            if not csp:
                add("headers.csp.missing", evidence=[ex("HTML response without Content-Security-Policy", "GET", base)])
            elif re.search(r"'unsafe-(inline|eval)'|(^|[\s;])\*([\s;]|$)", csp):
                add("headers.csp.weak", evidence=[ex("Response with permissive CSP", "GET", base)])
            if not base.header("x-frame-options") and not (csp and "frame-ancestors" in csp.lower()):
                add("headers.xfo.missing", evidence=[ex("HTML response without X-Frame-Options / frame-ancestors", "GET", base)])
            if not base.header("referrer-policy"):
                add("headers.referrer.missing", evidence=[ex("HTML response without Referrer-Policy", "GET", base)])
            if not base.header("permissions-policy"):
                add("headers.permissions.missing", evidence=[ex("HTML response without Permissions-Policy", "GET", base)])
        if (base.header("x-content-type-options") or "").lower() != "nosniff":
            add("headers.xcto.missing", evidence=[ex("Response without X-Content-Type-Options: nosniff", "GET", base)])
        server = base.header("server")
        if server and re.search(r"\d+\.\d+", server):
            add("headers.server.version", detail=f"Server: {server}", evidence=[ex("Response disclosing server version", "GET", base)])
        if base.header("x-powered-by"):
            add("headers.xpoweredby", detail=f"X-Powered-By: {base.header('x-powered-by')}", evidence=[ex("Response with X-Powered-By", "GET", base)])
        if scheme == "http" and not ipaddress.ip_address(base.ip).is_loopback:
            add("transport.cleartext", evidence=[ex("Response served over plain HTTP", "GET", base)])

    # ---- cookies
    if "cookies" in checks:
        for raw in base.all_headers("set-cookie"):
            name, attrs = _cookie_parts(raw)
            sess = bool(SESSION_LIKE.search(name))
            loc = f"{origin} (cookie {name})"
            if "httponly" not in attrs:
                add("cookie.httponly.missing", location=loc, severity="medium" if sess else None,
                    evidence=[ex(f"Set-Cookie {name} without HttpOnly", "GET", base)])
            if scheme == "https" and "secure" not in attrs:
                add("cookie.secure.missing", location=loc, severity=None if sess else "low",
                    evidence=[ex(f"Set-Cookie {name} without Secure", "GET", base)])
            if "samesite" not in attrs:
                add("cookie.samesite.missing", location=loc, evidence=[ex(f"Set-Cookie {name} without SameSite", "GET", base)])

    # ---- CORS
    if "cors" in checks:
        probe_origin = "https://blacksite-probe.invalid"
        r = http_request(ctx, url, headers={"Origin": probe_origin})
        acao, acac = r.header("access-control-allow-origin"), (r.header("access-control-allow-credentials") or "").lower()
        if acao == probe_origin:
            add("cors.reflect.credentials" if acac == "true" else "cors.reflect", evidence=[ex("Foreign Origin reflected", "GET", r)])
        elif acao == "*":
            add("cors.wildcard", evidence=[ex("Access-Control-Allow-Origin: *", "GET", r)])

    # ---- methods
    if "methods" in checks:
        r = http_request(ctx, url, method="OPTIONS")
        allow = {m.strip().upper() for m in (r.header("allow") or "").split(",") if m.strip()}
        risky = sorted(allow & {"TRACE", "PUT", "DELETE", "CONNECT"})
        if risky:
            add("http.methods.unsafe", detail=f"Advertised: {', '.join(sorted(allow))}", verified=False,
                evidence=[ex("OPTIONS response", "OPTIONS", r)])

    # ---- exposure
    if "exposure" in checks:
        rnd = http_request(ctx, f"{origin}/blacksite-{secrets.token_hex(6)}")
        soft_404 = rnd.status == 200
        for p, rule, pred, redact in EXPOSURES:
            r = http_request(ctx, origin + p)
            if r.status == 200 and pred(r) and not (soft_404 and r.body == rnd.body):
                add(rule, location=origin + p, evidence=[ex(f"GET {p}", "GET", r, body_chars=300, redact=redact)])
        root = base if path == "/" else http_request(ctx, origin + "/")
        if root.status == 200 and re.search(r"<title>(Index of /|Directory listing for /)", root.text[:5000], re.I):
            add("exposure.dirlisting", location=origin + "/", evidence=[ex("GET /", "GET", root, body_chars=400)])
        s.commit()

    # ---- TLS
    if "tls" in checks:
        if scheme != "https":
            notes.append("TLS checks skipped: the target URL uses http://.")
        else:
            t = tls_probe(ctx, host, port)
            cert, now = t["certificate"], datetime.now(timezone.utc)
            tls_ev = [("tls", "TLS handshake summary", _tls_text(t))]
            not_after = datetime.fromisoformat(cert["not_after"])
            if not_after < now:
                add("tls.cert.expired", evidence=tls_ev)
            elif not_after < now + timedelta(days=30):
                add("tls.cert.expiring", evidence=tls_ev, detail=f"Expires {cert['not_after']}")
            if cert["self_signed"]:
                add("tls.cert.selfsigned", evidence=tls_ev)
            elif not t["trusted"] and "host" not in t["trust_error"].lower():
                add("tls.cert.untrusted", detail=t["trust_error"], evidence=tls_ev)
            try:
                is_ip = bool(ipaddress.ip_address(host))
            except ValueError:
                is_ip = False
            if not is_ip and not _cert_matches(host, cert["san"], cert["subject"]):
                add("tls.cert.hostname_mismatch", evidence=tls_ev)
            if cert["key"].startswith("RSA") and (cert["key_bits"] or 0) < 2048:
                add("tls.cert.weak_key", detail=f"Key: {cert['key']}", evidence=tls_ev)
            if cert["signature_hash"] in ("md5", "sha1"):
                add("tls.cert.weak_signature", detail=f"Signature hash: {cert['signature_hash']}", evidence=tls_ev)
            legacy = [v for v in ("TLSv1", "TLSv1.1") if t["versions"].get(v) == "accepted"]
            if legacy:
                add("tls.protocol.legacy", detail=f"Accepted: {', '.join(legacy)}", evidence=tls_ev)
            notes.append("Protocol versions reported as 'not accepted' may also mean this scanner's OpenSSL cannot speak that version; "
                         "only accepted versions are reported as findings.")
        s.commit()

    # ---- input validation (lab ranges only, opt-in)
    if "input" in checks:
        params_q = parse_qsl(urlparse(url).query, keep_blank_values=True)
        if not is_lab_address(base.ip):
            notes.append("Input-validation checks skipped: they run only against private/loopback lab targets.")
        elif not params_q:
            notes.append("Input-validation checks skipped: the URL has no query parameters to test (add e.g. ?q=test).")
        else:
            baseline_sql = bool(SQL_ERRORS.search(base.text))
            for idx, (pname, pval) in list(enumerate(params_q))[:5]:
                def with_value(v, i=idx):
                    q = [(k, (v if j == i else val)) for j, (k, val) in enumerate(params_q)]
                    u = urlparse(url)
                    return urlunparse((u.scheme, u.netloc, u.path, "", urlencode(q), ""))
                marker = "bs" + secrets.token_hex(4)
                payload = f'{marker}"><x{marker}>'
                r = http_request(ctx, with_value(payload))
                if payload in r.text:
                    pos = r.text.index(payload)
                    snippet = r.text[max(0, pos - 80): pos + len(payload) + 80]
                    add("input.reflection", location=f"{origin}{path.split('?')[0]} (parameter {pname})", verified=False,
                        detail=f"Marker `{payload}` was returned without HTML encoding.",
                        evidence=[ex(f"Marker reflected in parameter '{pname}'", "GET", r, body_chars=0),
                                  ("note", "Reflected excerpt", snippet)])
                r2 = http_request(ctx, with_value(pval + "'"))
                if not baseline_sql and SQL_ERRORS.search(r2.text):
                    m = SQL_ERRORS.search(r2.text)
                    add("input.sql_error", location=f"{origin}{path.split('?')[0]} (parameter {pname})", verified=False,
                        evidence=[ex(f"Database error after a quote in '{pname}'", "GET", r2, body_chars=0),
                                  ("note", "Matched error text", r2.text[max(0, m.start() - 60): m.end() + 100])])
            s.commit()

    created = sum(1 for _, c in touched if c)
    return {"url": url, "checks": sorted(checks), "findings_total": len({i for i, _ in touched}), "findings_new": created,
            "notes": notes}


def _tls_text(t: dict) -> str:
    c = t["certificate"]
    return "\n".join([f"Negotiated: {t['protocol']} / {t['cipher']}", f"Subject: {c['subject']}", f"Issuer: {c['issuer']}",
                      f"SAN: {', '.join(c['san']) or '(none)'}", f"Valid: {c['not_before']} to {c['not_after']}",
                      f"Key: {c['key']}   Signature hash: {c['signature_hash']}", f"SHA-256: {c['sha256']}",
                      f"Trusted by system store: {t['trusted']} {t['trust_error']}".strip(),
                      "Protocols: " + ", ".join(f"{k}={v}" for k, v in t["versions"].items())])


register(ScanKind("vuln", validate, plan, run))
