"""Exploit Research Lab controller: start/stop/reset the lab app and run reproducible proof-of-concept comparisons."""
import http.client
import threading

from ..lab_app import FAKE_NOTES, SECRET_TEXT, LabState, make_server

HOST = "127.0.0.1"
DEFAULT_PORT = 8099


class LabError(Exception):
    pass


CATALOG = {
    "xss": {
        "title": "Reflected cross-site scripting (XSS)", "cwe": "CWE-79", "owasp": "A03:2021 Injection",
        "what": "The page copies the `name` parameter into the HTML without encoding it.",
        "impact": "An attacker can craft a link that runs their JavaScript in a victim's browser (session theft, defacement).",
        "fix": "HTML-encode untrusted data on output (here `html.escape`) and send a Content-Security-Policy.",
        "poc": "GET /{mode}/xss?name=<b id=poc>bold</b>", "poc_note": "A harmless <b> tag stands in for a script: if it arrives as real HTML, scripts would too."},
    "sqli": {
        "title": "SQL injection", "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "what": "The login query is built by string concatenation, so quotes in the input change the SQL.",
        "impact": "Authentication bypass and data disclosure. Error messages also leak database details.",
        "fix": "Use parameterised queries and return generic error pages.",
        "poc": "GET /{mode}/sqli?user=admin'--&password=wrong", "poc_note": "`'--` ends the string and comments out the password check (data is fake, in memory)."},
    "traversal": {
        "title": "Path traversal", "cwe": "CWE-22", "owasp": "A01:2021 Broken Access Control",
        "what": "The file name is joined to the public folder without checking that the result stays inside it.",
        "impact": "Files outside the intended folder can be read (here only a fake secret in a temporary directory).",
        "fix": "Resolve the real path and verify it is still inside the allowed directory; prefer an allow-list of names.",
        "poc": "GET /{mode}/files?name=../private/secret.txt", "poc_note": "`../` climbs out of the public folder to the lab's fake private file."},
    "idor": {
        "title": "Insecure direct object reference (IDOR)", "cwe": "CWE-639", "owasp": "A01:2021 Broken Access Control",
        "what": "The note id in the URL is trusted; the server never checks that the note belongs to the caller.",
        "impact": "Any user can read other users' records by changing a number.",
        "fix": "Authorise every object access against the authenticated user (here: owner check).",
        "poc": "GET /{mode}/notes/2   (header X-User: alice)", "poc_note": "Note 2 belongs to bob; alice asks for it."},
    "redirect": {
        "title": "Open redirect", "cwe": "CWE-601", "owasp": "A01:2021 Broken Access Control",
        "what": "The `next` parameter is used as the redirect target without validation.",
        "impact": "Phishing links that start on the trusted site and end on an attacker's site.",
        "fix": "Allow only relative paths (or a fixed allow-list of destinations).",
        "poc": "GET /{mode}/redirect?next=https://evil.example/phish", "poc_note": "The runner reads the Location header and does not follow it."},
    "session": {
        "title": "Weak session cookie and missing hardening headers", "cwe": "CWE-1004 / CWE-693", "owasp": "A05:2021 Security Misconfiguration",
        "what": "The session cookie has no HttpOnly, Secure or SameSite attributes and the page sends no security headers.",
        "impact": "Easier cookie theft after XSS, cookie leakage over HTTP, clickjacking and MIME-sniffing attacks.",
        "fix": "Set HttpOnly; Secure; SameSite on session cookies and send CSP, X-Frame-Options and nosniff.",
        "poc": "GET /{mode}/session", "poc_note": "The runner inspects the response headers; nothing is exploited."},
}

_lock = threading.Lock()
_state: LabState | None = None
_server = None
_thread = None
_port = None


def status() -> dict:
    with _lock:
        return {"running": _server is not None, "host": HOST, "port": _port,
                "url": f"http://{HOST}:{_port}" if _server else None}


def start(port: int = DEFAULT_PORT) -> dict:
    global _state, _server, _thread, _port
    if not (1024 <= int(port) <= 65535):
        raise LabError("Port must be between 1024 and 65535.")
    with _lock:
        if _server is not None:
            raise LabError(f"The lab is already running on port {_port}.")
        try:
            state = LabState()
            server = make_server(int(port), state)
        except OSError as e:
            raise LabError(f"Could not start the lab on port {port}: {e.strerror or e}") from e
        _state, _server, _port = state, server, int(port)
        _thread = threading.Thread(target=server.serve_forever, daemon=True, name="lab-server")
        _thread.start()
    return status()


def stop() -> dict:
    global _state, _server, _thread, _port
    with _lock:
        if _server is not None:
            _server.shutdown()
            _server.server_close()
            _state.close()
        _state = _server = _thread = _port = None
    return status()


def reset() -> dict:
    with _lock:
        if _state is None:
            raise LabError("The lab is not running.")
        _state.reset()
    return status()


def _get(path: str, headers: dict | None = None) -> tuple[int, dict, str]:
    c = http.client.HTTPConnection(HOST, _port, timeout=5)
    try:
        c.request("GET", path, headers=headers or {})
        r = c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(4000).decode("utf-8", "replace")
    finally:
        c.close()


def _poc(lab: str, mode: str) -> dict:
    """Run one benign proof-of-concept request against the lab and decide whether the weakness was demonstrated."""
    if lab == "xss":
        p = f"/{mode}/xss?name=%3Cb%20id%3Dpoc%3Ebold%3C%2Fb%3E"
        st, h, body = _get(p)
        return {"request": f"GET {p}", "status": st, "exploited": "<b id=poc>bold</b>" in body, "evidence": body.strip()[:300]}
    if lab == "sqli":
        p = f"/{mode}/sqli?user=admin%27--&password=wrong"
        st, h, body = _get(p)
        return {"request": f"GET {p}", "status": st, "exploited": body.startswith("Welcome admin"), "evidence": body[:300]}
    if lab == "traversal":
        p = f"/{mode}/files?name=..%2Fprivate%2Fsecret.txt"
        st, h, body = _get(p)
        return {"request": f"GET {p}", "status": st, "exploited": SECRET_TEXT in body, "evidence": body[:300]}
    if lab == "idor":
        p = f"/{mode}/notes/2"
        st, h, body = _get(p, {"X-User": "alice"})
        return {"request": f"GET {p}  (X-User: alice)", "status": st, "exploited": FAKE_NOTES[2][1] in body, "evidence": body[:300]}
    if lab == "redirect":
        p = f"/{mode}/redirect?next=https%3A%2F%2Fevil.example%2Fphish"
        st, h, body = _get(p)
        loc = h.get("location", "")
        return {"request": f"GET {p}", "status": st, "exploited": loc.startswith("https://evil.example"), "evidence": f"Location: {loc}" if loc else body[:200]}
    if lab == "session":
        p = f"/{mode}/session"
        st, h, body = _get(p)
        cookie = h.get("set-cookie", "")
        weak = "httponly" not in cookie.lower() or "samesite" not in cookie.lower() or "x-frame-options" not in h
        return {"request": f"GET {p}", "status": st, "exploited": weak,
                "evidence": f"Set-Cookie: {cookie}\nSecurity headers present: " + (", ".join(k for k in h if k in ("content-security-policy", "x-frame-options", "x-content-type-options")) or "none")}
    raise LabError(f"Unknown lab '{lab}'.")


def run_lab(lab: str) -> dict:
    if lab not in CATALOG:
        raise LabError(f"Unknown lab '{lab}'. Available: {', '.join(CATALOG)}.")
    if _server is None:
        raise LabError("Start the lab first.")
    vuln, patched = _poc(lab, "vuln"), _poc(lab, "patched")
    return {"lab": lab, "title": CATALOG[lab]["title"], "vulnerable": vuln, "patched": patched,
            "verdict": "as_expected" if vuln["exploited"] and not patched["exploited"] else "unexpected",
            "explanation": {k: CATALOG[lab][k] for k in ("what", "impact", "fix", "poc", "poc_note", "cwe", "owasp")}}
