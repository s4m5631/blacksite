"""The Exploit Research Lab target: a small, deliberately vulnerable web application with a patched twin.

SAFETY (enforced in code, not just documentation):
* binds to 127.0.0.1 only, never to another interface;
* all data is fake and generated here; it reads files only inside its own temporary directory;
* it never executes shell commands or makes outgoing connections;
* every endpoint exists twice: /vuln/<lab> (flawed) and /patched/<lab> (fixed), so the flaw and the fix can be compared.
"""
import html
import os
import shutil
import sqlite3
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FAKE_USERS = [("admin", "lab-admin-pw", "admin"), ("alice", "lab-alice-pw", "user"), ("bob", "lab-bob-pw", "user")]
FAKE_NOTES = {1: ("alice", "Alice's private note: the lab party is on Friday."),
              2: ("bob", "Bob's private note: FAKE-LAB-PIN-4821 (not a real secret).")}
SECRET_TEXT = "FAKE-LAB-SECRET: this file is outside the public folder (not a real secret)."  # nosec B105

SECURE_HEADERS = {"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
                  "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()"}


class LabState:
    """Mutable lab data. `reset()` rebuilds everything from scratch."""

    def __init__(self):
        self.lock = threading.Lock()
        self.root = None
        self.db = None
        self.reset()

    def reset(self):
        with self.lock:
            if self.root:
                shutil.rmtree(self.root, ignore_errors=True)
            if self.db:
                self.db.close()
            self.root = tempfile.mkdtemp(prefix="blacksite-lab-")
            os.makedirs(os.path.join(self.root, "public"))
            os.makedirs(os.path.join(self.root, "private"))
            for name, text in (("readme.txt", "Welcome to the BLACKSITE lab."), ("news.txt", "Nothing to see here.")):
                with open(os.path.join(self.root, "public", name), "w") as f:
                    f.write(text)
            with open(os.path.join(self.root, "private", "secret.txt"), "w") as f:
                f.write(SECRET_TEXT)
            self.db = sqlite3.connect(":memory:", check_same_thread=False)
            self.db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
            self.db.executemany("INSERT INTO users (username, password, role) VALUES (?,?,?)", FAKE_USERS)
            self.db.commit()

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)
        self.db.close()


class Handler(BaseHTTPRequestHandler):
    state: LabState
    server_version = "BlacksiteLab"
    sys_version = ""

    def log_message(self, *a):          # keep the test output and server log quiet
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        parts = [p for p in u.path.split("/") if p]
        if not parts:
            links = "".join(f'<li><a href="/{m}/{l}">{m}/{l}</a></li>' for m in ("vuln", "patched")
                            for l in ("xss?name=guest", "sqli?user=alice&password=x", "files?name=readme.txt", "notes/1",
                                      "redirect?next=/", "session"))
            return self._send(200, f"<html><head><title>BLACKSITE lab</title></head><body><h1>BLACKSITE Exploit Lab</h1>"
                                   f"<p>Deliberately vulnerable demo app (fake data).</p><ul>{links}</ul></body></html>")
        if len(parts) < 2 or parts[0] not in ("vuln", "patched"):
            return self._send(404, "not found", "text/plain")
        mode, lab, rest = parts[0], parts[1], parts[2:]
        fixed = mode == "patched"
        hdr = dict(SECURE_HEADERS) if fixed else {}
        try:
            getattr(self, f"lab_{lab}")(fixed, q, rest, hdr)
        except AttributeError:
            self._send(404, "unknown lab", "text/plain")

    do_OPTIONS = do_GET                  # the vulnerability scanner sends OPTIONS; answer with the same page

    # ---- 1. reflected XSS
    def lab_xss(self, fixed, q, rest, hdr):
        name = q.get("name", "guest")
        self._send(200, f"<html><body><h1>Hello, {html.escape(name) if fixed else name}</h1></body></html>", headers=hdr)

    # ---- 2. SQL injection
    def lab_sqli(self, fixed, q, rest, hdr):
        user, pw = q.get("user", ""), q.get("password", "")
        with self.state.lock:
            try:
                if fixed:
                    row = self.state.db.execute("SELECT username, role FROM users WHERE username=? AND password=?", (user, pw)).fetchone()
                else:
                    # DELIBERATELY vulnerable (string-built SQL) so the lab can demonstrate SQL injection against fake in-memory data
                    row = self.state.db.execute(
                        f"SELECT username, role FROM users WHERE username='{user}' AND password='{pw}'").fetchone()  # nosec B608
            except sqlite3.Error as e:
                if fixed:
                    return self._send(500, "Internal error", "text/plain", hdr)
                return self._send(500, f"Database error: sqlite3.OperationalError: {e}", "text/plain", hdr)
        self._send(200, f"Welcome {row[0]} (role: {row[1]})" if row else "Invalid credentials", "text/plain", hdr)

    # ---- 3. path traversal
    def lab_files(self, fixed, q, rest, hdr):
        name = q.get("name", "readme.txt")
        public = os.path.join(self.state.root, "public")
        path = os.path.realpath(os.path.join(public, name)) if fixed else os.path.join(public, name)
        if fixed and not path.startswith(os.path.realpath(public) + os.sep):
            return self._send(400, "Invalid file name", "text/plain", hdr)
        try:
            with open(path, "r") as f:
                self._send(200, f.read(2000), "text/plain", hdr)
        except OSError:
            self._send(404, "No such file", "text/plain", hdr)

    # ---- 4. insecure direct object reference
    def lab_notes(self, fixed, q, rest, hdr):
        user = self.headers.get("X-User", "")
        try:
            owner, text = FAKE_NOTES[int(rest[0])]
        except (IndexError, ValueError, KeyError):
            return self._send(404, "No such note", "text/plain", hdr)
        if fixed and owner != user:
            return self._send(403, "Forbidden", "text/plain", hdr)
        self._send(200, text, "text/plain", hdr)

    # ---- 5. open redirect
    def lab_redirect(self, fixed, q, rest, hdr):
        nxt = q.get("next", "/")
        if fixed and not (nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt):
            return self._send(400, "Invalid redirect target", "text/plain", hdr)
        self._send(302, "", "text/plain", {**hdr, "Location": nxt})

    # ---- 6. weak session cookie / missing hardening headers
    def lab_session(self, fixed, q, rest, hdr):
        cookie = "session=lab-session-0001; Path=/" + ("; HttpOnly; Secure; SameSite=Strict" if fixed else "")
        self._send(200, "<html><body>session issued</body></html>", headers={**hdr, "Set-Cookie": cookie})


class LabHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(port: int, state: LabState) -> LabHTTPServer:
    handler = type("BoundHandler", (Handler,), {"state": state})
    return LabHTTPServer(("127.0.0.1", port), handler)     # loopback only, hard-coded
