"""Local network fixtures: real HTTP/HTTPS, DNS and certificate-transparency servers on 127.0.0.1."""
import datetime
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ------------------------------------------------------------------------------------------------ HTTP / HTTPS
class _Handler(BaseHTTPRequestHandler):
    server_version = "fixture"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _emit(self, status, body=b"", headers=None, ctype="text/html; charset=utf-8"):
        cfg = self.server.cfg
        if isinstance(body, str):
            body = body.encode()
        self.send_response_only(status)            # no automatic Server/Date headers: the config decides
        self.send_header("Date", self.date_time_string())
        if "Server" not in cfg.get("headers", {}):
            self.send_header("Server", "fixture")
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**cfg.get("headers", {}), **(headers or {})}.items():
            self.send_header(k, v)
        for c in cfg.get("cookies", []):
            self.send_header("Set-Cookie", c)
        if cfg.get("cors") and self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            if cfg["cors"] == "credentials":
                self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_OPTIONS(self):
        self.server.hit(self)
        self._emit(204, b"", {"Allow": self.server.cfg.get("allow", "GET, HEAD, OPTIONS")})

    def do_GET(self):
        self.server.hit(self)
        cfg, path = self.server.cfg, self.path
        if cfg.get("delay"):
            import time
            time.sleep(cfg["delay"])
        if cfg.get("soft404"):
            return self._emit(200, cfg.get("soft404_body", "<html><title>App</title>Not found, but 200</html>"))
        base = path.split("?")[0]
        if base in cfg.get("paths", {}):
            status, ctype, body = cfg["paths"][base]
            return self._emit(status, body, ctype=ctype)
        if base == "/echo" and cfg.get("reflect"):
            q = path.split("q=", 1)[1] if "q=" in path else ""
            from urllib.parse import unquote
            return self._emit(200, f"<html><body>You said: {unquote(q.split('&')[0])}</body></html>")
        if base == "/item" and cfg.get("sqlerr"):
            from urllib.parse import unquote
            val = unquote(path.split("id=", 1)[1].split("&")[0]) if "id=" in path else ""
            if "'" in val:
                return self._emit(500, "sqlite3.OperationalError: unrecognized token: \"'\"", ctype="text/plain")
            return self._emit(200, "item ok", ctype="text/plain")
        if base == "/":
            return self._emit(200, cfg.get("root", "<html><head><title>Fixture</title></head><body>hello</body></html>"))
        self._emit(404, "not found", ctype="text/plain")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg, tls=None, port=0):
        super().__init__(("127.0.0.1", port), _Handler)
        self.cfg = cfg
        self.hits = []
        self.on_hit = None
        self._lock = threading.Lock()
        if tls:
            self.socket = tls.wrap_socket(self.socket, server_side=True)

    def handle_error(self, request, client_address):
        pass            # scanners (nmap -sV probes) disconnect abruptly; that is expected, not an error worth printing

    def hit(self, handler):
        with self._lock:
            self.hits.append((handler.command, handler.path))
            n = len(self.hits)
        if self.on_hit:
            self.on_hit(n)

    @property
    def port(self):
        return self.server_address[1]

    @property
    def url(self):
        return f"{'https' if isinstance(self.socket, ssl.SSLSocket) else 'http'}://127.0.0.1:{self.port}"

    def close(self):
        self.shutdown()
        self.server_close()


def start_web(cfg=None, tls=None) -> Server:
    srv = Server(cfg or {}, tls=tls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ------------------------------------------------------------------------------------------------ certificates
def make_cert(tmp_path, *, cn="localhost", san=("localhost", "127.0.0.1"), days=365, start_offset_days=-1, key_bits=2048,
              sig_hash=None, name="cert"):
    """Write a self-signed certificate and key; returns (certfile, keyfile)."""
    import ipaddress
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    nb = now + datetime.timedelta(days=start_offset_days)
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(nb + datetime.timedelta(days=days)))
    names = []
    for n in san:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            names.append(x509.DNSName(n))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
    cert = b.sign(key, sig_hash or hashes.SHA256())
    cf, kf = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
    cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return str(cf), str(kf)


def tls_context(certfile, keyfile, *, legacy=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.load_cert_chain(certfile, keyfile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1 if legacy else ssl.TLSVersion.TLSv1_2   # Python's server default allows TLS 1.0
    return ctx


# ------------------------------------------------------------------------------------------------ DNS
class FakeDNS:
    """UDP DNS server answering from a {(name, TYPE): [rdata text, ...]} table. Unknown names get NXDOMAIN."""

    def __init__(self, table):
        from dnslib import QTYPE, RCODE, RR
        from dnslib.server import BaseResolver, DNSServer
        outer = self
        self.table, self.queries = {(k[0].lower().rstrip("."), k[1]): v for k, v in table.items()}, []
        names = {k[0] for k in self.table}

        class R(BaseResolver):
            def resolve(self, request, handler):
                reply = request.reply()
                name = str(request.q.qname).lower().rstrip(".")
                qtype = QTYPE[request.q.qtype]
                outer.queries.append((name, qtype))
                if name not in names:
                    reply.header.rcode = RCODE.NXDOMAIN
                    return reply
                for rd in outer.table.get((name, qtype), []):
                    for rr in RR.fromZone(f"{name}. 60 {qtype} {rd}"):
                        reply.add_answer(rr)
                return reply

        self.port = free_port()
        self.server = DNSServer(R(), port=self.port, address="127.0.0.1", tcp=False)
        self.server.start_thread()

    @property
    def address(self):
        return f"127.0.0.1:{self.port}"

    def close(self):
        self.server.stop()


def ct_json(names, issuer="CN=Fixture CA"):
    return json.dumps([{"name_value": "\n".join(names), "issuer_name": issuer, "not_before": "2026-01-01", "not_after": "2027-01-01"}])
