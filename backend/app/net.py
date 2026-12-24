"""Guarded networking. Modules never open sockets directly; they go through these helpers.

Defences implemented here:
* Every call starts with `ctx.check(host)`: emergency stop + scope + rate limit.
* DNS-rebinding / SSRF protection: a *domain* in scope is resolved first, and the connection is refused if any
  returned address is non-public (loopback, private, link-local, ...) unless that exact address is itself
  registered in the workspace scope. The connection is then made to the validated IP address ("pinning"), so the
  name cannot resolve to something else between the check and the connect.
* Hard limits: connect/read timeout from the workspace, response body cap, no automatic redirects.
"""
import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import dns.reversename

from .config import settings
from .opctx import OpContext
from .scope import ScopeError, check_scope, extract_host


class NetError(Exception):
    """A network operation failed (timeout, refused, bad TLS, ...). The message is safe to show to users."""


# ------------------------------------------------------------------------------------------------ DNS
def make_resolver(timeout: float) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=True)
    if settings.dns_server:
        host, _, port = settings.dns_server.partition(":")
        r.nameservers = [host]
        r.port = int(port or 53)
    r.timeout = r.lifetime = max(1.0, timeout)
    return r


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_host(host: str, timeout: float) -> list[str]:
    """A and AAAA addresses of `host` (an IP literal resolves to itself)."""
    if _is_ip(host):
        return [str(ipaddress.ip_address(host))]
    resolver, addrs = make_resolver(timeout), []
    for rtype in ("A", "AAAA"):
        try:
            addrs += [str(a) for a in resolver.resolve(host, rtype)]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except dns.exception.DNSException as e:
            raise NetError(f"DNS lookup for {host} failed: {type(e).__name__}") from e
    if not addrs:
        raise NetError(f"{host} does not resolve to any address")
    return list(dict.fromkeys(addrs))


def validate_destination(ctx: OpContext, host: str) -> list[str]:
    """Resolve `host` and return the addresses it is safe to connect to, or raise ScopeError."""
    addrs = resolve_host(host, ctx.timeout)
    if _is_ip(host):
        return addrs                               # scope already matched this literal in ctx.check
    targets = ctx.targets()
    for a in addrs:
        if not ipaddress.ip_address(a).is_global and not check_scope(targets, a).allowed:
            raise ScopeError(f"{host} resolves to non-public address {a}, which is not registered in this workspace's "
                             "scope (DNS-rebinding protection). Register that address explicitly if it is intentional.")
    return addrs


def is_lab_address(ip: str) -> bool:
    """Private, loopback or ULA addresses: the only ranges where active probing and input testing are allowed."""
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback


# ------------------------------------------------------------------------------------------------ TCP
def _connect(ips: list[str], port: int, timeout: float) -> socket.socket:
    last: Exception | None = None
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout=timeout)
        except OSError as e:
            last = e
    raise NetError(_oserror_text(last))


def _oserror_text(e: Exception | None) -> str:
    if isinstance(e, socket.timeout) or isinstance(e, TimeoutError):
        return "connection timed out"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    return f"connection failed ({type(e).__name__})"


def tcp_probe(ctx: OpContext, ip: str, port: int, timeout: float | None = None) -> str:
    """'open' | 'closed' (host answered with a reset) | 'filtered' (no answer). Full TCP connect, no raw packets."""
    ctx.check(ip)
    try:
        with socket.create_connection((ip, port), timeout=min(timeout or ctx.timeout, ctx.timeout)):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"


def grab_banner(ctx: OpContext, ip: str, port: int, *, send: bytes = b"", wait: float = 1.5) -> bytes:
    ctx.check(ip)
    try:
        with socket.create_connection((ip, port), timeout=min(ctx.timeout, 3.0)) as s:
            s.settimeout(min(wait, ctx.timeout))
            if send:
                s.sendall(send)
            try:
                return s.recv(512)
            except OSError:
                return b""
    except OSError:
        return b""


# ------------------------------------------------------------------------------------------------ HTTP
@dataclass
class HttpResult:
    url: str
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool
    ip: str
    elapsed_ms: int
    sent_headers: dict = field(default_factory=dict)

    def header(self, name: str) -> str | None:
        n = name.lower()
        return next((v for k, v in self.headers if k.lower() == n), None)

    def all_headers(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def _unverified_tls() -> ssl.SSLContext:
    """Client context for *assessing* servers: no certificate verification and OpenSSL security level 0, so that weak
    keys/signatures can be observed and reported instead of making the handshake fail."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    try:
        c.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return c


def parse_url(url: str) -> tuple[str, str, int, str]:
    """(scheme, host, port, path-with-query). Rejects anything the scope parser would refuse."""
    host = extract_host(url)
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not host:
        raise NetError("Only well-formed http:// or https:// URLs are supported.")
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError as e:
        raise NetError("Invalid port in URL.") from e
    path = (p.path or "/") + (f"?{p.query}" if p.query else "")
    return p.scheme, host, port, path


def http_request(ctx: OpContext, url: str, *, method: str = "GET", headers: dict | None = None,
                 max_bytes: int | None = None) -> HttpResult:
    scheme, host, port, path = parse_url(url)
    ctx.check(host)
    ips = validate_destination(ctx, host)
    limit = max_bytes or settings.http_max_bytes
    hdrs = {"User-Agent": settings.user_agent, "Accept": "*/*", "Connection": "close", **(headers or {})}
    t0 = time.monotonic()
    sock = _connect(ips, port, ctx.timeout)
    try:
        if scheme == "https":
            try:
                sock = _unverified_tls().wrap_socket(sock, server_hostname=None if _is_ip(host) else host)
            except (ssl.SSLError, OSError) as e:
                raise NetError(f"TLS handshake failed ({type(e).__name__})") from e
            conn = http.client.HTTPSConnection(host, port, timeout=ctx.timeout)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=ctx.timeout)
        conn.sock = sock                                  # use the pre-validated, pinned connection
        try:
            conn.request(method, path, headers=hdrs)
            resp = conn.getresponse()
            body = resp.read(limit + 1)
            return HttpResult(url=url, status=resp.status, reason=resp.reason, headers=resp.getheaders(),
                              body=body[:limit], truncated=len(body) > limit, ip=ips[0],
                              elapsed_ms=int((time.monotonic() - t0) * 1000), sent_headers=hdrs)
        except (OSError, http.client.HTTPException) as e:
            raise NetError(f"HTTP request failed ({type(e).__name__})") from e
        finally:
            conn.close()
    finally:
        sock.close()


def format_exchange(method: str, res: HttpResult, *, body_chars: int = 500, redact=None) -> str:
    """Human-readable request/response transcript for evidence. Cookie values are always masked."""
    from .store import printable, redact_cookie
    p = urlparse(res.url)
    lines = [f"> {method} {(p.path or '/')}{('?' + p.query) if p.query else ''} HTTP/1.1", f"> Host: {p.netloc}"]
    lines += [f"> {k}: {v}" for k, v in res.sent_headers.items() if k.lower() not in ("connection", "accept")]
    lines.append(f"< HTTP/1.1 {res.status} {res.reason}")
    for k, v in res.headers:
        lines.append(f"< {k}: {redact_cookie(v) if k.lower() == 'set-cookie' else v}")
    body = printable(res.body, body_chars)
    if redact:
        body = redact(body)
    if body:
        lines += ["<", body]
    return "\n".join(lines)


# ------------------------------------------------------------------------------------------------ TLS
_TLS_VERSIONS = [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                 ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]


def tls_probe(ctx: OpContext, host: str, port: int) -> dict:
    """Handshake-level facts: negotiated protocol/cipher, certificate details, chain trust, and which protocol
    versions the server accepted. A version is only ever reported 'accepted' after a real completed handshake;
    'not_accepted' covers both server refusal and the local OpenSSL being unable to speak that version."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    ctx.check(host)
    ips = validate_destination(ctx, host)
    server_name = None if _is_ip(host) else host

    def handshake(context: ssl.SSLContext, *, verify_name: str | None = None):
        sock = _connect(ips, port, ctx.timeout)
        try:
            # SNI is only sent for host names; a verifying context needs the name (or IP literal) to match against
            return context.wrap_socket(sock, server_hostname=verify_name or server_name)
        except Exception:
            sock.close()
            raise

    out: dict = {"host": host, "port": port, "ip": ips[0]}
    try:
        with handshake(_unverified_tls()) as s:
            out["protocol"], out["cipher"] = s.version(), (s.cipher() or ("", "", 0))[0]
            der = s.getpeercert(binary_form=True)
    except (ssl.SSLError, OSError, NetError) as e:
        raise NetError(f"TLS handshake with {host}:{port} failed ({type(e).__name__})") from e

    cert = x509.load_der_x509_certificate(der)
    pub = cert.public_key()
    key_desc = (f"RSA-{pub.key_size}" if isinstance(pub, rsa.RSAPublicKey)
                else f"EC-{pub.curve.name}" if isinstance(pub, ec.EllipticCurvePublicKey) else type(pub).__name__)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    sig = cert.signature_hash_algorithm
    out["certificate"] = {
        "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(), "san": san,
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
        "key": key_desc, "key_bits": getattr(pub, "key_size", None), "signature_hash": sig.name if sig else None,
        "self_signed": cert.subject == cert.issuer, "serial": format(cert.serial_number, "x"),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }
    # chain trust / hostname verification with the system trust store
    verified = ssl.create_default_context()
    try:
        handshake(verified, verify_name=host).close()
        out["trusted"], out["trust_error"] = True, ""
    except ssl.SSLCertVerificationError as e:
        out["trusted"], out["trust_error"] = False, (e.verify_message or "certificate verification failed")
    except (ssl.SSLError, OSError):
        out["trusted"], out["trust_error"] = False, "verification handshake failed"

    versions = {}
    for name, ver in _TLS_VERSIONS:
        try:
            c = _unverified_tls()
            if ver in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
                c.set_ciphers("ALL:@SECLEVEL=0")
            c.minimum_version = c.maximum_version = ver
        except (ValueError, ssl.SSLError):
            versions[name] = "not_accepted"
            continue
        ctx.check(host)
        try:
            handshake(c).close()
            versions[name] = "accepted"
        except (ssl.SSLError, OSError, NetError):
            versions[name] = "not_accepted"
    out["versions"] = versions
    return out
