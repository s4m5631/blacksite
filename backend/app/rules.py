"""Finding rule catalogue: one place that defines title, severity, advice and attack-path role for every check.

severity   info | low | medium | high | critical
path_role  none        hardening / informational, never part of an attack path
           foothold    could give an attacker a way in (used by attack-path analysis)
           disclosure  leaks information or secrets that help a later step
"""
from dataclasses import dataclass

SEVERITY_WEIGHT = {"info": 1.0, "low": 3.0, "medium": 5.5, "high": 8.0, "critical": 10.0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    description: str
    remediation: str
    path_role: str = "none"
    confidence: int = 90      # default confidence that a hit is a true positive


def risk_score(severity: str, confidence: int) -> float:
    """0-10: severity weight scaled by confidence."""
    return round(SEVERITY_WEIGHT[severity] * max(0, min(100, confidence)) / 100.0, 1)


_R = [
    # --- HTTP security headers
    Rule("headers.hsts.missing", "Strict-Transport-Security header missing", "medium",
         "The HTTPS site does not send HSTS, so browsers may be downgraded to plain HTTP by an attacker on the network.",
         "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses."),
    Rule("headers.hsts.weak", "HSTS max-age is too short", "low",
         "HSTS is present but its max-age is below six months, which limits the protection.",
         "Use a max-age of at least 15552000 seconds (one year is typical)."),
    Rule("headers.csp.missing", "Content-Security-Policy header missing", "medium",
         "Without a CSP the browser applies no restrictions on script sources, making cross-site scripting easier to exploit.",
         "Define a restrictive Content-Security-Policy (start with `default-src 'self'`)."),
    Rule("headers.csp.weak", "Content-Security-Policy allows unsafe sources", "low",
         "The CSP contains `unsafe-inline`, `unsafe-eval` or a wildcard source, which weakens its protection.",
         "Remove unsafe directives; use nonces or hashes for inline scripts."),
    Rule("headers.xfo.missing", "Clickjacking protection missing", "low",
         "Neither X-Frame-Options nor a CSP frame-ancestors directive is set, so the page can be embedded in a hostile frame.",
         "Send `X-Frame-Options: DENY` or `Content-Security-Policy: frame-ancestors 'none'`."),
    Rule("headers.xcto.missing", "X-Content-Type-Options header missing", "low",
         "Browsers may MIME-sniff responses and treat data as executable content.",
         "Send `X-Content-Type-Options: nosniff`."),
    Rule("headers.referrer.missing", "Referrer-Policy header missing", "info",
         "Full URLs may leak to other sites through the Referer header.",
         "Send `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`."),
    Rule("headers.permissions.missing", "Permissions-Policy header missing", "info",
         "Powerful browser features are not explicitly restricted.",
         "Send a Permissions-Policy that disables unused features (camera, microphone, geolocation)."),
    Rule("headers.server.version", "Server software version disclosed", "info",
         "The Server header reveals product and version, which helps attackers choose known exploits.",
         "Remove version details from the Server header."),
    Rule("headers.xpoweredby", "Technology disclosed in X-Powered-By", "low",
         "The X-Powered-By header reveals the application framework.", "Remove the X-Powered-By header."),
    # --- cookies
    Rule("cookie.httponly.missing", "Cookie without HttpOnly flag", "low",
         "Scripts can read this cookie, so an XSS flaw would expose it.", "Set the HttpOnly attribute on session cookies."),
    Rule("cookie.secure.missing", "Cookie without Secure flag on HTTPS site", "medium",
         "The cookie can be sent over unencrypted HTTP connections.", "Set the Secure attribute."),
    Rule("cookie.samesite.missing", "Cookie without SameSite attribute", "low",
         "Without SameSite the cookie is sent on cross-site requests, which helps CSRF.", "Set SameSite=Lax or Strict."),
    # --- CORS / methods / transport
    Rule("cors.reflect.credentials", "CORS reflects any Origin and allows credentials", "high",
         "Any website can read authenticated responses from this application in a victim's browser.",
         "Use a fixed allow-list of origins; never reflect the Origin header together with Allow-Credentials.", "foothold", 85),
    Rule("cors.reflect", "CORS reflects arbitrary Origin", "medium",
         "The server echoes any Origin in Access-Control-Allow-Origin.", "Use a fixed allow-list of origins.", "none", 80),
    Rule("cors.wildcard", "CORS allows all origins", "low",
         "Access-Control-Allow-Origin is `*`; fine for public data, risky otherwise.", "Restrict to the origins that need access."),
    Rule("http.methods.unsafe", "Risky HTTP methods advertised", "low",
         "The server advertises TRACE, PUT or DELETE in its Allow header (advertised, not proven usable).",
         "Disable methods the application does not need.", "none", 50),
    Rule("transport.cleartext", "Service uses unencrypted HTTP", "low",
         "Traffic can be read or modified by anyone on the network path.", "Serve the site over HTTPS and redirect HTTP to it.", "none", 70),
    # --- exposure
    Rule("exposure.git", "Git repository metadata exposed", "high",
         "The /.git/ directory is downloadable, which can reveal source code and secrets.",
         "Block access to dotfiles and directories at the web server; do not deploy the .git folder.", "disclosure", 95),
    Rule("exposure.env", "Environment file exposed", "critical",
         "A `.env` file is downloadable and typically contains passwords and API keys.",
         "Remove the file from the web root, block dotfiles, and rotate every secret it contained.", "disclosure", 95),
    Rule("exposure.phpinfo", "phpinfo() page exposed", "medium",
         "Detailed PHP and server configuration is publicly visible.", "Delete the phpinfo page.", "disclosure", 95),
    Rule("exposure.server_status", "Apache server-status page exposed", "medium",
         "Live request data and server internals are publicly visible.", "Restrict /server-status to localhost.", "disclosure", 95),
    Rule("exposure.actuator_env", "Spring Boot actuator /env exposed", "high",
         "The actuator environment endpoint can leak configuration and credentials.",
         "Restrict actuator endpoints to administrators or disable them.", "disclosure", 90),
    Rule("exposure.dirlisting", "Directory listing enabled", "medium",
         "The server lists directory contents, exposing files that were never meant to be linked.",
         "Disable automatic directory indexes.", "disclosure", 90),
    # --- input handling (lab ranges only)
    Rule("input.reflection", "User input reflected without encoding", "medium",
         "A test marker containing HTML metacharacters came back unencoded, which indicates possible reflected XSS.",
         "Encode output for the right context (HTML-escape by default) and add a CSP.", "foothold", 70),
    Rule("input.sql_error", "Database error message exposed after malformed input", "high",
         "A single quote in a parameter produced a database error message, which indicates possible SQL injection.",
         "Use parameterised queries and return generic error pages.", "foothold", 80),
    # --- TLS
    Rule("tls.protocol.legacy", "Legacy TLS protocol accepted", "medium",
         "The server completed a handshake using TLS 1.0 or 1.1, which are deprecated and weak.",
         "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.", "none", 95),
    Rule("tls.cert.expired", "TLS certificate has expired", "high",
         "Clients will show security warnings or refuse to connect.", "Renew and deploy the certificate.", "none", 99),
    Rule("tls.cert.expiring", "TLS certificate expires within 30 days", "low",
         "The certificate will soon expire.", "Renew the certificate, ideally with automatic renewal.", "none", 99),
    Rule("tls.cert.selfsigned", "Self-signed TLS certificate", "medium",
         "Clients cannot verify the server's identity, so a man-in-the-middle cannot be told apart.",
         "Use a certificate from a trusted certificate authority.", "none", 85),
    Rule("tls.cert.untrusted", "TLS certificate chain not trusted", "medium",
         "The certificate did not validate against the system trust store.", "Install the full chain from a trusted CA.", "none", 75),
    Rule("tls.cert.hostname_mismatch", "TLS certificate does not match the host name", "medium",
         "The certificate is not valid for the name that was requested.", "Issue a certificate that covers this host name.", "none", 85),
    Rule("tls.cert.weak_key", "Weak TLS key size", "medium",
         "The certificate uses an RSA key shorter than 2048 bits.", "Use RSA 2048+ or an ECDSA P-256 key.", "none", 95),
    Rule("tls.cert.weak_signature", "Weak certificate signature algorithm", "medium",
         "The certificate is signed with MD5 or SHA-1.", "Re-issue the certificate with SHA-256 or better.", "none", 95),
    # --- Nmap (safe, allow-listed scripts only)
    Rule("nmap.version.disclosed", "Service software and version identified", "info",
         "Nmap version detection identified the software behind this port. Compare the version with the vendor's security advisories and a CVE database "
         "(BLACKSITE does not match CVEs itself).", "Keep the software patched; hide version banners where the product allows it.", "none", 70),
    Rule("nmap.service.cleartext", "Cleartext remote-access or file-transfer service exposed", "medium",
         "A protocol that sends credentials unencrypted (Telnet, FTP, TFTP, rlogin, rsh, rexec) is reachable.",
         "Replace it with SSH/SFTP/FTPS, or restrict it to a management network.", "none", 90),
    Rule("nmap.tls.sslv2", "SSLv2 supported", "high",
         "The server accepts SSL version 2, which is broken and obsolete.", "Disable SSLv2 (and SSLv3) on the server.", "none", 95),
    # --- DNS / email
    Rule("dns.spf.missing", "No SPF record", "low",
         "Without SPF, receivers cannot tell which servers may send mail for the domain, which makes spoofing easier.",
         "Publish a TXT record such as `v=spf1 include:<provider> -all`.", "none", 85),
    Rule("dns.spf.weak", "SPF policy allows any sender", "medium",
         "The SPF record ends in `+all` or `?all`, which permits (or does not restrict) every sender.",
         "End the record with `-all` (or `~all` while testing).", "none", 90),
    Rule("dns.dmarc.missing", "No DMARC record", "low",
         "No DMARC policy tells receivers how to treat spoofed mail from this domain.",
         "Publish `_dmarc` TXT, e.g. `v=DMARC1; p=quarantine; rua=mailto:...`.", "none", 85),
    Rule("dns.dmarc.weak", "DMARC policy is monitor-only (p=none)", "low",
         "Spoofed mail is reported but not blocked.", "Move to `p=quarantine` or `p=reject` after reviewing reports.", "none", 90),
    Rule("dns.caa.missing", "No CAA record", "info",
         "Any certificate authority may issue certificates for this domain.", "Publish CAA records naming your CA.", "none", 85),
    Rule("dns.ns.single", "Only one name server", "low",
         "A single authoritative name server is a single point of failure.", "Use at least two name servers on separate networks.", "none", 90),
]
RULES: dict[str, Rule] = {r.id: r for r in _R}
if len(RULES) != len(_R):
    raise RuntimeError("duplicate rule id in the catalogue")
