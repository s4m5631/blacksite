# Status, verification and known limitations (v0.3.0)

## What was verified, and how
| Area | Verified by |
|---|---|
| Accounts, scope, audit chain, emergency stop, workspace isolation | API tests on SQLite and PostgreSQL 16; concurrency tests with threads and separate processes |
| Scan engine: simulation sends nothing, scope/emergency stop/rate limit/timeout enforced **during** a scan, cancel, one scan per workspace, restart recovery | tests against real local HTTP/HTTPS servers |
| DNS-rebinding protection and connection pinning | test with a real local DNS server |
| Digital Intelligence (DNS, SPF/DMARC, CT, technology, TLS) | tests with a real local DNS server, a local CT-format server and a local web server |
| Recon, vulnerability checks, TLS assessment (expired, weak key, self-signed, legacy protocol) | tests with generated certificates and local servers |
| Nmap integration with the **real nmap binary**: version detection, cleartext/SSLv2/method findings, hostile-XML rejection, safe-argument construction, and Nmap being **killed** on emergency stop, scope removal and the time limit (verified with a mutation test: the tests fail if the kill is disabled) | tests and a browser check |
| Exploit lab (6 labs, vulnerable exploited / patched blocked) and scanner-vs-lab integration | tests and browser checks |
| Attack paths (evidence on every edge, verified/potential, scoring math) | tests with the sample data and hand-built graphs |
| PDF reports (content extracted back from the PDF, escaping, screenshots, history) | tests; pages inspected visually |
| Migrations (fresh, idempotent, a v0.1.0-style database with data and audit chain, downgrade, no drift from the models) | tests |
| All pages in a real browser, including downloads, screenshots upload, graphs, emergency stop, mobile layout | 75 Chromium checks against the production-like stack (PostgreSQL + nginx + CSP) |
| Dependencies | `pip-audit`, `npm audit`, `bandit` clean |

## NOT verified (be aware before relying on it)
- **Docker images were never built or run** (the backend image now also installs `nmap`; that step is untested too). Docker Hub was unreachable in the development sandbox. Verified instead: `docker compose config`, a clean-virtualenv install from `requirements.txt`
  that starts, migrates and serves, `npm ci` + build, and the nginx config on nginx 1.24. Your first `docker compose up --build` is the first real test.
- **Live internet services.** No query was sent to real DNS zones or to crt.sh. The CT parser follows crt.sh's documented JSON (`name_value`, `issuer_name`) and is tested against a local server
  returning that format; if crt.sh changes its format, the CT section degrades to "unavailable" (never fails the scan).
- Browsers other than Chromium (Firefox, Safari); formal accessibility audit; load and penetration testing; the GitHub Actions workflow.
- IPv6 range reconnaissance and the PostgreSQL downgrade path (tested on SQLite only).

## What the tools do not do
- **Nmap integration** is deliberately narrow: version detection plus 7 allow-listed safe scripts, TCP connects only, private/loopback ranges only. No `vuln`/`exploit`/`brute`/`dos` scripts, no OS detection, no UDP, no CVE matching (BLACKSITE reports versions; you compare them with advisories). Nmap must be installed separately; its output can be wrong, so findings from it are evidence, not proof.
- **Not a full scanner.** Checks are a curated, non-destructive set. Input testing only looks for reflected markers and database error text, so false negatives are expected, and findings marked "not verified" are inferences. Review evidence before acting.
- **Reconnaissance** uses TCP connects only (no UDP, no OS fingerprinting, no raw packets) and is restricted to private/loopback ranges. Public address space cannot be port-scanned.
- **Intelligence** has no WHOIS, ASN/geolocation, subdomain brute-forcing or breach data. Technology fingerprinting uses a small signature set from one HTTP response.
- **TLS protocol probing** reports a legacy protocol only when a handshake completes; "not accepted" can also mean this machine's OpenSSL cannot speak it.
- **Screenshots** are attached manually (PNG upload); automatic page capture is not implemented. Reports use built-in Latin-1 fonts (other characters print as `?`) and contain no charts.
- **Attack paths** use only recorded data. Identities, permissions and links are entered by the operator (each with a basis); nothing is discovered automatically, so the paths are as good as the inputs.
- The HTTP client has no proxy support, no redirect following, and caps responses at 256 KB.

## Security and operations limitations
- **Known dependency advisory:** `pip-audit` reports Pillow CVE-2026-137940 (crash in `ImageMath` on a crafted TIFF; medium). No fixed release was available when v0.3.0 was prepared (13.0.0 was the newest). BLACKSITE never calls `ImageMath`, and screenshot uploads are restricted to the PNG decoder only (a TIFF named `.png` is rejected; tested). CI ignores this one ID explicitly; upgrade Pillow as soon as a fixed version exists.
- Audit chain is tamper-evident, not tamper-proof (someone with full database write access can rebuild it). Login events and emergency-stop changes are global and are not shown in the per-workspace Audit page.
- Emergency stop is global: any operator can engage or release it. All operators are equal (no roles).
- Tokens live in `sessionStorage` and cannot be revoked before they expire (60 min default). Login throttle is in memory, per process, keyed by client address + username (behind a proxy: the proxy's address).
  Run a single API worker (the default); scans run in threads of that process and are marked failed if the server restarts.
- No TLS (use a reverse proxy). The web container runs nginx's master as root; the API container is unprivileged. Passwords are limited to 72 bytes.
- The exploit lab runs **inside the API process** on loopback. In Docker that is the API container's loopback: scans and proofs of concept from the same container work, but you cannot open the lab from your browser.
  The lab app is deliberately vulnerable; its only protection is that it is bound to 127.0.0.1 and holds fake data.
- Reports are stored in the database (PDF bytes). No workspace rename/delete, no password change or user administration UI.
- The CLI is a wrapper script, not a pip package; anyone who can run it against the database acts as an administrator (`--as` is not authenticated).
- IPv4 scope entries must be /24 or narrower (IPv6 /112); internationalised domains must be entered in punycode.
- Timestamps are stored in UTC and shown in the browser's local time.

## Demo data
The sample workspace (`source = sample`) uses fictional hosts in documentation ranges and is labelled in the UI and in reports. Screenshots mix real results (local test server, lab) and that sample workspace, as captioned in the README.
