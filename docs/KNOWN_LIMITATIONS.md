# Status, known limitations and honest scope (v0.1.0)

## What works (and was tested)
| Area | Verified by |
|---|---|
| Operator accounts, JWT login, closed registration after first operator, login lockout | API tests, browser tests |
| Per-user workspace isolation on every endpoint | API tests (cross-user attempts on all routes) |
| Workspace safety settings (stored, validated, audited) | API + browser tests |
| Scope registration/validation, scope checks, parser-trick rejection | 70 scope tests, API + browser tests |
| `authorise_operation()` gate incl. emergency stop and audit logging | API tests |
| Hash-chained audit log; tamper and deletion detection; concurrent writers (threads and processes) | API + concurrency tests on SQLite **and** PostgreSQL 16 |
| Command Center, Workspaces, Scope, Audit Log pages, mobile layout | 44-check browser suite (Chromium) |
| `blacksite` CLI workflows | CLI tests (subprocess) |

## What is NOT built (do not assume it exists)
- **Digital Intelligence, Infrastructure Reconnaissance, Vulnerability Intelligence, Exploit Research Lab, Attack Path Intelligence, PDF Reporting.** No scanning or network activity of any kind happens in v0.1.0.
- Command Center has no asset, vulnerability or risk statistics (there is nothing to count yet). It says so instead of showing sample data.
- CLI commands `intel`, `assets`, `vulnerabilities`, `attackpaths`, `lab`, `report` do not exist yet.
- Workspace rename/delete, password change, user administration UI, role-based access (all operators are equal).

## Stored but not yet enforced
**Simulation mode, max requests/second and timeout** are saved, validated and audited, but no module exists yet that reads
them. `ratelimit.RateLimiter` is implemented and unit-tested but not used by anything yet. They become real controls when
Stage 2 modules are built; until then they are configuration only.

## Security limitations
- **Domain scope is matched by name only.** A domain registered in scope could later resolve to an address you do not own
  (DNS rebinding, or a changed record). Stage 2 modules must also validate the resolved IP at connection time. Not done yet.
- **The audit log is tamper-evident, not tamper-proof.** Edits or deleted rows are detected, but someone with full
  database write access can recompute the whole chain. Ship logs elsewhere if you need stronger guarantees.
- Login events, lockouts and emergency-stop changes are global (no workspace); they are in the chain but not shown in the
  per-workspace Audit page or `history`.
- **Emergency stop is global.** Any operator can engage or release it for everyone.
- **Tokens live in `sessionStorage`** and cannot be revoked server-side before they expire (default 60 min). React escaping and the
  Content-Security-Policy reduce XSS risk, but a successful XSS could steal the token.
- **Login throttle is in memory**, per process, and is keyed by client address + username. Behind a reverse proxy the client address is the proxy's.
  It resets on restart. Run a single API worker (the default).
- **No TLS.** Run behind a TLS-terminating reverse proxy for anything except localhost.
- CLI trust model: anyone who can run the CLI against the database is effectively an administrator (`--as` is not authenticated).
  Passing `--password` on the command line exposes it in shell history; use the interactive prompt.
- The `web` container runs nginx's master process as root (standard `nginx:alpine`); the API container runs as an unprivileged user.
- Passwords are limited to 72 bytes (bcrypt limit); internationalised domain names must be entered in punycode (`xn--...`).
- IPv4 scope entries must be /24 or narrower; IPv6 must be /112 or narrower.

## Operational limitations
- **No database migrations.** Tables are created automatically on first start; later releases that change the schema will need a
  migration tool (Alembic is planned) or a fresh database.
- PostgreSQL 16 and SQLite are the only tested databases. SQLite is for development.
- The CLI is a wrapper script (`cli/blacksite`), not a pip-installable package.
- Timestamps are stored in UTC and shown in the browser's local time.

## Testing limitations
- **Docker images were not built or run by the author.** In the development sandbox, Docker Hub was unreachable. What *was* verified:
  `docker compose config` (including failure when secrets are missing), a clean-virtualenv install from `requirements.txt`,
  a non-root production-mode start against PostgreSQL 16, `npm ci` + build from the lockfile, and the nginx configuration on nginx 1.24.
  The first `docker compose up --build` on your machine is the first real test of the images.
- Browser tests ran in **Chromium only**. Firefox and Safari are untested.
- Accessibility basics are in place (labels, live regions, focus outline, keyboard operation of forms) but no formal audit was done.
- The GitHub Actions workflow has not been run yet.
- No load or penetration testing was done.

## Demo data
The screenshots in the README were produced by driving the real UI against a fresh database. The targets are lab-style names and
private ranges (`192.168.56.0/24`, `dvwa.lab.example`); nothing was scanned.
