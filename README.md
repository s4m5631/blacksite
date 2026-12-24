# BLACKSITE

**An authorised cyber-intelligence and red-team research platform, built scope-first.**

BLACKSITE is designed so that nothing can touch a system you have not explicitly registered, confirmed you are authorised to test, and
placed in a workspace scope. Every decision is written to a tamper-evident audit log, and a global emergency stop halts everything.

> **Release status: v0.1.0, Stage 1 of 8.** This release is the **foundation and safety layer**: accounts, workspaces, scope enforcement, audit log,
> Command Center and CLI. The intelligence, reconnaissance, vulnerability, exploit-lab, attack-path and reporting modules are **not built yet**.
> Nothing in this release scans or contacts any target. See [What works and what doesn't](#what-works-and-what-doesnt).

> **Use only on systems you own or have written permission to test.** BLACKSITE has no covert, stealth, credential-theft or destructive features and never will.

## Screenshots
Captured from the running application against a fresh database; the demo targets are lab-style names and private ranges, and nothing was scanned.

| | |
|---|---|
| ![Login](docs/screenshots/01-login.png) **Login** | ![Command Center](docs/screenshots/02-command-center.png) **Command Center** |
| ![Workspaces](docs/screenshots/03-workspaces.png) **Workspaces** | ![Scope Management](docs/screenshots/04-scope-management.png) **Scope Management** |
| ![Audit Log](docs/screenshots/05-audit-log.png) **Audit Log** | <img src="docs/screenshots/06-mobile-command-center.png" width="220" alt="Mobile Command Center"> **Responsive (mobile)** |

## What works and what doesn't
| Capability | Status in v0.1.0 |
|---|---|
| Operator accounts, JWT login, closed registration after first user, login lockout | ✅ working, tested |
| Workspaces (assessment engagements), isolated per operator | ✅ working, tested |
| Scope registration with strict validation, authorisation note and confirmation | ✅ working, tested |
| Scope check (dry run) and the `authorise_operation()` gate for future modules | ✅ working, tested |
| Global emergency stop | ✅ working, tested |
| Hash-chained audit log with tamper/deletion detection | ✅ working, tested on SQLite and PostgreSQL |
| Command Center, Workspaces, Scope and Audit pages, responsive layout | ✅ working, browser-tested (Chromium) |
| `blacksite` CLI (user, workspace, target, scope-check, stop, history, audit verify) | ✅ working, tested |
| Docker Compose deployment | ⚠️ compose file validated; **images not yet built/run by the author** |
| Simulation mode, request rate limit, timeout | ⚠️ stored and audited, **not yet enforced** (no scanning modules exist) |
| Digital Intelligence · Infrastructure Recon · Vulnerability Intelligence · Exploit Lab · Attack Paths · PDF Reports | ❌ not built (stages 2–8) |

Full list of limitations: [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Features in v0.1.0
- **Scope-first design.** Targets must be a bare domain, IP or CIDR (no wildcards, nothing broader than /24 for IPv4, no multicast/link-local/cloud-metadata
  addresses), with a written authorisation basis and an explicit confirmation.
- **Fails closed.** Ambiguous inputs that URL parsers and HTTP clients read differently (`http://evil.com\@in-scope.host`, `user@host`, octal/hex IPs) are treated as out of scope.
- **Tamper-evident audit log.** Each entry hashes the previous one; `blacksite audit verify` and the dashboard detect edits or deleted rows.
- **Emergency stop** that blocks every future operation until released.
- **Hardened basics.** bcrypt, short-lived JWTs, timing-safe login, lockout, no user enumeration, strict input limits, security headers and a Content-Security-Policy, non-root API container.

## Architecture
```
Browser ─▶ nginx (React build · CSP · /api proxy) ─▶ FastAPI ─▶ services/scope/audit ─▶ PostgreSQL
                                                         ▲
                                  Typer CLI ─────────────┘ (same service layer)
```
Details and the module map: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Technology stack
Python 3.12 · FastAPI · SQLAlchemy 2 · PostgreSQL 16 (SQLite for development) · bcrypt + PyJWT · Typer + Rich ·
React 18 · TypeScript (strict) · Tailwind CSS · Vite · pytest · Playwright (end-to-end) · Docker Compose · nginx.
*(Cytoscape.js arrives with the attack-path module.)*

## Quick start (Docker)
```bash
./scripts/setup-env.sh              # generates .env with random secrets
docker compose up --build -d
# open http://localhost:8080 and create the first operator account
```
Local development without Docker, PostgreSQL without Docker, and every configuration option: **[docs/INSTALL.md](docs/INSTALL.md)**.

## Try the safety rules from the CLI
```bash
cd cli && pip install -r requirements.txt
./blacksite user create analyst
./blacksite workspace create "Home Lab" --as analyst
./blacksite target add 1 192.168.56.0/24 --note "My VirtualBox lab" --as analyst                       # refused: no confirmation
./blacksite target add 1 10.0.0.0/8 --note "My VirtualBox lab" --i-am-authorised --as analyst         # refused: too broad
./blacksite target add 1 192.168.56.0/24 --note "My VirtualBox lab" --i-am-authorised --as analyst     # registered
./blacksite scope-check 1 http://192.168.56.20:3000 --as analyst                                      # IN SCOPE
./blacksite scope-check 1 8.8.8.8 --as analyst                                                        # OUT OF SCOPE (exit code 2)
./blacksite stop --as analyst && ./blacksite stop --release --as analyst
./blacksite audit verify && ./blacksite history -w 1 --as analyst
```
The CLI and API share one database (`~/.blacksite/blacksite.db` by default), so what you do in one shows in the other.

## Testing
120 backend/CLI tests (SQLite and PostgreSQL 16, 96 % coverage), 44 browser end-to-end checks, strict TypeScript build, `bandit`, `pip-audit` and `npm audit` clean.
How to run them and what each covers: [docs/TESTING.md](docs/TESTING.md).

## Roadmap
| Stage | Module |
|---|---|
| 1 ✅ | Foundation: auth, workspaces, scope enforcement, audit, Command Center, CLI |
| 2 | Digital Intelligence (DNS, certificate transparency, public fingerprinting), including resolved-IP validation |
| 3 | Infrastructure Reconnaissance (lab-range host and service discovery, topology) |
| 4 | Vulnerability Intelligence (headers, TLS, safe misconfiguration checks) |
| 5 | Exploit Research Lab (local deliberately vulnerable apps, isolated) |
| 6 | Attack Path Intelligence (Cytoscape.js graph with evidence) |
| 7 | Reporting Engine (PDF) |
| 8 | Hardening, migrations, documentation polish |

## Project layout
```
backend/    FastAPI app, tests, Dockerfile       frontend/  React + TypeScript UI, nginx config, Dockerfile
cli/        Typer CLI (wrapper script)           docs/      architecture, install, testing, limitations, screenshots
tools/      browser end-to-end + screenshot scripts (developer harness)      scripts/   setup-env.sh
```

## Contributing, security, license
[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · Licensed under the [MIT License](LICENSE).
