# BLACKSITE

**An authorised cyber-intelligence and red-team research platform, built scope-first.**

BLACKSITE gathers public intelligence, maps lab infrastructure, finds common web and TLS weaknesses, demonstrates them safely in an isolated lab, draws evidence-backed attack paths and writes professional PDF reports. Nothing can touch a system that has not been registered, confirmed as authorised and placed in the workspace scope, and every action is checked against the **emergency stop** and written to a **tamper-evident audit log**.

> **Use only on systems you own or have written permission to test.** BLACKSITE contains no covert, stealth, credential-theft, spyware or destructive features and never will. Scans start in **simulation mode**, which sends nothing.

## Screenshots
Real results come from live scans of a local test server and the bundled lab; pages marked *sample* use the clearly labelled demo workspace (fictional hosts, not scan output).

| | |
|---|---|
| ![Command Center](docs/screenshots/02-command-center.png) **Command Center** | ![Scope](docs/screenshots/04-scope-management.png) **Scope management** |
| ![Intelligence](docs/screenshots/06-intelligence.png) **Digital Intelligence** *(sample)* | ![Recon](docs/screenshots/07-recon.png) **Infrastructure Recon** (live) |
| ![Vulnerabilities](docs/screenshots/08-vulnerabilities.png) **Vulnerabilities with evidence** (live) | ![Lab](docs/screenshots/09-exploit-lab.png) **Exploit Lab** (live) |
| ![Attack paths](docs/screenshots/10-attack-paths.png) **Attack paths** *(sample)* | ![Reports](docs/screenshots/11-reports.png) **PDF reports** *(sample)* |
| ![Audit log](docs/screenshots/05-audit-log.png) **Audit log** | <img src="docs/screenshots/12-mobile-command-center.png" width="200" alt="Mobile"> **Responsive** |

More: [login](docs/screenshots/01-login.png) · [workspaces](docs/screenshots/03-workspaces.png)

## Features
| Module | What it does |
|---|---|
| **Command Center** | Assessments, discovered assets, vulnerability statistics, risk distribution, recent operations, activity timeline, system health, all read from the database. |
| **Digital Intelligence** | DNS records, SPF/DMARC/CAA/NS analysis, certificate-transparency names, reverse DNS, passive technology fingerprinting, TLS certificate and protocol metadata, stored as structured reports. |
| **Infrastructure Recon** | Host discovery and service identification with plain TCP connects inside registered private/loopback ranges, asset categorisation, criticality, topology graph, scan history. |
| **Vulnerability Intelligence** | Security headers, cookies, CORS, HTTP methods, exposed files (`.git`, `.env`, phpinfo...), directory listing, TLS (expiry, trust, key and signature strength, legacy protocols) and, for lab targets only, benign input-validation checks. Every finding has severity, confidence, risk score, remediation and stored evidence (secrets redacted). |
| **Nmap integration** | Service and version detection with Nmap, restricted to **safe scripts only** (`banner`, `http-title`, `http-methods`, `ssl-cert`, `sslv2`, `ssh-hostkey`...), TCP connects only (`-sT -Pn`), lab ranges only. Found services, versions and findings (cleartext Telnet/FTP, SSLv2, risky methods, identified versions) are stored with the Nmap output as evidence. Nmap is killed when the emergency stop is engaged or the scope changes. BLACKSITE does **not** match CVEs. |
| **Exploit Research Lab** | A deliberately vulnerable app (XSS, SQL injection, path traversal, IDOR, open redirect, weak cookies) with a patched twin, on `127.0.0.1` only with fake data. One-click, reproducible proof of concept comparisons, explanations and reset. |
| **Attack Path Intelligence** | Interactive Cytoscape graph of assets, services, findings and identities. Edges are *verified* or *potential* and each carries its evidence; paths are ranked by a documented risk formula. An exposed port alone is never called a path. |
| **Reporting** | PDF with executive summary, scope and methodology, assessment history, assets, technical findings with evidence and screenshots, remediation, attack paths. Sample-data reports are watermarked. |
| **CLI** | `blacksite` commands for every module, running the same code as the API. |

### Safety model (enforced in code, tested)
- **Scope-first:** targets need an authorisation note and explicit confirmation; wildcards, huge ranges, multicast/link-local/metadata addresses are refused; ambiguous URLs (`http://evil.com\@host`) fail closed.
- **Runtime checks before every request:** emergency stop, scope (re-read each time, so removing a target stops a running scan) and the workspace rate limit; the timeout applies to every connection.
- **DNS-rebinding protection:** a domain that resolves to a private/loopback address is refused unless that exact address is registered, and the connection is pinned to the validated address.
- **Simulation mode (default):** shows a plan, sends no traffic, stores nothing.
- **Active probing limits:** port scanning, Nmap and input testing only in private/loopback ranges; no raw packets, no exploitation, no brute force. Nmap's `vuln`, `exploit`, `intrusive`, `brute`, `dos` and `auth` script categories cannot be selected.
- **Audit log:** hash-chained and safe under concurrent writers; one scan per workspace at a time.

## Quick start
```bash
./scripts/setup-env.sh            # random secrets into .env
docker compose up --build -d      # PostgreSQL + API + web
# open http://localhost:8080, create the first operator, then Workspaces -> "Load sample data"
```
Local development, PostgreSQL without Docker and every setting: **[docs/INSTALL.md](docs/INSTALL.md)**. Walkthrough of a first assessment: **[docs/USAGE.md](docs/USAGE.md)**.

> **Honest status.** Tested: 223 backend/CLI tests (SQLite) and 219 on PostgreSQL 16, 76 real-browser checks, with real local HTTP/HTTPS/DNS/CT servers and the real `nmap` binary. **Not tested:** the Docker images were never built here (Docker Hub was unreachable); live internet DNS and crt.sh were not queried; Firefox and Safari. See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Technology
Python 3.12 · Nmap (optional, external) · FastAPI · SQLAlchemy 2 + Alembic · PostgreSQL 16 (SQLite for development) · dnspython · cryptography · ReportLab · bcrypt + PyJWT · Typer + Rich · React 18 · TypeScript (strict) · Tailwind CSS · Cytoscape.js · Vite · pytest · Playwright · Docker Compose · nginx.

## Documentation
[Install](docs/INSTALL.md) · [Usage](docs/USAGE.md) · [Architecture](docs/ARCHITECTURE.md) · [Testing](docs/TESTING.md) · [Known limitations](docs/KNOWN_LIMITATIONS.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT License](LICENSE)

## Layout
```
backend/  FastAPI app (app/), modules (app/modules), migrations (app/migrations), tests/     frontend/  React UI, nginx config
cli/      Typer CLI wrapper        docs/  guides and screenshots        tools/  browser end-to-end + screenshot harness
```
