# BLACKSITE v0.1.0: foundation and safety layer

The first release lays the secure base that every later module will build on. **It does not scan or contact any target yet.**

## Highlights
- Scope-first design: operations are only possible against registered, confirmed, in-scope targets, enforced by one gate (`authorise_operation`)
- Tamper-evident, hash-chained audit log; global emergency stop
- Operator accounts with bcrypt, JWT, closed registration, login lockout
- Command Center, Workspaces, Scope and Audit Log UI (responsive), plus the `blacksite` CLI
- Docker Compose (PostgreSQL + API + nginx)

## Verification
120 backend/CLI tests on SQLite and PostgreSQL 16 · 44 browser end-to-end checks · bandit, pip-audit, npm audit clean.

## Known limitations (read before use)
- Intelligence, recon, vulnerability, exploit-lab, attack-path and reporting modules are **not built**.
- Simulation mode / rate limit / timeout settings are stored but not enforced yet.
- **Docker images were not built or run by the author** (Compose file validated only). Please report build problems.
- No DB migrations; domain scope is name-based (resolved-IP checks come with Stage 2); no TLS (use a reverse proxy).
Full list: `docs/KNOWN_LIMITATIONS.md`.

## Install
See `docs/INSTALL.md`. Quick start: `./scripts/setup-env.sh && docker compose up --build -d`, then open http://localhost:8080.

## Responsible use
Only test systems you own or are authorised in writing to test.
