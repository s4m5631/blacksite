# Changelog

## [0.3.0] - 2026-12-23
### Added
- **Nmap integration** (`vulnerabilities nmap`, new panel on the Vulnerabilities page, `/api/capabilities`): service/version detection with 7 allow-listed safe scripts; always `-sT -Pn -n` (TCP connects, no raw packets), BLACKSITE's own guarded discovery first, workspace rate limit as `--max-rate`, lab ranges only; Nmap is killed on emergency stop, scope removal or a wall-clock limit; XML parsed with `defusedxml`; three new rules (identified version, cleartext service, SSLv2); simulation shows the exact command line
- Backend Docker image installs `nmap`; CLI `blacksite vulnerabilities nmap`
- 14 Nmap tests using the real binary (including mutation-verified process-kill checks); 76 browser checks

### Changed / fixed
- Screenshot upload restricted to the PNG decoder (mitigates the unfixed Pillow ImageMath advisory, which is documented); bandit `nosec` markers made precise; version 0.3.0

## [0.2.0] - 2026-12-22
Stages 2-8: the intelligence, reconnaissance, vulnerability, lab, attack-path and reporting modules, plus migrations and hardening.

### Added
- **Scan engine** with simulation mode (default; sends nothing), enforcement of rate limit, timeout, scope and emergency stop *during* a scan, background execution, cancel, one scan per workspace, restart recovery
- **Resolved-IP validation and connection pinning** (DNS-rebinding protection)
- **Digital Intelligence**, **Infrastructure Recon**, **Vulnerability Intelligence** (40 rules with severity, confidence, risk, evidence, redaction), **Exploit Research Lab** (6 vulnerable/patched pairs), **Attack Path Intelligence** (Cytoscape), **PDF reporting**
- Assets, services, findings (deduplicated, reopen on regression), evidence notes and PNG screenshots, identities/permissions/links with required basis
- Sample dataset (clearly labelled), full CLI (`intel`, `recon`, `vulnerabilities`, `assets`, `attackpaths`, `lab`, `report`, `sample`, `scans`, `workspace set`)
- **Alembic migrations** (a v0.1.0 database is adopted without data loss), health check of the schema revision
- New UI pages for every module; Command Center now shows real assets, vulnerability statistics, risk distribution, recent operations and system health
- 209 backend/CLI tests (205 on PostgreSQL) and 75 browser checks

### Changed / fixed
- `cryptography` pinned to patched releases; `assert` invariants replaced by exceptions; CSP allows blob images; explicit accessible names on dropdowns; version 0.2.0
- Removed limitations of v0.1.0: DNS-rebinding, missing migrations, stored-but-unenforced safety settings

## [0.1.0] - 2026-12-18
First release: **Stage 1, foundation and safety controls**. See `docs/KNOWN_LIMITATIONS.md` for what is not built.

### Added
- Operator accounts (bcrypt), JWT login, closed registration after the first operator, login throttling
- Workspaces with per-workspace safety settings (simulation mode, max requests/sec, timeout)
- Scope registration with strict validation, required authorisation note and explicit confirmation
- Scope checks (dry-run) and the `authorise_operation()` gate for future modules
- Global emergency stop
- Tamper-evident (hash-chained) audit log, safe under concurrent writers on SQLite and PostgreSQL
- Command Center, Workspaces, Scope and Audit Log pages (React + TypeScript + Tailwind)
- `blacksite` CLI: user, workspace, target, scope-check, stop, history, audit verify
- Docker Compose deployment (PostgreSQL + API + nginx)
- 120 automated backend and CLI tests (SQLite and PostgreSQL) and a 44-check browser end-to-end suite
