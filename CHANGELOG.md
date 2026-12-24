# Changelog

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
