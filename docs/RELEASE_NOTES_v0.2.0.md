# BLACKSITE v0.2.0: the complete platform (stages 2-8)

v0.1.0 laid the safety foundation. v0.2.0 adds every module on top of it:

- **Digital Intelligence**, **Infrastructure Recon**, **Vulnerability Intelligence**, **Exploit Research Lab**, **Attack Path Intelligence** (interactive graph), **PDF Reports**
- Safety enforced at runtime: simulation mode (default), rate limit, timeout, scope and emergency stop checked on every request, DNS-rebinding protection
- Alembic migrations (v0.1.0 databases upgrade in place), full CLI, new UI pages, labelled sample data

## Verification
209 backend/CLI tests on SQLite, 205 on PostgreSQL 16, 75 real-browser checks, bandit / pip-audit / npm audit clean.

## Read before use
- **Docker images were not built or run by the author** (Docker Hub unreachable during development); the Compose file and build steps were validated separately.
- Live internet DNS and crt.sh were not queried; they are tested against local servers that mimic them.
- The tools are curated, non-destructive checks, not a full scanner; findings marked "not verified" are inferences.
Full list: `docs/KNOWN_LIMITATIONS.md`. Install: `docs/INSTALL.md`. Upgrade from 0.1.0: back up, then start the new version (migrations run automatically).

Only test systems you own or are authorised in writing to test.
