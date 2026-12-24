# Testing (v0.3.0)

| Suite | Command | Result |
|---|---|---|
| Backend + CLI, SQLite | `cd backend && python -m pytest` | **223 passed**; 92 % line coverage measured on the main suite (205 tests; the Nmap and CLI suites are run separately) |
| Backend, PostgreSQL 16 | `BLACKSITE_TEST_DATABASE_URL=postgresql+psycopg://user:pw@host/db python -m pytest --ignore=tests/test_cli.py` | **219 passed** (the 4 CLI tests use SQLite by design) |
| Browser end-to-end (Chromium) | `E2E_DATABASE_URL=... tools/run_stack.sh tools/e2e_browser.py` | **76 / 76**, repeated runs |
| Frontend | `cd frontend && npm run build` | TypeScript strict build passes |
| Static analysis / dependencies | `bandit -r backend/app -ll`, `pip-audit -r backend/requirements.txt --ignore-vuln CVE-2026-137940`, `npm audit --omit=dev` | no findings (one documented, unfixable Pillow advisory is ignored: see KNOWN_LIMITATIONS) |

The PostgreSQL run drops and recreates all tables in the target database: use a throwaway UTF-8 database. Developer tools: `pip install -r backend/requirements-dev.txt`.

## Backend test files
| File | Tests | Covers |
|---|---|---|
| `test_scope.py` | 70 | validation, scope matching, parser tricks and obfuscated hosts failing closed |
| `test_api.py` | 33 | auth, lockout, closed registration, isolation on every route, scope, emergency stop, audit chain, UTC timestamps |
| `test_scans.py` | 44 | simulation sends nothing, mid-scan emergency stop / scope removal / timeout / rate limit / cancel, background threads, DNS-rebinding and pinning, vuln checks, TLS with generated certificates, recon, intel with real local DNS + CT servers |
| `test_analysis.py` | 25 | lab (all six), scanner-vs-lab, sample data, attack paths and scoring, PDF content, evidence upload validation, assets, dashboard |
| `test_units.py` | 19 | rule catalogue, redaction, fingerprinting, URL/lab-address rules, migrations (drift, idempotent, v0.1.0 adoption, downgrade) |
| `test_nmap.py` | 14 | argv safety, allow-listed scripts, crafted and hostile XML, simulation shows the exact command, real scans (version, FTP cleartext), refusals, **Nmap killed** on emergency stop / scope removal / time limit |
| `test_config.py`, `test_ratelimit.py`, `test_concurrency.py`, `test_cli.py` | 7, 5, 2, 4 | settings guards, limiter/throttle, audit chain under threads and processes, CLI end to end |

Fixtures (`tests/fixtures.py`) start real servers on 127.0.0.1: HTTP/HTTPS (self-generated certificates), a UDP DNS server (dnslib), and a CT-format JSON server.

## Bugs found by testing and fixed during v0.2.0 and v0.3.0
(v0.3.0: a leftover-process check that always passed because `ps` truncates output to 80 columns was caught by a mutation test and fixed.)
Crash in the certificate-trust check for IP targets; SQLite write lock held during network I/O (would delay an emergency stop); impossible default /24 recon budget; unpinned `cryptography`
with advisories; `assert` used for invariants; unnamed dropdowns (screen-reader labels); Content-Security-Policy blocking blob images; cramped attack-graph labels; plus all Stage 1 fixes listed in the v0.1.0 notes.

## Not tested
See "NOT verified" in `KNOWN_LIMITATIONS.md`.
