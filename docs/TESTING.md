# Testing

## Automated suites
| Suite | Command | Result at v0.1.0 |
|---|---|---|
| Backend + CLI (SQLite) | `cd backend && python -m pytest` | **120 passed**, 96 % line coverage of `app/` |
| Backend + CLI (PostgreSQL 16) | `BLACKSITE_TEST_DATABASE_URL=postgresql+psycopg://user:pw@host/dbname python -m pytest` | **120 passed** |
| Browser end-to-end (Chromium) | `E2E_DATABASE_URL=... tools/run_stack.sh tools/e2e_browser.py` | **44 / 44 checks**, run repeatedly |
| Frontend type-check + build | `cd frontend && npm run build` | passes (TypeScript `strict`) |
| Static analysis | `bandit -r backend/app -ll` | no findings |
| Dependency audit | `pip-audit -r backend/requirements.txt`, `npm audit` | no known vulnerabilities |

The PostgreSQL run **drops and recreates all tables** in the target database. Use a throwaway database and a UTF-8 encoding.

### Backend test files
| File | Tests | Covers |
|---|---|---|
| `test_scope.py` | 70 | target validation, scope matching, parser-differential and obfuscation attempts failing closed |
| `test_api.py` | 33 | auth (forged/expired/`alg=none` tokens, lockout, closed registration), isolation on every route, scope rules, emergency stop, audit tamper/deletion, UTC timestamps, headers, input limits |
| `test_config.py` | 7 | weak/missing secret handling, production guard |
| `test_ratelimit.py` | 5 | token bucket and login throttle |
| `test_concurrency.py` | 2 | audit chain stays valid with 6 threads and with 4 separate processes writing at once |
| `test_cli.py` | 3 | full CLI workflow with exit codes, tamper detection, operator isolation |

### Browser end-to-end checks (`tools/e2e_browser.py`)
Runs the production-like stack (PostgreSQL, API with `BLACKSITE_ENV=production`, nginx with the real config, built UI):
security headers and CSP; first-run registration; empty-state honesty; workspace creation and safety settings; session persistence; refusals
(no confirmation, too-broad CIDR); scope checks including a backslash bypass attempt; target removal; emergency stop across reload;
audit entries; UTC timestamps; XSS payloads rendered as text; four pages at 390 px with no horizontal scroll and a reachable nav;
sign out; discarded invalid token; closed registration (UI and API 403); wrong password message; lockout; no console errors/CSP violations.

## Bugs found by this testing (and fixed before release)
Scope parser bypass via backslash/`@`; audit chain forking under concurrent writers; naive timestamps shown as local time; IPv6 `::1` rejected;
CSP blocking embedded fonts; simulation toggle lagging behind the server; mobile navigation hidden and timeline unreadable; Audit page ignoring
the selected workspace; weak default secret; open registration; login timing leak; unmaintained auth libraries replaced; Vite dev-server advisories.

## Not tested
See "Testing limitations" in `KNOWN_LIMITATIONS.md` (Docker image build/run, Firefox/Safari, load, penetration testing, GitHub Actions).
