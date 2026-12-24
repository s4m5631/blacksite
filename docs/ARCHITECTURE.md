# BLACKSITE architecture (v0.1.0, stage 1)

```
Browser ──▶ nginx (serves React build, CSP, proxies /api) ──▶ FastAPI ──▶ services.py ──▶ SQLAlchemy ──▶ PostgreSQL
                                                                 ▲              ▲
                         Typer CLI ──────────────────────────────┴──────────────┘ (CLI calls services directly)
```

**Design rule:** routers and the CLI are thin. Behaviour lives in `services.py`, `scope.py` and `audit.py`, so the API and CLI can
never disagree about what is allowed.

## Backend modules (`backend/app`)
| Module | Responsibility |
|---|---|
| `config.py` | environment settings; refuses weak/missing secrets in production |
| `models.py` | tables; `UTCDateTime` type so SQLite and PostgreSQL both return UTC-aware times |
| `security.py` | bcrypt password hashing, JWT (HS256) creation/verification |
| `throttle.py` | in-memory login lockout |
| `scope.py` | **target validation and scope matching** (the safety-critical part) |
| `audit.py` | hash-chained audit log, verification, concurrency control |
| `services.py` | business logic shared by API and CLI, dashboard aggregation |
| `ratelimit.py` | token-bucket limiter for future modules (not used yet) |
| `routers/` | `auth`, `workspaces`, `system` (dashboard, emergency stop, health) |

## The safety gate
Every future module must call `scope.authorise_operation(db, workspace, candidate, user_id=..., operation=...)` before touching a target. It
(1) refuses if the emergency stop is engaged, (2) checks the candidate against the workspace's registered targets, (3) writes an audit
entry either way, and raises `ScopeError` when refused.

Scope matching fails closed. `extract_host()` rejects backslashes, `@`, whitespace, control characters and numeric-looking hosts, because Python's URL
parser and real HTTP clients disagree on those inputs; an ambiguous candidate is treated as out of scope rather than guessed.

## Audit chain
`entry_hash = SHA256(prev_hash | utc timestamp | user | workspace | action | detail | outcome)`. `prev_hash` has a UNIQUE constraint, so the chain
cannot fork: if two writers race, the loser retries on top of the winner. A process lock, and on PostgreSQL an advisory lock, reduce those retries.

## Database
| Table | Purpose |
|---|---|
| `users` | operators (bcrypt hashes, lower-case usernames) |
| `workspaces` | one engagement; simulation_mode, max_rps, timeout |
| `targets` | scope entries (domain / ip / cidr) + authorisation note + who confirmed |
| `audit_log` | append-only, hash-chained |
| `system_state` | global emergency-stop flag |

Planned for later stages: assets, scans, findings, evidence, attack-graph edges, reports.

## Frontend (`frontend/src`)
React 18 + TypeScript (strict) + Tailwind 3 + Vite. `api.ts` is the typed API client; `ui.tsx` holds the shared workspace selection and message hook;
pages: `Login`, `CommandCenter`, `Workspaces`, `Scope`, `Audit`. The JWT is kept in `sessionStorage`.

For known limits see `KNOWN_LIMITATIONS.md`.
