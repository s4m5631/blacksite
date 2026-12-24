# BLACKSITE architecture (v0.2.0)

```
Browser -> nginx (React build, CSP, /api proxy) -> FastAPI -> services / scans / modules -> SQLAlchemy -> PostgreSQL
                                                      ^
                       Typer CLI ---------------------+   (same code paths: scans.start_scan, reports.build_report, ...)
```

## Backend (`backend/app`)
| Module | Responsibility |
|---|---|
| `config.py`, `db.py`, `migrate.py`, `migrations/` | settings (refuses weak secrets in production); engine; **Alembic** migrations run at startup (fresh DB, or a v0.1.0 DB is stamped then upgraded) |
| `models.py` | all tables; `UTCDateTime` makes SQLite and PostgreSQL both return UTC-aware times |
| `security.py`, `throttle.py`, `deps.py` | bcrypt, JWT, login lockout, auth dependency |
| `scope.py` | target validation, host extraction that fails closed, scope matching, `authorise_operation()` |
| `opctx.py` | **runtime enforcement**: `ctx.check(host)` = emergency stop + scope (re-read each call) + rate limit |
| `net.py` | guarded networking: DNS with resolved-IP validation and connection pinning, HTTP with body cap and no auto-redirects, TCP probes, TLS probe |
| `scans.py` | scan lifecycle: validation, **simulation mode**, background thread, one active scan per workspace, cancel, restart recovery |
| `modules/intel.py`, `recon.py`, `vulns.py`, `nmapscan.py`, `lab.py` | the scan/lab modules (`nmapscan` runs the external `nmap` binary: validated argv, no shell, `-sT -Pn`, allow-listed scripts, killed on emergency stop / scope change / time limit); `lab_app.py` is the loopback-only vulnerable app |
| `rules.py`, `store.py` | catalogue of 43 finding rules; deduplicated persistence of assets, services, findings, evidence with redaction |
| `attackpaths.py` | graph builder and path ranking (formula in the module docstring) |
| `reports.py`, `sample_data.py`, `fingerprint.py` | PDF generation; labelled demo data; passive technology signatures |
| `audit.py` | hash-chained log; process lock + PostgreSQL advisory lock + UNIQUE(prev_hash) so the chain cannot fork |
| `routers/` | `auth`, `workspaces`, `system`, `ops` (scans, assets, findings, evidence), `analysis` (lab, identities, paths, reports, sample) |

## Scan execution
`start_scan` validates the target and parameters, calls `authorise_operation` (audited), then either records a **simulation** (plan only) or runs the
module with an `OpContext`. Modules never open sockets directly: every request goes through `ctx.check()` then `net.*`. Modules commit after each
finding so no database write transaction is held during network I/O (otherwise an emergency stop could be delayed on SQLite).

## Data model
`users` -> `workspaces` -> `targets` (scope) / `scans` / `assets` -> `services` / `findings` -> `evidence` / `intel_reports` / `identities` -> `permissions` /
`asset_links` / `reports` (PDF stored in the database) / `lab_runs` / `audit_log` / `system_state`. Every collected record has `source` = `scan`, `manual` or `sample`.

## Attack-path model
Nodes: attacker, assets, services, findings (foothold/disclosure only), identities. Edges: `reaches`, `runs_on` (structural, not traversed), `exposes`,
`grants_foothold`, `leaks_credentials_of`, `discloses_info_about`, `can_access:<level>`, `network_reach`/`trust`, `pivot_reaches`. An edge is *verified* if directly observed
or operator-verified, otherwise *potential* (cost x1.5, likelihood x0.5). Dijkstra runs once per attacker entry service so distinct routes to the same asset stay visible.

## Frontend (`frontend/src`)
React 18 + TypeScript strict + Tailwind + Vite. `api.ts` typed client; `ui.tsx` shared workspace selection/messages; `components.tsx` scan runner (polling), badges, workspace bar;
`Graph.tsx` Cytoscape (lazy-loaded). The JWT is kept in `sessionStorage`.
