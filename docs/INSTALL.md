# Installation and configuration

## Requirements
| Use | Needs |
|---|---|
| Docker deployment | Docker Engine 24+ with the Compose plugin |
| Local development | Python 3.12, Node.js 22 (20.19+ works), optionally PostgreSQL 16 (UTF-8) and **Nmap** (`brew install nmap` / `sudo apt install nmap`) for the Nmap scan; without it every other module works and the Nmap panel says it is not installed |

## Option A: Docker Compose (PostgreSQL)
```bash
git clone <your-repo-url> blacksite && cd blacksite
./scripts/setup-env.sh          # writes .env with random SECRET_KEY and DB password (git-ignored)
docker compose up --build -d
```
Open **http://localhost:8080**. The first visitor creates the first operator account; registration then closes.
Both ports are bound to `127.0.0.1` only. For access from other machines, put a TLS-terminating reverse proxy in
front of the `web` service; BLACKSITE itself does not do TLS.

Useful commands: `docker compose logs -f api`, `docker compose down` (keeps data), `docker compose down -v` (deletes the database).

> Status: `docker compose config` validated and the build steps were simulated outside Docker, but the images
> themselves have **not** been built or run by the author yet (see `docs/KNOWN_LIMITATIONS.md`). If the first build fails on your
> machine, please open an issue with the log.

## Option B: Local development (SQLite, no Docker)
```bash
# backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload            # http://localhost:8000  (API docs at /docs)

# frontend (second terminal)
cd frontend && npm ci && npm run dev     # http://localhost:5173 (proxies /api to :8000)

# CLI (third terminal)
cd cli && pip install -r requirements.txt && ./blacksite --help
```
Without configuration the backend uses SQLite at `~/.blacksite/blacksite.db` (shared by API and CLI) and a random
per-run signing key, so logins reset on every restart. Set `BLACKSITE_SECRET_KEY` to keep them.

## Using PostgreSQL without Docker
Create a **UTF-8** database (`CREATE DATABASE blacksite ENCODING 'UTF8'`) and set
`BLACKSITE_DATABASE_URL=postgresql+psycopg://user:password@host:5432/blacksite`. Tables are created on first start.

## Configuration reference
All settings are environment variables (or a `.env` file in the working directory).

| Variable | Default | Meaning |
|---|---|---|
| `BLACKSITE_SECRET_KEY` | random per run (dev) | Signs login tokens. **Required** when `BLACKSITE_ENV=production`; at least 32 characters; known placeholders are rejected. Generate: `openssl rand -hex 32` |
| `BLACKSITE_ENV` | `development` | `production` turns a missing secret into a startup error |
| `BLACKSITE_DATABASE_URL` | `sqlite:///~/.blacksite/blacksite.db` | SQLAlchemy URL (SQLite or PostgreSQL) |
| `BLACKSITE_ALLOW_REGISTRATION` | `false` | After the first operator exists, allow anyone who can reach the API to register |
| `BLACKSITE_ACCESS_TOKEN_MINUTES` | `60` | Login lifetime |
| `BLACKSITE_CORS_ORIGINS` | `http://localhost:5173` | Comma-separated browser origins allowed to call the API (only needed when the UI is on another origin) |
| `BLACKSITE_LOGIN_MAX_FAILURES` / `BLACKSITE_LOGIN_LOCKOUT_SECONDS` | `5` / `900` | Failed logins per client+username before a lockout |
| `BLACKSITE_DEFAULT_MAX_RPS` / `BLACKSITE_DEFAULT_TIMEOUT_SECONDS` | `2.0` / `10` | Defaults copied into each new workspace |
| `BLACKSITE_MIN_IPV4_PREFIX` | `24` | Broadest IPv4 CIDR allowed as a scope entry |
| `BLACKSITE_SCAN_INLINE` | `false` | Run scans inside the request instead of a background thread (tests; not for normal use) |
| `BLACKSITE_DNS_SERVER` | system resolver | `host` or `host:port` of the resolver used by Digital Intelligence and domain validation |
| `BLACKSITE_CT_URL` | `https://crt.sh/` | Certificate-transparency endpoint (crt.sh JSON format). Only the domain name is sent |
| `BLACKSITE_HTTP_MAX_BYTES` | `262144` | Response body cap for every HTTP request |
| `BLACKSITE_NMAP_PATH` | `nmap` on PATH | Path to the Nmap binary |
| `BLACKSITE_NMAP_HOST_TIMEOUT_SECONDS` / `BLACKSITE_NMAP_MAX_SECONDS` | `120` / `900` | Nmap `--host-timeout` and the hard wall-clock limit after which Nmap is killed |
| `BLACKSITE_MAX_SCAN_HOSTS` / `_PORTS` / `_CONNECTIONS` | `256` / `100` / `5000` | Hard limits for one reconnaissance scan |
| `POSTGRES_PASSWORD` | (required in Compose) | Database password; letters and digits only (it is embedded in a URL) |

## Creating more operators
Registration is closed after the first account. Add operators from the machine that hosts the database:
`./blacksite user create alice` (prompts for a password), or temporarily set `BLACKSITE_ALLOW_REGISTRATION=true`.
With Docker the CLI is not packaged in the images; use the temporary setting.

## Backups and upgrades
Back up the PostgreSQL volume (`docker compose exec db pg_dump -U blacksite blacksite > backup.sql`).
The schema is managed by Alembic and upgraded automatically at startup. A database created by v0.1.0 is detected, adopted and upgraded to v0.2.0
without data loss (tested). Always back up before upgrading.

## Troubleshooting
- *"BLACKSITE_SECRET_KEY ... too short"*: use `openssl rand -hex 32`.
- *API container unhealthy*: `docker compose logs api` (usually a wrong database password in `.env` after the volume was created with another one; `docker compose down -v` resets it).
- *PostgreSQL returns bytes / odd characters*: the database encoding is not UTF-8.
- *Locked out*: wait the lockout time (default 15 minutes) or restart the API (the throttle is in memory).
