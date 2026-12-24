#!/usr/bin/env bash
# Developer test harness (not part of the shipped app): starts API (on PostgreSQL) + nginx (serving the built UI),
# runs the given Python script against http://127.0.0.1:8080, then shuts everything down.
# Usage: tools/run_stack.sh tools/e2e_browser.py
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PGURL="${E2E_DATABASE_URL:?set E2E_DATABASE_URL, e.g. postgresql+psycopg://user:pw@127.0.0.1:5432/blacksite}"
WORK="$(mktemp -d)"
export BLACKSITE_ENV=production BLACKSITE_DATABASE_URL="$PGURL" BLACKSITE_SECRET_KEY="$(openssl rand -hex 32)"
python3 - <<PY
from sqlalchemy import create_engine, text
e = create_engine("$PGURL")
with e.begin() as c:
    c.execute(text("DROP SCHEMA public CASCADE")); c.execute(text("CREATE SCHEMA public"))
PY
sed -e "s#/usr/share/nginx/html#$ROOT/frontend/dist#" -e "s#http://api:8000#http://127.0.0.1:8000#" -e "s#listen 80;#listen 8080;#" \
    "$ROOT/frontend/nginx.conf" > "$WORK/site.conf"
cat > "$WORK/nginx.conf" <<NG
pid $WORK/nginx.pid; error_log $WORK/error.log; daemon off;
events {}
http { include /etc/nginx/mime.types; access_log $WORK/access.log; client_body_temp_path $WORK/b; proxy_temp_path $WORK/p; fastcgi_temp_path $WORK/f; uwsgi_temp_path $WORK/u; scgi_temp_path $WORK/s; include $WORK/site.conf; }
NG
cleanup() { kill "${API_PID:-}" "${NGX_PID:-}" 2>/dev/null || true; wait 2>/dev/null || true; echo "logs in $WORK"; }
trap cleanup EXIT
(cd "$ROOT/backend" && exec python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning) >"$WORK/api.log" 2>&1 &
API_PID=$!
nginx -c "$WORK/nginx.conf" >"$WORK/nginx.out" 2>&1 &
NGX_PID=$!
for i in $(seq 1 40); do curl -fs http://127.0.0.1:8080/api/health >/dev/null 2>&1 && break; sleep 0.5; done
curl -fs http://127.0.0.1:8080/api/health || { echo "stack failed to start"; cat "$WORK/api.log" "$WORK/nginx.out" "$WORK/error.log" 2>/dev/null | tail -20; exit 1; }
echo; python3 "$@"
rc=$?
echo "--- API log (warnings/errors) ---"; cat "$WORK/api.log" | tail -15
exit $rc
