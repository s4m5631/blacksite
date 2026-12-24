#!/usr/bin/env bash
# Creates .env with freshly generated random secrets. Refuses to overwrite an existing .env.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -e .env ] && { echo ".env already exists; not overwriting it." >&2; exit 1; }
umask 077
cat > .env <<ENV
BLACKSITE_SECRET_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
BLACKSITE_ALLOW_REGISTRATION=false
ENV
echo "Created .env with random secrets (mode 600). Keep it private; it is git-ignored."
