#!/bin/sh
set -eu

# Validate required runtime configuration and apply additive PostgreSQL migrations
# before launching the Next.js standalone server. Never drops or erases existing data.
if [ "${RUN_MIGRATIONS:-true}" = "true" ]; then
  echo "[passkey-auth] Running idempotent PostgreSQL migrations..."
  node src/db/migrate.mjs
fi

exec node server.js
