#!/bin/sh
set -e

echo "[entrypoint] waiting for database and applying migrations..."
attempt=0
until alembic upgrade head; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "[entrypoint] database not ready after $attempt attempts, giving up" >&2
    exit 1
  fi
  echo "[entrypoint] migration attempt $attempt failed, retrying in 2s..."
  sleep 2
done

echo "[entrypoint] starting uvicorn..."
exec uvicorn app.main:app \
  --host 0.0.0.0 \
  --port 8000 \
  --proxy-headers \
  --forwarded-allow-ips="${FORWARDED_ALLOW_IPS:-172.28.0.0/16}" \
  --workers "${UVICORN_WORKERS:-1}"
