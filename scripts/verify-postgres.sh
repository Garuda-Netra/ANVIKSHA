#!/usr/bin/env bash
set -euo pipefail

# Reproducible ANVIKSHA PostgreSQL Runtime & Migration Verification Helper
# Usage:
#   ANVIKSHA_TEST_POSTGRES_URL="postgres://anviksha:devpass@127.0.0.1:5432/anviksha_test" ./scripts/verify-postgres.sh
# Or with Docker installed locally:
#   ./scripts/verify-postgres.sh --ephemeral-docker

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EPHEMERAL_CID=""

cleanup() {
  if [ -n "$EPHEMERAL_CID" ]; then
    echo "Cleaning up ephemeral PostgreSQL container ($EPHEMERAL_CID)..."
    docker rm -f "$EPHEMERAL_CID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if [ "${1:-}" = "--ephemeral-docker" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "NOT RUN: --ephemeral-docker requested, but docker is not installed."
    exit 2
  fi
  PG_PORT="${ANVIKSHA_TEST_POSTGRES_PORT:-55432}"
  PG_PW="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  EPHEMERAL_CID=$(docker run -d \
    -e POSTGRES_USER=anviksha \
    -e POSTGRES_PASSWORD="$PG_PW" \
    -e POSTGRES_DB=anviksha_ci \
    -p "127.0.0.1:${PG_PORT}:5432" \
    postgres:16-alpine)

  echo "Waiting for PostgreSQL 16 container on 127.0.0.1:${PG_PORT}..."
  for _ in $(seq 1 40); do
    if docker exec "$EPHEMERAL_CID" pg_isready -U anviksha -d anviksha_ci >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  export ANVIKSHA_TEST_POSTGRES_URL="postgres://anviksha:${PG_PW}@127.0.0.1:${PG_PORT}/anviksha_ci"
fi

if [ -z "${ANVIKSHA_TEST_POSTGRES_URL:-}" ]; then
  echo "NOT RUN: ANVIKSHA_TEST_POSTGRES_URL is unset and --ephemeral-docker was not requested."
  echo "Set ANVIKSHA_TEST_POSTGRES_URL=postgres://user:pass@127.0.0.1:5432/anviksha_test and re-run."
  exit 2
fi

cd "$REPO_ROOT/backend"
echo "Running ANVIKSHA PostgreSQL integration tests against ANVIKSHA_TEST_POSTGRES_URL (credentials redacted)..."
cargo test -p anviksha-storage --test postgres_integration -- --include-ignored --nocapture
