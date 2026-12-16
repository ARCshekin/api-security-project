#!/usr/bin/env sh
set -eu

repo_root="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
cd "$repo_root"

BASE_URL="${MALWARAZON_BASE_URL:-http://localhost:8000}"

if ! python3 -c "import httpx, pytest" >/dev/null 2>&1; then
  echo ">>> Installing dev dependencies (httpx, pytest)..."
  python3 -m pip install -e '.[dev]' >/dev/null
fi

wait_for_health() {
  i=0
  until curl -sf "$BASE_URL/health" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 60 ]; then
      echo "API did not become healthy in time" >&2
      docker compose -p "$1" logs api >&2 || true
      return 1
    fi
    sleep 2
  done
}

run_variant() {
  variant="$1"
  expect_vulnerable="$2"
  project="sqli-${variant}"
  module="vulnerabilities.sqli.${variant}.extension"

  echo ">>> Starting SQL injection lab variant: ${variant} (${module})"
  docker compose -p "$project" down -v --remove-orphans >/dev/null 2>&1 || true
  MALWARAZON_EXTENSION_MODULES="$module" \
    docker compose -p "$project" up -d --build db api

  wait_for_health "$project"

  rc=0
  SQLI_EXPECT_VULNERABLE="$expect_vulnerable" \
  MALWARAZON_BASE_URL="$BASE_URL" \
    python3 -m pytest vulnerabilities/sqli/tests -v --no-header || rc=$?

  docker compose -p "$project" down -v --remove-orphans >/dev/null 2>&1 || true
  return "$rc"
}

run_variant vulnerable 1
run_variant fixed 0

echo ">>> SQL injection lab completed successfully for both variants."
