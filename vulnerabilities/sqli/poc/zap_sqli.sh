#!/usr/bin/env sh
# Targeted OWASP ZAP API scan of one SQL injection variant.
# The stock `make zap` path does not load this extension. This script does.
# Usage: vulnerabilities/sqli/poc/zap_sqli.sh [vulnerable|fixed]
set -eu

variant="${1:-vulnerable}"
case "$variant" in vulnerable|fixed) ;; *) echo "usage: $0 [vulnerable|fixed]" >&2; exit 2;; esac

repo_root="$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)"
cd "$repo_root"

BASE_URL="${MALWARAZON_BASE_URL:-http://localhost:8000}"
project="sqli-zap-${variant}"
module="vulnerabilities.sqli.${variant}.extension"
mkdir -p reports zap-wrk

cleanup() {
  docker compose -p "$project" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

echo ">>> Starting ${variant} for a ZAP API scan"
docker compose -p "$project" down -v --remove-orphans >/dev/null 2>&1 || true
MALWARAZON_EXTENSION_MODULES="$module" \
  docker compose -p "$project" up -d --build db api

i=0
until curl -sf "$BASE_URL/openapi.json" -o "reports/sqli-${variant}-openapi.json"; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then
    echo "API did not become healthy in time" >&2
    docker compose -p "$project" logs api >&2 || true
    exit 1
  fi
  sleep 2
done

python3 - "$variant" <<'PY'
import json
import sys

variant = sys.argv[1]
path = f"reports/sqli-{variant}-openapi.json"
with open(path, encoding="utf-8") as handle:
    document = json.load(handle)
document["servers"] = [{"url": "http://localhost:8000", "description": "Local lab"}]
with open(path, "w", encoding="utf-8") as handle:
    json.dump(document, handle)
if "/api/v1/labs/sqli/products" not in document["paths"]:
    sys.exit("lab path missing from OpenAPI")
PY

cp "reports/sqli-${variant}-openapi.json" zap-wrk/openapi.json
chmod 777 zap-wrk reports
docker run --rm --network host -v "$(pwd)/zap-wrk:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py -t /zap/wrk/openapi.json -f openapi \
  -r "/zap/wrk/zap-sqli-${variant}.html" -J "/zap/wrk/zap-sqli-${variant}.json" || true
cp "zap-wrk/zap-sqli-${variant}.html" "reports/zap-sqli-${variant}.html" 2>/dev/null || true
cp "zap-wrk/zap-sqli-${variant}.json" "reports/zap-sqli-${variant}.json" 2>/dev/null || true
echo ">>> ZAP report: reports/zap-sqli-${variant}.json (findings do not fail this command)"
