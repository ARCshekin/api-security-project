#!/usr/bin/env sh
set -eu
mkdir -p reports zap-wrk
cleanup(){ docker compose down --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
docker compose up -d --build db api internal-metadata
attempt=0
until curl --fail --silent http://localhost:8000/openapi.json -o zap-wrk/openapi.json; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then docker compose logs api; exit 1; fi
  sleep 2
done
chmod 777 zap-wrk reports
docker run --rm --network host -v "$(pwd)/zap-wrk:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py -t /zap/wrk/openapi.json -f openapi -r /zap/wrk/zap-report.html -J /zap/wrk/zap-report.json || true
cp zap-wrk/zap-report.html reports/zap-report.html 2>/dev/null || true
cp zap-wrk/zap-report.json reports/zap-report.json 2>/dev/null || true
echo "ZAP reports are under reports/. Findings do not fail this command."
