# SQL Injection PoC

Standalone proof for `GET /api/v1/labs/sqli/products`.

## Run

Start one variant, then run the proof. Only `MALWARAZON_BASE_URL` is contacted
(default `http://localhost:8000`).

```bash
docker compose -f compose.yaml -f vulnerabilities/sqli/vulnerable/compose.yaml \
  -p sqli-vulnerable up -d --build db api

python3 vulnerabilities/sqli/poc/exploit.py
# exit 0: tautology, UNION leak, and the quote error all reproduced
```

Fixed variant:

```bash
docker compose -f compose.yaml -f vulnerabilities/sqli/fixed/compose.yaml \
  -p sqli-fixed up -d --build db api

python3 vulnerabilities/sqli/poc/exploit.py
# exit 1: the same inputs are data
```

Exit 2 means the API was down or the result matched neither oracle.

The script checks:

- `search=Keyboard` returns Mechanical Security Keyboard.
- `search=%' OR 1=1 -- ` returns the whole catalog only when injectable.
- the UNION payload returns a row named `demo@example.com` only when injectable.
- `search='` is HTTP 500 only when injectable.

## Targeted ZAP scan

Not part of `make test-sqli`. Requires Docker and a ZAP image pull.

```bash
vulnerabilities/sqli/poc/zap_sqli.sh vulnerable
vulnerabilities/sqli/poc/zap_sqli.sh fixed
```

JSON reports are written under `reports/` and are gitignored.
See `analysis/TOOL_COMPARISON.md` before treating a header alert as SQL injection.
