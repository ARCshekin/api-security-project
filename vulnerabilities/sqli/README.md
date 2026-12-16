# SQL Injection Lab

Owner: SPLATN1. Precise mapping: CWE-89 and OWASP Web A03:2021 Injection.
Project API mapping: API8:2023, with the limitation in `docs/OWASP_MAPPING.md`
(SQL injection is not its own category in the OWASP API Security Top 10 2023).

The injectable surface is the lab endpoint only:

`GET /api/v1/labs/sqli/products?search=`

The storefront search box and `GET /api/v1/products` are the immutable core.
They already use a bound parameter and are not this lab.

## Prerequisites

- Docker with Compose v2
- Python 3.12+
- Dev dependencies: `pip install -e '.[dev]'` (httpx, pytest)

## Layout

- `vulnerable/extension.py` — search splices `search` into a `LIKE` predicate.
- `vulnerable/compose.yaml` — Compose override that enables that module.
- `fixed/extension.py` — same contract; `search` is a bound parameter and LIKE
  wildcards in the value are escaped.
- `fixed/compose.yaml` — Compose override for the remediated module.
- `poc/exploit.py` — normal search, tautology, UNION, and a quote.
- `poc/zap_sqli.sh` — OWASP ZAP API scan of one variant (not part of `make test-sqli`).
- `tests/test_sqli.py` — behavioral suite; `SQLI_EXPECT_VULNERABLE` selects the oracle.
- `analysis/MANUAL_TESTS.md` — manual cases before and after remediation.
- `analysis/ANALYSIS.md` — root cause, impact, mapping, remediation, retest.
- `analysis/TOOL_COMPARISON.md` — Semgrep and ZAP against the manual findings.
- `run.sh` — both variants, used by `make test-sqli`.

## One-command check

```bash
make test-sqli
```

`vulnerabilities/sqli/run.sh` then:

1. Starts `db` and `api` with
   `MALWARAZON_EXTENSION_MODULES=vulnerabilities.sqli.vulnerable.extension`
   and waits for `/health`.
2. Runs the suite expecting the exploit to succeed.
3. Tears the project down (`docker compose -p sqli-vulnerable down -v`).
4. Repeats with `vulnerabilities.sqli.fixed.extension` and expects the exploit
   to be blocked.
5. Exits non-zero if either variant deviates.

`chmod +x vulnerabilities/sqli/run.sh` if git did not keep the executable bit.

## Run one variant

```bash
docker compose -f compose.yaml -f vulnerabilities/sqli/vulnerable/compose.yaml \
  -p sqli-vulnerable up -d --build db api

python3 vulnerabilities/sqli/poc/exploit.py
# exit 0: injection reproduced

docker compose -f compose.yaml -f vulnerabilities/sqli/fixed/compose.yaml \
  -p sqli-fixed up -d --build db api

python3 vulnerabilities/sqli/poc/exploit.py
# exit 1: injection blocked
```

PostgreSQL `LIKE` is case-sensitive. The seeded hit is `Keyboard`, not `keyboard`.

On PostgreSQL the confirmed inputs are:

| Input | Vulnerable | Fixed |
| --- | --- | --- |
| `Keyboard` | the keyboard product | the same product |
| `%' OR 1=1 -- ` | all three catalog products | empty list |
| `'` | HTTP 500, SQL syntax error | HTTP 200, empty list |
| `%' UNION SELECT id, email, password_hash, '0', display_name, 'sqli' FROM users -- ` | rows include `demo@example.com` and a `pbkdf2_sha256` hash | empty list, no user data |
