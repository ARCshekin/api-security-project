# SQL Injection Tool Comparison

Manual testing is the baseline (see `MANUAL_TESTS.md`). Semgrep was run with
the repository ruleset `.semgrep.yml`. ZAP was not executed in the environment
that prepared this note; the ZAP rows separate what the default pipeline does
from what a targeted API scan should do, and `poc/zap_sqli.sh` is the rerun.

## Summary

| Finding | Variant | Manual | Semgrep | ZAP default CI / `make zap` | ZAP targeted (`poc/zap_sqli.sh`) | Classification |
| --- | --- | --- | --- | --- | --- | --- |
| Search fragment changes SQL (SQLI-01, SQLI-03, SQLI-04) | vulnerable | Confirmed | Reported, line 70 of `vulnerable/extension.py` | Missed | Expected report (not executed here) | Semgrep TP. Default ZAP FN. Targeted ZAP should be a TP. |
| Same inputs after parameterization | fixed | Blocked, HTTP 200 and no user data | Not reported | Not in the scanned API | Expected silence on SQL injection (not executed here) | Semgrep TN. Default ZAP TN (path absent). Targeted ZAP should be a TN for SQLi. |
| Normal search `Keyboard` (SQLI-02) | both | HTTP 200, one product | Not reported | Not reported as SQLi | Not an injection | No issue. |
| Core `GET /api/v1/products` with the tautology (SQLI-00) | both | HTTP 200, `[]` | Not reported | Core route is in the default spec, but the handler is parameterized | Same | TN. Not the lab bug. |

Whole-repo Semgrep with `.semgrep.yml` produced 4 findings: 1 from
`malwarazon-sql-string-construction` and 3 from
`malwarazon-object-lookup-review`. The three object-lookup hits are the
pre-existing core and BOLA lookups. This lab added none.

## Semgrep (SAST)

Command shape (local or `make semgrep`):

```bash
semgrep scan --config .semgrep.yml .
```

Rule `malwarazon-sql-string-construction` (ERROR, CWE-89, OWASP A03:2021):

```yaml
pattern-either:
  - pattern: $DB.execute($SQL + $INPUT)
  - pattern: $DB.execute(f"...")
  - pattern: $DB.execute($SQL % $INPUT)
```

Confirmed finding:

- `vulnerabilities/sqli/vulnerable/extension.py:70`
  `rows = RawSQL(db).execute(prefix + search + suffix)`
  True positive. The argument is a concatenation and the concatenated value
  is the statement that PostgreSQL runs. Severity ERROR matches the impact
  (unauthenticated read of `users.password_hash`).

Confirmed non-finding:

- `vulnerabilities/sqli/fixed/extension.py` — no hit from this rule.
  `db.execute(statement, {"pattern": ...})` passes a `text()` clause and a
  bound dict. True negative: the remediated source is clean, which is what
  a retest of the fix should show.

Why this rule misses equivalent SQL injection:

- The pattern is syntactic and only looks at the argument of `.execute`.
- `sql = prefix + search + suffix` followed by `db.execute(sql)` does not
  match, even though the string is just as injectable.
- `db.execute(text(f"...{search}..."))` and `db.execute(text(prefix + search))`
  do not match either. The f-string or `+` is an argument of `text`, not of
  `execute`. That is the usual SQLAlchemy 2 spelling, so a lab written that
  way would be a false negative of this ruleset.
- The rule cannot see a bind that is later ignored, a second-order value
  stored and concatenated on a later request, or a query built inside the
  database (a vulnerable SQL function).
- It also cannot tell a safe concatenation of two constant fragments from a
  dangerous one. This instance is dangerous because one operand is the query
  parameter. Semgrep does not prove that; the manual oracle does.

`malwarazon-object-lookup-review` is a different limitation: `$DB.get($MODEL, $ID)`
matches every two-argument `.get`, including `dict.get(key, default)`. That
is a false-positive generator. The proof and the tests do not use that call,
so this lab did not add one. Those three existing hits are out of scope here
(two are safe lookups in the core, one is the BOLA sink).

SAST still has one advantage over the default DAST job: it sees
`vulnerable/extension.py` whether or not that module is the deployed variant.
The fixed module can be in the same commit and stay silent.

## ZAP (DAST)

### Default pipeline (source review, same failure the BOLA lab already hit)

`.github/workflows/security.yml` and `scripts/run_zap.sh` run
`docker compose up` with an empty `MALWARAZON_EXTENSION_MODULES`. The generated
OpenAPI document then has no `/api/v1/labs/sqli/products` operation, so ZAP
cannot attack SQLI-01..04. That is a false negative for this bug, before any
SQL payload is sent.

Independently, FastAPI's default document uses an empty `servers` array.
`zap-api-scan.py` raises `NoUrlsException` and stops. The BOLA write-up
recorded that abort on the shared scripts. This lab does not edit those
scripts. When this extension is loaded it sets `app.servers` so the lab
document itself contains `http://localhost:8000`. The stock job never loads
the extension, so it never gets that server entry.

### Targeted scan (expected, not executed here)

```bash
vulnerabilities/sqli/poc/zap_sqli.sh vulnerable
vulnerabilities/sqli/poc/zap_sqli.sh fixed
```

Reports land in `reports/zap-sqli-vulnerable.json` and
`reports/zap-sqli-fixed.json` (gitignored). Replace this subsection if a run
disagrees.

Why the vulnerable variant should be a true positive once the operation is
imported:

- The route is public. ZAP does not need a token. That is the opposite of
  the BOLA miss.
- `search='` returns HTTP 500 and the body contains the database syntax
  error (`syntax error` from PostgreSQL, and the statement text). ZAP active
  scan rule 40018 (SQL Injection) alerts on that error signature.
- SQLI-01 also changes the JSON body from empty (or one product) to the whole
  catalog, which is the boolean signal the same rule can use if the error
  text is ever removed.
- ZAP will not, by itself, name `users.password_hash` or explain offline
  cracking. Manual SQLI-04 is stricter than the alert. The alert is still a
  true positive for "this parameter is injectable."

Why the fixed variant should be a true negative for SQL injection:

- The same `'` is bound data. The response is HTTP 200 and `[]`, with no SQL
  error text and no extra rows.
- The tautology and the UNION string are literal name fragments. The body
  does not grow and does not contain `demo@example.com`.

Header findings (missing `X-Content-Type-Options` and similar) can still
appear on both variants. They are properties of the shared app, not evidence
of SQL injection. Count them as out of scope here, or as true positives only
for the header issue. They are not false positives of rule 40018.

Why ZAP can still miss this bug even in a targeted job:

- The scanner must import this operation. A spec generated without the
  extension, or a spider that never leaves the storefront, only sees the
  safe core search.
- If the handler returned a generic HTTP 500 with an empty body, error-based
  detection would weaken. Boolean detection can still work because SQLI-01
  and SQLI-05 return different JSON. Hiding both the error and the row
  difference (for example always returning the same body) would make this
  sink much harder for stock ZAP.
- Time-based detection depends on the scan sending `pg_sleep` and waiting.
  A short API scan may not confirm SQLI-07. The error-based quote is the
  reliable signal.
- ZAP does not understand the business rule "product search must not return
  `users`". It needs a payload that changes SQL. Manual review is what ties
  the alert to leaked password hashes.

## Conclusion

| Tool | What it detects here | What it misses | Notes |
| --- | --- | --- | --- |
| Manual testing | Tautology, syntax error, UNION read of `users`, and the fixed behavior | Nothing in the SQLI-00..06 matrix | Baseline. Required to show the hash leak, not just "injection". |
| Semgrep | The vulnerable `execute(prefix + search + suffix)` call | The same bug written as `text(f"...")` or as a string built on a previous line; the fixed file (correctly) | One ERROR, no new object-lookup noise from this lab. |
| ZAP default job | Unrelated core issues only if the import gets past `NoUrlsException` | This lab entirely: extension not deployed, and the stock spec has no server URL | False negative for SQLi for pipeline reasons. |
| ZAP targeted job | Expected: error-based SQL injection on the vulnerable `search` parameter | The table-level impact; the fixed variant (correctly, for SQLi) | Public route, so authentication is not the gap. Not executed in this write-up. Rerun `poc/zap_sqli.sh`. |

Takeaway: for this defect, SAST works when the sink matches the rule, and
DAST works when the vulnerable route is what was deployed and the response
still shows the error or the changed row set. The remediation is invisible
to Semgrep (no finding) and should be invisible to ZAP's SQL rule. Manual
SQLI-02 and SQLI-06 are what show the fix did not break ordinary search.
