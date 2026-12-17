# SQL Injection Tool Comparison

This comparison uses manual regression testing as the ground truth and records
the real Semgrep and OWASP ZAP results. It replaces the earlier expected ZAP
outcomes with evidence from the six-variant CI matrix.

## Evidence source

- GitHub Actions run: `50051142960`
- Commit under test: `de2c71a0e0e5d39c96361b7095b0da1a12fb14af`
- ZAP artifacts: `zap-sqli-vulnerable` and `zap-sqli-fixed`
- Scanner: `zap-api-scan.py`, OpenAPI format, with the SQLi extension loaded
- Manual baseline: `MANUAL_TESTS.md` and `make test-sqli`

The regression job passed all eight tests against each variant. The vulnerable
tests confirmed predicate manipulation, syntax errors, and UNION-based access
to user data. The fixed tests confirmed that the same values are treated as
data and that ordinary search still works.

## Finding comparison

| Finding | Variant | Manual result | Semgrep result | ZAP result | Classification |
| --- | --- | --- | --- | --- | --- |
| Crafted `search` changes SQL semantics | vulnerable | Confirmed | Reported by `malwarazon-sql-string-construction` | Reported by plugin `40018` | Semgrep TP; ZAP TP |
| Same payloads after parameterization | fixed | Blocked; normal HTTP 200 responses contain no leaked rows | No SQLi finding | No plugin `40018` alert | Semgrep TN; ZAP TN |
| Normal product search | both | Works | No finding | No SQLi alert | Expected behavior |
| Exact UNION impact: reading user data and password hashes | vulnerable | Confirmed | Sink reported, but data impact not identified | Injection reported, but leaked table/data not identified | Both tools detect less impact than manual testing |

There was no SQLi-specific false positive in this run. Generic header and 5xx
alerts are separate findings and must not be counted as SQL injection.

## Semgrep results

The custom rule matches the vulnerable sink:

```python
rows = RawSQL(db).execute(prefix + search + suffix)
```

This is a true positive because user input is concatenated into the SQL text
executed by PostgreSQL. The fixed implementation uses a bound parameter and
does not trigger the SQL construction rule, which is a true negative.

### Semgrep limitations

- The rule is syntactic. Building the string on an earlier line and later
  calling `execute(sql)` can evade it.
- Wrapping the concatenation in `text(...)` can evade the current pattern.
- It reports the dangerous sink but does not prove which tables or fields an
  attacker can read.
- It cannot reproduce boolean, error-based, UNION, or time-based behavior.

Manual tests are therefore still required to establish exploitability and
business impact.

## Actual ZAP results

### Vulnerable variant

CLI summary:

```text
FAIL-NEW: 0  WARN-NEW: 5  INFO: 0  PASS: 117
```

ZAP produced one SQL injection alert:

| Field | Recorded value |
| --- | --- |
| Plugin ID | `40018` |
| Alert | `SQL Injection` |
| Risk / confidence | `High (Low)` |
| Method | `GET` |
| Endpoint | `/api/v1/labs/sqli/products` |
| Parameter | `search` |
| Attack | `'` |
| Evidence | `HTTP/1.1 500 Internal Server Error` |
| Instances | 1 |

This is a true positive: the quote breaks the dynamically constructed query,
and the manual suite independently confirms that the parameter is injectable.

### Fixed variant

CLI summary:

```text
FAIL-NEW: 0  WARN-NEW: 4  INFO: 0  PASS: 118
```

There is no plugin `40018` alert. The same endpoint is present in the imported
OpenAPI document, so its absence is not caused by missing scan coverage. Manual
regression tests confirm that bound parameters prevent injection; this is a
true negative for SQL injection.

### Additional ZAP findings

| Alert | Vulnerable instances | Fixed instances | SQLi classification |
| --- | ---: | ---: | --- |
| SQL Injection (`40018`) | 1 | 0 | TP in vulnerable; TN in fixed |
| Server Error response (`100000`) | 3 | 3 | Real robustness signal, but not proof of SQLi |
| Cross-Origin-Resource-Policy missing (`90004`) | 3 | 3 | Out-of-scope hardening finding |
| X-Content-Type-Options missing (`10021`) | 3 | 3 | Out-of-scope hardening finding |
| Unexpected Content-Type (`100001`) | 2 | 2 | Out-of-scope response finding |

The fixed variant still returns a 500 response for a null-byte search probe.
That is a real input-handling issue, but it does not change SQL structure and
must not be classified as a SQL injection regression.

## Why ZAP still misses part of the confirmed impact

ZAP detected the quote-based injection but did not reproduce or report the
UNION payload that reads `users.password_hash`. It therefore identifies the
vulnerable parameter without identifying the full confidentiality impact.
ZAP also does not express the business rule that product search must never
return user records. Manual testing is needed to connect the sink to the
actual leaked data.

Detection may also weaken if error details and response differences are
removed. In that case, a generic API scan may need time-based payloads or a
custom scan policy to confirm the same sink.

## Conclusion

| Tool | Confirmed strength | Confirmed limitation |
| --- | --- | --- |
| Manual testing | Proves predicate manipulation, UNION access, data leakage, and remediation | Requires vulnerability-specific test design |
| Semgrep | Finds the exact string-concatenation sink | Pattern-dependent; does not establish runtime impact |
| ZAP | Finds the vulnerable `search` parameter as SQL injection | Low confidence and does not identify the leaked table/data |

For this implementation, both automated tools produce a true positive on the
vulnerable variant and remain silent on the fixed variant. Manual testing is
still the only method that demonstrates the complete password-hash disclosure
impact and verifies normal search behavior after remediation.
