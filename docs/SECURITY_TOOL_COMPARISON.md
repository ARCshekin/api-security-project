# Manual Testing vs Semgrep vs OWASP ZAP

This report compares the manually confirmed ground truth with the real SAST
and DAST results for all three Malwarazon vulnerabilities.

## Evidence baseline

- GitHub Actions run: [50051142960](https://github.com/ARCshekin/api-security-project/actions/runs/50051142960)
- Commit under test: `de2c71a0e0e5d39c96361b7095b0da1a12fb14af`
- Manual regression jobs: `Regression (bola)`, `Regression (sqli)`, and
  `Regression (ssrf)`
- Semgrep artifact: `semgrep-report`
- ZAP artifacts: one vulnerable and one fixed report for each lab
- OpenAPI was imported separately with the corresponding extension enabled

Manual tests are the classification oracle. A tool result is a true positive
only when it reports a vulnerability reproduced by the manual suite.

## Vulnerable variant comparison

| Vulnerability | OWASP mapping | Manual testing | Semgrep | OWASP ZAP | Final classification |
| --- | --- | --- | --- | --- | --- |
| BOLA/IDOR | API1:2023 | Confirmed: User A reads User B's order | Object lookup reported | No BOLA alert | Manual TP; Semgrep TP; ZAP FN |
| SQL injection | API8:2023 project mapping; CWE-89; A03:2021 | Confirmed: predicate manipulation, SQL error, and UNION disclosure | Dynamic SQL sink reported | Plugin `40018` reported `search` with attack `'` | Manual TP; Semgrep TP; ZAP TP |
| SSRF | API7:2023 | Confirmed: API returns data from the isolated metadata service | No SSRF finding | No SSRF or metadata alert | Manual TP; Semgrep FN; ZAP FN |

## Fixed variant comparison

| Remediation | Manual retest | Semgrep retest | ZAP retest | Result |
| --- | --- | --- | --- | --- |
| BOLA ownership predicate | Cross-user request blocked; own-object request works | No BOLA extension finding | No BOLA alert | Remediation confirmed manually; automated silence is a TN, but ZAP also missed vulnerable BOLA |
| SQL parameter binding | Injection payloads treated as data; normal search works | No SQL construction finding | No plugin `40018` alert | TN for both automated tools; remediation confirmed |
| SSRF URL/IP validation | Internal and restricted destinations blocked | No SSRF finding | No SSRF alert | Remediation confirmed manually; automated silence is weak because both tools missed vulnerable SSRF |

## Detection scorecard

The scorecard counts only the three known vulnerability classes. Generic
headers, content-type, and availability alerts are evaluated separately.

| Method | True positives | False negatives | Vulnerability-specific false positives | Recall |
| --- | ---: | ---: | ---: | ---: |
| Manual regression testing | 3 | 0 | 0 | 100% |
| Semgrep | 2 | 1 | 2 | 66.7% |
| OWASP ZAP OpenAPI scan | 1 | 2 | 0 | 33.3% |

The two Semgrep false positives are produced by the broad
`malwarazon-object-lookup-review` rule:

1. `src/malwarazon/dependencies.py`: the user ID comes from a validated JWT.
2. `src/malwarazon/routers/products.py`: catalog products are public and have
   no owner authorization requirement.

ZAP produced no BOLA-, SQLi-, or SSRF-specific alert against a fixed variant.
Its generic findings are not counted as vulnerability-specific false
positives because they describe separate observable issues.

## Raw automated findings

### Semgrep

The real Semgrep artifact contains four findings:

| Rule | Location | Classification |
| --- | --- | --- |
| `malwarazon-object-lookup-review` | `vulnerabilities/bola/vulnerable/extension.py:23` | TP for BOLA review |
| `malwarazon-sql-string-construction` | `vulnerabilities/sqli/vulnerable/extension.py:70` | TP for SQL injection |
| `malwarazon-object-lookup-review` | `src/malwarazon/dependencies.py:25` | FP for BOLA |
| `malwarazon-object-lookup-review` | `src/malwarazon/routers/products.py:29` | FP for BOLA |

No rule matched the SSRF vulnerable extension because it uses
`urllib.request.urlopen`, which is not covered by the current SSRF rule.

### OWASP ZAP

| Variant | FAIL | WARN | PASS | Target vulnerability result |
| --- | ---: | ---: | ---: | --- |
| BOLA vulnerable | 0 | 4 | 118 | Missed: FN |
| BOLA fixed | 0 | 4 | 118 | No BOLA alert |
| SQLi vulnerable | 0 | 5 | 117 | Plugin `40018`: TP |
| SQLi fixed | 0 | 4 | 118 | No SQLi alert: TN |
| SSRF vulnerable | 0 | 4 | 118 | Missed: FN |
| SSRF fixed | 0 | 4 | 118 | No SSRF alert |

The SQLi vulnerable report contains the only target-specific ZAP alert:

- Plugin: `40018` (`SQL Injection`)
- Endpoint: `GET /api/v1/labs/sqli/products`
- Parameter: `search`
- Attack: `'`
- Evidence: `HTTP/1.1 500 Internal Server Error`
- Risk and confidence: `High (Low)`

ZAP also reported missing `X-Content-Type-Options`, missing or invalid
`Cross-Origin-Resource-Policy`, unexpected content types, and 5xx responses.
These are real hardening or robustness observations, but they do not prove
BOLA, SQL injection, or SSRF and are excluded from the target scorecard.

## Why findings were missed

### ZAP missed BOLA

- The endpoint requires authentication, while the generic API scan has no
  authenticated user context.
- BOLA requires at least two identities and an ownership oracle: create an
  object as User B, request it as User A, and compare the result.
- A successful foreign-object response is valid JSON with HTTP 200, so ZAP
  cannot infer that the object belongs to a different user.

### Semgrep missed SSRF

- The custom rule covers `requests.get`, `httpx.get`, and async client calls,
  but not `urllib.request.urlopen`.
- Static pattern matching cannot validate runtime DNS results, redirect
  handling, Docker network reachability, or effective egress restrictions.

### ZAP missed SSRF

- The OpenAPI schema provides a string field but no environment-specific
  internal metadata URL as a scan payload.
- ZAP does not know that `internal-metadata:8080` is a sensitive destination
  on the isolated Docker network.
- Generic probes reached the route and caused 500/502 responses, but did not
  retrieve and recognize the metadata value used by the manual oracle.

### Automated tools only partially described SQLi impact

Semgrep found the unsafe sink and ZAP found the injectable parameter, but
neither tool reported the manually confirmed UNION disclosure of user records
and password hashes. Manual testing was required to establish full impact.

## Overall conclusion

Manual regression testing detected all three known vulnerabilities and proved
all three remediations. Semgrep was effective for source-level BOLA review and
the SQL concatenation sink but missed the unsupported SSRF client and generated
two BOLA review false positives. ZAP detected SQL injection dynamically but
missed both business-logic authorization and environment-dependent SSRF.

Automated scanning is therefore useful evidence but not a replacement for the
manual vulnerability-specific test oracle.

## Detailed reports

- [BOLA tool comparison](../vulnerabilities/bola/analysis/TOOL_COMPARISON.md)
- [SQL injection tool comparison](../vulnerabilities/sqli/analysis/TOOL_COMPARISON.md)
- [SSRF tool comparison](../vulnerabilities/ssrf/analysis/TOOL_COMPARISON.md)
- [OWASP API Security Top 10 mapping](OWASP_MAPPING.md)
