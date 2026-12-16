# BOLA Tool Comparison

Real results from running Semgrep and OWASP ZAP against the BOLA lab
(vulnerable and fixed variants). Manual testing is the baseline.

## Summary table

| Finding | Variant | Manual | Semgrep | ZAP | Classification |
| --- | --- | --- | --- | --- | --- |
| Cross-user order read (BOLA-01) | vulnerable | Confirmed (HTTP 200, foreign order) | Flagged by malwarazon-object-lookup-review (INFO) | Missed | Semgrep TP; ZAP FN |
| Cross-user order read (BOLA-01) | fixed | Blocked (HTTP 404) | Not flagged | Missed | Semgrep TN; ZAP TN |
| Own-object order read (BOLA-02) | both | HTTP 200 | Not flagged | Not flagged | No issue |

## Semgrep (SAST)

- Command: make semgrep
- Rule set: .semgrep.yml (3 custom rules)
- Output: reports/semgrep.json
- Total findings: 3 (all from malwarazon-object-lookup-review)

Real findings:

1. vulnerabilities/bola/vulnerable/extension.py:23 - malwarazon-object-lookup-review - TP
   The vulnerable handler calls db.get(Order, order_id) without any ownership
   check. The custom rule pattern $DB.get($MODEL, $ID) matches. Severity INFO
   (review cue, not a hard error).

2. src/malwarazon/dependencies.py:25 - malwarazon-object-lookup-review - FP
   The handler calls db.get(User, user_id), but user_id is extracted from a
   validated JWT (decode_access_token), not from user-supplied input. Ownership
   is implicitly satisfied (the caller is the owner).

3. src/malwarazon/routers/products.py:29 - malwarazon-object-lookup-review - FP
   Public catalog: products are not user-owned, so no ownership check is
   applicable.

vulnerabilities/bola/fixed/extension.py: no finding. The fixed handler uses
select().where(Order.id == order_id, Order.user_id == current_user.id) and does
not match the db.get($MODEL, $ID) pattern. TN.

Why Semgrep misses BOLA that it should catch:

- BOLA is a logic error: authorization is a relation between the caller and the
  addressed object, not a data-flow property of a single expression.
- Generic SAST rules only see the lookup call; they cannot know whether an
  ownership predicate exists in the same request or whether middleware already
  enforces tenancy.
- The custom malwarazon-object-lookup-review rule is a review cue, not a
  definitive detector: it fires on every db.get(Model, id) and produces two FPs
  in this repo (auth user lookup, public catalog).

## ZAP (DAST)

### Baseline run (make zap)

Result: scan aborted before any requests were made.

Failure: NoUrlsException - "Failed to import any URLs".

Root cause: FastAPI generates openapi.json without a servers block (default is
"servers": []). ZAP's OpenAPI importer needs at least one server URL with a
scheme; otherwise the import fails and the scan stops.

This affects the shared scripts/run_zap.sh and .github/workflows/security.yml.
It is outside the BOLA lab scope (shared infrastructure) and is documented here
as a known limitation for the team.

### BOLA-targeted run (manual workaround)

Added "servers": [{"url": "http://host.docker.internal:8000"}] to a copy of the
OpenAPI spec and ran ZAP API scan against the vulnerable variant
(MALWARAZON_EXTENSION_MODULES=vulnerabilities.bola.vulnerable.extension).

Result:

- 17 URLs imported (including /api/v1/labs/bola/orders/{order_id}).
- 8 alerts total, 0 related to BOLA.
- Alerts produced: missing security headers (X-Content-Type-Options,
  Cross-Origin-Resource-Policy), unexpected Content-Type on /, and 500 Internal
  Server Error on /api/v1/products/1039082171448647138 (fuzzed path parameter
  exceeding integer column range - unrelated core issue, outside BOLA scope).

BOLA detection: FN (endpoint scanned, no alert).

Why ZAP misses BOLA:

1. No authentication configured. The BOLA endpoint requires
   Authorization: Bearer <jwt>. ZAP's vanilla API scan sends unauthenticated
   requests and receives HTTP 401 for the lab endpoint. The scanner treats 401
   as expected client-error behavior, not a finding.

2. No multi-session scenario. Even with valid credentials, BOLA is only visible
   when comparing two sessions: user A's request for object X succeeds, while
   user B's request for object X should fail. ZAP's default scan tests one
   request at a time; it cannot infer "this user should not own this object".

3. Response looks valid. The vulnerable endpoint returns HTTP 200 with a
   well-formed OrderResponse. ZAP cannot tell that returning another user's
   data is wrong.

4. Detection requires explicit configuration. BOLA is testable in ZAP only with
   a Context containing two Users (A and B), an Automation Framework job
   sequence that creates objects as B and replays as A, and response comparison
   rules. Possible but not out-of-the-box and not what the current CI runs.

## Conclusion

| Tool | What it detects | What it misses | Notes |
| --- | --- | --- | --- |
| Manual testing | All BOLA cases | - | Slow, requires per-vulnerability review |
| Semgrep (SAST) | Raw object-lookup pattern | Logic-level authorization errors not matching a rule | FP-heavy on shared code; requires review |
| ZAP (DAST) | Generic web issues (headers, server errors, misconfigurations) | BOLA, in default config | Needs auth context + multi-session to be useful for BOLA |

Tool comparison takeaway: for BOLA in this project, manual testing is the
primary detection method. Semgrep is useful as a review cue (the custom rule
flags db.get(Model, id) calls). ZAP is not useful for BOLA without significant
extra configuration.

## Report artifacts

- reports/semgrep.json - Semgrep findings (3 total)
- reports/zap-bola-report.json - ZAP findings on vulnerable variant (8 alerts,
  no BOLA)
- This file - analysis and comparison
