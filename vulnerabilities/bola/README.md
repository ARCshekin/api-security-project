# BOLA / IDOR Lab

Owner: L10nff. Mapping: OWASP API1:2023 Broken Object Level Authorization,
CWE-639.

## Prerequisites
- Docker with Compose v2
- Python 3.12+
- Dev dependencies: pip install -e '.[dev]' (provides httpx, pytest)

## Layout
- vulnerable/extension.py — lab endpoint GET /api/v1/labs/bola/orders/{order_id}
  that returns any order by ID without an ownership check.
- fixed/extension.py — same contract with an ownership check
  (Order.user_id == current_user.id), returning 404 on mismatch.
- poc/exploit.py — deterministic cross-user PoC.
- tests/test_bola.py — behavioral suite; behavior depends on
  BOLA_EXPECT_VULNERABLE.
- analysis/MANUAL_TESTS.md — manual test matrix (before / after remediation).
- analysis/ANALYSIS.md — root cause, impact, OWASP/CWE mapping, remediation.
- run.sh — orchestrates both variants via make test-bola.

## One-command check

    make test-bola

This calls vulnerabilities/bola/run.sh, which:
1. Builds and starts db + api with
   MALWARAZON_EXTENSION_MODULES=vulnerabilities.bola.vulnerable.extension
   and waits for /health.
2. Runs pytest vulnerabilities/bola/tests expecting the exploit to succeed
   (cross-user read returns 200).
3. Tears down the project (docker compose -p bola-vulnerable down -v).
4. Repeats with vulnerabilities.bola.fixed.extension and expects the exploit
   to be blocked (404).
5. Exits non-zero if either variant deviates from expectations.
