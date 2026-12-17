# SSRF Automated Tests

The test suite in `test_ssrf.py` validates both `vulnerable` (`SSRF_EXPECT_VULNERABLE=1`) and `fixed` (`SSRF_EXPECT_VULNERABLE=0`) variants against a live API instance.

## Test Cases

1. `test_lab_health_endpoint` — verifies `GET /api/v1/labs/ssrf/health` returns `200` and the expected variant identifier.
2. `test_internal_metadata_ssrf_behavior` — posts the `internal-metadata` URL (`http://internal-metadata:8080/latest/meta-data/instance-id`) to `POST /api/v1/labs/ssrf/fetch`; expects `200` with `lab-instance-7f3a` in `vulnerable` mode and `400`/`403` in `fixed` mode.
3. `test_blocked_targets_and_schemes` — checks loopback (`127.0.0.1`), link-local metadata IP (`169.254.169.254`), private RFC1918 IP (`10.0.0.1`), non-HTTP scheme (`file://`), and embedded userinfo (`user:pass@`).
4. `test_allowed_lab_url_works_in_both_variants` — checks behavior on `SSRF_ALLOWED_URL` (`http://localhost:8000/health` by default).

## Execution

Via runner (recommended, tests both variants end-to-end):

```bash
./scripts/run_lab.sh ssrf

```

Or directly against a running API instance:

```bash
SSRF_EXPECT_VULNERABLE=1 MALWARAZON_BASE_URL=http://localhost:8000 pytest vulnerabilities/ssrf/tests -v
SSRF_EXPECT_VULNERABLE=0 MALWARAZON_BASE_URL=http://localhost:8000 pytest vulnerabilities/ssrf/tests -v
```