# SSRF Tool Comparison

This comparison uses the manual regression suite as the ground truth and the
real reports from the six-variant ZAP CI matrix.

## Evidence source

- GitHub Actions run: `50051142960`
- Commit under test: `de2c71a0e0e5d39c96361b7095b0da1a12fb14af`
- ZAP artifacts: `zap-ssrf-vulnerable` and `zap-ssrf-fixed`
- Scanner: `zap-api-scan.py`, OpenAPI format, with the SSRF extension loaded
- Manual baseline: `MANUAL_TESTS.md` and `make test-ssrf`

The regression job passed four tests against each variant. Manual tests
confirmed that the vulnerable endpoint reaches the isolated metadata service
and that the fixed endpoint blocks internal, private, loopback, link-local,
userinfo, and disallowed-scheme targets.

## Finding comparison

| Finding | Variant | Manual result | Semgrep result | ZAP result | Classification |
| --- | --- | --- | --- | --- | --- |
| User-controlled URL reaches `internal-metadata` | vulnerable | Confirmed | Not reported | Not reported as SSRF | Semgrep FN; ZAP FN |
| Internal and restricted destinations after remediation | fixed | Blocked | No finding | No SSRF finding | TN, confirmed by manual tests |
| Allowed/ordinary endpoint behavior | both | Expected behavior preserved | Not applicable | No SSRF alert | No issue |

Neither tool produced an SSRF-specific false positive. ZAP reported generic
5xx and header findings, but those alerts were not labelled SSRF and are
classified separately.

## Semgrep results

The repository rule `malwarazon-unrestricted-server-request` covers calls such
as `requests.get`, `httpx.get`, and `await client.get`. The vulnerable extension
uses:

```python
urllib.request.urlopen(...)
```

The rule therefore does not match the confirmed vulnerable sink. This is a
false negative caused by incomplete API coverage in the static rule, not by
an absence of user-controlled data.

The fixed implementation also has no SSRF rule finding. That is consistent
with the remediated behavior, but the result alone is weak evidence because
the same rule also missed the vulnerable implementation.

### Semgrep limitations

- The custom rule does not cover `urllib.request.Request` or `urlopen`.
- Pattern matching does not prove DNS rebinding resistance, redirect behavior,
  Docker network reachability, or effective egress policy.
- A broader `urlopen` rule could find the sink but would need data-flow and
  sanitizer awareness to avoid flagging constant, trusted destinations.

## Actual ZAP results

### Vulnerable variant

CLI summary:

```text
FAIL-NEW: 0  WARN-NEW: 4  INFO: 0  PASS: 118
```

No SSRF or cloud-metadata alert was raised. ZAP did reach the lab endpoint but
only reported generic server responses for it:

- `POST /api/v1/labs/ssrf/fetch` — HTTP 500
- `POST /api/v1/labs/ssrf/fetch` — HTTP 502
- `POST /api/v1/labs/ssrf/fetch/` — HTTP 502

Those responses show route coverage, but they do not prove that ZAP supplied a
valid internal target or recognized server-side request behavior. Because the
manual suite successfully retrieves `lab-instance-7f3a` from the isolated
metadata service, the missing SSRF alert is a false negative.

### Fixed variant

CLI summary:

```text
FAIL-NEW: 0  WARN-NEW: 4  INFO: 0  PASS: 118
```

No SSRF alert was raised. Manual tests confirm that restricted targets are
blocked, so this is a true negative for the fixed behavior. The result cannot
by itself demonstrate remediation because ZAP also missed the vulnerable
variant.

### Additional ZAP findings

| Alert | Vulnerable instances | Fixed instances | SSRF classification |
| --- | ---: | ---: | --- |
| SSRF / cloud metadata | 0 | 0 | FN in vulnerable; TN in fixed |
| Server Error response (`100000`) | 5 | 2 | Generic reliability finding, not SSRF detection |
| Cross-Origin-Resource-Policy missing (`90004`) | 3 | 3 | Out-of-scope hardening finding |
| X-Content-Type-Options missing (`10021`) | 3 | 3 | Out-of-scope hardening finding |
| Unexpected Content-Type (`100001`) | 2 | 2 | Out-of-scope response finding |

The three additional vulnerable-side server-error instances are associated
with the SSRF fetch route. They are true observations of 5xx behavior, but
treating them as proof of SSRF would be a false-positive interpretation.

## Why ZAP missed the confirmed SSRF

1. The OpenAPI schema describes `url` as a string but does not provide the
   isolated metadata URL as a scan example.
2. A generic API scan does not infer that `internal-metadata:8080` is a
   sensitive Docker-network destination.
3. Random URL and body probes cause 500/502 responses without demonstrating
   that the server returned internal metadata.
4. The exploit depends on environment-specific reachability and, for the
   credential-style endpoint, a lab metadata header.
5. ZAP requires a targeted payload or custom script to compare a prohibited
   internal request with the remediated response.

## Conclusion

| Tool | Confirmed strength | Confirmed limitation |
| --- | --- | --- |
| Manual testing | Proves internal metadata access and verifies every blocked destination after remediation | Requires environment-aware payloads |
| Semgrep | Can review known HTTP client APIs | Current rule misses `urllib.request.urlopen` completely |
| ZAP | Confirms route coverage and reports generic 5xx/header issues | Does not identify the confirmed SSRF in the generic OpenAPI scan |

For this SSRF implementation, manual regression testing is the detection
oracle. Both automated tools miss the vulnerable behavior. Their silence on
the fixed variant is only meaningful when combined with the successful manual
retest.
