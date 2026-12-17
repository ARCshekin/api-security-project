# Automated Security Tooling Notes (Semgrep & OWASP ZAP)

This note documents how static (SAST) and dynamic (DAST) analysis behave with respect to the SSRF lab and should be updated with exact artifact counts once a full CI or local scan report (`semgrep.json` / `zap-report.json`) is generated.

## Semgrep (SAST — `.semgrep.yml`)

- Rule `malwarazon-unrestricted-server-request` targets `requests.get`, `httpx.get`, and `await $CLIENT.get` (`CWE-918`, `OWASP API7:2023`).
- Because `vulnerabilities/ssrf/vulnerable/extension.py` uses `urllib.request.urlopen` rather than `requests.get` or `httpx.get`, standard pattern matching may miss it unless custom rules cover `urllib.request.urlopen` and `urllib.request.Request`. Conversely, static analysis alone cannot verify runtime DNS resolution or Docker network segmentation (`lab-internal`).

## OWASP ZAP (DAST)

- ZAP API scan (`zap-api-scan.py`) exercises routes discovered from `/openapi.json`.
- Extension routes registered dynamically via `MALWARAZON_EXTENSION_MODULES` and internal-only targets (`internal-metadata:8080` on an `internal: true` Docker network) require active POST payloads with SSRF URLs and reachability context; generic automated scans may report fewer true SSRF findings or miss context-dependent SSRF without targeted test cases.