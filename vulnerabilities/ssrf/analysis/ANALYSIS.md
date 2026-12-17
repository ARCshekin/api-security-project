# SSRF Vulnerability & Mitigation Analysis

## 1. Classification and Context

- **Vulnerability:** Server-Side Request Forgery (SSRF)
- **OWASP API Security Top 10 (2023):** `API7:2023` — Server Side Request Forgery
- **CWE:** `CWE-918`
- **Target Endpoint:** `POST /api/v1/labs/ssrf/fetch`

## 2. Root Cause Analysis

In `vulnerabilities/ssrf/vulnerable/extension.py`, `fetch_resource` passes `payload.url` directly to `urllib.request.urlopen` and forwards arbitrary caller-supplied `payload.headers`. There is no validation of URL scheme, target hostname, DNS resolution results, private/link-local IP ranges, or HTTP redirects.

## 3. Security Impact

An attacker able to reach `POST /api/v1/labs/ssrf/fetch` can coerce the server into making requests to internal services on the `lab-internal` network (such as `internal-metadata:8080`), internal HTTP services, or restricted schemes/addresses, leading to disclosure of internal metadata/identifiers or unauthorized internal probing.

## 4. Remediation Design (`fixed/extension.py`)

The remediated implementation enforces multiple layers of defense:

- **Scheme & URL structure checks:** allows only `http` and `https`, requires a hostname, and rejects embedded credentials (`username`/`password` in URL).
- **Explicit host allowlist:** requires the normalized hostname to be present in `SSRF_ALLOWED_HOSTS` (defaulting to `localhost`, `127.0.0.1`, `allowed-fixture`).
- **DNS resolution & IP range filtering:** resolves target addresses via `socket.getaddrinfo` and rejects private, loopback, link-local, multicast, reserved, unspecified, and IPv4-mapped IPv6 addresses before connecting.
- **IP pinning & redirect blocking:** pins the connection to the validated IP while preserving the original `Host` header, disables automatic HTTP redirects (`_NoRedirectHandler`), and bounds timeout and read size.

## 5. Observed Execution Results

Running `./scripts/run_lab.sh ssrf` against the isolated Docker environment (`db`, `api`, `internal-metadata`):

- `ssrf-vulnerable` (`vulnerabilities.ssrf.vulnerable.extension`): `4 passed` in `6.34s` — confirmed access to `http://internal-metadata:8080/latest/meta-data/instance-id` (`lab-instance-7f3a`).
- `ssrf-fixed` (`vulnerabilities.ssrf.fixed.extension`): `4 passed` in `1.48s` — confirmed rejection (`400`/`403`) of `internal-metadata`, loopback/link-local/private addresses, `file://` scheme, and userinfo URLs.