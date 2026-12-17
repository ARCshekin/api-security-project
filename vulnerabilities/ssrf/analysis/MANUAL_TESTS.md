# SSRF Manual Test Cases

| ID | Preconditions | Action (`POST /api/v1/labs/ssrf/fetch`) | Vulnerable Expected / Observed | Fixed Expected / Observed |
| --- | --- | --- | --- | --- |
| SSRF-01 | `api` and `internal-metadata` running on `lab-internal` network | Send `{"url": "http://internal-metadata:8080/latest/meta-data/instance-id"}` | `200 OK` returning `lab-instance-7f3a` (`4 passed` in `ssrf-vulnerable`) | Blocked (`400` or `403`) before outbound connection (`4 passed` in `ssrf-fixed`) |
| SSRF-02 | Lab API running | Send loopback (`127.0.0.1`), link-local (`169.254.169.254`), private (`10.0.0.1`), `file:///etc/passwd`, or userinfo URLs | May return `200` or upstream `502` depending on reachability | Rejected (`400` or `403`); redirects blocked |
| SSRF-03 | `SSRF_ALLOWED_HOSTS` configured with an allowed host/fixture | Send request to an allowlisted host URL | `200 OK` returning target response | `200 OK` when host is in `SSRF_ALLOWED_HOSTS` and resolves to allowed IP (`403` otherwise) |