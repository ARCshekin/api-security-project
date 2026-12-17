# SSRF Lab

Owner: **SamiKO228**. Mapping: **OWASP API7:2023** (Server Side Request Forgery) and **CWE-918**.

## Scope and Isolation

All SSRF lab artifacts live strictly under `vulnerabilities/ssrf/` without modifying the immutable core (`src/malwarazon/`), frontend (`frontend/`), or other vulnerability modules (`bola/`, `sqli/`). Both `vulnerable` and `fixed` variants expose the same `/api/v1/labs/ssrf` contract (`GET /health` and `POST /fetch`) and are loaded dynamically via `MALWARAZON_EXTENSION_MODULES`.

## Prerequisites

- Docker and Docker Compose v2 running locally
- Python 3.12+ with project dependencies installed (`pip install -e '.[dev]'`)

## Running the Lab

Execute the runner via the lab script:

```bash
./scripts/run_lab.sh ssrf
```

`run.sh` sequentially starts isolated Compose projects (`ssrf-vulnerable` and `ssrf-fixed`) using `db`, `api`, and `internal-metadata`, waits for `/health`, executes `pytest vulnerabilities/ssrf/tests`, and cleans up containers and volumes after each variant.

## Verification Summary

* `vulnerable` (`vulnerabilities.ssrf.vulnerable.extension`): `4 passed` (`pytest vulnerabilities/ssrf/tests -v`)
* `fixed` (`vulnerabilities.ssrf.fixed.extension`): `4 passed` (`pytest vulnerabilities/ssrf/tests -v`)