# SSRF Proof of Concept

This PoC demonstrates Server-Side Request Forgery (`OWASP API7:2023` / `CWE-918`) exclusively against the isolated `internal-metadata` service inside the lab Docker network (`lab-internal`).

## Safety Notice

Run `exploit.py` only against the local isolated lab environment. Never target external hosts, real cloud metadata endpoints (`169.254.169.254` on real infrastructure), or unauthorized systems.

## Running Against Vulnerable vs. Fixed

1. Start the vulnerable variant with the lab services:
```bash
MALWARAZON_EXTENSION_MODULES=vulnerabilities.ssrf.vulnerable.extension docker compose -p ssrf-poc up -d --build db api internal-metadata
```

2. Run the PoC against the internal metadata service:
```bash
python vulnerabilities/ssrf/poc/exploit.py \
  --base-url http://localhost:8000 \
  --metadata-url http://internal-metadata:8080/latest/meta-data/instance-id

```


Expected result on `vulnerable`: HTTP `200` with `"exploited": true` and `lab-instance-7f3a` in the response body.

3. Tear down and repeat with `vulnerabilities.ssrf.fixed.extension`:
Expected result on `fixed`: HTTP `403` (or `400`) and `"exploited": false` (exit code `1`).

4. Clean up:
```bash
docker compose -p ssrf-poc down -v --remove-orphans
```