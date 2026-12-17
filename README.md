# Malwarazon API Security Lab

Malwarazon is an extensible e-commerce API for evaluating API vulnerabilities, mitigations, and automated security tooling in an isolated Docker environment.

The immutable core is safe by default. Deliberately vulnerable and remediated implementations are independent extensions under `vulnerabilities/`.

## Technology

- Python 3.12, FastAPI, SQLAlchemy, and PostgreSQL
- Docker and Docker Compose
- pytest, Semgrep SAST, and OWASP ZAP DAST
- Swagger UI at `/docs`; OpenAPI 3 document at `/openapi.json`

## Quick start

```bash
cp .env.example .env
docker compose up --build
```

- Storefront: <http://localhost:8000/>
- Swagger UI: <http://localhost:8000/docs>
- OpenAPI JSON: <http://localhost:8000/openapi.json>
- Demo account: `demo@example.com` / `Malwarazon123!`

## Docker Hub image

The public multi-platform image supports Linux AMD64 and ARM64:

<https://hub.docker.com/r/arcmining/malwarazon-api-security-lab>

Run the published BOLA vulnerable variant without building the API locally:

```bash
docker pull arcmining/malwarazon-api-security-lab:1.0.0
MALWARAZON_EXTENSION_MODULES=vulnerabilities.bola.vulnerable.extension \
  docker compose -f compose.yaml -f compose.dockerhub.yaml \
  -p malwarazon-dockerhub up --detach --no-build db api
python3 vulnerabilities/bola/poc/exploit.py
docker compose -f compose.yaml -f compose.dockerhub.yaml \
  -p malwarazon-dockerhub down --volumes --remove-orphans
```

Replace the extension module with any other vulnerable or fixed implementation
under `vulnerabilities/`. The same image also runs the SSRF metadata simulator.

## Commands

```bash
make test
make test-bola
make test-sqli
make test-ssrf
make security-scan
```

Each vulnerability target starts and tests both the vulnerable and fixed
variants in isolated Docker Compose projects.

## Evaluation reports

- [Manual testing vs Semgrep vs OWASP ZAP](docs/SECURITY_TOOL_COMPARISON.md)
- [OWASP API Security Top 10 mapping](docs/OWASP_MAPPING.md)

See [AGENTS.md](AGENTS.md) before contributing.
