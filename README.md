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
