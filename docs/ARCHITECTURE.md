# Architecture

The safe core owns identity, products, orders, persistence, OpenAPI, Swagger UI, and the storefront. Vulnerability implementations are optional FastAPI extensions loaded with `MALWARAZON_EXTENSION_MODULES`.

The fake metadata service contains no real secrets and is unreachable from the host. It gives the SSRF lab a deterministic internal target without contacting cloud infrastructure.

- `/openapi.json`: machine-readable OpenAPI 3 contract imported by ZAP.
- `/docs`: interactive Swagger UI generated from that contract.
- Extensions add routes under `/api/v1/labs/<name>`.

The core filters orders by owner, uses bound SQLAlchemy expressions, and never fetches user-supplied URLs.
