# Malwarazon Collaboration Rules

These rules apply to the entire repository.

## Language

- All source code, comments, documentation, commit messages, test names, and UI text must be written in English.

## Ownership and isolation

- BOLA/IDOR is owned by `L10nff` and lives only under `vulnerabilities/bola/`.
- SQL injection is owned by `SPLATN1` and lives only under `vulnerabilities/sqli/`.
- SSRF is owned by `SamiKO228` and lives only under `vulnerabilities/ssrf/`.
- Work on one vulnerability must not modify, import, or depend on another vulnerability directory.
- Proofs of concept, manual tests, automated tests, analysis, evidence, and launch files must remain inside the owning vulnerability directory.

## Vulnerable and remediated variants

- Every vulnerability must have separate `vulnerable/` and `fixed/` implementations.
- Never switch security behavior with a feature flag inside one implementation.
- Both variants must expose the same API contract so the same regression tests can run against each variant.
- Each variant must be independently deployable through its vulnerability-specific Compose file or override.

## Immutable core service

- The existing service under `src/malwarazon/`, base frontend under `frontend/`, and base database behavior are immutable.
- Vulnerability work may only add modules through the interface in `docs/EXTENSIONS.md`.
- Do not change existing behavior, routes, models, shared dependencies, or frontend behavior.
- If a vulnerability is impossible or disproportionately difficult through the extension interface, stop and request explicit user approval before changing the core. Explain the blocker, exact files, and compatibility impact.

## Required contents for each vulnerability

Each `vulnerabilities/<name>/` directory must contain:

- `vulnerable/`: deliberately vulnerable extension and launch configuration.
- `fixed/`: remediated extension and launch configuration.
- `poc/`: reproducible proof-of-concept scripts.
- `tests/`: regression tests that run against both variants.
- `analysis/`: root cause, impact, OWASP mapping, manual tests, tool findings, and remediation notes.
- `README.md`: exact prerequisites and one-command launch/test instructions.

## Final verification interface

- `make test-bola`, `make test-sqli`, and `make test-ssrf` are the canonical final checks.
- A check must start its isolated environment, wait for health, test vulnerable and fixed variants, and stop its containers.
- Expected result: the exploit succeeds against `vulnerable`, fails against `fixed`, and normal behavior passes in both.
- `make security-scan` is the canonical local Semgrep and OWASP ZAP entry point.

## Safety

- Run exploits only against this repository's isolated Docker environment.
- Never target public services, real metadata endpoints, or systems not explicitly included in the lab.
- Do not commit credentials, tokens, generated reports, database volumes, or personal data.
