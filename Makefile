.PHONY: up down test lint semgrep zap security-scan test-bola test-sqli test-ssrf
up:
	docker compose up --build
down:
	docker compose down --remove-orphans
test:
	python -m pytest
lint:
	python -m ruff check .
semgrep:
	mkdir -p reports
	docker run --rm -v "$(CURDIR):/src" semgrep/semgrep semgrep scan --config /src/.semgrep.yml --json --output /src/reports/semgrep.json /src
zap:
	./scripts/run_zap.sh
security-scan: semgrep zap
test-bola:
	./scripts/run_lab.sh bola
test-sqli:
	./scripts/run_lab.sh sqli
test-ssrf:
	./scripts/run_lab.sh ssrf
