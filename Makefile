# KratoSsec Compliance OS — operator commands
#
# Every target here is a command an operator actually runs, in the order they run it.
# Nothing is a placeholder: if a target cannot work in this environment it says so in its
# own help text rather than failing obscurely.

SHELL := /bin/bash
COMPOSE := docker compose --profile local-infra -f docker-compose.prod.yml
VENV ?= .venv
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip

.PHONY: help dev install test lint migrate backup restore prod-up prod-down prod-logs prod-build package clean

help:  ## Show this list
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install:  ## Create the venv and install backend + SSO requirements
	python3 -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt -r backend/requirements.txt -r backend/requirements-sso.txt -r backend/requirements-observability.txt -r requirements-dev.txt
	$(PIP) install --no-build-isolation -e .
	@echo "Backend installed. For the frontend run: cd frontend && npm ci"

dev:  ## Run backend (8000) and frontend (3000) together
	@echo "Starting backend on :8000 and frontend on :3000"
	@$(PY) -m uvicorn app.main:app --reload --port 8000 --app-dir backend & \
	cd frontend && BACKEND_ORIGIN=http://127.0.0.1:8000 npm run dev; \
	kill %1 2>/dev/null || true

test:  ## Full gate: unit + API suites + lint + design rules
	$(PY) -m pytest tests/ -q
	$(PY) -m pytest backend/tests_api/ -q
	$(PY) -m ruff check compliance_os tests backend/app
	@echo "ALL GATES PASSED"

lint:  ## Fast gates only (no test run)
	$(PY) -m ruff check compliance_os tests backend/app

migrate:  ## Apply Alembic migrations to the local database
	cd backend && ../$(PY) -m alembic upgrade head

backup:  ## Dump the database and encrypted evidence volume
	./scripts/backup.sh

restore:  ## Restore from a backup archive (requires ARCHIVE=<path>)
	@test -n "$(ARCHIVE)" || (echo "usage: make restore ARCHIVE=backups/xxx.tar.gz"; exit 1)
	./scripts/restore.sh "$(ARCHIVE)"

prod-build:  ## Build the production images
	$(COMPOSE) build

prod-up:  ## Start the production stack (detached)
	$(COMPOSE) up -d
	@echo "Waiting for the API health check..."
	@for i in $$(seq 1 30); do \
	  curl -fsS http://127.0.0.1:8000/api/health/readyz >/dev/null 2>&1 && \
	    { echo "API ready."; $(COMPOSE) ps; exit 0; }; \
	  sleep 2; \
	done; \
	echo "API did not become ready in 60s -- check 'make prod-logs'"; $(COMPOSE) ps; exit 1

prod-down:  ## Stop the production stack (keeps volumes)
	$(COMPOSE) down

prod-logs:  ## Tail production logs for all services
	$(COMPOSE) logs -f --tail=120

package:  ## Build the release ZIP with a checksum manifest
	@VERSION=$$(grep -m1 '^version = ' pyproject.toml | cut -d'"' -f2); \
	NAME=kratossec-$$VERSION; \
	rm -f release/$$NAME-enterprise.zip release/SHA256-$$VERSION.txt; \
	cd .. && zip -rq release/$$NAME-enterprise.zip $$NAME \
	  -x "$$NAME/.git/*" -x "$$NAME/.venv/*" -x "*/node_modules/*" -x "*/.next/*" \
	  -x "*__pycache__*" -x "*/.ruff_cache/*" -x "*/.pytest_cache/*" \
	  -x "*.db" -x "*/.env" -x "$$NAME/.credential_key" -x "*/tsconfig.tsbuildinfo"; \
	cd release && sha256sum $$NAME-enterprise.zip > SHA256-$$VERSION.txt; \
	echo "Packaged: release/$$NAME-enterprise.zip"; cat SHA256-$$VERSION.txt

clean:  ## Remove caches and build output (never touches data)
	find . -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
	rm -rf .ruff_cache .pytest_cache frontend/.next 2>/dev/null || true
	@echo "Caches cleaned. Databases, .env and evidence are untouched."
