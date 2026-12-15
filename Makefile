.DEFAULT_GOAL := help
SHELL := /bin/sh

.PHONY: help lint format test test-infra test-ml test-inference test-control-plane test-slowpath inference control-plane bench-inference k6-inference data train-fast export mlflow-ui up down logs ps reset-db seed generate-schemas clean

ML_PYTHON := $(shell if [ -x ml/.venv/bin/python ]; then echo ml/.venv/bin/python; else echo python3; fi)
INF_PYTHON := $(shell if [ -x services/inference-service/.venv/bin/python ]; then echo services/inference-service/.venv/bin/python; else echo python3; fi)
PY_FILES := $(shell find services ml libs tests scripts -type f -name '*.py' 2>/dev/null)
WEB_FILES := $(shell find apps services/realtime-service services/sandbox-service -type f \( -name '*.ts' -o -name '*.tsx' -o -name '*.js' -o -name '*.jsx' \) 2>/dev/null)
JAVA_FILES := $(shell find services/control-plane -type f -name '*.java' 2>/dev/null)
COMPOSE := docker compose

help: ## Show available targets
	@echo "GuardURL Makefile targets:"
	@echo "  help              List available Make targets (default)"
	@echo "  up                Start local infra stack (Postgres, Redis Stack, Kafka KRaft, MinIO)"
	@echo "  down              Stop local infra stack"
	@echo "  ps                Show status of local Compose containers"
	@echo "  logs              Follow logs from local Compose containers"
	@echo "  seed              Seed demo tenant, ADMIN user, and SHA-256 API key"
	@echo "  reset-db          Drop and recreate PostgreSQL public schema (confirmation required)"
	@echo "  generate-schemas  Regenerate TypeScript event types from JSON Schemas"
	@echo "  data              Ingest real URL feeds, clean, and create domain/temporal splits"
	@echo "  train-fast        Train baseline, host-only ablation, Optuna LightGBM, and log to MLflow"
	@echo "  export            Export ONNX model, run >=10k parity check, and benchmark CPU latency"
	@echo "  mlflow-ui         Launch local MLflow UI against sqlite:///mlflow.db"
	@echo "  inference         Launch Phase 3 FastAPI inference-service on 127.0.0.1:8001"
	@echo "  control-plane     Launch Phase 4 Spring Boot control-plane on 127.0.0.1:8085"
	@echo "  test              Run unit & schema parity tests (no Docker required)"
	@echo "  test-infra        Run full infra & integration test suite (requires make up)"
	@echo "  test-ml           Run Phase 2 ML unit, leakage, determinism, and ONNX parity tests"
	@echo "  test-inference    Run Phase 3 fast-path unit tests (no Docker required)"
	@echo "  test-control-plane Run Phase 4 Java Checkstyle + JUnit test suite"
	@echo "  test-slowpath      Run Phase 5 slow-path tests (fakes for Kafka/DB/browser/CLIP)"
	@echo "  bench-inference   Run concurrent HTTP fast-path latency benchmark against :8001"
	@echo "  k6-inference      Run Grafana k6 <25ms p99 load test against :8001"
	@echo "  lint              Validate configs and run linters across Python, Web/TS, Java, and secrets"
	@echo "  format            Format repository files (Python via ruff/black, Web/docs via prettier)"
	@echo "  clean             Remove temporary lint, test, and build cache files"

up: ## Start local infra stack via docker-compose.yml
	@if [ ! -f .env ]; then \
		echo "[up] Missing .env file. Copy .env.example to .env and set local placeholder values first:"; \
		echo "     cp .env.example .env"; \
		exit 1; \
	fi
	@$(COMPOSE) up -d --wait

down: ## Stop local infra stack
	@$(COMPOSE) down

ps: ## Show Compose service status
	@$(COMPOSE) ps -a

logs: ## Follow Compose service logs
	@$(COMPOSE) logs -f --tail=100

seed: ## Idempotently seed demo tenant, ADMIN user, and API key
	@if [ ! -f .env ]; then echo "[seed] Missing .env file. Run: cp .env.example .env"; exit 1; fi
	@PYTHONPATH=libs/schemas/python python3 scripts/seed.py

reset-db: ## Drop and recreate PostgreSQL public schema and re-apply init-db.sql
	@if [ ! -f .env ]; then echo "[reset-db] Missing .env file."; exit 1; fi
	@if [ "$(CONFIRM)" != "yes" ]; then \
		printf "WARNING: This drops and recreates the Postgres 'public' schema. Continue? [y/N] "; \
		read ans; \
		case "$$ans" in \
			y|Y|yes|YES) ;; \
			*) echo "[reset-db] Aborted."; exit 0 ;; \
		esac; \
	fi
	@. ./.env && $(COMPOSE) exec -T postgres psql -v ON_ERROR_STOP=1 -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
	@$(COMPOSE) up --force-recreate --no-deps postgres-init

generate-schemas: ## Generate TypeScript interfaces from JSON Schemas
	@python3 libs/schemas/scripts/generate_ts.py

test: ## Run non-integration unit and schema/model parity tests
	@PYTHONPATH=libs/schemas/python pytest -m "not integration" tests/infra

test-infra: ## Run all Phase 1 tests including Docker Compose integration tests
	@if [ ! -f .env ]; then echo "[test-infra] Missing .env file. Run: cp .env.example .env"; exit 1; fi
	@PYTHONPATH=libs/schemas/python pytest tests/infra

data: ## Ingest, clean, and split Phase 2 URL datasets
	@$(ML_PYTHON) -m ml.data.ingest && $(ML_PYTHON) -m ml.data.split

train-fast: ## Train Phase 2 fast-path LightGBM, baseline, and host-only ablation
	@$(ML_PYTHON) -m ml.training.train_fast

export: ## Export LightGBM to ONNX, verify parity, and benchmark CPU latency
	@$(ML_PYTHON) -m ml.export.export_onnx

test-ml: ## Run Phase 2 ML unit, leakage, determinism, and ONNX parity tests
	@$(ML_PYTHON) -m pytest -v tests/ml

mlflow-ui: ## Launch local MLflow tracking UI against sqlite:///mlflow.db
	@$(ML_PYTHON) -m mlflow ui --backend-store-uri sqlite:///mlflow.db --host 127.0.0.1 --port 5000

inference: ## Launch Phase 3 inference-service on 127.0.0.1:8001
	@PYTHONPATH=services/inference-service:libs/schemas/python $(INF_PYTHON) -m uvicorn app.main:app --app-dir services/inference-service --host 127.0.0.1 --port 8001 --no-access-log

test-inference: ## Run Phase 3 inference-service unit tests
	@$(INF_PYTHON) -m pytest -v -m "not integration" tests/inference

control-plane: ## Launch Phase 4 Spring Boot control-plane gateway on 127.0.0.1:8085
	@cd services/control-plane && ./mvnw -B spring-boot:run

test-control-plane: ## Run Phase 4 Checkstyle audit and JUnit test suite
	@cd services/control-plane && ./mvnw -B checkstyle:check test

test-slowpath: ## Run Phase 5 slow-path tests (analysis-workers venv; fakes for Kafka/DB/browser/CLIP)
	@PYTHONPATH=tests/slowpath services/analysis-workers/.venv/bin/python -m pytest -v tests/slowpath

realtime: ## Launch Phase 6 realtime-service (Socket.IO + SSE) on 127.0.0.1:8090
	@npm --prefix services/realtime-service run start

test-realtime: ## Run Phase 6 realtime-service unit & live Socket.IO/SSE isolation tests
	@npm --prefix services/realtime-service test

test-extension: ## Run Phase 6 MV3 browser extension unit tests and build unpacked dist/
	@npm --prefix apps/browser-extension test && npm --prefix apps/browser-extension run build

copilot: ## Launch Phase 7 RAG Security Copilot on 127.0.0.1:8095
	@$(ML_PYTHON) -m uvicorn app.main:app --app-dir services/copilot-service --host 127.0.0.1 --port 8095

drift: ## Run Phase 7 PSI/KS drift audit against validation baseline
	@$(ML_PYTHON) -m ml.monitoring.drift_monitor

retrain: ## Run Phase 7 Champion vs Neural Challenger evaluation and promotion gate
	@$(ML_PYTHON) -m ml.monitoring.retrain_pipeline

test-copilot: ## Run Phase 7 Copilot and MLOps unit tests
	@$(ML_PYTHON) -m pytest -v tests/copilot tests/ml/test_phase7_mlops.py

bench-inference: ## Benchmark HTTP fast-path latency against running inference-service
	@$(INF_PYTHON) tests/inference/bench_fastpath.py --url http://127.0.0.1:8001 --concurrency 1 --requests 200

k6-inference: ## Execute k6 <25ms p99 load test against running inference-service
	@k6 run tests/k6/fast_path_load.js

k6-gateway: ## Execute k6 <40ms p99 end-to-end load test through control-plane
	@k6 run tests/k6/e2e_control_plane_load.js

test-e2e: ## Run live Phase 8 E2E cybersecurity, SSRF, RBAC, and <40ms SLA tests
	@$(ML_PYTHON) -m pytest -v tests/e2e/test_phase8_e2e_security.py

lint: ## Validate configs and run linters where code exists
	@echo "[lint] Validating JSON, XML, TOML, and YAML configuration files..."
	@python3 -c 'import importlib, importlib.util, json, pathlib, xml.etree.ElementTree as ET; \
		[json.loads(p.read_text(encoding="utf-8")) for p in (pathlib.Path(".prettierrc.json"), pathlib.Path("tsconfig.base.json"), pathlib.Path("libs/schemas/tsconfig.json"), *sorted(pathlib.Path("libs/schemas/jsonschema").glob("*.json")))]; \
		ET.parse("services/control-plane/config/checkstyle.xml"); \
		toml_mod = next((importlib.import_module(m) for m in ("tomllib", "tomli") if importlib.util.find_spec(m)), None); \
		[toml_mod.loads(p.read_text(encoding="utf-8")) for p in (pathlib.Path("pyproject.toml"), pathlib.Path("libs/schemas/pyproject.toml"))] if toml_mod else None; \
		yaml_mod = importlib.import_module("yaml") if importlib.util.find_spec("yaml") else None; \
		[yaml_mod.safe_load(p.read_text(encoding="utf-8")) for p in (pathlib.Path(".pre-commit-config.yaml"), pathlib.Path(".github/workflows/ci.yml"), pathlib.Path(".github/dependabot.yml"), pathlib.Path("docker-compose.yml"))] if yaml_mod else None; \
		print("[lint] Config files valid.")'
	@if [ -n "$(PY_FILES)" ]; then \
		echo "[lint] Running ruff and black --check on Python files..."; \
		ruff check . && black --check .; \
	else \
		if command -v ruff >/dev/null 2>&1; then ruff check .; else echo "[lint] ruff: no .py files yet (skipping)."; fi; \
		if command -v black >/dev/null 2>&1; then black --check .; else echo "[lint] black: no .py files yet (skipping)."; fi; \
	fi
	@if [ -n "$(WEB_FILES)" ]; then \
		echo "[lint] Running eslint on Web/Node files..."; \
		npx eslint --no-error-on-unmatched-pattern --max-warnings=0 apps services/realtime-service services/sandbox-service; \
	else \
		echo "[lint] Web/Node: no JS/TS source files yet (skipping eslint)."; \
	fi
	@if command -v prettier >/dev/null 2>&1; then \
		echo "[lint] Checking formatting with prettier..."; \
		prettier --check .; \
	else \
		echo "[lint] prettier: not installed globally (run via pre-commit or Phase 6 npm)."; \
	fi
	@if [ -n "$(JAVA_FILES)" ]; then \
		echo "[lint] Running Java checkstyle..."; \
		if [ -x services/control-plane/mvnw ]; then (cd services/control-plane && ./mvnw checkstyle:check); \
		elif [ -x services/control-plane/gradlew ]; then (cd services/control-plane && ./gradlew checkstyleMain); \
		else echo "[lint] Java build wrapper not found in services/control-plane"; exit 1; fi; \
	else \
		echo "[lint] Java: no .java files yet (skipping checkstyle)."; \
	fi
	@if command -v gitleaks >/dev/null 2>&1; then \
		echo "[lint] Running gitleaks secrets scan..."; \
		gitleaks detect --no-git --source . --redact; \
	else \
		echo "[lint] gitleaks: not installed in PATH (run pre-commit or install gitleaks)."; \
	fi

format: ## Format repository files
	@if [ -n "$(PY_FILES)" ]; then \
		echo "[format] Formatting Python files with ruff and black..."; \
		ruff check --fix . && black .; \
	else \
		echo "[format] Python: no .py files yet (skipping ruff/black)."; \
	fi
	@if command -v prettier >/dev/null 2>&1; then \
		echo "[format] Formatting files with prettier..."; \
		prettier --write .; \
	else \
		echo "[format] prettier: not installed globally (run via pre-commit or Phase 6 npm)."; \
	fi

clean: ## Remove local cache directories
	@rm -rf .ruff_cache .pytest_cache .mypy_cache .coverage htmlcov coverage .turbo
	@find . -type d -name "__pycache__" -prune -exec rm -rf {} + 2>/dev/null || true
	@echo "[clean] Removed temporary cache files."
