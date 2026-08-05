# ==============================================================================
# AI LLM Security Gateway — task runner.
#
# Every command in GUIDE.md has a target here. Run `make` on its own to see
# them. Nothing below is magic: each target is one docker compose command, so
# you can always copy the printed command and run it by hand.
# ==============================================================================
SHELL := /bin/bash

# Compose reads the repository-root .env for BOTH variable substitution
# (--env-file) and the per-service env_file. Without --env-file, compose would
# look for docker/.env instead and silently fall back to the defaults baked into
# the compose file — the classic "I changed the password and nothing happened".
COMPOSE     := docker compose --env-file .env -f docker/docker-compose.yml
COMPOSE_ALL := $(COMPOSE) --profile gpu
COMPOSE_GPU := docker compose --env-file .env -f docker/docker-compose.yml \
                              -f docker/docker-compose.gpu.yml --profile gpu

# Service to act on for targets that take one: `make logs S=gateway`
S ?= gateway
# Dataset version used by the training pipeline.
V ?= v1

.DEFAULT_GOAL := help
.PHONY: help env build up up-gpu wait seed traffic demo health ps logs shell psql \
        restart stop down clean test lint train native-up native-seed native-train

help:  ## Show this help
	@echo ""
	@echo "  AI LLM Security Gateway — make targets"
	@echo ""
	@grep -hE '^[a-zA-Z0-9_-]+:.*?##' $(MAKEFILE_LIST) \
	  | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "  First run:  make env && make up && make seed && make traffic"
	@echo "  Options:    S=<service> for logs/shell   V=<version> for train"
	@echo ""

# ------------------------------------------------------------------ setup ----
.env:
	@cp .env.example .env
	@echo "  + .env created from .env.example — review the secrets in it"

env: .env  ## Create .env from the template and the runtime directories
	@mkdir -p models datasets logs
	@echo "  + models/ datasets/ logs/ ready"
	@echo "  Next: make up   (CPU)   or   make up-gpu   (NVIDIA GPU)"

build: env  ## Build the gateway, backend and frontend images
	$(COMPOSE) build

# ------------------------------------------------------------------- run ------
up: env  ## Start the stack — CPU only, no GPU required
	$(COMPOSE) up -d --build
	@$(MAKE) --no-print-directory wait

up-gpu: env  ## Start the stack with GPU support and the local vLLM server
	$(COMPOSE_GPU) up -d --build
	@$(MAKE) --no-print-directory wait

wait:  ## Wait until the gateway and backend answer their health checks
	@echo "  waiting for the stack (first boot loads models — this can take a few minutes)"
	@for i in $$(seq 1 90); do \
	  if curl -sf localhost:8100/health >/dev/null && curl -sf localhost:8000/api/health >/dev/null; then \
	    echo "  gateway + backend ready"; exit 0; fi; sleep 4; \
	done; \
	echo "  not ready yet — check: make logs S=gateway"; exit 1

# ------------------------------------------------------------------ data ------
seed:  ## Charge the database: accounts, default policy, knowledge base
	$(COMPOSE) exec -T backend python /app/scripts/seed.py --phase users
	$(COMPOSE) exec -T gateway python /app/scripts/seed.py --phase security

traffic:  ## Send real traffic through the pipeline so the dashboards have data
	$(COMPOSE) exec -T backend python /app/scripts/demo_traffic.py --backend http://127.0.0.1:8000

demo: up seed traffic  ## Everything: start, seed, and populate with real traffic
	@echo ""
	@echo "  Open http://localhost:3000 — admin@aisec.dev / Admin#12345"

# --------------------------------------------------------------- inspect ------
health:  ## Show gateway and backend health
	@echo "--- gateway  (localhost:8100/health)"
	@curl -s localhost:8100/health     | { jq . 2>/dev/null || cat; }
	@echo "--- backend  (localhost:8000/api/health)"
	@curl -s localhost:8000/api/health | { jq . 2>/dev/null || cat; }

ps:  ## List the containers and their state
	$(COMPOSE_ALL) ps

logs:  ## Follow a service's logs (make logs S=backend)
	$(COMPOSE_ALL) logs -f --tail=100 $(S)

shell:  ## Open a shell in a container (make shell S=gateway)
	$(COMPOSE_ALL) exec $(S) bash

psql:  ## Open a psql prompt on the application database
	@set -a; . ./.env; set +a; \
	  $(COMPOSE) exec postgres psql -U $${POSTGRES_USER:-aisec} -d $${POSTGRES_DB:-aisec}

# ------------------------------------------------------------- lifecycle ------
restart:  ## Restart the application containers (not the databases)
	$(COMPOSE_ALL) restart gateway backend frontend

stop:  ## Stop the containers, keep them and the data
	$(COMPOSE_ALL) stop

down:  ## Stop and remove the containers, keep the data volumes
	$(COMPOSE_ALL) down

clean:  ## Remove containers AND all data volumes — destroys the database
	@read -p "  This deletes postgres, redis, neo4j and minio data. Type yes: " ok; \
	  if [ "$$ok" = yes ]; then $(COMPOSE_ALL) down -v; else echo "  cancelled"; fi

# ------------------------------------------------------------- quality --------
test:  ## Run the gateway test suite inside the container
	$(COMPOSE) exec -T gateway python -m pytest tests -q

lint:  ## Lint the Python services with ruff
	$(COMPOSE) exec -T gateway python -m ruff check app ml

# ------------------------------------------------------------- training -------
train:  ## Build the dataset and train all four models (GPU, ~1 h)
	$(COMPOSE_GPU) exec -T gateway python -m ml.datasets.build --version $(V)
	$(COMPOSE_GPU) exec -T gateway python -m ml.training.train_modernbert --dataset-version $(V)
	$(COMPOSE_GPU) exec -T gateway python -m ml.training.train_risk_models --dataset-version $(V)
	$(COMPOSE_GPU) exec -T gateway python -m ml.training.train_qwen_lora --dataset-version $(V)
	$(COMPOSE_GPU) restart gateway

# --------------------------------------------------------------- native -------
# No Docker on the host? These are the equivalent paths from GUIDE.md §8.
native-up: env  ## Start everything natively, without Docker
	bash infrastructure/bootstrap_infra.sh
	bash scripts/start_all.sh

native-seed:  ## Seed a natively running stack
	python scripts/seed.py

native-train:  ## Train all four models natively (GPU)
	bash scripts/train_all.sh
