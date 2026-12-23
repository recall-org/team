CARGO := cargo
GO    := go
PNPM  := pnpm

TENANT ?= Local Dev
EMAIL  ?= owner@local.internal

BOLD  := \033[1m
CYAN  := \033[36m
GREEN := \033[32m
RESET := \033[0m

.DEFAULT_GOAL := help

# ── Build ────────────────────────────────────────────────────────────────────

.PHONY: build release package-client

build: ## Build all workspace crates
	$(CARGO) build --workspace

release: ## Build release binaries
	$(CARGO) build --workspace --release

package-client: ## Build and package offline recall-team archive in target/dist
	python3 scripts/package-client-archive.py --out-dir target/dist

# ── Control Plane CLI ────────────────────────────────────────────────────────

.PHONY: cli-sync cli-build

cli-sync: ## Regenerate recall-teamctl via Lathe
	$(GO) -C cli/recall-teamctl tool lathe bootstrap
	$(GO) -C cli/recall-teamctl mod tidy

cli-build: ## Build bin/recall-teamctl CLI binary
	$(GO) -C cli/recall-teamctl build -o $(CURDIR)/bin/recall-teamctl ./cmd/recall-teamctl

# ── Web UI ───────────────────────────────────────────────────────────────────

.PHONY: ui-install ui-gen ui-typecheck ui-build

ui-install: ## Install web UI dependencies with pnpm
	$(PNPM) --dir web install --frozen-lockfile

ui-gen: ## Regenerate web TypeScript API types from openapi/openapi.yaml
	$(PNPM) --dir web run gen:api

ui-typecheck: ## Type-check web UI TypeScript sources
	$(PNPM) --dir web run typecheck

ui-build: ## Build production web UI bundle in web/dist
	$(PNPM) --dir web run build

# ── Quality ──────────────────────────────────────────────────────────────────

.PHONY: check audit fmt lint test

check: ## Run full quality gate (Rust, Go/Lathe CLI, and Web UI)
	@printf '\n$(BOLD)[1/6] Auditing Rust dependencies$(RESET)\n'
	@$(MAKE) --no-print-directory audit
	@printf '\n$(BOLD)[2/6] Checking Rust format$(RESET)\n'
	$(CARGO) fmt --all -- --check
	@printf '\n$(BOLD)[3/6] Running Rust clippy$(RESET)\n'
	@$(MAKE) --no-print-directory lint
	@printf '\n$(BOLD)[4/6] Running Rust tests$(RESET)\n'
	@$(MAKE) --no-print-directory test
	@printf '\n$(BOLD)[5/6] Checking Go and building recall-teamctl$(RESET)\n'
	$(GO) -C cli/recall-teamctl vet ./...
	@$(MAKE) --no-print-directory cli-build
	./bin/recall-teamctl __lathe verify --json
	@printf '\n$(BOLD)[6/6] Checking and building Web UI$(RESET)\n'
	@$(MAKE) --no-print-directory ui-typecheck
	@$(MAKE) --no-print-directory ui-build
	@printf '\n$(GREEN)  ✓ All checks passed$(RESET)\n\n'

audit: ## Audit locked Rust dependencies for security advisories
	$(CARGO) audit --file Cargo.lock

fmt: ## Format Rust code
	$(CARGO) fmt --all

lint: ## Run clippy across workspace targets
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test: ## Run workspace tests
	$(CARGO) test --workspace

# ── Local Stack ──────────────────────────────────────────────────────────────

.PHONY: up down reset logs provision issue-token

up: ## Create .env if missing and start local Docker Compose stack
	@set -eu; \
	if [ ! -e .env ] && [ ! -L .env ]; then \
		umask 077; \
		tmp=$$(mktemp .env.tmp.XXXXXX); \
		trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
		printf 'POSTGRES_PASSWORD=%s\nRECALL_TEAM_MASTER_KEY_HEX=%s\nRECALL_TEAM_GITHUB_WEBHOOK_SECRET=%s\n' \
			"$$(openssl rand -hex 24)" \
			"$$(openssl rand -hex 32)" \
			"$$(openssl rand -hex 24)" > "$$tmp"; \
		mv "$$tmp" .env; \
		trap - EXIT HUP INT TERM; \
		printf '$(GREEN)  ✓ Created .env$(RESET)\n'; \
	fi
	docker compose up -d --build --wait

down: ## Stop local Docker Compose stack and keep database volume
	docker compose down

reset: ## Stop local Docker Compose stack and remove database volume and .env
	docker compose down -v --remove-orphans
	rm -f .env

logs: ## Follow local Docker Compose logs
	docker compose logs -f --tail=100

provision: export TENANT_ARG := $(TENANT)
provision: export EMAIL_ARG := $(EMAIL)
provision: ## Provision a local tenant owner via server CLI (TENANT, EMAIL)
	docker compose exec -T team-server recall-team-server admin provision-owner --tenant "$$TENANT_ARG" --email "$$EMAIL_ARG"

issue-token: export EMAIL_ARG := $(EMAIL)
issue-token: export TENANT_ARG := $(if $(filter command line,$(origin TENANT)),$(TENANT),)
issue-token: ## Issue a new API token for an existing active user (EMAIL, optional TENANT)
	@if [ -n "$$TENANT_ARG" ]; then \
		docker compose exec -T team-server recall-team-server admin issue-token --email "$$EMAIL_ARG" --tenant "$$TENANT_ARG"; \
	else \
		docker compose exec -T team-server recall-team-server admin issue-token --email "$$EMAIL_ARG"; \
	fi

# ── Maintenance ──────────────────────────────────────────────────────────────

.PHONY: clean

clean: ## Remove Rust, CLI, and Web UI build artifacts
	$(CARGO) clean
	rm -rf bin web/dist

# ── Help ─────────────────────────────────────────────────────────────────────

.PHONY: help

help: ## Show available targets
	@if [ -t 1 ] && [ -z "$${NO_COLOR:-}" ]; then color=1; else color=0; fi; \
	awk -v color="$$color" 'BEGIN { \
		FS = ":.*## "; \
		if (color) {bold = "$(BOLD)"; cyan = "$(CYAN)"; reset = "$(RESET)"} \
		printf "\n%sRecall Team%s - team control plane, lineage engine, web UI, and CLI\n", bold, reset \
	} \
	/^# ── / {n = $$0; gsub(/(^# ── | (─)+$$)/, "", n); printf "\n%s%s%s\n", bold, n, reset} \
	/^[a-zA-Z0-9_-]+:.*## / {printf "  %smake %-15s%s %s\n", cyan, $$1, reset, $$2} \
	END {printf "\n"}' $(MAKEFILE_LIST)
