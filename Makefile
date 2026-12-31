# Chronos V3 — build and operations entrypoint (NFR-25).
#
# Prerequisites for `make proto`: protoc, protoc-gen-go, protoc-gen-go-grpc
# (go install google.golang.org/protobuf/cmd/protoc-gen-go@latest,
#  go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest)
# and Python grpcio-tools from python-worker/requirements.txt.
#
# Everything else needs only `docker` (and optionally `go` for tests).

SHELL := /bin/bash
PYTHON ?= python3

# DSN used by `make migrate`; override on the command line or via environment.
DB_DSN ?= postgres://metacore_user:CHANGE_ME@127.0.0.1:5432/sovereign_swarm?sslmode=disable

.DEFAULT_GOAL := help
.PHONY: help proto build up down restart logs test test-go test-py test-integration fuzz lint fmt fmt-check migrate certs loadtest clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

proto: ## Regenerate gRPC stubs for Go and Python (required after proto changes)
	@mkdir -p go-metacore/internal/metacore/pb python-worker
	PATH="$$(go env GOPATH)/bin:$$PATH" \
		protoc --go_out=go-metacore/ --go-grpc_out=go-metacore/ proto/metacore_a2a.proto
	$(PYTHON) -m grpc_tools.protoc -Iproto \
		--python_out=python-worker --grpc_python_out=python-worker \
		proto/metacore_a2a.proto

build: ## Build docker images
	docker compose build

up: certs ## Start the full swarm (db + metacore + workers) with mTLS
	docker compose up -d

down: ## Stop the swarm
	docker compose down

restart: ## Restart the swarm
	docker compose restart

logs: ## Tail swarm logs
	docker compose logs -f --tail=100

test: test-go test-py ## Run all unit tests (Go + Python)

test-go: ## Run Go unit tests
	cd go-metacore && go test ./... -count=1

test-py: ## Run Python unit tests with coverage gate (NFR-17)
	cd python-worker && $(PYTHON) -m pytest --cov=. --cov-report=term-missing --cov-fail-under=85

test-integration: ## Run integration tests. Requires a reachable PostgreSQL+pgvector.
	cd tests && $(PYTHON) -m pytest integration -v

fuzz: ## Property-based fuzzing of the SSRF validator (NFR-20)
	cd tests && FUZZ_EXAMPLES=$${FUZZ_EXAMPLES:-10000} $(PYTHON) -m pytest fuzz -q

lint: ## Lint everything (golangci-lint, gofmt, ruff, proto drift)
	cd go-metacore && golangci-lint run
	@out=$$(cd go-metacore && gofmt -l .); if [ -n "$$out" ]; then \
		echo "gofmt required on: $$out"; exit 1; fi
	cd python-worker && ruff check .
	cd python-worker && ruff format --check .
	@echo "lint OK"

fmt: ## Auto-format Go and Python sources
	cd go-metacore && gofmt -l -w .
	cd python-worker && ruff format .

migrate: ## Apply database migrations manually (embedded, idempotent)
	cd go-metacore && DB_DSN='$(DB_DSN)' go run . -migrate-only

certs: ## Generate the development PKI (scripts/gen-certs.sh)
	./scripts/gen-certs.sh

loadtest: ## Run the load profile from section 6.2 of the specification
	$(PYTHON) tests/load/run_load.py --target $${LOAD_TARGET:-127.0.0.1:50051}

clean: ## Remove build and test artifacts
	-find . -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
	-find . -name '.pytest_cache' -type d -prune -exec rm -rf {} + 2>/dev/null || true
	-rm -f python-worker/.coverage go-metacore/coverage.out 2>/dev/null || true
