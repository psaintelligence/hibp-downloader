PROJECT := hibp-downloader
VENV := $(HOME)/.local/venvs/$(PROJECT)
CACHE := /tmp/.uv-cache-$(PROJECT)
UV := UV_PROJECT_ENVIRONMENT=$(VENV) UV_CACHE_DIR=$(CACHE) UV_LINK_MODE=copy uv

DOCS_VENV := $(HOME)/.local/venvs/$(PROJECT)-docs
DOCS_CACHE := /tmp/.uv-cache-$(PROJECT)-docs
DOCS_UV := UV_PROJECT_ENVIRONMENT=$(DOCS_VENV) UV_CACHE_DIR=$(DOCS_CACHE) UV_LINK_MODE=copy uv

# Capture trailing arguments for make run (maps exactly "help" to "--help")
ifeq (run,$(firstword $(MAKECMDGOALS)))
  RUN_ARGS := $(foreach word,$(wordlist 2,$(words $(MAKECMDGOALS)),$(MAKECMDGOALS)),$(if $(filter help,$(word)),--help,$(word)))
  EVAL_ARGS := $(filter-out help run,$(MAKECMDGOALS))
  $(eval $(EVAL_ARGS):;@:)
endif

.PHONY: help setup sync format lint lint-fix typecheck test test-cov test-verbose test-live build smoke-wheel clean all run docs-sync docs-build docs-serve
.DEFAULT_GOAL := help

help:
ifeq (,$(findstring run,$(MAKECMDGOALS)))
	@echo "Available targets:"
	@echo "  make setup        - Create isolated venv and sync dev dependencies"
	@echo "  make sync         - Sync dev dependencies"
	@echo "  make lint         - Run ruff lint & format checks"
	@echo "  make format       - Format code with ruff"
	@echo "  make lint-fix     - Auto-fix ruff issues and format"
	@echo "  make typecheck    - Run basedpyright"
	@echo "  make test         - Run offline pytest suite"
	@echo "  make test-cov     - Run offline pytest suite with coverage report"
	@echo "  make test-verbose - Run offline pytest suite (verbose)"
	@echo "  make test-live    - Run live integration tests against api.pwnedpasswords.com"
	@echo "  make build        - Build sdist and wheel using uv"
	@echo "  make smoke-wheel  - Build wheel and smoke-test in an isolated temp venv"
	@echo "  make run          - Run development version of hibp-downloader (use help, query help, etc.)"
	@echo "  make clean        - Clean build & cache artifacts"
	@echo "  make docs-sync    - Sync documentation dependencies"
	@echo "  make docs-build   - Build documentation site (--strict)"
	@echo "  make docs-serve   - Serve documentation locally"
	@echo "  make all          - Run lint, typecheck, test, and build"
	@echo ""
	@echo "Note: PyPI releases are published via GitHub Actions OIDC on vX.Y.Z tags."
endif

setup:
	$(UV) venv --clear $(VENV)
	$(UV) sync --group dev

sync:
	$(UV) sync --group dev

format:
	$(UV) run --group dev ruff format src tests

lint:
	$(UV) run --group dev ruff check src tests
	$(UV) run --group dev ruff format --check src tests

lint-fix:
	$(UV) run --group dev ruff check --fix src tests
	$(UV) run --group dev ruff format src tests

typecheck:
	$(UV) run --group dev basedpyright

test:
	$(UV) run --group dev pytest

test-cov:
	$(UV) run --group dev pytest --cov=hibp_downloader --cov-report=term-missing

test-verbose:
	$(UV) run --group dev pytest -vv

test-live:
	$(UV) run --group dev pytest -m live -vv

build:
	$(UV) build

smoke-wheel:
	@set -eu; \
	TMP_DIST=$$(mktemp -d /tmp/.hibp-downloader-dist.XXXXXX); \
	TMP_VENV=$$(mktemp -d /tmp/.hibp-downloader-smoke-venv.XXXXXX); \
	trap 'rm -rf "$$TMP_DIST" "$$TMP_VENV"' EXIT; \
	$(UV) build --out-dir "$$TMP_DIST"; \
	$(UV) venv --clear "$$TMP_VENV"; \
	UV_CACHE_DIR=$(CACHE) UV_LINK_MODE=copy uv pip install --python "$$TMP_VENV/bin/python" "$$TMP_DIST"/*.whl; \
	"$$TMP_VENV/bin/hibp-downloader" --version; \
	"$$TMP_VENV/bin/hibp-downloader" --help > /dev/null; \
	echo "Wheel smoke test passed."

clean:
	rm -rf dist/ build/ .pytest_cache/ .ruff_cache/ htmlcov/ .coverage *.egg-info src/*.egg-info docs/site docs/.cache
	find src tests -type d -name __pycache__ -prune -exec rm -rf {} +

run:
	@echo "--------------------------------------------------------"
	@echo "Hint: To pass double-dash options via make, use:"
	@echo "make -- run --data-path <path> <hibp-command>"
	@echo "--------------------------------------------------------"
	@echo ""
	$(UV) run hibp-downloader $(ARGS) $(RUN_ARGS) || true

all: lint typecheck test build

docs-sync:
	cd docs && $(DOCS_UV) sync

docs-build:
	cd docs && $(DOCS_UV) run zensical build --clean --strict

docs-serve:
	cd docs && $(DOCS_UV) run zensical serve
