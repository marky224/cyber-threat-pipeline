# cyber-threat-pipeline — Makefile
#
# Single source of truth for stage commands. Local dev and CI both invoke
# these targets. The legacy main.py entrypoint is retired per Q11.
#
# Phase-status legend:
#   [ready]  — works today, exercised by CI.
#   [phaseN] — wired but depends on code that lands in build phase N.
#              The target will fail with a clear error until that phase
#              ships; the matching phase spec is private.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := help

# ---------------------------------------------------------------------------
# Help — print available targets
# ---------------------------------------------------------------------------
.PHONY: help
help:
	@echo "cyber-threat-pipeline — make targets"
	@echo ""
	@echo "  Setup & quality (ready)"
	@echo "    install         uv sync the dev env (Python 3.12)"
	@echo "    lint            ruff check + format check"
	@echo "    typecheck       mypy (strict)"
	@echo "    test            pytest"
	@echo "    ci              lint + typecheck + test"
	@echo "    precommit       run pre-commit on all files"
	@echo ""
	@echo "  Pipeline stages (each wired to its phase)"
	@echo "    ingest          [phase 2] OTX → Neon raw schema"
	@echo "    enrich          [ready]   CISA KEV + FIRST EPSS → Neon raw schema (warn-only)"
	@echo "    transform       [phase 3] dbt build (isolated transform/ env)"
	@echo "    record-dbt      [phase 7] dbt test counts → latest pipeline.runs row"
	@echo "    record-failure  [ready]   mark the latest pipeline.runs row failed (the weekly run, after a later step fails)"
	@echo "    analysis        [phase 4] LLM analyst brief (Claude in production)"
	@echo "    report          [phase 5] build Evidence site + deploy to S3/CloudFront"
	@echo "    all             ingest → enrich → transform → record-dbt → analysis → report"
	@echo ""
	@echo "  Threat-data analyst (phase 8)"
	@echo "    ask             [live] answer one question over the marts: make ask Q=\"...\""
	@echo "    analyst-eval    [live] the gold set through one provider, reports in analyst-evals/:"
	@echo "                    make analyst-eval [PROVIDER=grok|claude] [RECORD=1]"
	@echo "    analyst-check   [ready] after dbt build: analyst_ro's grants, the schema card,"
	@echo "                    the gold queries' renderings, and a gold-echo eval at 100%"
	@echo ""
	@echo "  Housekeeping"
	@echo "    clean           remove caches and build artifacts"

# ---------------------------------------------------------------------------
# Setup & quality — [ready]
# ---------------------------------------------------------------------------
.PHONY: install
install:
	uv sync --frozen

.PHONY: lint
lint:
	uv run ruff check .
	uv run ruff format --check .

.PHONY: typecheck
typecheck:
	uv run mypy

.PHONY: test
test:
	uv run pytest

.PHONY: ci
ci: lint typecheck test

.PHONY: precommit
precommit:
	uv run pre-commit run --all-files

# ---------------------------------------------------------------------------
# Pipeline stages
# ---------------------------------------------------------------------------

# [phase 2] Ingestion — spec: phase 02
# Reads NEON_DATABASE_URL + OTX_API_KEY from the environment.
.PHONY: ingest
ingest:
	uv run python -m cyber_threat_pipeline.ingestion

# CVE enrichment: CISA KEV + FIRST EPSS (warn-only)
# Downloads the CISA KEV catalog and FIRST EPSS scores for the corpus's CVE
# ids into raw.kev_vulnerabilities / raw.epss_scores (sql/32_kev_epss.sql).
# Reads NEON_DATABASE_URL from the environment (not .env), like record-dbt.
# Warn-only: a feed that is down or invalid keeps its stored snapshot and the
# target still exits 0; only a database error or a bug fails it.
.PHONY: enrich
enrich:
	@: "$${NEON_DATABASE_URL:?NEON_DATABASE_URL is required}"
	uv run python -m cyber_threat_pipeline.enrichment

# [phase 3] Transform — spec: phase 03
# dbt lives in its own isolated env under transform/ (own pyproject + venv).
# The transform/ directory's Makefile-or-uv project owns the dbt invocation;
# this top-level target shells out to it so the contract stays one command.
.PHONY: transform
transform:
	$(MAKE) -C transform build

# [phase 7] Record dbt test counts — spec: phase 07 §3
# Writes dbt_tests_passed/failed/skipped/warned from transform/target/run_results.json
# into the latest pipeline.runs row. Reads NEON_DATABASE_URL from the
# environment (not .env). CI also runs this after a failed dbt build when
# run_results.json exists; locally `make all` stops at a failed transform.
.PHONY: record-dbt
record-dbt:
	@: "$${NEON_DATABASE_URL:?NEON_DATABASE_URL is required}"
	uv run python -m cyber_threat_pipeline.core.runs

# Mark the latest pipeline.runs row failed, so Grafana's run-failure alert sees
# a failure after ingest (ingest itself opens and closes the row). pipeline.yml
# runs it when a later step fails; it is not part of `make all`. Reads
# NEON_DATABASE_URL and, optionally, RUN_URL from the environment (not .env).
.PHONY: record-failure
record-failure:
	@: "$${NEON_DATABASE_URL:?NEON_DATABASE_URL is required}"
	uv run python -m cyber_threat_pipeline.core.runs record-failure

# [phase 4] Analyst brief — spec: phase 04
# Reads NEON_DATABASE_URL and the key of each provider ANALYSIS_PROVIDERS names
# (production: claude, so ANTHROPIC_API_KEY). Writes markdown into reporting/pages/.
.PHONY: analysis
analysis:
	uv run python -m cyber_threat_pipeline.analysis

# [phase 8] Threat-data analyst — spec: phase 08
# Reads ANALYST_DATABASE_URL (the read-only analyst login) and XAI_API_KEY; Settings
# also needs NEON_DATABASE_URL and OTX_API_KEY present, but the analyst never opens
# NEON_DATABASE_URL. Q comes from the environment (make exports command-line
# variables), so quotes and apostrophes survive: make ask Q="it's \"x\"".
.PHONY: ask
ask:
	uv run python -m cyber_threat_pipeline.analyst ask "$$Q"

# The gold set through one provider (default grok; PROVIDER=claude for the
# comparison), each explanation graded by Claude Haiku. Reads what `ask` reads,
# plus ANTHROPIC_API_KEY for the judge. Writes analyst-evals/ (gitignored);
# RECORD=1 also saves each reply body there.
.PHONY: analyst-eval
analyst-eval:
	uv run python -m cyber_threat_pipeline.analyst eval --provider "$${PROVIDER:-grok}" --record "$${RECORD:-0}"

# Offline, after dbt build: CI's dbt job and local proof on a throwaway
# postgres:15. Reads NEON_DATABASE_URL (the database's owner) from the
# environment (not .env), like record-dbt.
.PHONY: analyst-check
analyst-check:
	@: "$${NEON_DATABASE_URL:?NEON_DATABASE_URL is required}"
	uv run python -m cyber_threat_pipeline.analyst check

# [phase 5] Reporting + deploy — spec: phase 05
# Evidence is a Node project; build is `npm run build` inside reporting/.
# Deploy is `aws s3 sync` + CloudFront invalidation (creds via OIDC in CI;
# AWS_PROFILE locally).
.PHONY: report
report:
	# Fail-fast env contract (spec 07 §2.5). A missing var would otherwise
	# silently produce a broken `s3://` URL or skip the invalidation;
	# fail loudly instead so local + CI failure modes are identical.
	@: "$${REPORT_BUCKET:?REPORT_BUCKET is required (output of terraform apply in infra/)}"
	@: "$${CLOUDFRONT_DISTRIBUTION_ID:?CLOUDFRONT_DISTRIBUTION_ID is required (output of terraform apply in infra/)}"
	@: "$${EVIDENCE_SOURCE__neon__connectionString:?EVIDENCE_SOURCE__neon__connectionString is required (same value as NEON_DATABASE_URL)}"
	# Subshell so .ONESHELL doesn't leak `cd reporting` into the
	# following aws lines (which would resolve `reporting/build/` to
	# `reporting/reporting/build/` and fail with "path does not exist").
	# `npm run sources` is REQUIRED before `npm run build` — it materializes
	# the SQL queries in reporting/sources/neon/*.sql against the live
	# postgres connection (EVIDENCE_SOURCE__neon__connectionString) into the
	# parquet cache that `evidence build` then bakes into the static site.
	# Without it, the build silently reuses the last-materialized parquet
	# (often fixture data from CI or local dev) and deploys stale numbers.
	(cd reporting && npm ci && npm run sources && npm run build)
	aws s3 sync reporting/build/ "s3://$$REPORT_BUCKET/" --delete
	aws cloudfront create-invalidation \
		--distribution-id "$$CLOUDFRONT_DISTRIBUTION_ID" \
		--paths "/*"

.PHONY: all
all: ingest enrich transform record-dbt analysis report

# ---------------------------------------------------------------------------
# Housekeeping
# ---------------------------------------------------------------------------
.PHONY: clean
clean:
	rm -rf .ruff_cache .mypy_cache .pytest_cache .coverage htmlcov build dist
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	find . -type d -name '*.egg-info' -prune -exec rm -rf {} +
	rm -rf transform/target transform/logs transform/dbt_packages
	rm -rf reporting/build reporting/.evidence reporting/node_modules
