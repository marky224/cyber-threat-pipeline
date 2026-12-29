# cyber-threat-pipeline

An incremental, watermark-driven pipeline that turns the **AlienVault OTX** threat-intelligence feed into a longitudinal dataset, transforms it with tested and documented **dbt** models in **Neon Postgres**, publishes a static **Evidence.dev** analytical site, and instruments the pipeline itself with live **Grafana Cloud** observability and alerting.

This is the modern-data-stack successor to [`Threat-Intel-ETL`](https://github.com/marky224/Threat-Intel-ETL). The legacy Splunk surface is removed; the new shape is **AI / Data / Analytics Engineering**.

## Architecture

```
AlienVault OTX
   │  (incremental pull via modified_since)
   ▼
Python ETL (cyber_threat_pipeline/ingestion)
   │  extract → transform (pandas) → load (idempotent upsert)
   │  + enrichment: CISA KEV catalog + FIRST EPSS scores for the CVE ids
   ▼
Neon Postgres ── raw schema ──►  dbt (transform/)  ──► marts schema
   │                                                      │
   │ (read-only role)                                     │ (build-time queries)
   ▼                                                      ▼
Grafana Cloud (monitoring/)                         Evidence.dev (reporting/)
  Pipeline health — LIVE, operational, alerting     Static site → S3 + CloudFront
```

**→ Full annotated breakdown with detailed system diagram:** [`docs/architecture.md`](docs/architecture.md) (Mermaid diagram, per-component notes, data flow, trust boundaries).

Orchestrated by a single weekly **GitHub Actions** cron (plus manual dispatch); a separate CI workflow runs lint, type-check, and tests on every push. The Grafana dashboard and its alert rules ship as JSON + YAML in `monitoring/` — no UI-edited state — so any operational drift shows up in `git diff`, not by surprise during an incident.

## Live

| Surface | URL |
|---|---|
| **Evidence.dev analytical site** | <https://cyber-intel.markandrewmarquez.com/> |
| **Grafana operational dashboard** (public share) | <https://mec104e.grafana.net/public-dashboards/c5f4b57d91aa4e2395a4899fc74dc55f> |

Both surfaces are refreshed every Monday by the weekly cron in `.github/workflows/pipeline.yml`.

### Evidence site preview

| Home — corpus overview | Analyst Brief — LLM-generated | Freshness & Data Quality |
|---|---|---|
| [![Home](docs/screenshots/evidence-home.png)](https://cyber-intel.markandrewmarquez.com/) | [![Analyst Brief](docs/screenshots/evidence-analyst-brief.png)](https://cyber-intel.markandrewmarquez.com/analyst-brief) | [![Freshness](docs/screenshots/evidence-freshness.png)](https://cyber-intel.markandrewmarquez.com/freshness) |

### Grafana dashboard preview

| Pipeline health, freshness, ingestion volume, and dbt test trends |
|---|
| [![Grafana](docs/screenshots/grafana-dashboard.png)](https://mec104e.grafana.net/public-dashboards/c5f4b57d91aa4e2395a4899fc74dc55f) |

## The Evidence / Grafana split

These two surfaces are deliberately separated:

- **Evidence.dev — the analysis.** Point-in-time, narrative, "what the threat intel *says*." Queries Postgres at build time, bakes results into a static site. Recruiter-facing.
- **Grafana Cloud — the operations.** Time-series, live, "is the pipeline healthy and can I *trust* the data," with alerting. Backed by a read-only Neon role scoped to `marts`, `pipeline.runs` and `pipeline.brief_evals`.

The litmus test: *is this about what the data **means** (→ Evidence) or about the **health** of the pipeline / data asset (→ Grafana)?*

## How a weekly run executes

Every Monday at 13:23 UTC, [`.github/workflows/pipeline.yml`](.github/workflows/pipeline.yml) walks six stages:

1. **Ingest** (`make ingest`) — pulls OTX pulses modified since the watermark in `pipeline.state`, transforms in pandas, idempotently upserts into Neon's `raw` schema. The watermark advances only on success, so failed runs are replayable.
2. **Enrich** (`make enrich`) — downloads the CISA Known Exploited Vulnerabilities catalog and FIRST EPSS exploit-probability scores for the CVE ids the corpus holds, into the `raw` schema. Both feeds are untrusted input: each download is bounded (HTTPS only, timeouts, at most three attempts, a size cap, a time budget) and each response is validated whole. A feed that is down or invalid keeps its last stored snapshot, and the step never fails the run or blocks the publish; a Grafana alert fires once a feed is more than 15 days stale.
3. **Transform** (`make transform`) — the isolated dbt env builds 11 marts (staging → intermediate → marts), runs schema + data tests, captures the result for the audit row.
4. **Analyse** (`make analysis`) — each LLM provider listed in `ANALYSIS_PROVIDERS` renders the same prompt against the current marts; output replaces `reporting/pages/analyst-brief.md` (gitignored, regenerated each run). Production runs Claude only (`ANALYSIS_PROVIDERS=claude`); adding Grok / GPT / Gemini / local Ollama to that comma-separated list gives each its own block on the page with no code change. Grounding checks then score every brief against its own input (numbers, CVE and pulse ids, quoted names, trend claims with no baseline): the page shows "Grounding: N/M facts verified", the score lands in `pipeline.brief_evals`, and a Grafana alert fires below 90%. The checks warn; they never block the publish.
5. **Publish** (`make report`) — Evidence builds the static site, syncs to S3 under the GitHub-OIDC deploy role, invalidates CloudFront.
6. **Audit** — ingest opens one `pipeline.runs` row per run with its status and row counts, and the dbt test outcomes are added to it. If a later step fails, the row is marked failed (`make record-failure`). Grafana reads this table through the read-only `grafana_ro` role; a failure trips the `ctp-run-failure` alert.

Every stage is reproducible locally with the same `make` target — local dev and the weekly cron invoke identical commands.

## Security posture

**Least-privilege observability.** Grafana Cloud reads Neon through the `grafana_ro` role, scoped strictly to `marts`, `pipeline.runs` and `pipeline.brief_evals`. The application role used by ingest, dbt, and the analyst brief is separate: the weekly GitHub Actions run uses it, and the operator uses it by hand to apply the `sql/` schema files and to create the two logins, Grafana's `grafana_login` and the analyst's `analyst_login` ([`sql/README.md`](sql/README.md), bootstrap steps 4 and 5).

**A read-only analyst.** `make ask` turns a plain-English question into one SQL query that Grok writes, and the query never runs as written. A guard parses it and allows one query over the 11 marts, with allow-listed syntax, functions and casts and no escape strings; the runner executes the guard's own rendering, with a row cap, in a `READ ONLY` transaction with a 5-second timeout. It connects as `analyst_login`, a member of `analyst_ro`, which of the pipeline's schemas can read only the 11 marts: no `raw`, no `pipeline`, and no staging views. Postgres's system catalogs stay readable to every role, as they always are; the guard refuses a query in which it reads any table but the 11 marts, and before the query runs Postgres plans it and the runner refuses it if the plan shows another table, or a function or cast that isn't on its list. The [analyst's README](cyber_threat_pipeline/analyst/README.md#three-walls) says why that check can miss a call. The model sees a schema card and its own query's rows, never a credential, and everything it writes is printed with control characters escaped.

**OIDC-only AWS access.** Site deploys assume an IAM role via GitHub's OIDC provider — no long-lived AWS keys in repo secrets. The trust policy is pinned to `ref:refs/heads/main` + `environment:production`, and the OIDC provider itself is a Terraform `data` lookup, so the account must already have one and other projects can share it.

## Stack

| Area | Tool |
|---|---|
| Warehouse | Neon (serverless Postgres, pooled connection) |
| Ingestion | Python 3.12, `uv`, pandas, `OTXv2` SDK |
| Enrichment | CISA KEV catalog (JSON feed) + FIRST EPSS API · `requests` with strict bounds · strict `pydantic` validation |
| Transformation | dbt Core (Postgres adapter) |
| Reporting | Evidence.dev → S3 + CloudFront (us-east-1) |
| Monitoring | Grafana Cloud (free tier) |
| Analyst brief | **Claude** in production · provider-agnostic (Grok · GPT · Gemini · local Ollama join via `ANALYSIS_PROVIDERS`) · each provider gets its own block · grounding checks on every brief |
| Orchestration | GitHub Actions (weekly cron + dispatch), `Makefile` as single source of truth |
| Infra | Terraform (S3 + OAC + CloudFront + ACM + Route 53 + GitHub OIDC role) |
| Lint / types / tests | ruff · mypy · pytest · pre-commit |

## Repository layout

```
cyber_threat_pipeline/      Python app package
├── core/                   Config (pydantic-settings), logging, Neon connection helpers
├── ingestion/              OTX extract → pandas transform → idempotent upsert into `raw` · watermark-driven
├── enrichment/             CISA KEV + FIRST EPSS for the corpus's CVE ids → `raw` · bounded downloads · validated whole · warn-only
├── analysis/               LLM analyst brief · Claude in production · 5 providers swappable · grounding checks
└── analyst/                Threat-data analyst · `make ask` · one guarded read-only query over the 11 marts · explained answer
sql/                        Schemas (raw · marts · pipeline) + audit tables + `grafana_ro`, `analyst_ro` read-only roles
transform/                  dbt Core (isolated env) · 11 marts · staging → intermediate → marts · schema + data tests
reporting/                  Evidence.dev (Node 24 LTS) · 4 pages · postgres datasource via single connection-string env
monitoring/                 Grafana dashboard (8 panels) + alerts (6 rules) as code · no UI state
infra/                      Terraform · S3 + CloudFront + ACM + Route 53 + GitHub OIDC deploy role · no static AWS keys
tests/                      pytest
docs/                       architecture.md (annotated diagram) + screenshots/
.github/workflows/          ci.yml (push/PR · 5 jobs) + gitleaks.yml (push/PR) + pipeline.yml (weekly cron + dispatch)
```

## Local development

```bash
make install      # uv sync (Python 3.12 dev env)
make lint         # ruff
make typecheck    # mypy
make test         # pytest
```

Stage commands (`make ingest`, `make transform`, `make record-dbt`, `make analysis`, `make report`, `make all`) run the same targets that the weekly cron invokes — see [How a weekly run executes](#how-a-weekly-run-executes) for what each stage does.

The threat-data analyst ([`cyber_threat_pipeline/analyst/`](cyber_threat_pipeline/analyst/README.md)) has three more:

```bash
make ask Q="Which tags are on the most pulses?"   # live: one question, answered from the marts
make analyst-eval PROVIDER=grok RECORD=1          # live: the 30 gold questions, scored, with dollars
make analyst-check                                # offline, after dbt build; CI runs it too
```

## License

© 2026 Mark Andrew Marquez. All rights reserved.

This software is **proprietary** — all rights reserved. No license is granted to use, copy, modify, or distribute it without prior written permission of the copyright holder; see [LICENSE](LICENSE) for the full terms. Open an issue or email me if you want to use any part of this elsewhere.
