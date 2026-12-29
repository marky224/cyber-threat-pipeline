# Architecture

This document is the annotated companion to the high-level diagram in the [README](../README.md#architecture). It exists so a new reader can understand the system end-to-end without reading code — what each component does, how data flows, and where the trust boundaries sit.

## System diagram

```mermaid
flowchart TB
    OTX[AlienVault OTX<br/>threat intel feed]
    Feeds[CISA KEV · FIRST EPSS<br/>exploited CVEs · exploit scores]

    subgraph GH["GitHub Actions"]
        Cron(["Weekly cron · Mon 13:23 UTC<br/>+ workflow_dispatch"])
    end

    subgraph App["Python ETL · uv · Python 3.12"]
        Ingest["ingestion<br/>extract → transform → load<br/>watermark-driven upsert"]
        Enrich["enrichment<br/>KEV catalog + EPSS scores<br/>validated · warn-only"]
        Analysis["analysis<br/>LLM analyst brief<br/>Claude in production<br/>5 providers swappable"]
        Analyst["analyst<br/>threat-data analyst · make ask<br/>one guarded read-only query<br/>run by the operator, not the cron"]
    end

    subgraph Neon["Neon Postgres · pgbouncer-pooled"]
        Raw[("raw schema")]
        Marts[("marts schema")]
        Audit[("pipeline.runs<br/>pipeline.state<br/>pipeline.brief_evals")]
    end

    subgraph Transform["dbt Core · isolated env"]
        DBT["staging → intermediate → marts<br/>schema + data tests<br/>docs auto-generated"]
    end

    subgraph Reporting["Evidence.dev · Node 24"]
        Build["Static site build<br/>single connection-string<br/>env var"]
    end

    subgraph AWSBox["AWS · us-east-1"]
        OIDC["IAM role · OIDC<br/>no static keys"]
        S3["S3 · cyber-threat-pipeline-site"]
        CF["CloudFront + ACM + Route 53<br/>cyber-intel.markandrewmarquez.com"]
    end

    subgraph Ops["Grafana Cloud · free tier"]
        Dash["Operational dashboard<br/>8 panels"]
        Alerts["6 alert rules<br/>JSON + YAML provisioned"]
    end

    OTX --> Ingest
    Feeds --> Enrich
    Cron -.dispatches.-> Ingest
    Cron -.dispatches.-> Enrich
    Cron -.dispatches.-> DBT
    Cron -.dispatches.-> Analysis
    Cron -.dispatches.-> Build
    Ingest --> Raw
    Enrich --> Raw
    Raw --> DBT
    DBT --> Marts
    Marts --> Analysis
    Marts --> Build
    Analysis --> Build
    Build --> OIDC
    OIDC --> S3 --> CF
    Ingest -.audit row.-> Audit
    DBT -.audit row.-> Audit
    Analysis -.grounding scores.-> Audit
    Audit -.grafana_ro.-> Dash
    Marts -.grafana_ro.-> Dash
    Marts -.analyst_ro · 11 marts only.-> Analyst
    Dash --> Alerts
```

## Components

### Sources

**AlienVault OTX** — public threat-intelligence feed (pulses, indicators, references). Accessed via the `OTXv2` Python SDK. The pipeline is read-only against OTX and uses a `modified_since` watermark for incremental fetches.

**CISA KEV** — the Known Exploited Vulnerabilities catalog, CISA's list of CVEs exploited in the wild (CC0). The whole JSON feed is downloaded each run from cisa.gov, or from CISA's `cisagov/kev-data` GitHub mirror if cisa.gov fails.

**FIRST EPSS** — the Exploit Prediction Scoring System: per CVE, the probability of exploitation in the next 30 days and its percentile. Looked up through FIRST's API (marked BETA by FIRST) for the CVE ids the corpus holds, in batches of at most 100 ids.

Neither feed needs a key. Both are treated as untrusted input; see `enrichment/` below.

### Orchestration

**GitHub Actions** — three workflows:

- `ci.yml` runs on every PR and every push to `main`: lint (ruff), type-check (mypy, strict), unit tests (pytest), dbt build+test, Evidence build, a syntax check of the Grafana files, terraform validate.
- `gitleaks.yml` scans for committed secrets on the same triggers.
- `pipeline.yml` runs weekly (Mon 13:23 UTC) and on manual dispatch: ingest → enrich → transform → analyse → publish. It is the only automated path that writes to production Neon or publishes the site. By hand, the operator applies the `sql/` files, creates the two database logins ([`sql/README.md`](../sql/README.md)) and applies the Terraform in `infra/`.

No other scheduler exists. The Makefile is the single source of truth for stage commands; `pipeline.yml` runs every stage as `make <target>`.

### Python application (`cyber_threat_pipeline/`)

Python 3.12, managed by `uv` (lockfile is authoritative). Five subpackages:

- `core/` — config (`pydantic-settings`), logging, Neon connection helpers.
- `ingestion/` — `extract` (OTX SDK) → `transform` (pandas) → `load` (idempotent `INSERT … ON CONFLICT` upsert into Neon's `raw` schema). Watermark lives in `pipeline.state.modified_since`.
- `enrichment/` — CISA KEV and FIRST EPSS for the corpus's CVE indicators, upserted into `raw.kev_vulnerabilities` / `raw.epss_scores`. Every download is HTTPS-only, size-capped, time-boxed and retried at most three times; every response is validated whole (strict types, CVE-id patterns, counts) or dropped. A feed that is down or invalid keeps its stored snapshot, and the step exits 0.
- `analysis/` — LLM analyst brief. Reads from `marts`, sends the same prompt to each configured provider (Claude · Grok · GPT · Gemini · local Ollama), and writes one markdown page for Evidence, with a block per provider, one below the other.
- `analyst/` — the threat-data analyst, the operator's command line (`make ask`, `make analyst-eval`, `make analyst-check`), not part of the weekly run. A plain-English question goes to Grok for one SQL query; a guard parses it with sqlglot and allows one query over the 11 marts, with allow-listed syntax, functions and casts; the runner executes the guard's own rendering, never the model's text, in a `READ ONLY` transaction as `analyst_login`; Grok then explains the rows. An eval runs 30 gold questions with hand-checked SQL and scores each answer by comparing query results, with tokens and dollars per call.

The analyst brief is provider-agnostic by design: `ANALYSIS_PROVIDERS`, a comma-separated list, picks the models behind the brief, and each one listed renders its own block from the same input. Production runs Claude only. When the list is empty, the older `ANALYSIS_PRIMARY_PROVIDER` / `ANALYSIS_SECONDARY_PROVIDER` pair is used, and both default to `local` (Ollama), so dev/CI runs without any cloud API keys.

### Warehouse — Neon Postgres

Serverless Postgres (Postgres 17) reached through the pgbouncer-pooled endpoint. Three schemas:

- `raw` — landing zone: one row per OTX pulse and indicator (a pulse's references are a column on it), plus the KEV and EPSS rows `enrichment/` loads. Every load is an idempotent upsert.
- `marts` — dbt's output: dimensional and aggregate tables consumed by Evidence and Grafana.
- `pipeline` — operational tables: `pipeline.state` (the OTX watermark), `pipeline.runs` (one row per run, opened by ingest: status, row counts, dbt test outcomes) and `pipeline.brief_evals` (the brief's grounding scores).

Three database roles:

- The application role has full DDL/DML on `raw`, `marts`, `pipeline`.
- `grafana_ro` is read-only and scoped to `marts`, `pipeline.runs` and `pipeline.brief_evals`. Grafana Cloud connects only through its one login, `grafana_login`, also made by hand.
- `analyst_ro` is the threat-data analyst's read-only role, NOLOGIN: SELECT on the 11 mart models only, through dbt `+grants`, and no USAGE on `raw` or `pipeline`. Its one login, `analyst_login`, is made by hand through psql (`sql/README.md`); the analyst's `make ask` and `make analyst-eval` connect only with it, and refuse a session that can use `raw` or `pipeline`.

### Transformation — dbt Core (`transform/`)

dbt Core with the Postgres adapter, in its **own isolated environment** (its own `pyproject.toml` and venv, separate from the app env). Standard three-tier model graph:

- `staging/` — light cleanup, renames, type casts on `raw`.
- `intermediate/` — joins, deduplication, business-logic glue.
- `marts/` — the 11 published tables Evidence and Grafana query.

Every model has schema tests (`not_null`, `unique`, `relationships`) and selected data tests. `dbt build` runs models and tests in one pass; the captured test result is written into the `pipeline.runs` audit row by the orchestrator.

### Reporting — Evidence.dev (`reporting/`)

Evidence v40, Node 24 LTS (pinned in `reporting/.nvmrc`). Four pages today: home (corpus overview), analyst brief (the LLM output), freshness & data quality, exploited CVEs (the corpus's CVE ids against CISA KEV and FIRST EPSS).

Datasource configuration is intentionally minimal: a single `EVIDENCE_SOURCE__neon__connectionString` env var holds the full Postgres URL. (Per-field env vars cause type-coercion bugs in the postgres adapter — strings can't be cast to ports/booleans cleanly. A connection string sidesteps that.)

Build output ships as a static site.

### Publishing — AWS (`infra/`)

Terraformed end-to-end:

- **S3** bucket (`cyber-threat-pipeline-site`) — origin for the static site.
- **CloudFront** distribution + **ACM** certificate + **Route 53** record — fronting `cyber-intel.markandrewmarquez.com`.
- **GitHub OIDC provider** + **IAM deploy role** — assumed by `pipeline.yml` via `aws-actions/configure-aws-credentials` (pinned to a commit SHA; Dependabot bumps it). No static keys exist in repo secrets. The role's trust policy pins to `ref:refs/heads/main` + `environment:production`.

The OIDC provider is a `data` lookup (not a `resource`): an AWS account has only one for GitHub, and other projects may share it. The account must already have it; the Terraform doesn't create it.

### Observability — Grafana Cloud (`monitoring/`)

Grafana Cloud free tier. Two artifacts checked into git:

- `dashboard.json` — the operational dashboard (8 panels: run health over time, ingestion volume and drift, freshness (pipeline and intel), dbt test results over time, data-quality trends, analyst-brief grounding, vulnerability-feed age).
- `alerts.yaml` — 6 alert rules (run failure, stale data, dbt test regression, ingest row-count drop, analyst-brief grounding below 90%, a vulnerability feed over 15 days stale), eval interval 900s.

The Grafana datasource logs in to Neon as `grafana_login`, a member of `grafana_ro`. The dashboard and alerts are provisioned via the Grafana HTTP API at install time — no UI-edited state. A `<NEON_RO_UID>` placeholder in `alerts.yaml` is substituted at provisioning time from the datasource API response.

## Data flow — a single weekly run

```
1. cron fires pipeline.yml
2. make ingest
     → OTX.getall(modified_since=watermark)
     → pandas transform
     → INSERT … ON CONFLICT into raw.{pulses, indicators}
     → UPDATE pipeline.state SET modified_since = <newest pulse's modified time>
     → pipeline.runs: one row, inserted at the start as 'running', closed as
       'success' or 'failed' with the row counts
3. make enrich
     → GET the CISA KEV catalog (cisa.gov, else the GitHub mirror)
     → GET FIRST EPSS scores for the corpus's CVE ids (≤ 100 per call)
     → INSERT … ON CONFLICT into raw.{kev_vulnerabilities, epss_scores}
       (a failed feed keeps its stored snapshot; the step never fails the run)
4. make transform
     → dbt build (in isolated env)
   make record-dbt
     → UPDATE pipeline.runs SET dbt_tests_{passed,failed,skipped,warned}=… (latest row)
5. make analysis
     → SELECT … FROM marts
     → send the prompt to each provider in ANALYSIS_PROVIDERS  ── Claude in prod
     → check each brief against its input
     → write reporting/pages/analyst-brief.md (one block per provider)
     → INSERT INTO pipeline.brief_evals (the grounding scores)
6. make report
     → npm ci && npm run sources (reads marts from Neon) && npm run build
     → aws s3 sync reporting/build/ s3://cyber-threat-pipeline-site/
     → aws cloudfront create-invalidation
       (with the IAM role the workflow assumed via OIDC before ingest)
7. Grafana Cloud (out of band)
     → queries marts, pipeline.runs and pipeline.brief_evals through grafana_ro
     → evaluates alert rules every 900s
```

If ingest fails after opening its row, or any later step fails, the run's `pipeline.runs` row is marked `failed` (`make record-failure` for the later steps), which trips the `ctp-run-failure` alert. If the database is down, the row can't be marked. The alert rules fire while they can't query it, but an outage that ends before their next check (every 15 minutes) can leave GitHub's failed run as the only sign. The enrich step is warn-only and never fails the run.

## Trust boundaries

| Boundary | Mechanism |
|---|---|
| GitHub Actions → AWS | OIDC-assumed IAM role; trust policy pins `sub` to `repo:<owner>/<repo>:ref:refs/heads/main` and `…:environment:production`. No static keys. |
| Grafana Cloud → Neon | `grafana_ro` role; read-only, scoped to `marts`, `pipeline.runs` and `pipeline.brief_evals`. |
| Evidence build → Neon | Build-time queries via the application role; static output bakes results into HTML, no live DB connection from the published site. |
| Enrichment → CISA / FIRST | HTTPS GET only, no credentials sent; the `pipeline.yml` step blanks the AWS credentials in its environment. Responses are size-capped and validated whole before anything is written. |
| LLM providers → Neon (the brief) | Providers never see the database — the brief's analysis step fetches data first, then sends a synthesized prompt. |
| Threat-data analyst → Neon | A model writes SQL that runs on Neon, through `analyst_login` only (a member of `analyst_ro`, which of the pipeline's schemas can read only the 11 marts; Postgres's system catalogs stay readable to every role, and the guard refuses a query in which it reads any table but the 11 marts). The guard checks the query and the runner executes the guard's own rendering, with its outer LIMIT capped at 1,001 rows, in a `READ ONLY` transaction with a 5 s statement timeout, sent by the extended protocol so the server runs one statement only. In that transaction Postgres first plans the rendering, and the runner refuses it if the plan shows a table that isn't a mart, or a function or cast that isn't on its list; the [analyst's README](../cyber_threat_pipeline/analyst/README.md#three-walls) says why that check can miss a call. The model sees the schema card and its own query's rows, never a credential; everything it writes is printed with control characters escaped. |
| `_private/` content | Never crosses the public boundary: private material is kept out of git by `.gitignore` and per-checkout excludes, and `.gitignore` excludes `.env` too. `gitleaks` runs on every PR and every push to `main`. |

## Why this shape

The narrative answers to "why like this, not differently" live in the [Key engineering decisions](../README.md#key-engineering-decisions) section of the README. The phase specs that govern each component are private (not shipped); each subdirectory of this repo has a focused README that documents its own conventions.
