# `cyber_threat_pipeline/analyst/` — the threat-data analyst

Ask the pipeline's data a plain-English question from your command line:

```bash
make ask Q="Which tags are on the most pulses?"
```

The analyst sends the question to Grok for one SQL query, checks the query,
runs its own rendering of it read-only against the 11 marts, and has Grok
explain the rows. It prints the SQL, up to 20 rows with the row count, the
explanation, and each call's tokens and dollars, then the total. It's a live
command, run from your own machine; CI runs only its offline tests and
`make analyst-check`.

## Settings

| Variable | What |
|---|---|
| `ANALYST_DATABASE_URL` | The pooled URL of `analyst_login`, the login in the read-only role `analyst_ro` (`sql/README.md`). Never the owner URL. Percent-encode the password's special characters (`%`, `@`, `/`, …); for a URL it can't read, `ask` says so without echoing it. |
| `XAI_API_KEY` | xAI key for Grok. |
| `ANALYST_GROK_MODEL` | Grok model for the analyst (default `grok-4.7`), apart from the brief's `GROK_MODEL`. |
| `ANTHROPIC_API_KEY` | For `make analyst-eval` only: Claude Haiku grades the explanations, and `PROVIDER=claude` runs the questions on Claude. |

`Settings` also needs `NEON_DATABASE_URL` and `OTX_API_KEY` present, as every
stage does; `ask` and the eval never open `NEON_DATABASE_URL`.

## Three walls

1. **The role.** Of the pipeline's schemas, `analyst_ro` can read only the 11
   mart models: no USAGE on `raw` or `pipeline`, and no grant on the staging or
   intermediate relations dbt also builds into `marts`. Postgres's system
   catalogs stay readable to every role, as they always are; keeping a query off
   them is the other two walls' job. The runner refuses a session that isn't a
   member of `analyst_ro`, or that can use `raw` or `pipeline`.
2. **The guard** (`guard.py`). One statement, and a query; only allow-listed
   syntax, functions and casts; only the 11 marts; no E'' or U&'' strings. It
   renders its own tree back to SQL with every table written `marts.<name>`
   and the outer LIMIT capped at 1,001, checks that rendering again, and the
   runner executes only that. The guard reads the query as its SQL parser does,
   which isn't always how Postgres does, so the third wall asks Postgres.
3. **The transaction** (`runner.py`). One `READ ONLY` transaction with a 5 s
   statement timeout, sent by the extended protocol (one command only), read
   as a stream that stops after 1,001 rows, then rolled back. No model call
   happens inside it. Before the rendering runs, Postgres plans it there
   (`EXPLAIN`, which doesn't run it), and the runner refuses it if the plan
   shows a table that isn't one of the 11 marts, or a function or cast that
   isn't on the runner's list.

   A plan doesn't show every call. `EXPLAIN` leaves some parts of a query out,
   and Postgres can move a call into one of them from another part. A call the
   guard misses runs unseen there: for it the plan check is no second wall, and
   the guard alone decides. The ways known so far, with no claim that there are
   no others:
   - a function or a cast Postgres works out while planning: an immutable one of
     constants, which by Postgres's definition reads no table;
   - a function or a cast in a `LIMIT` or `OFFSET` count, in a window frame's
     bounds, or in a `VALUES` list of several rows, or of one row with a volatile
     function in it (`values (pg_advisory_lock(7)::text)`);
   - before Postgres 17, also a function or a cast compared with a subquery: on
     the left of `IN`, or of an operator with `ANY` or `ALL`; in a row compared
     with a subquery that uses the outer query's columns; or compared with `=`
     inside an `EXISTS` that uses them. `EXPLAIN` there can print only
     `(SubPlan 1)`. Production runs 17; CI and `make analyst-check` run 15;
   - a function or a cast in a column of a subquery or a CTE, when one of the
     places above reads the column (`select v.x from (select
     current_setting('port') as s) m cross join lateral (values (m.s), ('b'))
     v(x)`);
   - a function or a cast in a later arm of a `UNION ALL`, when a subquery reads
     its column: `EXPLAIN` can print that subquery once, with the first arm's
     value;
   - a function or a cast in an aggregate of the outer query, when the aggregate
     stands in a part of a subquery that Postgres leaves out.

   In every way tried, a table that a subquery reads there does show. The check
   doesn't look at operators, which a plan does show, so it doesn't see a
   function that Postgres writes as one (`textanycat(tag, 1)` shows as `||`).

Every model-written string and every value is printed with control characters
escaped.

## The eval

```bash
make analyst-eval                         # Grok (ANALYST_GROK_MODEL, temperature 0)
make analyst-eval PROVIDER=claude         # the same gold set on Claude (claude-sonnet-4-6)
make analyst-eval RECORD=1                # also save every reply body
```

It runs the 30 questions in `gold.toml` in order. For each one, the model
writes SQL; the guard checks it; then the gold query and the model's query run
in one `READ ONLY REPEATABLE READ` transaction, gold first, so both see the
same data, and their rows are compared (`compare.py`): column names are
ignored, extra model columns are allowed (up to 10), rows compare in order only
when the question says so, and numbers within the question's tolerance. A
refusal, `CANNOT_ANSWER`, a query error, a timeout or a result cut at the row
cap fails the question. After the transaction, the model explains its rows and
Claude Haiku counts the explanation's supported claims; that count is reported
and never decides a pass. The bar is 80% of the questions.

Each call is priced from `prices.py`, a dated table (read 2026-11-21, USD per
1M tokens). A reply that names a listed model plus a dated suffix, such as
`claude-haiku-4-5-20251001`, takes that model's row. A call whose model has no
row, whose usage is missing or doesn't add up, or whose prompt is above its
row's tier is "unpriced", and its run's dollars read "incomplete", never a
guess.

Reports go to `analyst-evals/` (gitignored, since they hold live mart values):
`<UTC stamp>-<provider>.json` and `.md` per run, and `compare.md`, the latest
run per provider side by side. With `RECORD=1`, each reply body (no headers, so
no key) goes under `<stamp>-<provider>-replies/`. The markdown escapes control
characters in every model-written string. The report also records
`brief_input.generated_at` at the start and the end, and warns when a dbt build
ran during the eval. A few replies recorded with `RECORD=1` are committed under
`tests/fixtures/analyst_replies/` for the offline replay test
(`tests/test_analyst_replay.py`): they hold only aggregate mart values that the
site or the public feeds already show, and no key.

## The check

```bash
make analyst-check    # NEON_DATABASE_URL from the environment: the database's owner
```

Offline, after `dbt build`: CI's dbt job runs it on the seeded postgres:15, and
so does local proof. It checks that `analyst_ro` can read exactly the 11 marts,
each as a whole table, and not one column of anything else in `marts`, and has
no USAGE on `raw`, `pipeline` or `dbt_test__audit`; that the schema
card's columns and types equal `information_schema.columns`; that every gold
query's rendering returns the same rows as its gold text, as `analyst_ro`; and
that a gold-echo eval (each question answered with its own gold SQL, no
explanation or judge) scores 100%.

## Exit codes

- `ask`: `0` an answer was printed · `1` the guard or the plan check refused the
  query, the model replied `CANNOT_ANSWER`, or the query failed, a connection
  lost during it included.
- `analyst-eval`: `0` once the run completes, whatever the accuracy.
- `analyst-check`: `0` every check passed · `1` one failed (each is printed),
  a gold query the guard refuses included.
- All three: `2` a setup error, printed as one `setup error:` line with no
  traceback: a missing setting or key, no connection, an unreadable gold file
  (eval and check), a session that isn't `analyst_ro`'s, or a database error
  outside a checked query, such as a lost connection. In the eval, a gold query
  the guard refuses is a setup error too, once the model's query for that
  question passes the guard. Through `make`, a non-zero exit makes `make`
  itself exit 2.

What a database failure prints follows these rules; each quoted line is an
example, not the full list:

- **A URL libpq can't parse:** one fixed line, `cannot connect: <variable> is
  not a valid connection URL …`, that never quotes the URL (libpq's own message
  quotes the token it can't read, which can be the password).
- **A connect that fails:** `cannot connect:` and the connect error's first
  line, as libpq or psycopg wrote it: such as `connection failed: connection to
  server at "<address>", port <port> failed: …`, libpq's message after psycopg's
  prefix (with the user, for a refused login), psycopg's `failed to resolve
  host '<host>': …` when the name doesn't resolve, or psycopg's `connection
  timeout expired`, which names neither. None of these names the password as
  long as its special characters are percent-encoded: an unencoded `@` ends the
  password early, and the rest of it is printed as part of the host.
- **A query error the connection survives:** its SQLSTATE (`None` when it has
  none) and message, after `Query error:` in `ask`, as that question's reason
  in the eval's report, and in that query's failure line in the check: such as
  the server's `22012: division by zero`, or psycopg's `None: date too large
  (after year 10K)` for a value it can't load (an infinity date). A timeout
  reads `cancelled after 5s` in `ask` and the eval instead.
- **A connection broken during a query:** `ask` prints it as a query error and
  exits 1, such as `None: consuming input failed: …` when the connection drops,
  or `57P01: terminating connection due to administrator command` when an
  administrator ends the session. `check` and the eval print the one fixed line
  below and exit 2, with no failure lines and no report.
- **Any other database error, outside a checked query:** its SQLSTATE and the
  server's message, such as `database error: 42704: role "analyst_ro" does not
  exist`, or, when it has no SQLSTATE, one fixed line that never quotes
  libpq's text: `database error: <type>: the connection failed or was lost`.

## Files

| File | What |
|---|---|
| `__main__.py` | the `ask`, `eval` and `check` commands |
| `guard.py` | the SQL guard |
| `runner.py` | the read-only runner |
| `prompt.py` | the SQL and explanation prompts, reply parsing, escaping |
| `schema.py` | the 11 mart names and the schema card the SQL prompt carries |
| `gold.toml` | the gold set: 30 questions with hand-checked SQL, for the eval |
| `compare.py` | the result match: does a model's result equal the gold result |
| `prices.py` | the dated price table and each call's dollars |
| `evaluate.py` | the eval loop, its totals and its reports |
| `check.py` | the offline check after `dbt build` |
