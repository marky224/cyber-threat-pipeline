"""The analyst's runner against Postgres, as a test login in analyst_ro.

Each query here is sent straight to the runner, past the guard, to prove the
runner's own walls: the check of Postgres's plan, the extended protocol (one
statement), the timeout, the READ ONLY transaction, the session check and the
cap + 1 stream read. A test of a wall behind the plan check steps past that
check too (``past_the_plan``). The test logins, the probe table and sequence and
the empty mart are test doubles made in the throwaway database; the module and
the tests that make them drop them when they end.

DB-integration (gated on NEON_DATABASE_URL, see conftest.py).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from psycopg.pq import TransactionStatus

from cyber_threat_pipeline.analyst import guard, runner
from cyber_threat_pipeline.analyst.guard import ROW_CAP
from tests.test_analyst_guard import _FULL_CALLS

_LOGIN = "analyst_test_login"
_PASSWORD = "analyst-test-only"
_PROBE = "marts.analyst_runner_probe"
_PROBE_SEQ = "marts.analyst_runner_probe_seq"
# Rows of the stream test: past the cap, _PAD bytes each, up to _ERROR_ROW, where a
# division by zero waits. _ERROR_ROW x _PAD (200 MB) is far more than the socket
# buffers between the server and the client hold (a few MB each), so the server
# reaches that row only if the client keeps reading.
_PAD = 4_000
_ERROR_ROW = 50_000


@pytest.fixture(scope="module")
def login_url(_pg_session: psycopg.Connection, pg_url: str) -> Iterator[str]:
    """A LOGIN role in analyst_ro, and probes it may write outside a READ ONLY transaction."""
    cur = _pg_session.cursor()
    cur.execute(f"drop role if exists {_LOGIN}")
    cur.execute(f"create role {_LOGIN} login password '{_PASSWORD}' in role analyst_ro")
    cur.execute(f"create table {_PROBE} (x int)")
    cur.execute(f"create sequence {_PROBE_SEQ}")
    cur.execute(f"grant select, insert, update on {_PROBE} to analyst_ro")
    cur.execute(f"grant usage, update on sequence {_PROBE_SEQ} to analyst_ro")
    try:
        yield make_conninfo(pg_url, user=_LOGIN, password=_PASSWORD)
    finally:
        cur.execute(f"drop table if exists {_PROBE}")
        cur.execute(f"drop sequence if exists {_PROBE_SEQ}")
        cur.execute(f"drop role if exists {_LOGIN}")


@contextmanager
def _other_login(
    session: psycopg.Connection, pg_url: str, name: str, *grants: str
) -> Iterator[str]:
    """A LOGIN role made for one test, dropped with whatever it was granted."""
    cur = session.cursor()

    def drop() -> None:
        if cur.execute("select 1 from pg_roles where rolname = %s", (name,)).fetchone():
            cur.execute(f"drop owned by {name}")
            cur.execute(f"drop role {name}")

    drop()
    cur.execute(f"create role {name} login password '{_PASSWORD}'")
    for grant in grants:
        cur.execute(grant)
    try:
        yield make_conninfo(pg_url, user=name, password=_PASSWORD)
    finally:
        drop()


def _schema_usage(session: psycopg.Connection, name: str) -> tuple[bool, bool, bool]:
    row = session.execute(
        "select pg_has_role(%s, 'analyst_ro', 'member'),"
        " has_schema_privilege(%s, 'raw', 'usage'), has_schema_privilege(%s, 'pipeline', 'usage')",
        (name, name, name),
    ).fetchone()
    assert row is not None
    return row


@pytest.fixture()
def login(login_url: str) -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    conn = runner.connect(login_url)
    try:
        yield conn
    finally:
        conn.close()


@pytest.fixture()
def past_the_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Step past the plan check, to reach the wall behind it."""
    monkeypatch.setattr(runner, "_check_plan", lambda conn, sql: None)


@pytest.fixture(scope="module")
def mart(_pg_session: psycopg.Connection, login_url: str) -> Iterator[None]:
    """An empty table named like a mart: the test database has no dbt build.

    Plain `create` fails if a real mart is there, and then nothing is dropped.
    """
    cur = _pg_session.cursor()
    cur.execute("create table marts.mart_threat_tags (tag text, pulse_count bigint)")
    cur.execute('create index "Tag(1)" on marts.mart_threat_tags (tag)')
    try:
        cur.execute("grant select on marts.mart_threat_tags to analyst_ro")
        yield
    finally:
        cur.execute("drop table marts.mart_threat_tags")


def _usable(conn: psycopg.Connection[tuple[Any, ...]]) -> None:
    assert conn.info.transaction_status is TransactionStatus.IDLE
    assert runner.run(conn, "select 1").rows == [(1,)]


def test_login_session_passes_the_check(login: psycopg.Connection[tuple[Any, ...]]) -> None:
    runner.check_session(login)


def test_owner_session_is_refused_before_any_query(pg_url: str) -> None:
    with runner.connect(pg_url) as conn, pytest.raises(runner.SessionRefused, match="raw"):
        runner.check_session(conn)


def test_a_login_outside_analyst_ro_is_refused(
    _pg_session: psycopg.Connection, pg_url: str
) -> None:
    name = "analyst_test_outsider"
    with _other_login(_pg_session, pg_url, name) as url, runner.connect(url) as conn:
        # Not a member, and no USAGE on raw or pipeline: only the member check refuses it.
        assert _schema_usage(_pg_session, name) == (False, False, False)
        with pytest.raises(runner.SessionRefused, match=f"^{name} is not a member of analyst_ro$"):
            runner.check_session(conn)


def test_a_login_with_usage_on_pipeline_only_is_refused(
    _pg_session: psycopg.Connection, pg_url: str
) -> None:
    name = "analyst_test_pipeline"
    grants = (f"grant analyst_ro to {name}", f"grant usage on schema pipeline to {name}")
    with _other_login(_pg_session, pg_url, name, *grants) as url, runner.connect(url) as conn:
        assert _schema_usage(_pg_session, name) == (True, False, True)
        with pytest.raises(
            runner.SessionRefused, match=f"^{name} can use the raw or pipeline schema$"
        ):
            runner.check_session(conn)


def test_two_statements_fail_at_the_server(login: psycopg.Connection[tuple[Any, ...]]) -> None:
    with pytest.raises(runner.QueryFailed) as failed:
        runner.run(login, "select 1; select 2")
    assert failed.value.sqlstate == "42601"
    _usable(login)


@pytest.mark.usefixtures("past_the_plan")
def test_pg_sleep_past_the_timeout_is_cancelled(
    monkeypatch: pytest.MonkeyPatch, login: psycopg.Connection[tuple[Any, ...]]
) -> None:
    monkeypatch.setattr(runner, "STATEMENT_TIMEOUT", "200ms")
    with pytest.raises(runner.QueryFailed) as failed:
        runner.run(login, "select pg_sleep(2)")
    assert failed.value.timed_out
    _usable(login)


@pytest.mark.usefixtures("past_the_plan")
@pytest.mark.parametrize(
    "sql",
    [
        pytest.param(f"insert into {_PROBE} values (1)", id="write"),
        pytest.param("create temp table analyst_runner_tmp (x int)", id="ddl"),
        pytest.param(f"select x from {_PROBE} for update", id="for-update"),
        pytest.param(f"select nextval('{_PROBE_SEQ}')", id="nextval"),
    ],
)
def test_write_fails_in_the_read_only_transaction(
    login: psycopg.Connection[tuple[Any, ...]], sql: str
) -> None:
    with pytest.raises(runner.QueryFailed) as failed:
        runner.run(login, sql)
    assert failed.value.sqlstate == "25006"  # read_only_sql_transaction
    _usable(login)


def test_a_rendering_with_no_limit_yields_cap_plus_one_rows_and_a_cut_flag(
    login: psycopg.Connection[tuple[Any, ...]],
) -> None:
    result = runner.run(login, "select g from generate_series(1, 5000) g")
    assert result.columns == ("g",)
    assert len(result.rows) == ROW_CAP + 1
    assert result.rows[-1] == (ROW_CAP + 1,)
    assert result.cut
    _usable(login)


def test_the_stream_stops_reading_at_cap_plus_one(
    login: psycopg.Connection[tuple[Any, ...]],
) -> None:
    # A client that read the whole result (execute() then fetchmany) would reach
    # _ERROR_ROW's division by zero; the stream stops after cap + 1 rows.
    sql = (
        f"select g, case when g < {_ERROR_ROW} then repeat('x', {_PAD})"
        f" else (1 / (g - g))::text end as pad from generate_series(1, {_ERROR_ROW}) g"
    )
    result = runner.run(login, sql)
    assert (len(result.rows), result.cut) == (ROW_CAP + 1, True)
    assert result.rows[-1][0] == ROW_CAP + 1
    _usable(login)


def test_a_result_within_the_cap_is_not_cut(login: psycopg.Connection[tuple[Any, ...]]) -> None:
    result = runner.run(login, f"select g from generate_series(1, {ROW_CAP}) g")
    assert (len(result.rows), result.cut) == (ROW_CAP, False)
    empty = runner.run(login, "select 1 as x where false")
    assert (empty.columns, empty.rows, empty.cut) == ((), [], False)


@pytest.mark.usefixtures("past_the_plan")
@pytest.mark.parametrize(
    ("repeatable_read", "isolation"), [(False, "read committed"), (True, "repeatable read")]
)
def test_the_transaction_is_read_only_with_its_local_limits(
    login: psycopg.Connection[tuple[Any, ...]], repeatable_read: bool, isolation: str
) -> None:
    result = runner.run(
        login,
        "select current_setting('transaction_isolation'), current_setting('transaction_read_only'),"
        " current_setting('statement_timeout'), current_setting('search_path'),"
        " current_setting('standard_conforming_strings')",
        repeatable_read=repeatable_read,
    )
    assert result.rows == [(isolation, "on", "5s", "pg_catalog", "on")]
    # SET LOCAL ends with the rollback.
    row = login.execute("select current_setting('statement_timeout')").fetchone()
    assert row == ("0",)


# --- the plan check -------------------------------------------------------------------

_SETTING = "unnest(array['session_authorization'])"


@pytest.mark.usefixtures("mart")
@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        # Texts an earlier guard accepted. Each calls a function, or reads a catalog, that
        # sqlglot's tree doesn't show.
        pytest.param(
            "select ts_stat.ts_stat from cast(jsonb_array_elements_text("
            """'["select to_tsvector(rolname::text) from pg_catalog.pg_roles"]'::jsonb) as text) """
            "ts_stat",
            "function not allowed: ts_stat",
            id="ts_stat-behind-a-cast",
        ),
        pytest.param(
            "select current_setting.current_setting from cast(jsonb_array_elements_text("
            """'["session_authorization"]'::jsonb) as text) current_setting""",
            "function not allowed: current_setting",
            id="current_setting-behind-a-cast",
        ),
        pytest.param(
            f"select asof.current_setting from {_SETTING} asof join (select 1) z on true",
            "function not allowed: current_setting",
            id="asof",
        ),
        pytest.param(
            f"select semi.current_setting from {_SETTING} semi "
            "join (select 'session_authorization' as semi) z using (semi)",
            "function not allowed: current_setting",
            id="semi",
        ),
        pytest.param(
            f"select anti.current_setting from (select 1) q "
            f"join ({_SETTING} anti join (select 1) z on true) on true",
            "function not allowed: current_setting",
            id="anti",
        ),
        pytest.param(
            "with b as (select 1 as a) select (select mart_threat_tags.current_setting "
            "from marts.mart_threat_tags straight_join (b) limit 1) "
            f"from {_SETTING} mart_threat_tags",
            "function not allowed: current_setting",
            id="straight_join",
        ),
        pytest.param(
            "select asof.pg_advisory_lock from generate_series(7, 7) asof cross join (select 1) z",
            "function not allowed: pg_advisory_lock",
            id="asof-cross",
        ),
        pytest.param(
            f"select semi.current_setting from {_SETTING} semi union select 'a'",
            "function not allowed: current_setting",
            id="semi-union",
        ),
        pytest.param(
            "select * from ((select 1 as a from generate_series(1, 1) g) "
            "order by g.pg_sleep is null) s",
            "function not allowed: pg_sleep",
            id="order-by-after-a-parenthesized-query",
        ),
        pytest.param(
            "select exists((select 1 from unnest(array["
            "'select to_tsvector(rolname::text) from pg_catalog.pg_roles']) g) "
            "order by g.ts_stat is null)",
            "function not allowed: ts_stat",
            id="order-by-in-exists",
        ),
        pytest.param(
            "select rolname from pg_roles where 1 = (with pg_roles as (select 1) (select 1) limit 1)",
            "table not allowed: pg_catalog.pg_authid",
            id="pg_roles-behind-an-inner-cte",
        ),
        pytest.param(
            "select name from pg_settings "
            "where 1 = (with pg_settings as (select 1) (select 1) limit 1)",
            "function not allowed: pg_show_all_settings",
            id="pg_settings-behind-an-inner-cte",
        ),
        pytest.param(
            "select tag is normalized from marts.mart_threat_tags",
            "syntax not allowed: NFC",
            id="is-normalized",
        ),
        pytest.param(
            "select tag::xml is document from marts.mart_threat_tags",
            "cast not allowed: xml",
            id="is-document",
        ),
        # A table, a function in some of the places a plan keeps an expression, and a cast.
        pytest.param(
            f"select x from {_PROBE}", f"table not allowed: {_PROBE}", id="a-table-in-marts"
        ),
        pytest.param(
            f"insert into {_PROBE} values (1)", f"table not allowed: {_PROBE}", id="an-insert"
        ),
        pytest.param(
            "select 1 from marts.mart_threat_tags where tag = current_setting('port')",
            "function not allowed: current_setting",
            id="in-an-index-condition",
        ),
        pytest.param(
            "select 1 from marts.mart_threat_tags order by md5(tag)",
            "function not allowed: md5",
            id="in-a-sort-key",
        ),
        pytest.param(
            "select * from regexp_split_to_table('a b', ' ')",
            "function not allowed: regexp_split_to_table",
            id="in-from",
        ),
        pytest.param(
            "select 1 where current_setting('port') = '1'",
            "function not allowed: current_setting",
            id="in-a-one-time-filter",
        ),
        pytest.param(
            "values (current_setting('port'))",
            "function not allowed: current_setting",
            id="in-a-one-row-values",
        ),
        pytest.param(
            """select "initcap"(tag) from marts.mart_threat_tags""",
            "function not allowed: initcap",
            id="quoted",
        ),
        pytest.param(
            """select "overlay"(tag, 'x', 1) from marts.mart_threat_tags""",
            'function not allowed: "overlay"',
            id="quoted-by-postgres",
        ),
        pytest.param("select current_user", "syntax not allowed: CURRENT_USER", id="current_user"),
        pytest.param(
            "select * from current_schema", "syntax not allowed: CURRENT_SCHEMA", id="value-in-from"
        ),
        pytest.param(
            "select tag::regclass from marts.mart_threat_tags",
            "cast not allowed: regclass",
            id="a-cast",
        ),
        pytest.param(
            "select tag::name[] from marts.mart_threat_tags order by tag::regproc",
            "cast not allowed: regproc",
            id="a-cast-after-an-array-type",
        ),
        pytest.param(
            "select tag::jsonpath from marts.mart_threat_tags",
            "cast not allowed: jsonpath",
            id="a-type-that-starts-like-an-allowed-one",
        ),
    ],
)
def test_a_plan_that_shows_more_than_the_guard_allows_is_refused(
    login: psycopg.Connection[tuple[Any, ...]], sql: str, reason: str
) -> None:
    with pytest.raises(runner.PlanRefused) as refused:
        runner.run(login, sql)
    assert str(refused.value) == f"plan: {reason}"
    _usable(login)


@pytest.mark.usefixtures("mart")
@pytest.mark.parametrize(
    ("part", "settings", "sql"),
    [
        pytest.param(
            "Filter",
            "",
            "select 1 from marts.mart_threat_tags "
            "where pulse_count = length(current_setting('port'))",
            id="filter",
        ),
        pytest.param(
            "Join Filter",
            "",
            "select t.tag from marts.mart_threat_tags t left join marts.mart_threat_tags u "
            "on t.pulse_count > u.pulse_count + length(current_setting('port'))",
            id="join-filter",
        ),
        pytest.param(
            "Hash Cond",
            "set enable_mergejoin = off; set enable_nestloop = off",
            "select t.tag from marts.mart_threat_tags t join marts.mart_threat_tags u "
            "on t.tag || current_setting('port') = u.tag",
            id="hash-condition",
        ),
        pytest.param(
            "Index Cond",
            "set enable_seqscan = off; set enable_bitmapscan = off",
            "select 1 from marts.mart_threat_tags where tag = current_setting('port')",
            id="index-condition",
        ),
        pytest.param(
            "Run Condition",
            "",
            "select 1 from (select row_number() over (order by tag) r "
            "from marts.mart_threat_tags) t where r < length(current_setting('port'))",
            id="run-condition",
        ),
    ],
)
def test_a_function_that_only_one_part_of_a_plan_shows_is_refused(
    login: psycopg.Connection[tuple[Any, ...]], part: str, settings: str, sql: str
) -> None:
    login.execute(settings)
    plan = str(login.execute(f"explain (verbose, format json) {sql}").fetchone())
    assert re.search(rf"""'{part}': "[^"]*current_setting\(""", plan)
    assert plan.count("current_setting(") == 1
    with pytest.raises(runner.PlanRefused, match=r"^plan: function not allowed: current_setting$"):
        runner.run(login, sql)


def test_a_table_named_like_a_mart_in_another_schema_is_refused(
    login: psycopg.Connection[tuple[Any, ...]], _pg_session: psycopg.Connection
) -> None:
    _pg_session.execute("create table public.mart_threat_tags (tag text)")
    try:
        _pg_session.execute("grant select on public.mart_threat_tags to analyst_ro")
        with pytest.raises(
            runner.PlanRefused, match=r"^plan: table not allowed: public\.mart_threat_tags$"
        ):
            runner.run(login, "select tag from public.mart_threat_tags")
    finally:
        _pg_session.execute("drop table public.mart_threat_tags")


def test_a_refused_query_never_ran(
    login: psycopg.Connection[tuple[Any, ...]], _pg_session: psycopg.Connection
) -> None:
    # A session-level advisory lock outlives the rollback.
    with pytest.raises(runner.PlanRefused):
        runner.run(login, "select pg_advisory_lock(7)")
    locks = _pg_session.execute(
        "select count(*) from pg_locks where locktype = 'advisory' and pid = %s",
        (login.info.backend_pid,),
    ).fetchone()
    assert locks == (0,)


@pytest.mark.usefixtures("mart")
@pytest.mark.parametrize(
    "sql",
    [
        # A name in a string, a quoted alias or a column is no call.
        pytest.param(
            """select 'pg_sleep(1)' as "pg_sleep(1)", 'it''s current_setting(1)' as b""",
            id="in-a-string",
        ),
        pytest.param(
            """select t."pg_sleep(" from (select tag as "pg_sleep(" from """
            """marts.mart_threat_tags offset 0) t where t."pg_sleep(" <> 'x::regclass'""",
            id="quoted-column",
        ),
        pytest.param(
            """select "pg_sleep(1)".tag from marts.mart_threat_tags "pg_sleep(1)" """
            """order by "pg_sleep(1)".pulse_count""",
            id="quoted-alias",
        ),
        pytest.param(
            """with "Pg_Sleep(1)" as materialized (select 1 as "CURRENT_USER") """
            """select a."CURRENT_USER" from "Pg_Sleep(1)" a, "Pg_Sleep(1)" b""",
            id="quoted-cte",
        ),
        pytest.param(
            """select "current_user", pg_sleep from """
            """(select tag as "current_user", tag as pg_sleep from marts.mart_threat_tags) t""",
            id="plain-column",
        ),
        # Postgres's own syntax for what the guard allows.
        pytest.param(
            "select tag from marts.mart_threat_tags where tag not in ('a', 'b') or "
            "(tag = 'a') is false or (tag = 'b') is true order by tag nulls first, pulse_count desc nulls last",
            id="or-all-false-nulls",
        ),
        pytest.param(
            "select case tag = 'a' when 'true' then 1 end, pulse_count::numeric(10, 2), "
            "tag::varchar(3)[] from marts.mart_threat_tags",
            id="case-and-type-modifiers",
        ),
        pytest.param(
            "select tag::smallint, tag::integer, tag::bigint, tag::numeric, tag::real, "
            "tag::double precision, pulse_count::text, tag::varchar, tag::boolean, tag::date, "
            "tag::timestamp, tag::timestamptz(3), tag::interval, tag::json, tag::jsonb, "
            "'2026-01-01'::text::date from marts.mart_threat_tags",
            id="every-cast",
        ),
        pytest.param(
            "select case when pulse_count > 1 then (tag, 1) end, length('a', 'UTF8') || tag, count(null) over () "
            "from marts.mart_threat_tags",
            id="types-postgres-gives-a-literal",
        ),
        pytest.param(
            "select trim(leading 'a' from tag), substring(tag from 2 for 3), "
            "substring(tag, tag, 'a'), position('a' in tag), extract(year from now()), "
            "row(tag, 1) < row('a', pulse_count), concat(null, tag), greatest(tag, 'a'), "
            "least(tag, 'a'), nullif(tag, 'a'), "
            "json_extract_path(tag::json, tag, 'b'), current_timestamp(3), current_date "
            "from marts.mart_threat_tags",
            id="functions-with-their-own-syntax",
        ),
        pytest.param(
            "select tag, (select max(u.tag) from marts.mart_threat_tags u where u.tag < t.tag), "
            "tag in (select tag from marts.mart_threat_tags), array(select t.tag), "
            "exists(select 1 from marts.mart_threat_tags u where u.tag < t.tag) is null, "
            "count(distinct tag) filter (where tag > 'a'), "
            "percentile_cont(0.5) within group (order by pulse_count), "
            "row_number() over (partition by tag order by tag) "
            "from marts.mart_threat_tags t group by tag, pulse_count",
            id="subqueries-aggregates-and-windows",
        ),
        pytest.param(
            "select coalesce(t, null) from marts.mart_threat_tags t", id="a-row-of-a-mart"
        ),
    ],
)
def test_a_plan_with_only_what_the_guard_allows_is_accepted(
    login: psycopg.Connection[tuple[Any, ...]], sql: str
) -> None:
    runner.run(login, sql)
    _usable(login)


@pytest.mark.usefixtures("mart")
@pytest.mark.parametrize(
    ("settings", "sql", "shown"),
    [
        # Postgres plans a big mart's sum in parallel by default, and an empty one's not.
        pytest.param(
            "set parallel_setup_cost = 0; set parallel_tuple_cost = 0;"
            " set min_parallel_table_scan_size = 0",
            "select sum(pulse_count) from marts.mart_threat_tags",
            "PARTIAL sum(pulse_count)",
            id="parallel-aggregate",
        ),
        pytest.param(
            "set enable_seqscan = off; set enable_bitmapscan = off",
            "select tag from marts.mart_threat_tags where tag > 'a' order by tag desc",
            "Backward",
            id="index-scan",
        ),
        pytest.param(
            "set enable_hashjoin = off; set enable_nestloop = off",
            "select t.tag from marts.mart_threat_tags t join marts.mart_threat_tags u using (tag)",
            "Merge Cond",
            id="merge-join",
        ),
        pytest.param(
            "set enable_hashagg = off",
            "select tag from marts.mart_threat_tags except all select 'a'",
            "Except All",
            id="set-operation",
        ),
    ],
)
def test_every_shape_of_plan_is_read(
    login: psycopg.Connection[tuple[Any, ...]], settings: str, sql: str, shown: str
) -> None:
    login.execute(settings)
    plan = login.execute(f"explain (verbose, format json) {sql}").fetchone()
    assert shown in str(plan)
    runner.run(login, sql)


_CALL_COLUMNS = (
    "'a'::text as tag, 1::bigint as pulse_count, true as in_kev, "
    "timestamp '2026-01-02 03:04' as created, '[{\"a\": 1}]'::jsonb as top_types"
)


@pytest.mark.parametrize("call", _FULL_CALLS.values(), ids=_FULL_CALLS.keys())
def test_the_plan_of_every_allowed_function_is_accepted(
    login: psycopg.Connection[tuple[Any, ...]], call: str
) -> None:
    # OFFSET 0 keeps Postgres from working the call out while planning.
    checked = guard.check(f"select {call} from (select {_CALL_COLUMNS} offset 0) t")
    assert isinstance(checked, guard.Checked)
    try:
        with runner.transaction(login):
            runner._check_plan(login, checked.sql)
    except runner.QueryFailed as error:
        # A name or argument types Postgres doesn't have: it can't plan the call.
        assert error.sqlstate == "42883"


@pytest.mark.usefixtures("mart")
def test_every_function_that_takes_a_whole_row_is_accepted(
    login: psycopg.Connection[tuple[Any, ...]],
) -> None:
    names = login.execute(
        "select distinct proname from pg_proc where pronamespace = 'pg_catalog'::regnamespace"
        " and (pronargs = 1 or provariadic <> 0) order by proname"
    ).fetchall()
    taken, refused = set(), []
    for (name,) in names:
        try:
            with runner.transaction(login):
                runner._check_plan(login, f'select t."{name}" from marts.mart_threat_tags t')
            taken.add(name)
        except runner.PlanRefused:
            refused.append(name)
        except runner.QueryFailed:
            pass  # not a function of a row
    assert refused == []
    assert {"pg_typeof", "row_to_json", "count", "concat"} <= taken


# A function the guard refuses, and a cast it refuses, to put in the same places.
_CALL = "current_setting('port')"
_CAST = "'pg_class'::text::regclass::text"


@pytest.mark.usefixtures("mart")
@pytest.mark.parametrize(
    "sql",
    [
        # The guard refuses each of these; the plan check doesn't (runner.py's docstring).
        pytest.param("select initcap('a')", id="immutable-function-of-constants"),
        pytest.param("select 'pg_authid'::regclass::oid::bigint", id="cast-of-a-literal"),
        pytest.param("select 1 limit length(current_setting('port'))", id="limit"),
        pytest.param("select 1 offset length(current_setting('port'))", id="offset"),
        pytest.param("select * from (values (current_setting('port')), ('b')) v", id="values"),
        pytest.param("values (pg_advisory_lock(7)::text)", id="one-row-values-volatile"),
        pytest.param(
            "values (random(), current_setting('port'))", id="one-row-values-beside-a-volatile-one"
        ),
        pytest.param(
            "select sum(pulse_count) over (order by tag rows length(current_setting('port')) "
            "preceding) from marts.mart_threat_tags",
            id="window-frame",
        ),
        # Postgres moves the call from where it is written to a place EXPLAIN doesn't print.
        pytest.param(
            "select v.x from (select current_setting('port') as s) m "
            "cross join lateral (values (m.s), ('b')) v(x)",
            id="a-subquery-s-column-in-values",
        ),
        pytest.param(
            "with c as (select current_setting('port') as s) "
            "select (select 1 limit length(c.s)) from c",
            id="a-cte-s-column-in-a-limit",
        ),
        pytest.param(
            "select 1 from (select tag, 1 from marts.mart_threat_tags "
            "union all select current_setting('port'), 2) a(c, n) where a.n = 3 "
            "or exists(select 1 from marts.mart_threat_tags u where u.tag < a.c)",
            id="a-later-arm-of-a-union-all",
        ),
        pytest.param(
            "select (select 1 from generate_series(1, 2) a join generate_series(1, 2) b on false "
            "where a > max(t.g + length(current_setting('port')))) from generate_series(7, 7) t(g)",
            id="an-outer-aggregate-in-a-part-left-out",
        ),
        pytest.param(
            "select (select 1 from generate_series(1, 2) a join generate_series(1, 2) b on false "
            "where a > length(m.s)) from marts.mart_threat_tags t "
            "left join lateral (select current_setting('port') || t.tag as s) m on true",
            id="a-column-only-a-part-left-out-reads",
        ),
        pytest.param(
            "select 1 from generate_series(1, 2) a join generate_series(1, 2) b on false "
            "where a > length(table_to_xml('marts.mart_threat_tags', true, false, '')::text)",
            id="a-table-read-while-planning-a-part-left-out",
        ),
        # A plan prints these two as operators, which the check doesn't look at.
        pytest.param("select tag ^@ 'a' from marts.mart_threat_tags", id="operator"),
        pytest.param(
            "select textanycat(tag, 1) from marts.mart_threat_tags",
            id="function-postgres-writes-as-an-operator",
        ),
        # Postgres leaves this one out, and doesn't run it.
        pytest.param("with c as (select pg_sleep(60)) select 1", id="unread-cte"),
    ],
)
def test_what_the_plan_check_misses_is_left_to_the_guard(
    login: psycopg.Connection[tuple[Any, ...]], sql: str
) -> None:
    for text in (sql, sql.replace(_CALL, _CAST)):
        assert isinstance(guard.check(text), guard.Refusal)
        runner.run(login, text)


def test_an_outer_aggregate_in_a_part_left_out_of_the_plan_runs(
    login: psycopg.Connection[tuple[Any, ...]],
) -> None:
    sql = (
        "select (select 1 from generate_series(1, 2) a join generate_series(1, 2) b on false "
        "where a > max(pg_advisory_lock(t.g)::text)::int) from generate_series(7, 7) t(g)"
    )
    plan = str(login.execute(f"explain (verbose, format json) {sql}").fetchone())
    assert "pg_advisory_lock" not in plan
    runner.run(login, sql)
    # The lock is the session's, so it outlives the rollback: the call ran.
    assert login.execute("select pg_advisory_unlock(7)").fetchone() == (True,)


@pytest.mark.usefixtures("mart")
def test_postgres_can_read_a_table_before_there_is_a_plan_to_check(
    login: psycopg.Connection[tuple[Any, ...]],
) -> None:
    read = "table_to_xml('marts.mart_threat_tags', true, false, '')::text"
    sql = f"select 1 from marts.mart_threat_tags where pulse_count > length({read})"
    assert isinstance(guard.check(sql), guard.Refusal)
    with pytest.raises(runner.PlanRefused, match=r"^plan: function not allowed: table_to_xml$"):
        runner.run(login, sql)
    # EXPLAIN alone fails on the text it read, so the call ran before the check could refuse it.
    with pytest.raises(psycopg.errors.InvalidTextRepresentation, match="<mart_threat_tags xmlns"):
        login.execute(f"explain {sql.replace(f'length({read})', f'({read})::int')}")


@pytest.mark.usefixtures("mart")
@pytest.mark.parametrize(
    "sql",
    [
        pytest.param(
            "select current_setting('port') in (select tag from marts.mart_threat_tags)", id="in"
        ),
        pytest.param(
            "select current_setting('port') = any (select tag from marts.mart_threat_tags)",
            id="any",
        ),
        pytest.param(
            "select current_setting('port') < all (select tag from marts.mart_threat_tags)",
            id="all",
        ),
        pytest.param(
            "select (current_setting('port'), 1) = (select u.tag, 1 from marts.mart_threat_tags u "
            "where u.pulse_count = t.pulse_count limit 1) from marts.mart_threat_tags t",
            id="row",
        ),
        pytest.param(
            "select exists(select 1 from marts.mart_threat_tags u "
            "where u.tag = t.tag || current_setting('port')) from marts.mart_threat_tags t",
            id="exists",
        ),
    ],
)
def test_a_comparison_with_a_subquery_shows_only_from_postgres_17_on(
    login: psycopg.Connection[tuple[Any, ...]], sql: str
) -> None:
    for text, reason in (
        (sql, "function not allowed: current_setting"),
        (sql.replace(_CALL, _CAST), "cast not allowed: regclass"),
    ):
        assert isinstance(guard.check(text), guard.Refusal)
        if login.info.server_version < 170000:
            plan = str(login.execute(f"explain (verbose, format json) {text}").fetchone())
            assert re.search(r"'Output': \['\((hashed )?SubPlan \d\)'\]", plan)
            runner.run(login, text)
        else:
            with pytest.raises(runner.PlanRefused, match=f"^plan: {reason}$"):
                runner.run(login, text)


@pytest.mark.usefixtures("mart")
@pytest.mark.parametrize(
    "sql",
    [
        pytest.param("select 1 limit (select count(*) from pg_roles)", id="limit"),
        pytest.param("select 1 offset (select count(*) from pg_roles)", id="offset"),
        pytest.param(
            "select v.x from (select (select count(*) from pg_roles) as s) m "
            "cross join lateral (values (m.s), (2)) v(x)",
            id="a-subquery-s-column-in-values",
        ),
        pytest.param(
            "select 1 from (select pulse_count, 1 from marts.mart_threat_tags "
            "union all select (select count(*) from pg_roles), 2) a(c, n) where a.n = 3 "
            "or exists(select 1 from marts.mart_threat_tags u where u.pulse_count < a.c)",
            id="a-later-arm-of-a-union-all",
        ),
        pytest.param(
            "select (select 1 from generate_series(1, 2) a join generate_series(1, 2) b on false "
            "where a > max(t.g + (select count(*) from pg_roles))) from generate_series(7, 7) t(g)",
            id="an-outer-aggregate-in-a-part-left-out",
        ),
        pytest.param(
            "values ((select count(*) from pg_roles), random())", id="one-row-values-volatile"
        ),
        pytest.param(
            "select (select count(*) from pg_roles) in "
            "(select pulse_count from marts.mart_threat_tags)",
            id="in",
        ),
        pytest.param(
            "select (select count(*) from pg_roles) = any "
            "(select pulse_count from marts.mart_threat_tags)",
            id="any",
        ),
        pytest.param(
            "select (select count(*) from pg_roles) = all "
            "(select pulse_count from marts.mart_threat_tags)",
            id="all",
        ),
        pytest.param(
            "select ((select count(*) from pg_roles), 1) = "
            "(select u.pulse_count, 1 from marts.mart_threat_tags u where u.tag = t.tag limit 1) "
            "from marts.mart_threat_tags t",
            id="row",
        ),
        pytest.param(
            "select exists(select 1 from marts.mart_threat_tags u "
            "where u.pulse_count = t.pulse_count + (select count(*) from pg_roles)) "
            "from marts.mart_threat_tags t",
            id="exists",
        ),
        pytest.param(
            "select * from (values ((select count(*) from pg_roles)), (2)) v", id="values"
        ),
        pytest.param(
            "select sum(pulse_count) over (order by tag rows "
            "(select count(*) from pg_roles) preceding) "
            "from marts.mart_threat_tags",
            id="window-frame",
        ),
    ],
)
def test_a_table_read_by_a_subquery_shows_everywhere(
    login: psycopg.Connection[tuple[Any, ...]], sql: str
) -> None:
    with pytest.raises(runner.PlanRefused, match=r"table not allowed: pg_catalog\.pg_authid$"):
        runner.run(login, sql)


def test_the_plan_is_made_under_the_query_s_limits(
    login: psycopg.Connection[tuple[Any, ...]], monkeypatch: pytest.MonkeyPatch
) -> None:
    real, limits = runner._check_plan, []

    def check_plan(conn: psycopg.Connection[tuple[Any, ...]], sql: str) -> None:
        limits.append(
            conn.execute(
                "select current_setting('transaction_read_only'),"
                " current_setting('statement_timeout'), current_setting('search_path')"
            ).fetchone()
        )
        real(conn, sql)

    monkeypatch.setattr(runner, "_check_plan", check_plan)
    assert runner.run(login, "select 1").rows == [(1,)]
    assert limits == [("on", "5s", "pg_catalog")]


def test_the_plan_is_asked_for_in_one_statement(
    login: psycopg.Connection[tuple[Any, ...]],
) -> None:
    # The simple protocol would run the second one: EXPLAIN covers only the first.
    with pytest.raises(runner.QueryFailed) as failed, runner.transaction(login):
        runner._check_plan(login, "select 1; select 2")
    assert failed.value.sqlstate == "42601"
    _usable(login)


def test_a_function_outside_pg_catalog_is_refused() -> None:
    # Postgres writes a function that search_path (pg_catalog) doesn't have with its schema.
    with pytest.raises(runner.PlanRefused, match=r"^plan: function not allowed: marts\.lower$"):
        runner._check_shown("marts.lower(t.tag)")


def test_a_plan_text_the_check_cannot_read_is_refused() -> None:
    with pytest.raises(runner.PlanRefused, match=r"^plan: cannot read: 'a$"):
        runner._check_shown("lower(t.tag) || 'a")
