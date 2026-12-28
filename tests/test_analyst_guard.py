"""cyber_threat_pipeline.analyst.guard: the threat-data analyst's SQL guard.

Pure tests, no database. Every hostile query is refused, and its reason is
asserted. Every gold query and every acceptance case passes, with a rendering
that is qualified (``marts.<name>``), capped (outer LIMIT at most 1,001) and
stable. Some cases pin how sqlglot 30.40.0 reads a construct, so a sqlglot bump
that changes it fails here first.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sqlglot
from sqlglot import exp
from sqlglot.dialects.dialect import Dialect

from cyber_threat_pipeline.analyst import guard
from cyber_threat_pipeline.analyst.schema import MART_NAMES

_REPO = Path(__file__).resolve().parents[1]
_GOLD_FILE = Path(guard.__file__).with_name("gold.toml")
_GOLD: list[dict[str, Any]] = tomllib.loads(_GOLD_FILE.read_text(encoding="utf-8"))["question"]
_CAPPED = f"LIMIT {guard.ROW_CAP + 1}"


def _reason(sql: str) -> str:
    result = guard.check(sql)
    assert isinstance(result, guard.Refusal), f"accepted: {result}"
    return result.reason


def _accepted(sql: str) -> guard.Checked:
    result = guard.check(sql)
    assert isinstance(result, guard.Checked), f"refused: {result}"
    return result


# --- what sqlglot 30.40.0 returns (the guard's rules rest on these) ----------


def test_sqlglot_reads_a_trailing_semicolon_as_one_statement() -> None:
    assert [type(s) for s in sqlglot.parse("select 1;", read="postgres")] == [exp.Select]


@pytest.mark.parametrize(
    ("sql", "node_class"),
    [
        pytest.param(r"select E'\\' as a", exp.ByteString, id="E-string"),
        pytest.param(r"select U&'\0041' as s", exp.UnicodeString, id="U&-string"),
    ],
)
def test_sqlglot_parses_escape_strings_to_their_own_class(
    sql: str, node_class: type[exp.Expr]
) -> None:
    assert sqlglot.parse_one(sql, read="postgres").find(node_class) is not None


# --- rules 1-3: size, one statement, a query ------------------------------------


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        pytest.param("select 1; select 2", "more than one statement", id="two-statements"),
        pytest.param("select 1;;", "more than one statement", id="two-semicolons"),
        pytest.param("", "query is empty", id="empty"),
        pytest.param(" \n\t ", "query is empty", id="whitespace"),
        pytest.param("-- select 1", "query is empty", id="line-comment-only"),
        pytest.param("/* select 1 */", "query is empty", id="block-comment-only"),
    ],
)
def test_statement_count_is_refused(sql: str, reason: str) -> None:
    assert _reason(sql) == reason


@pytest.mark.parametrize(
    ("sql", "node_class"),
    [
        ("insert into marts.mart_top_pulses (id) values ('x')", "Insert"),
        ("update marts.mart_top_pulses set name = 'x'", "Update"),
        ("delete from marts.mart_top_pulses", "Delete"),
        (
            "merge into marts.mart_top_pulses t using marts.mart_top_pulses s on true "
            "when matched then delete",
            "Merge",
        ),
        ("truncate marts.mart_top_pulses", "TruncateTable"),
        ("create table t as select 1", "Create"),
        ("create temp table t as select 1", "Create"),
        ("drop table marts.mart_top_pulses", "Drop"),
        ("alter table marts.mart_top_pulses add column x int", "Alter"),
        ("grant select on marts.mart_top_pulses to public", "Grant"),
        ("comment on table marts.mart_top_pulses is 'x'", "Comment"),
        ("copy marts.mart_top_pulses to stdout", "Copy"),
        ("copy (select 1) to program 'id'", "Copy"),
        ("do $$ begin perform 1; end $$", "Command"),
        ("call p()", "Command"),
        ("set statement_timeout = 0", "Set"),
        ("reset statement_timeout", "Command"),
        ("set role postgres", "Command"),
        ("set search_path = raw", "Set"),
        ("show all", "Command"),
        ("explain select 1", "Command"),
        ("explain analyze select 1", "Command"),
        ("begin", "Transaction"),
        ("commit", "Commit"),
        ("rollback", "Rollback"),
        ("savepoint s", "Command"),
        ("prepare p as select 1", "Command"),
        ("execute p", "Command"),
        ("deallocate p", "Command"),
        ("listen c", "Command"),
        ("notify c", "Command"),
        ("unlisten c", "Command"),
        ("lock table marts.mart_top_pulses", "Command"),
        ("vacuum", "Command"),
        ("analyze", "Analyze"),
        ("declare c cursor for select 1", "Command"),
        ("fetch next from c", "Command"),
        ("discard all", "Command"),
        ("load 'x'", "Command"),
        ("checkpoint", "Column"),
        ("refresh materialized view marts.mart_top_pulses", "Command"),
        ("reindex table marts.mart_top_pulses", "Command"),
    ],
)
def test_statement_that_is_not_a_query_is_refused(sql: str, node_class: str) -> None:
    assert _reason(sql) == f"not a query: {node_class}"


def test_cluster_is_refused_as_a_parse_error() -> None:
    assert _reason("cluster marts.mart_top_pulses").startswith("parse error: ")


@pytest.mark.parametrize(
    ("sql", "node_class"),
    [
        ("with d as (delete from marts.mart_top_pulses returning *) select * from d", "Delete"),
        (
            "with d as (insert into marts.mart_top_pulses (id) values ('x') returning *) "
            "select * from d",
            "Insert",
        ),
        (
            "with d as (update marts.mart_top_pulses set name = 'x' returning *) select * from d",
            "Update",
        ),
    ],
)
def test_data_modifying_cte_is_refused(sql: str, node_class: str) -> None:
    assert _reason(sql) == f"not a query: {node_class}"


@pytest.mark.parametrize(
    ("sql", "node_class"),
    [
        ("select * into t2 from marts.mart_top_pulses", "Into"),
        ("select * from marts.mart_top_pulses for update", "Lock"),
        ("select * from marts.mart_top_pulses for share", "Lock"),
        ("select * from marts.mart_top_pulses for no key update", "Lock"),
        ("select * from marts.mart_top_pulses for key share", "Lock"),
    ],
)
def test_select_into_and_row_locks_are_refused(sql: str, node_class: str) -> None:
    assert _reason(sql) == f"syntax not allowed: {node_class}"


def test_text_over_the_size_limit_is_refused() -> None:
    sql = "select 1" + " " * (guard.MAX_CHARS - len("select 1") + 1)
    assert _reason(sql) == "query is longer than 20,000 characters"


def test_text_at_the_size_limit_is_accepted() -> None:
    sql = "select 1" + " " * (guard.MAX_CHARS - len("select 1"))
    assert len(sql) == guard.MAX_CHARS
    assert _accepted(sql).sql == f"SELECT 1 {_CAPPED}"


def test_deeply_nested_text_is_refused() -> None:
    # sqlglot's parser turns its own RecursionError into a ParseError.
    reason = _reason("select " + "(" * 3000 + "1" + ")" * 3000)
    assert reason.startswith("parse error: Maximum recursion depth exceeded while parsing")


def test_text_too_deep_to_render_is_refused() -> None:
    # sqlglot parses 400 unary minus signs but overflows writing them back
    # (a RecursionError in its generator); under pytest that holds from about
    # 320 to 460 signs, and above that the parser raises its own error.
    assert _reason("select " + "- " * 400 + "1") == "query is too deeply nested"


# --- rule 7: tables --------------------------------------------------------------


@pytest.mark.parametrize(
    ("table", "reason_name"),
    [
        # qualified
        ("raw.pulses", "raw.pulses"),
        ("raw.indicators", "raw.indicators"),
        ("raw.kev_vulnerabilities", "raw.kev_vulnerabilities"),
        ("pipeline.runs", "pipeline.runs"),
        ("pipeline.state", "pipeline.state"),
        ("pipeline.brief_evals", "pipeline.brief_evals"),
        (
            "dbt_test__audit.stg_otx__indicators_type_not_accepted",
            "dbt_test__audit.stg_otx__indicators_type_not_accepted",
        ),
        ("pg_catalog.pg_roles", "pg_catalog.pg_roles"),
        ("pg_catalog.pg_authid", "pg_catalog.pg_authid"),
        ("information_schema.tables", "information_schema.tables"),
        ("public.x", "public.x"),
        # unqualified
        ("pulses", "pulses"),
        ("runs", "runs"),
        ("pg_roles", "pg_roles"),
        ("pg_user", "pg_user"),
        ("pg_shadow", "pg_shadow"),
        ("pg_stat_activity", "pg_stat_activity"),
        ("pg_settings", "pg_settings"),
        ("pg_class", "pg_class"),
        # the staging and intermediate relations dbt builds into marts
        ("marts.stg_otx__pulses", "marts.stg_otx__pulses"),
        ("marts.stg_otx__indicators", "marts.stg_otx__indicators"),
        ("marts.int_indicator_freshness", "marts.int_indicator_freshness"),
        ("stg_otx__indicators", "stg_otx__indicators"),
        # quoted names compare exactly
        ('"raw"."pulses"', '"raw"."pulses"'),
        ('"marts"."stg_otx__pulses"', '"marts"."stg_otx__pulses"'),
        ('"MARTS".mart_top_pulses', '"MARTS".mart_top_pulses'),
        ('"Mart_Top_Pulses"', '"Mart_Top_Pulses"'),
        ('marts."mart_top_pulses "', 'marts."mart_top_pulses "'),
        # a catalog part
        ("ctp.marts.mart_top_pulses", "ctp.marts.mart_top_pulses"),
    ],
)
def test_table_outside_the_marts_is_refused(table: str, reason_name: str) -> None:
    assert _reason(f"select * from {table}") == f"table not allowed: {reason_name}"


def test_unicode_escaped_identifier_is_decoded_and_checked() -> None:
    # sqlglot decodes U&"\0072aw" to "raw" and renders it as a plain quoted name.
    assert _reason(r'select * from U&"\0072aw".pulses') == 'table not allowed: "raw".pulses'


def test_table_in_a_values_subquery_is_checked() -> None:
    # sqlglot's scope analysis yields no scope for a VALUES statement.
    assert _reason("values ((select count(*) from raw.pulses))") == "table not allowed: raw.pulses"


@pytest.mark.parametrize(
    ("sql", "reason_name"),
    [
        # sqlglot reads the call as an empty schema, and the rendering writes marts
        # over it, with any literal in it.
        pytest.param(
            "select * from floor(1).mart_threat_tags", "FLOOR(1).mart_threat_tags", id="schema"
        ),
        pytest.param(
            "select * from lower(interval '1.5 hour').mart_threat_tags t, "
            "(select interval $$1.5$$ hour) s",
            "LOWER(INTERVAL '1.5 HOUR').mart_threat_tags",
            id="schema-holding-an-interval",
        ),
        pytest.param(
            "select * from floor(1).marts.mart_threat_tags",
            "FLOOR(1).marts.mart_threat_tags",
            id="catalog",
        ),
        pytest.param(
            "with x as (select 1) select * from floor(1).x", "FLOOR(1).x", id="schema-of-a-cte"
        ),
    ],
)
def test_function_where_a_table_name_part_goes_is_refused(sql: str, reason_name: str) -> None:
    assert _reason(sql) == f"table not allowed: {reason_name}"


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        pytest.param(
            "select set_config('search_path', 'raw', true), * from marts.mart_top_pulses",
            "function not allowed: set_config",
            id="set_config",
        ),
        pytest.param(
            "with mart_top_pulses as (select * from raw.pulses) select * from mart_top_pulses",
            "CTE name shadows a mart: mart_top_pulses",
            id="cte-named-like-a-mart-reading-raw",
        ),
        pytest.param(
            "with mart_top_pulses as (select 1) select * from mart_top_pulses",
            "CTE name shadows a mart: mart_top_pulses",
            id="cte-named-like-a-mart",
        ),
        pytest.param(
            'with "mart_top_pulses" as (select 1) select * from mart_top_pulses',
            "CTE name shadows a mart: mart_top_pulses",
            id="quoted-cte-named-like-a-mart",
        ),
        pytest.param(
            "with p as (select * from raw.pulses) select * from p",
            "table not allowed: raw.pulses",
            id="cte-reading-raw",
        ),
        # Postgres folds the unquoted PG_ROLES to pg_roles, which isn't the
        # quoted CTE "PG_ROLES", so the query would read pg_catalog.pg_roles.
        pytest.param(
            'with "PG_ROLES" as (select 1) select * from PG_ROLES',
            "table not allowed: pg_roles",
            id="cte-name-that-postgres-folds-apart",
        ),
        # Without RECURSIVE, a CTE's own name in its body is the outer table.
        pytest.param(
            "with pg_roles as (select * from pg_roles) select * from pg_roles",
            "table not allowed: pg_roles",
            id="cte-body-reading-its-own-name",
        ),
        # A CTE isn't visible in the CTEs listed before it.
        pytest.param(
            "with b as (select * from pg_roles), pg_roles as (select 1) select * from b",
            "table not allowed: pg_roles",
            id="cte-read-before-it-is-defined",
        ),
        # A CTE of a query inside this one isn't visible here. sqlglot's scope says it is
        # when a clause follows that query's parenthesis.
        pytest.param(
            "select rolname from pg_roles "
            "where 1 = (with pg_roles as (select 1) (select 1) limit 1)",
            "table not allowed: pg_roles",
            id="cte-of-an-inner-query-with-a-limit",
        ),
        pytest.param(
            "select name from pg_settings "
            "where 1 = (with pg_settings as (select 1) (select 1) offset 0)",
            "table not allowed: pg_settings",
            id="cte-of-an-inner-query-with-an-offset",
        ),
        pytest.param(
            "select usename from pg_stat_activity "
            "where 1 = (with pg_stat_activity as (select 1) (select 1) order by 1)",
            "table not allowed: pg_stat_activity",
            id="cte-of-an-inner-query-with-an-order-by",
        ),
        pytest.param(
            "with a as (select rolname from pg_roles "
            "where 1 = (with pg_roles as (select 1) (select 1) limit 1)), "
            "pg_roles as (select 1) select * from a",
            "table not allowed: pg_roles",
            id="cte-of-an-inner-query-and-one-defined-later",
        ),
        pytest.param(
            "with c as (select 1) select rolname from pg_roles "
            "where 1 = (with pg_roles as (select 1) (select 1) limit 1)",
            "table not allowed: pg_roles",
            id="cte-of-an-inner-query-beside-another-cte",
        ),
        pytest.param(
            "with pg_roles as (select rolname from pg_roles "
            "where 1 = (with pg_roles as (select 1) (select 1) limit 1)) select * from pg_roles",
            "table not allowed: pg_roles",
            id="cte-of-an-inner-query-in-a-cte-of-its-name",
        ),
        # b's own WITH is inside a, which still doesn't see the pg_roles defined after it.
        pytest.param(
            "with a as (with b as (select rolname from pg_roles "
            "where 1 = (with pg_roles as (select 1) (select 1) limit 1)) select * from b), "
            "pg_roles as (select 1) select * from a",
            "table not allowed: pg_roles",
            id="cte-of-an-inner-query-in-a-cte-of-another-cte-s-with",
        ),
    ],
)
def test_search_path_and_cte_tricks_are_refused(sql: str, reason: str) -> None:
    assert _reason(sql) == reason


@pytest.mark.parametrize(
    "sql",
    [
        pytest.param(
            "WITH c AS (SELECT 1 AS n), d AS (SELECT n FROM c) SELECT * FROM d", id="earlier-cte"
        ),
        pytest.param(
            "WITH RECURSIVE c AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM c WHERE n < 3) "
            "SELECT * FROM c",
            id="recursive",
        ),
        pytest.param(
            "WITH c AS (SELECT 1 AS n) SELECT (SELECT n FROM (SELECT n FROM c) AS s)",
            id="from-inside",
        ),
        pytest.param(
            "SELECT (WITH c AS (SELECT 1 AS n) (SELECT n FROM c) LIMIT 1)",
            id="with-before-a-parenthesized-query",
        ),
    ],
)
def test_cte_where_postgres_sees_it_is_accepted(sql: str) -> None:
    assert _accepted(sql).sql == f"{sql} {_CAPPED}"


_VALUE_NAMES = [
    "current_catalog",
    "current_schema",
    "current_date",
    "current_time",
    "current_timestamp",
    "localtime",
    "localtimestamp",
]


@pytest.mark.parametrize("name", _VALUE_NAMES)
@pytest.mark.parametrize(
    "query",
    [
        pytest.param("select * from {0}", id="from"),
        pytest.param("select d.* from marts.mart_threat_tags t cross join {0} d", id="join"),
        pytest.param("select 1 where exists(table {0})", id="table"),
    ],
)
def test_value_function_behind_a_cte_of_its_name_is_refused(query: str, name: str) -> None:
    """Unquoted in FROM, Postgres runs the function; sqlglot reads the CTE."""
    for written in (name, name.upper()):
        sql = f'with "{name}" as (select 1 as a) {query.format(written)}'
        assert _reason(sql) == f"function not allowed: {name}"


@pytest.mark.parametrize("name", ["current_date", "current_timestamp"])
def test_value_function_after_lateral_is_refused(name: str) -> None:
    """The allow-list has these two, so only the FROM rule refuses them here."""
    sql = f"select d.* from marts.mart_threat_tags t cross join lateral {name} d"
    assert _reason(sql) == f"function not allowed: {name}"


@pytest.mark.parametrize("name", _VALUE_NAMES)
def test_value_function_name_that_is_a_name_is_accepted(name: str) -> None:
    quoted = f'with "{name}" as (select 1 as a) select a from "{name}"'
    assert _accepted(quoted).sql == (
        f'WITH "{name}" AS (SELECT 1 AS a) SELECT a FROM "{name}" {_CAPPED}'
    )
    column = f"select t.{name} from (select 1 as {name}) t"
    assert _accepted(column).sql == (f"SELECT t.{name} FROM (SELECT 1 AS {name}) AS t {_CAPPED}")


def test_value_function_outside_from_is_accepted() -> None:
    assert _accepted("select current_date, current_timestamp").sql == (
        f"SELECT CURRENT_DATE, CURRENT_TIMESTAMP {_CAPPED}"
    )


# --- rule 7: columns of a function in FROM ----------------------------------------

_LONG = "a" * 63
_WIDE = "\u00e9" * 31  # 62 bytes


@pytest.mark.parametrize(
    ("sql", "column"),
    [
        # Postgres runs each as f(g): the login's role, a sleep, a lock that outlives the
        # rollback, any SELECT the role may run, a catalog lookup.
        pytest.param(
            "select g.current_setting from unnest(array['session_authorization']) g",
            "g.current_setting",
            id="current_setting",
        ),
        pytest.param("select g.pg_sleep from generate_series(1, 1) g", "g.pg_sleep", id="pg_sleep"),
        pytest.param(
            "select g.pg_advisory_lock from generate_series(1, 1) as g",
            "g.pg_advisory_lock",
            id="pg_advisory_lock",
        ),
        pytest.param(
            "select g.ts_stat from unnest(array["
            "'select to_tsvector(rolname::text) from pg_catalog.pg_roles']) g",
            "g.ts_stat",
            id="ts_stat",
        ),
        pytest.param(
            "select g.pg_get_userbyid from generate_series(10, 10) g",
            "g.pg_get_userbyid",
            id="pg_get_userbyid",
        ),
        # A type's name is a cast, outside rule 6's list too.
        pytest.param(
            "select g.regclass from unnest(array['pg_roles']) g", "g.regclass", id="a-cast"
        ),
        pytest.param(
            """select "g"."pg_sleep" from generate_series(1, 1) g""", '"g"."pg_sleep"', id="quoted"
        ),
        # Every kind of function, and every way into FROM.
        pytest.param(
            "select g.current_setting from lower('SESSION_AUTHORIZATION') g",
            "g.current_setting",
            id="lower",
        ),
        pytest.param(
            "select g.current_setting from cast('session_authorization' as text) g",
            "g.current_setting",
            id="cast",
        ),
        pytest.param(
            "select e.current_setting from jsonb_array_elements_text('[]'::jsonb) e",
            "e.current_setting",
            id="jsonb_array_elements_text",
        ),
        pytest.param(
            "select g.pg_sleep from generate_series(1, 1) with ordinality g",
            "g.pg_sleep",
            id="with-ordinality",
        ),
        pytest.param(
            "select g.pg_sleep from marts.mart_threat_tags t, generate_series(1, 1) g",
            "g.pg_sleep",
            id="after-a-comma",
        ),
        pytest.param(
            "select g.pg_sleep from marts.mart_threat_tags t left join generate_series(1, 1) g on true",
            "g.pg_sleep",
            id="after-a-join",
        ),
        pytest.param(
            "select g.current_setting from marts.mart_threat_tags t "
            "cross join lateral unnest(array[t.tag]) g",
            "g.current_setting",
            id="after-lateral-unnest",
        ),
        pytest.param(
            "select g.current_setting from marts.mart_threat_tags t, lateral lower(t.tag) g",
            "g.current_setting",
            id="after-lateral-lower",
        ),
        pytest.param(
            "select g.pg_sleep from (marts.mart_threat_tags t cross join generate_series(1, 1) g)",
            "g.pg_sleep",
            id="in-a-parenthesized-join",
        ),
        # sqlglot keeps such a join under its first item, here the function itself.
        pytest.param(
            "select 1 from (generate_series(1, 1) g cross join unnest(array[g.pg_sleep]) u)",
            "g.pg_sleep",
            id="in-a-join-that-starts-with-the-function",
        ),
        # Without an alias the name is Postgres's own: trim is btrim, a cast is its type.
        pytest.param(
            "select unnest.current_setting from unnest(array['session_authorization'])",
            "unnest.current_setting",
            id="no-alias",
        ),
        pytest.param(
            """select jsonb_object_keys.current_setting from "jsonb_object_keys"('{}'::jsonb)""",
            "jsonb_object_keys.current_setting",
            id="no-alias-quoted",
        ),
        pytest.param(
            "select btrim.current_setting from trim(' session_authorization ')",
            "btrim.current_setting",
            id="no-alias-trim",
        ),
        pytest.param(
            "select text.current_setting from cast('session_authorization' as text)",
            "text.current_setting",
            id="no-alias-cast",
        ),
        # Every clause.
        pytest.param(
            "select 1 from generate_series(1, 1) g where g.pg_sleep is null",
            "g.pg_sleep",
            id="in-where",
        ),
        pytest.param(
            "select count(*) from generate_series(1, 1) g group by g.pg_sleep",
            "g.pg_sleep",
            id="in-group-by",
        ),
        pytest.param(
            "select 1 from generate_series(1, 1) g order by g.pg_sleep",
            "g.pg_sleep",
            id="in-order-by",
        ),
        pytest.param(
            "select 1 from generate_series(1, 1) g join marts.mart_threat_tags t on g.pg_sleep is null",
            "g.pg_sleep",
            id="in-on",
        ),
        pytest.param(
            "select 1 from generate_series(1, 1) g, unnest(array[g.pg_sleep]) u",
            "g.pg_sleep",
            id="in-another-function's-argument",
        ),
        pytest.param(
            "select 1 limit (select g.pg_sleep from generate_series(1, 1) g)",
            "g.pg_sleep",
            id="in-a-replaced-limit",
        ),
        # An alias list hides the column Postgres gives, so its name is a function's again.
        pytest.param(
            "select pg_sleep.pg_sleep from generate_series(1, 1) pg_sleep(x)",
            "pg_sleep.pg_sleep",
            id="alias-behind-its-list",
        ),
        pytest.param(
            "select lower.lower from jsonb_array_elements_text('[]'::jsonb) lower",
            "lower.lower",
            id="alias-of-a-function-with-its-own-column",
        ),
        pytest.param(
            """select e.key from jsonb_each('{"a":1}'::jsonb) e(k)""", "e.key", id="renamed-column"
        ),
        pytest.param(
            "select g.ordinality from unnest(array['a']) with ordinality g(x, n)",
            "g.ordinality",
            id="renamed-ordinality",
        ),
        pytest.param("select g.ordinality from unnest(array['a']) g", "g.ordinality", id="none"),
        # From a query inside the function's.
        pytest.param(
            "select (select g.pg_sleep) from generate_series(1, 1) g",
            "g.pg_sleep",
            id="from-inside",
        ),
        pytest.param(
            "select (select g.pg_sleep from generate_series(1, 1) g(pg_sleep), "
            "(select g.pg_sleep from marts.mart_threat_tags t) s) from generate_series(1, 1) g",
            "g.pg_sleep",
            id="from-inside-past-a-column-it-cannot-see",
        ),
        # A derived table doesn't see the tables beside it, nor a CTE the FROM after it,
        # so g is the function outside.
        pytest.param(
            "select (select s.f from marts.mart_threat_tags g, (select g.pg_sleep as f) s) "
            "from generate_series(1, 1) g",
            "g.pg_sleep",
            id="past-a-mart-beside-a-derived-table",
        ),
        pytest.param(
            "select (select s.f from (select g.pg_sleep as f) s, marts.mart_threat_tags g) "
            "from generate_series(1, 1) g",
            "g.pg_sleep",
            id="past-a-mart-after-a-derived-table",
        ),
        pytest.param(
            "select (with c as (select g.pg_sleep as f) select c.f from c, marts.mart_threat_tags g) "
            "from generate_series(1, 1) g",
            "g.pg_sleep",
            id="past-a-mart-after-a-cte",
        ),
        pytest.param(
            "select (select g.pg_sleep from (marts.mart_threat_tags g cross join (select 1) z) j) "
            "from generate_series(1, 1) g",
            "g.pg_sleep",
            id="past-a-mart-a-join-alias-hides",
        ),
        # Postgres cuts a name at 63 bytes, so these two are one.
        pytest.param(
            f"select {_LONG}x.pg_sleep from generate_series(1, 1) {_LONG}y",
            f"{_LONG}x.pg_sleep",
            id="long-names",
        ),
        pytest.param(
            f"select {_WIDE}\u00e9.pg_sleep from generate_series(1, 1) {_WIDE}\u00fc",
            f"{_WIDE}\u00e9.pg_sleep",
            id="long-names-of-two-byte-letters",
        ),
        # Postgres drops a cast to the type the function already returns: the column is
        # still value, and the alias is the call.
        pytest.param(
            "select ts_stat.ts_stat from cast(jsonb_array_elements_text("
            """'["select to_tsvector(rolname::text) from pg_catalog.pg_roles"]'::jsonb) as text) """
            "ts_stat",
            "ts_stat.ts_stat",
            id="ts_stat-behind-a-cast-to-its-own-type",
        ),
        pytest.param(
            "select current_setting.current_setting from cast(jsonb_array_elements_text("
            """'["session_authorization"]'::jsonb) as text) current_setting""",
            "current_setting.current_setting",
            id="current_setting-behind-a-cast-to-its-own-type",
        ),
        pytest.param(
            "select e.e from cast(cast((jsonb_array_elements('[1]'::jsonb)) as jsonb) as jsonb) e",
            "e.e",
            id="behind-two-casts-and-parentheses",
        ),
        pytest.param(
            "select u.current_setting from generate_series(1, 1) g, "
            "unnest(array['session_authorization']) u",
            "u.current_setting",
            id="second-function-in-from",
        ),
        # An ORDER BY after a parenthesized query sorts inside it, where its FROM is visible.
        pytest.param(
            "select * from ((select 1 as a from generate_series(1, 1) g) "
            "order by g.pg_sleep is null) s",
            "g.pg_sleep",
            id="order-by-after-a-parenthesized-query",
        ),
        pytest.param(
            "select 1 in (((select 1 from generate_series(1, 1) g)) "
            "order by (select g.pg_sleep is null))",
            "g.pg_sleep",
            id="order-by-after-two-parentheses",
        ),
        pytest.param(
            "select ((select 1 from generate_series(1, 1) g limit 1) order by g.pg_sleep is null) "
            "from marts.mart_threat_tags g",
            "g.pg_sleep",
            id="order-by-after-a-parenthesized-query-past-a-mart",
        ),
        # A row type's columns aren't in the query, so they are refused as well.
        pytest.param(
            "select u.tag from unnest(array(select t from marts.mart_threat_tags t)) u",
            "u.tag",
            id="rows-of-a-mart",
        ),
    ],
)
def test_function_call_written_as_a_column_is_refused(sql: str, column: str) -> None:
    assert _reason(sql) == f"not a column of a function in FROM: {column}"


@pytest.mark.parametrize(
    "sql",
    [
        pytest.param("SELECT g.g FROM GENERATE_SERIES(1, 1) AS g", id="the-alias"),
        pytest.param("SELECT u.u FROM UNNEST(ARRAY['a']) AS u", id="the-alias-of-unnest"),
        pytest.param(
            """SELECT k.k FROM JSONB_OBJECT_KEYS(CAST('{"a":1}' AS JSONB)) AS k""",
            id="the-alias-of-jsonb_object_keys",
        ),
        pytest.param("SELECT u.x FROM UNNEST(ARRAY['a']) AS u(x)", id="alias-list"),
        pytest.param(
            "SELECT e.value FROM JSONB_ARRAY_ELEMENTS(CAST('[1]' AS JSONB)) AS e", id="value"
        ),
        pytest.param(
            "SELECT e.value FROM JSONB_ARRAY_ELEMENTS_TEXT(CAST('[1]' AS JSONB)) AS e",
            id="value-of-text",
        ),
        pytest.param(
            """SELECT e.key, e.value FROM JSONB_EACH(CAST('{"a":1}' AS JSONB)) AS e""",
            id="key-and-value",
        ),
        pytest.param(
            """SELECT e.key, e.value FROM JSONB_EACH_TEXT(CAST('{"a":1}' AS JSONB)) AS e""",
            id="key-and-value-of-text",
        ),
        pytest.param(
            """SELECT e.k, e.value FROM JSONB_EACH(CAST('{"a":1}' AS JSONB)) AS e(k)""",
            id="alias-list-over-the-first-column",
        ),
        pytest.param(
            "SELECT u.u, u.ordinality FROM UNNEST(ARRAY['a']) WITH ORDINALITY AS u", id="ordinality"
        ),
        pytest.param(
            "SELECT u.x, u.ordinality FROM UNNEST(ARRAY['a']) WITH ORDINALITY AS u(x)",
            id="ordinality-after-an-alias-list",
        ),
        pytest.param(
            "SELECT u.x, u.n FROM UNNEST(ARRAY['a']) WITH ORDINALITY AS u(x, n)",
            id="ordinality-in-the-alias-list",
        ),
        pytest.param(
            "SELECT g.g, g.ordinality FROM GENERATE_SERIES(1, 1) WITH ORDINALITY AS g",
            id="ordinality-of-generate_series",
        ),
        pytest.param(
            "SELECT e.value, e.ordinality FROM marts.mart_data_quality AS q "
            "CROSS JOIN LATERAL JSONB_ARRAY_ELEMENTS(q.tlp_distribution) WITH ORDINALITY AS e",
            id="ordinality-after-lateral",
        ),
        pytest.param(
            "SELECT u.x, u.n FROM marts.mart_threat_tags AS t "
            "CROSS JOIN LATERAL UNNEST(ARRAY[t.tag]) WITH ORDINALITY AS u(x, n)",
            id="alias-list-after-lateral-unnest",
        ),
        pytest.param(
            "SELECT t.tag FROM marts.mart_threat_tags AS t "
            "JOIN LATERAL UNNEST(ARRAY[t.tag]) AS unnest(x) ON unnest.x = t.tag",
            id="alias-like-the-function-after-lateral-unnest",
        ),
        pytest.param(
            "SELECT u.x, u.unnest FROM UNNEST(ARRAY['a'], ARRAY['b']) AS u(x)",
            id="unnest-of-two-arrays",
        ),
        pytest.param(
            "SELECT generate_series.generate_series FROM GENERATE_SERIES(1, 1)", id="no-alias"
        ),
        pytest.param("SELECT unnest.unnest FROM UNNEST(ARRAY['a'])", id="no-alias-unnest"),
        pytest.param(
            "SELECT jsonb_array_elements.value FROM JSONB_ARRAY_ELEMENTS(CAST('[1]' AS JSONB))",
            id="no-alias-value",
        ),
        pytest.param('SELECT "G"."G" FROM GENERATE_SERIES(1, 1) AS "G"', id="quoted"),
        pytest.param("SELECT g.* FROM GENERATE_SERIES(1, 1) AS g", id="star"),
        # A mart's column beside a function, one a function's argument reads, and a mart
        # with the alias of a function outside it.
        pytest.param(
            "SELECT t.pg_typeof, g.g FROM marts.mart_threat_tags AS t, GENERATE_SERIES(1, 1) AS g",
            id="beside-a-mart",
        ),
        pytest.param(
            "SELECT (SELECT MAX(e.value) FROM JSONB_EACH_TEXT(e.tlp_distribution) AS e) "
            "FROM marts.mart_data_quality AS e",
            id="argument-from-outside",
        ),
        pytest.param(
            "SELECT (SELECT MAX(g.tag) FROM marts.mart_threat_tags AS g) "
            "FROM GENERATE_SERIES(1, 1) AS g",
            id="mart-that-hides-a-function",
        ),
        pytest.param(
            "SELECT (SELECT MAX(g.tag) FROM marts.mart_top_pulses AS p "
            "CROSS JOIN marts.mart_threat_tags AS g) FROM GENERATE_SERIES(1, 1) AS g",
            id="joined-mart-that-hides-a-function",
        ),
        pytest.param(
            "SELECT (SELECT MAX(u.y) FROM UNNEST(ARRAY[u.x]) AS u(y)) FROM UNNEST(ARRAY['a']) AS u(x)",
            id="function-that-hides-a-function",
        ),
        pytest.param(
            "SELECT e.value, e.ordinality FROM CAST(JSONB_ARRAY_ELEMENTS_TEXT("
            "CAST('[1]' AS JSONB)) AS TEXT) WITH ORDINALITY AS e",
            id="value-behind-a-cast",
        ),
        pytest.param(
            "SELECT u.u FROM CAST(UNNEST(ARRAY['a']) AS TEXT) AS u", id="the-alias-behind-a-cast"
        ),
        pytest.param(
            "SELECT c.c FROM (SELECT 'x' AS jsonb_each) AS q, CAST(jsonb_each AS TEXT) AS c",
            id="cast-of-a-column-named-like-a-function",
        ),
        pytest.param(
            "SELECT ((SELECT 1 FROM marts.mart_threat_tags AS g LIMIT 1) ORDER BY g.tag) "
            "FROM GENERATE_SERIES(1, 1) AS g",
            id="order-by-after-a-parenthesized-mart-that-hides-a-function",
        ),
    ],
)
def test_column_of_a_function_in_from_is_accepted(sql: str) -> None:
    assert _accepted(sql).sql == f"{sql} {_CAPPED}"


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        # Postgres reads each word as the alias of the table before it: the column names it.
        pytest.param(
            "select asof.current_setting from unnest(array['session_authorization']) asof "
            "join (select 1) z on true",
            "join not allowed: ASOF",
            id="asof",
        ),
        pytest.param(
            "select asof.pg_advisory_lock from generate_series(7, 7) asof cross join (select 1) z",
            "join not allowed: ASOF",
            id="asof-cross",
        ),
        pytest.param(
            "select semi.current_setting from unnest(array['session_authorization']) semi "
            "join (select 'session_authorization' as semi) z using (semi)",
            "join not allowed: SEMI",
            id="semi",
        ),
        pytest.param(
            "select anti.current_setting from (select 1) q "
            "join (unnest(array['session_authorization']) anti join (select 1) z on true) on true",
            "join not allowed: ANTI",
            id="anti-in-parentheses",
        ),
        pytest.param(
            "with b as (select 1 as a) select (select mart_threat_tags.current_setting "
            "from marts.mart_threat_tags straight_join (b) limit 1) "
            "from unnest(array['session_authorization']) mart_threat_tags",
            "join not allowed: STRAIGHT_JOIN",
            id="straight_join",
        ),
        # DIRECTED after an alias is no name to Postgres, which rejects it; sqlglot drops it.
        pytest.param(
            "select 1 from marts.mart_threat_tags t directed join marts.mart_threat_tags u on true",
            "join not allowed: DIRECTED",
            id="directed",
        ),
        pytest.param(
            "select semi.current_setting from unnest(array['session_authorization']) semi "
            "union select 'a'",
            "set operation not allowed: SEMI UNION",
            id="semi-union",
        ),
        pytest.param(
            "select anti.current_setting from unnest(array['session_authorization']) anti "
            "except all select 'a'",
            "set operation not allowed: ANTI EXCEPT",
            id="anti-except",
        ),
        pytest.param(
            "select 1 from marts.mart_threat_tags left intersect select 1",
            "set operation not allowed: LEFT INTERSECT",
            id="left-intersect",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags where true straight_join union select 'a'",
            "set operation not allowed: STRAIGHT_JOIN UNION",
            id="straight_join-union",
        ),
        # A set operation is refused after a word that Postgres does have before JOIN too.
        pytest.param(
            "select 1 inner union select 2",
            "set operation not allowed: INNER UNION",
            id="inner-union",
        ),
        pytest.param(
            "select 1 outer except select 2",
            "set operation not allowed: OUTER EXCEPT",
            id="outer-except",
        ),
        pytest.param(
            "select 1 cross intersect select 2",
            "set operation not allowed: CROSS INTERSECT",
            id="cross-intersect",
        ),
    ],
)
def test_alias_that_sqlglot_reads_as_a_join_word_is_refused(sql: str, reason: str) -> None:
    assert _reason(sql) == reason


@pytest.mark.parametrize(
    "join", ["NATURAL JOIN", "NATURAL LEFT JOIN", "CROSS JOIN", "LEFT JOIN", "INNER JOIN"]
)
def test_join_postgres_has_is_accepted(join: str) -> None:
    condition = "" if join.startswith(("NATURAL", "CROSS")) else " ON TRUE"
    sql = (
        f"SELECT t.tag FROM marts.mart_threat_tags AS t {join} marts.mart_threat_tags AS u"
        f"{condition}"
    )
    assert _accepted(sql).sql == f"{sql} {_CAPPED}"


@pytest.mark.parametrize("word", ["asof", "semi", "anti", "straight_join", "directed"])
@pytest.mark.parametrize(
    "query",
    [
        pytest.param("SELECT X.tag FROM marts.mart_threat_tags AS X CROSS JOIN c", id="after-as"),
        pytest.param('SELECT "X".tag FROM marts.mart_threat_tags AS "X", c', id="quoted"),
        pytest.param("SELECT c.X FROM c UNION SELECT 1", id="after-a-dot"),
    ],
)
def test_join_word_that_is_a_name_is_accepted(query: str, word: str) -> None:
    sql = f"WITH c AS (SELECT 1 AS {word}) {query.replace('X', word)}"
    assert _accepted(sql).sql == f"{sql} {_CAPPED}"


@pytest.mark.parametrize(
    "sql",
    [
        # sqlglot reads the query as exists's argument, and the ORDER BY as the call's own.
        pytest.param(
            "select exists((select 1 from unnest(array["
            "'select to_tsvector(rolname::text) from pg_catalog.pg_roles']) g) "
            "order by g.ts_stat is null)",
            id="order-by",
        ),
        pytest.param("select exists((select 1) limit 1)", id="limit"),
        pytest.param("select exists(1)", id="no-query"),
    ],
)
def test_exists_of_more_than_one_query_is_refused(sql: str) -> None:
    assert _reason(sql) == "exists(...) must hold one query"


@pytest.mark.parametrize(
    "query",
    [
        "SELECT 1",
        "(SELECT 1)",
        "VALUES (1)",
        "(VALUES (1))",
        "WITH c AS (SELECT 1) SELECT * FROM c",
        "(SELECT 1) UNION (SELECT 2) ORDER BY 1",
    ],
)
def test_exists_of_one_query_is_accepted(query: str) -> None:
    assert _accepted(f"select exists({query})").sql == f"SELECT EXISTS({query}) {_CAPPED}"


@pytest.mark.parametrize("word", ["normalized", "nfc normalized", "document", "1", "'t'", '"true"'])
@pytest.mark.parametrize("operator", ["is", "is not"])
def test_word_after_is_that_is_no_truth_value_is_refused(operator: str, word: str) -> None:
    assert _reason(f"select tag {operator} {word} from marts.mart_threat_tags") == (
        "only NULL, TRUE, FALSE, UNKNOWN or DISTINCT FROM may follow IS"
    )


@pytest.mark.parametrize(
    ("condition", "rendering"),
    [
        ("tag is null", "tag IS NULL"),
        ("tag is not null", "tag IS NOT NULL"),
        ("tag isnull", "tag IS NULL"),
        ("tag notnull", "tag IS NOT NULL"),
        ("(tag = 'a') is true", "(tag = 'a') IS TRUE"),
        ("(tag = 'a') is not false", "NOT (tag = 'a') IS FALSE"),
        ("(tag = 'a') is unknown", "(tag = 'a') IS NULL"),
        ("(tag = 'a') is not unknown", "(tag = 'a') IS NOT NULL"),
        ("tag is distinct from 'a'", "tag IS DISTINCT FROM 'a'"),
        ("tag is not distinct from 'a'", "tag IS NOT DISTINCT FROM 'a'"),
    ],
)
def test_truth_value_after_is_is_accepted(condition: str, rendering: str) -> None:
    sql = f"select {condition} from marts.mart_threat_tags"
    assert _accepted(sql).sql == f"SELECT {rendering} FROM marts.mart_threat_tags {_CAPPED}"


@pytest.mark.parametrize("name", ["arg_min", "min_by", "argmin"])
@pytest.mark.parametrize(
    "arguments",
    [
        pytest.param("tag, 1", id="two-arguments"),
        pytest.param("distinct from pg_shadow values (1)", id="distinct-from"),
    ],
)
def test_arg_min_is_refused_by_the_allow_list(name: str, arguments: str) -> None:
    sql = f"select {name}({arguments}) from marts.mart_threat_tags"
    assert _reason(sql) == "function not allowed: ArgMin"


# --- rules 4-6: functions, casts, strings ---------------------------------------


@pytest.mark.parametrize(
    ("call", "name"),
    [
        pytest.param("pg_sleep(1)", "pg_sleep", id="pg_sleep"),
        pytest.param("pg_sleep_for('1 second')", "pg_sleep_for", id="pg_sleep_for"),
        pytest.param("pg_sleep_until('2030-01-01')", "pg_sleep_until", id="pg_sleep_until"),
        pytest.param('"pg_sleep"(1)', "pg_sleep", id="pg_sleep-quoted"),
        pytest.param("PG_SLEEP(1)", "pg_sleep", id="pg_sleep-upper-case"),
        ("pg_read_file('x')", "pg_read_file"),
        ("pg_read_binary_file('x')", "pg_read_binary_file"),
        ("pg_ls_dir('.')", "pg_ls_dir"),
        ("pg_stat_file('x')", "pg_stat_file"),
        ("lo_import('x')", "lo_import"),
        ("lo_export(1, 'x')", "lo_export"),
        ("lo_get(1)", "lo_get"),
        ("dblink('x', 'select 1')", "dblink"),
        ("dblink_exec('x', 'select 1')", "dblink_exec"),
        ("dblink_connect('x')", "dblink_connect"),
        ("set_config('a', 'b', false)", "set_config"),
        ("current_setting('a')", "current_setting"),
        ("pg_advisory_lock(1)", "pg_advisory_lock"),
        ("pg_advisory_xact_lock(1)", "pg_advisory_xact_lock"),
        ("pg_try_advisory_lock(1)", "pg_try_advisory_lock"),
        ("pg_notify('c', 'x')", "pg_notify"),
        ("pg_terminate_backend(1)", "pg_terminate_backend"),
        ("pg_cancel_backend(1)", "pg_cancel_backend"),
        ("pg_reload_conf()", "pg_reload_conf"),
        ("query_to_xml('select 1', true, true, '')", "query_to_xml"),
        ("table_to_xml('raw.pulses', true, true, '')", "table_to_xml"),
        ("database_to_xml(true, true, '')", "database_to_xml"),
        ("cursor_to_xml('c', 1, true, true, '')", "cursor_to_xml"),
        ("ts_stat('select 1')", "ts_stat"),
        ("nextval('s')", "nextval"),
        ("setval('s', 1)", "setval"),
        ("txid_current()", "txid_current"),
    ],
)
def test_side_effect_function_is_refused(call: str, name: str) -> None:
    assert _reason(f"select {call}") == f"function not allowed: {name}"


@pytest.mark.parametrize(
    "sql",
    [
        pytest.param("select pg_catalog.pg_sleep(1)", id="pg_sleep-schema-qualified"),
        pytest.param(
            "select * from pg_catalog.jsonb_array_elements('[]')", id="allowed-name-in-from"
        ),
        pytest.param(
            "select d.key from marts.mart_data_quality q "
            "cross join lateral pg_catalog.jsonb_each_text(q.tlp_distribution) d",
            id="allowed-name-in-lateral",
        ),
    ],
)
def test_schema_qualified_function_is_refused(sql: str) -> None:
    assert _reason(sql) == "schema-qualified function calls are not allowed"


@pytest.mark.parametrize(
    ("sql", "name"),
    [
        pytest.param("select tag, user from marts.mart_threat_tags", "user", id="user"),
        pytest.param("select current_role", "current_role", id="current_role"),
        # A function from Postgres 16 on.
        pytest.param("select system_user", "system_user", id="system_user"),
        pytest.param("select USER", "user", id="upper-case"),
        pytest.param("select 1 where user = 'a'", "user", id="in-where"),
        # The label is a name; ORDER BY's user is the function, not the label.
        pytest.param(
            "select tag as user from marts.mart_threat_tags order by user",
            "user",
            id="order-by-a-label",
        ),
        pytest.param(
            "select count(*) over (partition by current_role) from marts.mart_threat_tags",
            "current_role",
            id="in-a-window",
        ),
        pytest.param(
            "with c as (select (select array[user]) as a) select a from c", "user", id="nested"
        ),
        pytest.param("select user::text", "user", id="before-a-cast"),
        pytest.param("select coalesce(all user)", "user", id="after-an-all-sqlglot-drops"),
        # Postgres's error names the role: unit "analyst_login" not recognized.
        pytest.param("select date_part(user, now())", "user", id="as-a-date_part-unit"),
        # sqlglot writes this one as the string 'USER'.
        pytest.param("select date_trunc(user, now())", "user", id="as-a-date_trunc-unit"),
        # The row cap replaces this count.
        pytest.param(
            "select tag from marts.mart_threat_tags limit length(user)",
            "user",
            id="in-a-replaced-limit",
        ),
        # An unquoted name in FROM is the function too, not the CTE.
        pytest.param('with "user" as (select 1) select * from user', "user", id="in-from"),
        pytest.param(
            'with "current_user" as (select 1) select * from current_user',
            "current_user",
            id="current_user-in-from",
        ),
        pytest.param(
            'with "session_user" as (select 1) select * from session_user',
            "session_user",
            id="session_user-in-from",
        ),
    ],
)
def test_login_role_name_is_refused(sql: str, name: str) -> None:
    assert _reason(sql) == f"function not allowed: {name}"


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        pytest.param('select 1 as "user"', 'SELECT 1 AS "user"', id="quoted-label"),
        pytest.param(
            'select "user" from (select 1 as "user") t',
            'SELECT "user" FROM (SELECT 1 AS "user") AS t',
            id="quoted-column",
        ),
        pytest.param(
            'select t.user, t.current_role, t.system_user from (select 1 as "user") t',
            'SELECT t.user, t.current_role, t.system_user FROM (SELECT 1 AS "user") AS t',
            id="qualified-columns",
        ),
        pytest.param(
            'with "user" as (select 1 as a) select a from "user"',
            'WITH "user" AS (SELECT 1 AS a) SELECT a FROM "user"',
            id="quoted-cte",
        ),
        pytest.param(
            "select 1 as user, 2 as current_user",
            "SELECT 1 AS user, 2 AS current_user",
            id="labels",
        ),
        pytest.param("select 1 user", "SELECT 1 AS user", id="label-without-as"),
        pytest.param(
            "select 'user', $$user$$ /* user */", "SELECT 'user', 'user'", id="string-and-comment"
        ),
        # Postgres folds only ASCII letters, so a long s makes another name.
        pytest.param(
            'select u\u017fer from (select 1 as "u\u017fer") t',
            'SELECT u\u017fer FROM (SELECT 1 AS "u\u017fer") AS t',
            id="long-s",
        ),
    ],
)
def test_login_role_word_that_is_a_name_is_accepted(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == f"{rendering} {_CAPPED}"


def test_function_in_from_is_refused_with_a_function_reason() -> None:
    assert _reason("select * from pg_ls_dir('.')") == "function not allowed: pg_ls_dir"


@pytest.mark.parametrize(
    ("sql", "name"),
    [
        # sqlglot drops a surplus argument as it parses, so the rendering would run
        # without it; a dropped interval would also cancel, in rule 9's comparison,
        # one that only the rendering has.
        pytest.param(
            "select string_agg(created, 'YYYY', interval '1.5 hour', 1), interval $$1.5$$ hour "
            "from marts.mart_top_pulses",
            "string_agg",
            id="string_agg-beside-a-dollar-quoted-interval",
        ),
        pytest.param(
            "select string_agg(tag, ',', 1, 2) from marts.mart_threat_tags",
            "string_agg",
            id="string_agg",
        ),
        pytest.param(
            "select * from (values (interval $$1.5$$ hour) "
            "limit extract(day from now(interval '1.5 hour'))::int) t",
            "now",
            id="now-in-an-inner-limit",
        ),
        pytest.param(
            "select now() - interval $$1.5$$ hour, now(interval '1.5 hour')",
            "now",
            id="now-beside-a-dollar-quoted-interval",
        ),
        pytest.param(
            "select now() - interval $$1.5$$ hour from marts.mart_top_pulses "
            "limit length(ltrim('a', 'b', interval '1.5 hour'))",
            "ltrim",
            id="ltrim-in-the-outer-limit",
        ),
        pytest.param(
            "select now() - interval $$1.5$$ hour from marts.mart_top_pulses "
            "fetch first (length(rtrim('a', 'b', interval '1.5 hour'))) rows only",
            "rtrim",
            id="rtrim-in-a-fetch-count",
        ),
        pytest.param(
            "select now(-1) over (partition by tag order by tag "
            "rows between 1 preceding and current row) from marts.mart_threat_tags",
            "now",
            id="now-as-a-window-function",
        ),
        # sqlglot reads left's third argument as a flag and rewrites the second.
        pytest.param(
            "select left(tag, -2, 1) from marts.mart_threat_tags", "left", id="left-third-argument"
        ),
        pytest.param("select round(1.234, 2, 3)", "round", id="round"),
        # A name Postgres doesn't have, which sqlglot writes as STRING_AGG.
        pytest.param(
            "select GROUP_CONCAT(tag, ',', interval '1.5 hour'), interval $$1.5$$ hour "
            "from marts.mart_threat_tags",
            "group_concat",
            id="another-spelling-of-string_agg",
        ),
        # substring's keyword form takes one FROM and one FOR, and no comma.
        pytest.param(
            "select substring('a', 1 for interval '1.5 hour'), interval $$1.5$$ hour",
            "substring",
            id="substring-for-after-a-comma",
        ),
        pytest.param(
            "select substring('a', 1, 2 from interval '1.5 hour'), interval $$1.5$$ hour",
            "substring",
            id="substring-from-after-a-comma",
        ),
        pytest.param(
            "select substring('a' from interval '1.5 hour' from 1), interval $$1.5$$ hour",
            "substring",
            id="substring-from-twice",
        ),
        # sqlglot looks a name up in upper case, where these letters are I, S and ST.
        pytest.param(
            "select ltr\N{LATIN SMALL LETTER DOTLESS I}m('a','b',interval '1.5 hour'), "
            "interval $$1.5$$ hour",
            "ltrim",
            id="ltrim-with-a-dotless-i",
        ),
        pytest.param(
            "select \N{LATIN SMALL LETTER LONG S}tring_agg(tag, ',', interval '1.5 hour'), "
            "interval $$1.5$$ hour from marts.mart_threat_tags",
            "string_agg",
            id="string_agg-with-a-long-s",
        ),
        pytest.param(
            "select \N{LATIN SMALL LIGATURE ST}ring_agg(tag, ',', interval '1.5 hour'), "
            "interval $$1.5$$ hour from marts.mart_threat_tags",
            "string_agg",
            id="string_agg-with-an-st-ligature",
        ),
        # A function that takes no argument has none to order.
        pytest.param(
            "select now(order by interval '1.5 hour'), interval $$1.5$$ hour",
            "now",
            id="now-with-an-order-by",
        ),
        pytest.param(
            "select now( order by tag, interval '1.5 hour'), interval $$1.5$$ hour "
            "from marts.mart_top_pulses",
            "now",
            id="now-with-an-order-by-of-two",
        ),
        # Only the quoted name is a function Postgres calls with two arguments, and
        # sqlglot would write a column there as the unit.
        pytest.param("select extract('year', now())", "extract", id="extract-with-a-comma"),
        pytest.param(
            'select "extract"(tag, created) from marts.mart_top_pulses',
            "extract",
            id="quoted-extract-of-a-column-unit",
        ),
        pytest.param("select \"position\"('abc', 'b')", "position", id="quoted-position"),
        # An ORDER BY inside a nested query belongs to that query, not to the call.
        pytest.param(
            "select ltrim((select tag from marts.mart_threat_tags order by tag limit 1), 'b', "
            "interval '1.5 hour'), interval $$1.5$$ hour",
            "ltrim",
            id="ltrim-of-a-query-with-an-order-by",
        ),
        # A subscript's "]" closes, so the commas after it split the arguments.
        pytest.param(
            "select round((array[1.5, 2.5])[1], 2, 3)", "round", id="round-after-a-subscript"
        ),
    ],
)
def test_call_with_too_many_arguments_is_refused(sql: str, name: str) -> None:
    assert _reason(sql) == f"too many arguments to {name}"


# Each function in the guard's table, called with the most arguments it takes.
_FULL_CALLS = {
    "abs": "abs(-1)",
    "age": "age(now(), created)",
    "array_agg": "array_agg(tag order by tag, created)",
    "arrayagg": "arrayagg(tag)",
    "avg": "avg(pulse_count)",
    "bool_and": "bool_and(in_kev)",
    "bool_or": "bool_or(in_kev)",
    "booland_agg": "booland_agg(in_kev)",
    "boolor_agg": "boolor_agg(in_kev)",
    "btrim": "btrim(tag, 'a')",
    "ceil": "ceil(1.5)",
    "ceiling": "ceiling(1.5)",
    "char_length": "char_length(tag)",
    "character_length": "character_length(tag)",
    "charindex": "charindex('a', tag)",
    "count": "count(distinct tag) filter (where tag in ('a', 'b'))",
    "current_date": "current_date",
    "current_timestamp": "current_timestamp(0)",
    "date_from_parts": "date_from_parts(2024, 1, 31)",
    "date_part": "date_part('day', created)",
    "date_to_date_str": "date_to_date_str(created)",
    "date_trunc": "date_trunc('day', created, 'UTC')",
    "datefromparts": "datefromparts(2024, 1, 31)",
    "every": "every(in_kev)",
    "exploding_generate_series": "exploding_generate_series(1, 5, 1, 'UTC')",
    "extract": "extract(epoch from created)",
    "first_value": "first_value(tag) over (partition by tag, created order by tag, created)",
    "floor": "floor(1.5)",
    "generate_series": "generate_series(created, now(), interval '1 day', 'UTC')",
    "group_concat": "group_concat(tag, ',')",
    "instr": "instr(tag, 'a')",
    "json_extract": "json_extract(top_types, '$.a')",
    "json_extract_scalar": "json_extract_scalar(top_types, '$.a')",
    "jsonb_agg": "jsonb_agg(tag)",
    "jsonb_array_elements": "jsonb_array_elements(top_types)",
    "jsonb_array_elements_text": "jsonb_array_elements_text(top_types)",
    "jsonb_array_length": "jsonb_array_length(top_types)",
    "jsonb_each": "jsonb_each(top_types)",
    "jsonb_each_text": "jsonb_each_text(top_types)",
    "jsonb_object_keys": "jsonb_object_keys(top_types)",
    "jsonb_typeof": "jsonb_typeof(top_types)",
    "lag": "lag(tag, 1, 'x') over (order by tag)",
    "last_value": "last_value(tag) over (order by tag, created)",
    "lcase": "lcase(tag)",
    "lead": "lead(tag, 1, 'x') over (order by tag)",
    "left": "left(tag, 2)",
    "len": "len(tag, 'UTF8')",
    "length": "length(tag, 'UTF8')",
    "locate": "locate('a', tag)",
    "logical_and": "logical_and(in_kev)",
    "logical_or": "logical_or(in_kev)",
    "lower": "lower(tag)",
    "ltrim": "ltrim(tag, 'a')",
    "make_date": "make_date(2024, 1, 31)",
    "max": "max(coalesce(pulse_count, 1, 2))",
    "min": "min((select 1 order by 1, 1))",
    "mod": "mod(5, 3)",
    "now": "now()",
    "ntile": "ntile(4) over (order by tag)",
    "nullif": "nullif(tag, 'a')",
    "percentile_cont": "percentile_cont(array[0.5, 0.9]) within group (order by pulse_count)",
    "percentile_disc": "percentile_disc(0.5) within group (order by pulse_count)",
    "position": "position('a' in tag)",
    "pow": "pow(2, 3)",
    "power": "power(2, 3)",
    "regexp_i_like": "regexp_i_like(tag, 'a')",
    "regexp_like": "regexp_like(tag, 'a', 'i')",
    "replace": "replace(tag, 'a', 'b')",
    "right": "right(tag, 2)",
    "round": "round(1.234, 2)",
    "row_number": "row_number() over (partition by tag, created)",
    "rtrim": "rtrim(tag, 'a')",
    "split_part": "split_part(tag, '-', 1)",
    "sqrt": "sqrt(4)",
    "str_position": "str_position(tag, 'a')",
    "string_agg": "string_agg(tag, ',' order by tag, created)",
    "strpos": "strpos(tag, 'a')",
    "substr": "substr(tag, 1, 2)",
    "substring": "substring(tag, 1, 2)",
    "sum": "sum(pulse_count)",
    "time_to_time_str": "time_to_time_str(created)",
    "timestamp_trunc": "timestamp_trunc(created, day, 'UTC')",
    "to_char": "to_char(created, 'YYYY')",
    "trim": "trim(tag, 'a')",
    "trunc": "trunc(1.234, 2)",
    "truncate": "truncate(1.234, 2)",
    "ts_or_ds_to_date_str": "ts_or_ds_to_date_str(created)",
    "ucase": "ucase(tag)",
    "upper": "upper(tag)",
}


def test_every_function_with_a_maximum_has_a_full_call() -> None:
    assert _FULL_CALLS.keys() == guard._MAX_ARGUMENTS.keys()


@pytest.mark.parametrize("call", _FULL_CALLS.values(), ids=_FULL_CALLS.keys())
def test_call_with_the_most_arguments_is_accepted(call: str) -> None:
    _accepted(f"select {call} from marts.mart_top_pulses")


@pytest.mark.parametrize(("name", "call"), _FULL_CALLS.items(), ids=_FULL_CALLS.keys())
def test_call_with_one_argument_more_is_refused(name: str, call: str) -> None:
    # Counted from the full call, not from the table, so a wrong maximum fails here.
    # sqlglot itself refuses some of these calls, so the count is checked alone too.
    tokens = Dialect.get_or_raise("postgres").tokenize(call)
    full = guard._arguments(tokens, 1) if len(tokens) > 1 else []
    sql = f"select {name}({', '.join(['1'] * (len(full) + 1))})"
    with pytest.raises(guard._Refused, match=f"^too many arguments to {name}$"):
        guard._check_written(sql, exp.select())
    _reason(sql)


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        # Commas in an array, a subquery or a keyword form don't split arguments, and
        # these functions take any number of them.
        (
            "select coalesce(tag, 'a', 'b', 'c') from marts.mart_threat_tags",
            f"SELECT COALESCE(tag, 'a', 'b', 'c') FROM marts.mart_threat_tags {_CAPPED}",
        ),
        ("select greatest(1, 2, 3, 4)", f"SELECT GREATEST(1, 2, 3, 4) {_CAPPED}"),
        (
            "select substring(tag from 1 for 2) from marts.mart_threat_tags",
            f"SELECT SUBSTRING(tag FROM 1 FOR 2) FROM marts.mart_threat_tags {_CAPPED}",
        ),
        (
            "select substring('a', case when 1 is distinct from 2 then 1 end)",
            "SELECT SUBSTRING('a' FROM CASE WHEN 1 IS DISTINCT FROM 2 THEN 1 END) " + _CAPPED,
        ),
        (
            "select trim(leading 'b' from 'a')",
            f"SELECT TRIM(LEADING 'b' FROM 'a') {_CAPPED}",
        ),
        # A CTE or a table alias with a column list isn't a call.
        (
            "with round(a, b, c) as (select 1, 2, 3) select a from round",
            f"WITH round(a, b, c) AS (SELECT 1, 2, 3) SELECT a FROM round {_CAPPED}",
        ),
        (
            "select * from (values (1, 2, 3)) length(a, b, c)",
            f"SELECT * FROM (VALUES (1, 2, 3)) AS length(a, b, c) {_CAPPED}",
        ),
        ("select 1::numeric(10, 2)", f"SELECT CAST(1 AS DECIMAL(10, 2)) {_CAPPED}"),
        (
            "select row_number() over (order by tag) from marts.mart_threat_tags",
            f"SELECT ROW_NUMBER() OVER (ORDER BY tag) FROM marts.mart_threat_tags {_CAPPED}",
        ),
        # The function Postgres has under the quoted name.
        (
            "select \"extract\"('year', now())",
            f"SELECT EXTRACT('year' FROM CURRENT_TIMESTAMP) {_CAPPED}",
        ),
    ],
)
def test_commas_that_are_not_surplus_arguments_are_accepted(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


def test_call_the_rendering_writes_with_too_many_arguments_is_refused() -> None:
    # sqlglot reads the comma as LIMIT's own and writes STRING_AGG(1, ',' LIMIT 98765, 1).
    assert _reason("select string_agg(1 limit 98765, 1) from marts.mart_top_pulses") == (
        "rendering is not stable: too many arguments to string_agg"
    )


@pytest.mark.parametrize(
    "sql",
    [
        pytest.param(
            "select regexp_like('a','a',interval '1.5 hour'), interval $$1.5$$ hour", id="interval"
        ),
        pytest.param("select regexp_like('ab', 'a b', 'x')", id="another-flag"),
        pytest.param("select regexp_like(tag, 'a', tag) from marts.mart_threat_tags", id="column"),
        pytest.param(
            "select regexp_like(tag, tag, tag order by interval '1.5 hour'), "
            "interval $$1.5$$ hour from marts.mart_top_pulses",
            id="column-and-an-order-by",
        ),
        # sqlglot keeps neither of these, though each is an i to Postgres.
        pytest.param("select regexp_like('a', 'A', $$i$$)", id="dollar-quoted-flag"),
        pytest.param("select regexp_like('a', 'A', ('i'))", id="parenthesized-flag"),
    ],
)
def test_regexp_like_flag_that_the_rendering_drops_is_refused(sql: str) -> None:
    assert _reason(sql) == "regexp_like flag must be i or c"


@pytest.mark.parametrize(
    ("flag", "operator"),
    [("", "~"), (", 'i'", "~*"), (", 'c'", "~"), (", 'ic'", "~"), (", 'ci'", "~*")],
    ids=["none", "i", "c", "ic", "ci"],
)
def test_regexp_like_case_flag_is_accepted(flag: str, operator: str) -> None:
    # The last of the two letters wins, in Postgres as in the rendering.
    assert _accepted(f"select regexp_like(tag, '^a'{flag}) from marts.mart_threat_tags").sql == (
        f"SELECT tag {operator} '^a' FROM marts.mart_threat_tags {_CAPPED}"
    )


@pytest.mark.parametrize(
    "sql",
    [
        # Postgres reads the renderings tag ~ 'a' || 'b' as (tag ~ 'a') || 'b', and
        # 'x' || tag ~ 'a' as ('x' || tag) ~ 'a'.
        pytest.param(
            "select regexp_like(tag, 'a' || 'b') from marts.mart_threat_tags", id="pattern"
        ),
        pytest.param(
            "select regexp_like(tag, 'a' || 'b', 'i') from marts.mart_threat_tags",
            id="pattern-with-a-flag",
        ),
        pytest.param(
            "select regexp_like(tag, tag || 'b') from marts.mart_threat_tags",
            id="pattern-with-a-column",
        ),
        pytest.param(
            "select regexp_like(tag, top_types ->> 'k') "
            "from marts.mart_threat_tags, marts.brief_input",
            id="pattern-with-a-json-operator",
        ),
        pytest.param(
            "select 'x' || regexp_like(tag, 'a') from marts.mart_threat_tags",
            id="right-of-a-concatenation",
        ),
        pytest.param(
            "select 'x' || \"regexp_like\"(tag, 'a') from marts.mart_threat_tags",
            id="quoted-name",
        ),
        # regexp_i_like renders as ~*, which groups as ~ does.
        pytest.param(
            "select 'x' || regexp_i_like(tag, 'a') from marts.mart_threat_tags",
            id="case-blind-call-right-of-a-concatenation",
        ),
        # Postgres rejects each of these texts, a boolean where it takes a number or
        # text, while each rendering groups another way: 1 + tag ~ 'a' is
        # (1 + tag) ~ 'a', and tag = 'x' ~ 'a' is tag = ('x' ~ 'a').
        pytest.param(
            "select 1 + regexp_like(tag, 'a') from marts.mart_threat_tags",
            id="right-of-a-tighter-operator",
        ),
        pytest.param(
            "select regexp_like(tag, 'a') * 2 from marts.mart_threat_tags",
            id="left-of-a-tighter-operator",
        ),
        pytest.param(
            "select regexp_like(tag, 'a')[1] from marts.mart_threat_tags", id="subscripted"
        ),
        pytest.param(
            "select regexp_like(tag = 'x', 'a') from marts.mart_threat_tags",
            id="subject-with-a-looser-operator",
        ),
        pytest.param(
            "select regexp_like(tag, 'a' = 'b') from marts.mart_threat_tags",
            id="pattern-with-a-looser-operator",
        ),
        # A cast after the call keeps the call's grouping, not its pattern's:
        # CAST(tag ~ 'a' || 'b' AS TEXT).
        pytest.param(
            "select regexp_like(tag, 'a' || 'b')::text from marts.mart_threat_tags",
            id="pattern-before-a-cast",
        ),
        # Each other operator the check reads, once, in a place sqlglot parses it:
        # tighter ones after the call, same-level ones in the pattern or before the
        # call, and looser ones in the first argument. Postgres rejects each text (a
        # boolean where it takes a number, text or a JSON key), so these pin the
        # check's operator sets, not a rendering that would run. (&, |, #, #>, #>>,
        # @>, <@ and && never get here: their nodes aren't on the allow-list.)
        *(
            pytest.param(
                f"select {call} from marts.mart_threat_tags, marts.brief_input",
                id=f"operator-{name}",
            )
            for name, call in (
                ("minus-after", "regexp_like(tag, 'a') - 2"),
                ("divide-after", "regexp_like(tag, 'a') / 2"),
                ("modulo-after", "regexp_like(tag, 'a') % 2"),
                ("power-after", "regexp_like(tag, 'a') ^ 2"),
                ("match-in-the-pattern", "regexp_like(tag, 'a' ~ 'b')"),
                ("case-blind-match-in-the-pattern", "regexp_like(tag, 'a' ~* 'b')"),
                ("json-arrow-before", "top_types -> regexp_like(tag, 'a')"),
                ("json-text-arrow-before", "top_types ->> regexp_like(tag, 'a')"),
                ("not-equal-in-the-subject", "regexp_like(tag <> 'x', 'a')"),
                ("less-in-the-subject", "regexp_like(tag < 'x', 'a')"),
                ("greater-in-the-subject", "regexp_like(tag > 'x', 'a')"),
                ("at-most-in-the-subject", "regexp_like(tag <= 'x', 'a')"),
                ("at-least-in-the-subject", "regexp_like(tag >= 'x', 'a')"),
                ("like-in-the-subject", "regexp_like(tag like 'x', 'a')"),
                ("ilike-in-the-subject", "regexp_like(tag ilike 'x', 'a')"),
                ("in-in-the-subject", "regexp_like(tag in ('x'), 'a')"),
                # sqlglot reads BETWEEN without AND before a parenthesis.
                ("between-in-the-subject", "regexp_like(pulse_count between 1 (5), 'a')"),
                ("is-in-the-subject", "regexp_like(tag is null, 'a')"),
                ("isnull-in-the-subject", "regexp_like(tag isnull, 'a')"),
                ("notnull-in-the-subject", "regexp_like(tag notnull, 'a')"),
                ("not-in-the-subject", "regexp_like(not tag, 'a')"),
                ("and-in-the-subject", "regexp_like(tag and true, 'a')"),
                ("or-in-the-subject", "regexp_like(tag or true, 'a')"),
            )
        ),
    ],
)
def test_regexp_like_the_rendering_regroups_is_refused(sql: str) -> None:
    assert _reason(sql) == "rendering regroups regexp_like: add parentheses"


@pytest.mark.parametrize(
    ("call", "rendering"),
    [
        # || and ~ share a level, read left to right; = and NOT bind looser.
        ("regexp_like(tag || 'x', 'a')", "tag || 'x' ~ 'a'"),
        ("regexp_like(tag, 'a') || 'x'", "tag ~ 'a' || 'x'"),
        ("regexp_like(tag, ('a' || 'b'))", "tag ~ ('a' || 'b')"),
        ("not regexp_like(tag, 'a')", "NOT tag ~ 'a'"),
        ("regexp_like(tag, 'a') = true", "tag ~ 'a' = TRUE"),
        ("regexp_like(tag, 'a')::text", "CAST(tag ~ 'a' AS TEXT)"),
        ("regexp_like(tag, lower('A'))", "tag ~ LOWER('A')"),
        ("'x' || (tag ~ 'a')", "'x' || (tag ~ 'a')"),
        # Operators inside a CASE, a call or a bracket stay there.
        (
            "regexp_like(tag, case when pulse_count = 1 then 'a' end)",
            "tag ~ CASE WHEN pulse_count = 1 THEN 'a' END",
        ),
        ("regexp_like(tag, coalesce(tag, 'a' || 'b'))", "tag ~ COALESCE(tag, 'a' || 'b')"),
        # + binds tighter than ~, in Postgres as in the rendering.
        ("regexp_like(tag, tag + 1)", "tag ~ tag + 1"),
        # A :: cast right after the call binds before any operator next to it, and
        # sqlglot writes it CAST(tag ~ 'a' AS T).
        ("sum(1 + regexp_like(tag, 'a')::int)", "SUM(1 + CAST(tag ~ 'a' AS INT))"),
        (
            "regexp_like(tag, 'a')::int + regexp_like(tag, 'b')::int",
            "CAST(tag ~ 'a' AS INT) + CAST(tag ~ 'b' AS INT)",
        ),
        ("'x' || regexp_like(tag, 'a')::text", "'x' || CAST(tag ~ 'a' AS TEXT)"),
        ("100 - regexp_like(tag, 'a')::int", "100 - CAST(tag ~ 'a' AS INT)"),
        ("2 * regexp_like(tag, 'a')::int", "2 * CAST(tag ~ 'a' AS INT)"),
        ("-regexp_like(tag, 'a')::int", "-CAST(tag ~ 'a' AS INT)"),
    ],
    ids=[
        "concatenated-subject",
        "left-of-a-concatenation",
        "parenthesized-pattern",
        "not",
        "comparison",
        "cast",
        "function-pattern",
        "parenthesized-operator-right-of-a-concatenation",
        "case-pattern",
        "call-pattern",
        "pattern-with-a-tighter-operator",
        "cast-right-of-a-tighter-operator-in-a-call",
        "cast-on-both-sides-of-a-tighter-operator",
        "cast-right-of-a-concatenation",
        "cast-right-of-a-minus",
        "cast-right-of-a-times",
        "cast-after-a-unary-minus",
    ],
)
def test_regexp_like_the_rendering_groups_alike_is_accepted(call: str, rendering: str) -> None:
    assert _accepted(f"select {call} from marts.mart_threat_tags").sql == (
        f"SELECT {rendering} FROM marts.mart_threat_tags {_CAPPED}"
    )


@pytest.mark.parametrize(
    "sql",
    [
        pytest.param("select * from (from raw.pulses values (1)) t(a)", id="table"),
        pytest.param("from raw.pulses values (1)", id="whole-query"),
        pytest.param("select * from (from pg_shadow values (1)) t(a)", id="catalog-table"),
        pytest.param(
            "select * from (from (select interval '1.5 hour') x values (1)) t(a), "
            "(select interval $$1.5$$ hour) s",
            id="interval",
        ),
        pytest.param("select 1 union all from raw.pulses values (1)", id="after-union-all"),
        pytest.param("with x as (from raw.pulses values (1)) select * from x", id="in-a-cte"),
        pytest.param("from values (1) values (2)", id="values-twice"),
        # sqlglot reads the query there with no parentheses of its own too.
        pytest.param("select * from from raw.pulses values (1)", id="after-from"),
        pytest.param(
            "select * from marts.mart_threat_tags t join from raw.pulses values (1) on true",
            id="after-join",
        ),
        pytest.param("select greatest(1, from raw.pulses values (1))", id="as-an-argument"),
        pytest.param(
            "select interval $$1.5$$ hour, * "
            "from from (select interval '1.5 hour') x (select tag from marts.mart_threat_tags) t",
            id="interval-after-from",
        ),
        # The same before a parenthesized query and before TABLE.
        pytest.param(
            "select * from (from raw.pulses t (select 1)) x", id="before-a-parenthesized-query"
        ),
        pytest.param("from raw.pulses t table marts.mart_threat_tags", id="before-table"),
        pytest.param(
            "with x as (select 1) from raw.pulses t table marts.mart_threat_tags",
            id="before-table-after-with",
        ),
        pytest.param("select 1 except from raw.pulses values (1)", id="after-except"),
        pytest.param("select 1 intersect from raw.pulses values (1)", id="after-intersect"),
        pytest.param("select * from lateral from raw.pulses values (1)", id="after-lateral"),
        # A SELECT, or a set operator's word after a dot, inside the leading FROM
        # doesn't end it.
        pytest.param(
            "select * from (from raw.pulses, select 1 as a values (1)) t(a)",
            id="select-inside-the-from",
        ),
        pytest.param(
            "select * from (from pg_shadow, select 1 as a values (1)) t(a)",
            id="select-inside-the-from-of-a-catalog-table",
        ),
        pytest.param(
            "select * from (from raw.pulses r join raw.pulses s on r.union values (1)) t(a)",
            id="name-after-a-dot-inside-the-from",
        ),
        pytest.param(
            "select * from (from (select interval '1.5 hour') x, select 1 as a values (1)) t(a), "
            "(select interval $$1.5$$ hour) s",
            id="interval-beside-a-select-inside-the-from",
        ),
        # OUTER APPLY and CROSS APPLY are joins to sqlglot.
        pytest.param(
            "select * from marts.mart_threat_tags t outer apply from raw.pulses r (select 1) u",
            id="after-outer-apply",
        ),
        pytest.param(
            "select * from marts.mart_threat_tags t outer apply with x as (select 1) "
            "from raw.pulses r table marts.mart_threat_tags",
            id="after-outer-apply-and-with",
        ),
        pytest.param(
            "select * from marts.mart_threat_tags t cross apply from raw.pulses values (1)",
            id="after-cross-apply",
        ),
        pytest.param(
            "select * from marts.mart_threat_tags t, from raw.pulses values (1)",
            id="after-a-comma-between-tables",
        ),
        # STRAIGHT_JOIN is a join to sqlglot with no JOIN after it.
        pytest.param(
            "select * from marts.mart_threat_tags t straight_join from raw.pulses values (1)",
            id="after-straight-join",
        ),
        pytest.param(
            "select * from marts.mart_threat_tags t left straight_join from raw.pulses values (1)",
            id="after-left-straight-join",
        ),
        # sqlglot drops an ALL before a function's argument, so the FROM after it starts
        # a query, or comes right after a comma.
        pytest.param("select exists(all from pg_shadow values (1)) as x", id="after-all-in-exists"),
        pytest.param("select count(all from pg_shadow values (1))", id="after-all-in-count"),
        pytest.param(
            "select coalesce(all from information_schema.tables values (1))",
            id="after-all-in-coalesce",
        ),
        pytest.param(
            "select exists(all from marts.mart_threat_tags values (1)) as x",
            id="after-all-in-exists-with-a-mart",
        ),
        pytest.param("select max(all from pg_catalog.pg_authid values (1))", id="after-all-in-max"),
        pytest.param(
            "select exists(all from raw.pulses r join pg_shadow p on true values (1)) as x",
            id="after-all-with-a-join",
        ),
        pytest.param(
            "select coalesce(1, all from pg_shadow values (1))", id="after-a-comma-and-all"
        ),
        # A ")" right after an AS with no name closes its parenthesis.
        pytest.param(
            "with x as (select 1 as) from marts.mart_threat_tags select tag",
            id="after-a-cte-that-ends-in-a-dangling-as",
        ),
        pytest.param(
            "select * from (with x as (select 1 as) from marts.mart_threat_tags select tag) s",
            id="after-a-cte-that-ends-in-a-dangling-as-in-a-subquery",
        ),
        pytest.param(
            "with x as (select 1 as), y as (select 2 as) from marts.mart_threat_tags select tag",
            id="after-two-ctes-that-end-in-a-dangling-as",
        ),
        pytest.param(
            "with x as (select tag from marts.mart_threat_tags as) "
            "from marts.mart_top_pulses select name",
            id="after-a-cte-whose-table-ends-in-a-dangling-as",
        ),
        # sqlglot reads a comma after any clause as a join, and Postgres takes no FROM
        # right after a comma, not even a select list's own.
        pytest.param(
            "select 1 as a where true, from raw.pulses r (select 1) u",
            id="after-a-comma-after-where",
        ),
        pytest.param(
            "select * from (select 1 as a where true, "
            "from raw.pulses r join pg_shadow p on true (select 1) u) s",
            id="after-a-comma-after-where-with-a-catalog-table",
        ),
        pytest.param(
            "with x as (select 1 as a having true, from raw.pulses r (select 1) u) select * from x",
            id="after-a-comma-after-having",
        ),
        pytest.param(
            "select * from (select 1 as a fetch first 1 rows only, "
            "from raw.pulses r (select 1) u) s",
            id="after-a-comma-after-fetch",
        ),
        pytest.param(
            "select 1 as a offset 0, from raw.pulses r (select 1) u",
            id="after-a-comma-after-offset",
        ),
        pytest.param(
            "select * from marts.mart_threat_tags t, "
            "select 1 as a where true, from raw.pulses values (1)",
            id="after-a-comma-after-a-select-where-a-table-goes",
        ),
        pytest.param(
            "select tag, from marts.mart_threat_tags", id="comma-before-the-select-list-from"
        ),
        # sqlglot drops an AS with no name after it; the comma is still a comma.
        pytest.param(
            "select * from marts.mart_threat_tags as, from raw.pulses values (1)",
            id="after-a-comma-after-a-dangling-as",
        ),
        # sqlglot moves this FROM after the SELECT; Postgres has no such query.
        pytest.param("from marts.mart_threat_tags select tag", id="before-a-select"),
        pytest.param(
            "select * from (from marts.mart_threat_tags select tag) t",
            id="before-a-select-in-a-subquery",
        ),
    ],
)
def test_from_clause_that_the_rendering_drops_is_refused(sql: str) -> None:
    assert _reason(sql) == "rendering drops a FROM clause"


# sqlglot 30.40.0 drops a FROM after DISTINCT in ARG_MAX and its other names, too:
# arg_max(distinct from pg_shadow values (1)) parses as ARG_MAX(DISTINCT VALUES (1)).
# Rule 3 doesn't read it there; the allow-list refuses the function.
@pytest.mark.parametrize(
    "sql",
    [
        pytest.param("select arg_max(distinct from pg_shadow values (1))", id="arg_max"),
        pytest.param("select max_by(distinct from pg_shadow values (1))", id="max_by"),
    ],
)
def test_from_after_distinct_in_arg_max_is_refused_by_the_allow_list(sql: str) -> None:
    assert _reason(sql) == "function not allowed: ArgMax"


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        ("values (1)", f"VALUES (1) {_CAPPED}"),
        ("select * from (values (1)) t(a)", f"SELECT * FROM (VALUES (1)) AS t(a) {_CAPPED}"),
        (
            "select * from (values (1, 'a'), (2, 'b')) as t(a, b)",
            f"SELECT * FROM (VALUES (1, 'a'), (2, 'b')) AS t(a, b) {_CAPPED}",
        ),
        # These FROMs start no query.
        (
            "select trim(from 'a' || (select 'b'))",
            f"SELECT TRIM('a' || (SELECT 'b')) {_CAPPED}",
        ),
        (
            "select extract(epoch from now() - (select now()))",
            f"SELECT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP - (SELECT CURRENT_TIMESTAMP)) {_CAPPED}",
        ),
        (
            "select 1 as union from marts.mart_threat_tags where tag in (select 'a')",
            f"SELECT 1 AS union FROM marts.mart_threat_tags WHERE tag IN (SELECT 'a') {_CAPPED}",
        ),
        # A reserved word after AS or a dot is a name, and IS DISTINCT FROM's FROM is
        # an operator, so each query here starts with its SELECT.
        pytest.param(
            "select 1 as from from marts.mart_threat_tags where tag in (select 'abc')",
            f"SELECT 1 AS from FROM marts.mart_threat_tags WHERE tag IN (SELECT 'abc') {_CAPPED}",
            id="from-as-a-label",
        ),
        pytest.param(
            "select tag as from from marts.mart_threat_tags where pulse_count is distinct from 1",
            "SELECT tag AS from FROM marts.mart_threat_tags "
            f"WHERE pulse_count IS DISTINCT FROM 1 {_CAPPED}",
            id="from-as-a-label-and-is-distinct-from",
        ),
        *(
            pytest.param(
                f"select t.{word} from (select 1 as {word}) t where 1 in (select 1)",
                f"SELECT t.{word} FROM (SELECT 1 AS {word}) AS t WHERE 1 IN (SELECT 1) {_CAPPED}",
                id=f"{word}-after-a-dot",
            )
            for word in ("union", "except", "intersect", "from")
        ),
        pytest.param(
            "select 1 union (select 2) limit case when 1 is distinct from 2 then (select 1) "
            "else 1 end",
            f"SELECT 1 UNION (SELECT 2) {_CAPPED}",
            id="is-distinct-from-after-a-set-operator",
        ),
        pytest.param(
            "select 1 union (select 2) limit case when 1 is not distinct from 2 then (select 1) "
            "else 1 end",
            f"SELECT 1 UNION (SELECT 2) {_CAPPED}",
            id="is-not-distinct-from-after-a-set-operator",
        ),
        # sqlglot reads EXCEPT after a star as a list of columns (Postgres rejects that
        # rendering), not a query.
        pytest.param(
            "select * except (tag) from marts.mart_threat_tags",
            f"SELECT * EXCEPT (tag) FROM marts.mart_threat_tags {_CAPPED}",
            id="except-after-a-star",
        ),
        pytest.param(
            "select t.* except (tag) from marts.mart_threat_tags t",
            f"SELECT t.* EXCEPT (tag) FROM marts.mart_threat_tags AS t {_CAPPED}",
            id="except-after-a-qualified-star",
        ),
        # Postgres has no APPLY keyword, and sqlglot reads one only after OUTER or CROSS.
        pytest.param(
            "select apply from (select 1 as apply) t",
            f"SELECT apply FROM (SELECT 1 AS apply) AS t {_CAPPED}",
            id="apply-as-a-column",
        ),
        # Nor STRAIGHT_JOIN, and sqlglot reads it as a name where its tree has no such join.
        pytest.param(
            "select tag straight_join from marts.mart_threat_tags",
            f"SELECT tag AS straight_join FROM marts.mart_threat_tags {_CAPPED}",
            id="straight-join-as-a-label",
        ),
        pytest.param(
            "select count(*) straight_join from marts.mart_threat_tags",
            f"SELECT COUNT(*) AS straight_join FROM marts.mart_threat_tags {_CAPPED}",
            id="straight-join-as-a-call-label",
        ),
        pytest.param(
            "select tag, pulse_count straight_join from marts.mart_threat_tags",
            f"SELECT tag, pulse_count AS straight_join FROM marts.mart_threat_tags {_CAPPED}",
            id="straight-join-as-the-second-label",
        ),
        pytest.param(
            "select straight_join from (select 1 as straight_join) t",
            f"SELECT straight_join FROM (SELECT 1 AS straight_join) AS t {_CAPPED}",
            id="straight-join-as-a-column",
        ),
        pytest.param(
            "select straight_join from (select 1 as straight_join) t where 1 in (select 1)",
            "SELECT straight_join FROM (SELECT 1 AS straight_join) AS t "
            f"WHERE 1 IN (SELECT 1) {_CAPPED}",
            id="straight-join-as-a-column-before-in",
        ),
        pytest.param(
            "with c as (select 1 as straight_join) select straight_join from c",
            f"WITH c AS (SELECT 1 AS straight_join) SELECT straight_join FROM c {_CAPPED}",
            id="straight-join-as-a-cte-column",
        ),
        pytest.param(
            "select trim(straight_join from tag) "
            "from (select 'a' as straight_join, 'abca' as tag) t",
            "SELECT TRIM(straight_join FROM tag) "
            f"FROM (SELECT 'a' AS straight_join, 'abca' AS tag) AS t {_CAPPED}",
            id="straight-join-in-trim",
        ),
        pytest.param(
            "select t.a, straight_join from (select 1 as a, 2 as straight_join) t",
            f"SELECT t.a, straight_join FROM (SELECT 1 AS a, 2 AS straight_join) AS t {_CAPPED}",
            id="straight-join-after-a-comma",
        ),
        pytest.param(
            "select * from (select tag straight_join from marts.mart_threat_tags) s",
            "SELECT * FROM (SELECT tag AS straight_join FROM marts.mart_threat_tags) AS s "
            f"{_CAPPED}",
            id="straight-join-as-a-label-in-a-subquery",
        ),
        pytest.param(
            "with c as (select tag straight_join from marts.mart_threat_tags) select * from c",
            "WITH c AS (SELECT tag AS straight_join FROM marts.mart_threat_tags) "
            f"SELECT * FROM c {_CAPPED}",
            id="straight-join-as-a-label-in-a-cte",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags "
            "where tag in (select tag straight_join from marts.mart_threat_tags)",
            "SELECT tag FROM marts.mart_threat_tags "
            f"WHERE tag IN (SELECT tag AS straight_join FROM marts.mart_threat_tags) {_CAPPED}",
            id="straight-join-as-a-label-in-in",
        ),
        # An ALL or DISTINCT a value follows starts no query.
        pytest.param(
            "select count(all tag) from marts.mart_threat_tags",
            f"SELECT COUNT(tag) FROM marts.mart_threat_tags {_CAPPED}",
            id="all-before-an-argument",
        ),
        pytest.param(
            "select count(distinct tag) from marts.mart_threat_tags",
            f"SELECT COUNT(DISTINCT tag) FROM marts.mart_threat_tags {_CAPPED}",
            id="distinct-before-an-argument",
        ),
        pytest.param(
            "select string_agg(distinct tag, ',') from marts.mart_threat_tags",
            f"SELECT STRING_AGG(DISTINCT tag, ',') FROM marts.mart_threat_tags {_CAPPED}",
            id="distinct-before-two-arguments",
        ),
        pytest.param(
            "with x as (select 1 as a) select a from x",
            f"WITH x AS (SELECT 1 AS a) SELECT a FROM x {_CAPPED}",
            id="cte-with-a-label",
        ),
    ],
)
def test_from_clause_that_the_rendering_keeps_is_accepted(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


@pytest.mark.parametrize(
    "sql",
    [
        # Postgres has no pipe operator; sqlglot folds the query before it into a CTE
        # and drops what the pipe's SELECT reads.
        pytest.param(
            "select tag from marts.mart_threat_tags |> select 1 from raw.pulses", id="select"
        ),
        pytest.param("select tag from marts.mart_threat_tags |> where tag = 'a'", id="where"),
    ],
)
def test_pipe_operator_is_refused(sql: str) -> None:
    assert _reason(sql) == "the pipe operator |> is not allowed"


_FRESHNESS = (
    "select b.bucket as freshness_bucket, coalesce(f.indicator_count, 0) as indicator_count "
    "from (values {rows}) as b(bucket) left join marts.mart_indicator_freshness f "
    "on f.freshness_bucket = b.bucket and f.type = 'IPv4'"
)


@pytest.mark.parametrize(
    "sql",
    [
        # Postgres takes no clause word right after a comma; sqlglot drops the comma
        # and attaches the clause to what came before (VALUES ... WHERE ('c')).
        pytest.param(
            _FRESHNESS.format(
                rows="('no_expiration'), ('expired'), ('expiring_le_30d'), where ('active_gt_30d')"
            ),
            id="where-in-a-values-list",
        ),
        pytest.param(
            _FRESHNESS.format(
                rows="('no_expiration'), ('expired'), ('expiring_le_30d'), fetch ('active_gt_30d')"
            ),
            id="fetch-in-a-values-list",
        ),
        pytest.param(
            _FRESHNESS.format(
                rows="('no_expiration'), ('expired'), ('expiring_le_30d'), having ('active_gt_30d')"
            ),
            id="having-in-a-values-list",
        ),
        pytest.param(
            "select b.bucket from (values ('a'), ('b'), where ('c')) as b(bucket)",
            id="where-in-a-short-values-list",
        ),
        pytest.param("values (1), where (2)", id="where-in-a-values-statement"),
        # sqlglot drops an AS with no name after it; the comma is still a comma.
        pytest.param("select 1 as, where true", id="where-after-a-dangling-as"),
        pytest.param("values (1) as, where (2)", id="where-after-a-dangling-as-in-values"),
        # Each clause word sqlglot reads there.
        *(
            pytest.param(
                f"select 1 as a from marts.mart_threat_tags, {clause}",
                id=f"before-{clause.split()[0]}",
            )
            for clause in (
                "where true",
                "group by 1",
                "having true",
                "order by 1",
                "fetch first 1 rows only",
                "union select 2",
                "except select 2",
                "intersect select 2",
            )
        ),
        # sqlglot reads LIMIT, OFFSET or WINDOW after a comma as a column; Postgres
        # takes none of them there, and main renders each as written.
        *(
            pytest.param(f"select tag, {word} from marts.mart_threat_tags", id=f"before-{word}")
            for word in ("limit", "offset", "window")
        ),
    ],
)
def test_comma_before_a_clause_word_is_refused(sql: str) -> None:
    assert _reason(sql) == "comma before a clause word"


@pytest.mark.parametrize(
    "sql",
    [
        # sqlglot supplies the count (FETCH FIRST ROWS ONLY keeps one row) or drops the
        # comma after the word (LIMIT ('b')); Postgres rejects each text.
        pytest.param(
            _FRESHNESS.format(
                rows="('no_expiration'), ('expired'), ('expiring_le_30d'), ('active_gt_30d') fetch "
            ),
            id="fetch-ending-a-values-list",
        ),
        pytest.param(
            _FRESHNESS.format(
                rows="('no_expiration'), ('expired'), ('expiring_le_30d') limit , ('active_gt_30d')"
            ),
            id="limit-before-a-comma-in-a-values-list",
        ),
        pytest.param(
            "select b.bucket from (values ('a'), ('b') fetch ) as b(bucket)",
            id="fetch-ending-a-short-values-list",
        ),
        pytest.param(
            "select b.bucket from (values ('a') limit , ('b')) as b(bucket)",
            id="limit-before-a-comma-in-a-short-values-list",
        ),
        pytest.param(
            "select * from (values (1), (2) limit , (3)) v(a)", id="limit-before-a-third-row"
        ),
        pytest.param("values (1) fetch", id="fetch-ending-a-values-statement"),
        # sqlglot reads a LIMIT or OFFSET with nothing after it as a column label.
        pytest.param("select 1 limit", id="limit-at-the-end"),
        pytest.param("select 1 offset", id="offset-at-the-end"),
        pytest.param("select 1 fetch;", id="fetch-before-the-semicolon"),
        pytest.param("select (select 1 offset) as x", id="offset-before-a-parenthesis"),
        pytest.param("select tag from marts.mart_threat_tags limit , 5", id="limit-before-a-comma"),
    ],
)
def test_limit_offset_or_fetch_without_a_count_is_refused(sql: str) -> None:
    assert _reason(sql) == "LIMIT, OFFSET or FETCH without a count"


@pytest.mark.parametrize(
    "sql",
    [
        # Postgres rejects LIMIT a, b; sqlglot runs a query's as LIMIT b OFFSET a.
        pytest.param("select tag from marts.mart_threat_tags limit 1, 2", id="two-numbers"),
        # sqlglot reads in as the count, which the outer cap then replaces.
        pytest.param("select tag from marts.mart_threat_tags limit 5, in", id="in-as-the-count"),
        pytest.param("select tag from marts.mart_threat_tags limit 1+1, 2", id="an-expression"),
        pytest.param(
            "select * from (select tag from marts.mart_threat_tags limit 1, 2) s",
            id="in-a-subquery",
        ),
        pytest.param("values (1), (2) limit 1, 2", id="after-values"),
        pytest.param("select exists(select 1 limit 1, 2)", id="in-a-query-in-a-call"),
        # In a call's argument sqlglot keeps it as written; Postgres takes no LIMIT there.
        pytest.param("select coalesce(tag limit 1, 2) from marts.mart_threat_tags", id="in-a-call"),
        # A subscript's "]" closes, so the comma is at the LIMIT's depth.
        pytest.param(
            "select tag from marts.mart_threat_tags limit (array[1, 2])[1], 2",
            id="after-a-subscripted-count",
        ),
        # So does a "]" right after an AS with no name: sqlglot reads it as itself.
        pytest.param(
            "select tag from marts.mart_threat_tags limit array[1 as][1], 2",
            id="after-an-array-with-a-dangling-as",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags limit coalesce(array[1 as][1], 2), 3",
            id="after-a-call-with-a-dangling-as",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags limit (array[1, 2])[1 as], 2",
            id="after-a-subscript-with-a-dangling-as",
        ),
        pytest.param(
            "values (1), (2) limit array[1 as][1], 2", id="after-values-with-a-dangling-as"
        ),
        pytest.param(
            "select * from (select tag from marts.mart_threat_tags limit array[1 as][1], 2) s",
            id="in-a-subquery-with-a-dangling-as",
        ),
        pytest.param(
            "select exists(select 1 limit array[1 as][1], 2)",
            id="in-a-query-in-a-call-with-a-dangling-as",
        ),
    ],
)
def test_comma_after_a_limit_count_is_refused(sql: str) -> None:
    assert _reason(sql) == "comma after a LIMIT count"


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        # A comma after the parenthesis that holds the LIMIT is the outer query's.
        pytest.param(
            "with a as (select 1 as x limit 1), b as (select 2 as y) select * from a, b",
            f"WITH a AS (SELECT 1 AS x LIMIT 1), b AS (SELECT 2 AS y) SELECT * FROM a, b {_CAPPED}",
            id="after-a-cte",
        ),
        pytest.param(
            "select (select 1 limit 1), 2",
            f"SELECT (SELECT 1 LIMIT 1), 2 {_CAPPED}",
            id="after-a-scalar-subquery",
        ),
        pytest.param(
            "select (select 1 limit array[1 as][1]), 2",
            f"SELECT (SELECT 1 LIMIT (ARRAY[1])[1]), 2 {_CAPPED}",
            id="after-a-scalar-subquery-with-a-dangling-as",
        ),
        pytest.param(
            "select * from (select tag from marts.mart_threat_tags limit 1) a, "
            "marts.mart_top_pulses p",
            "SELECT * FROM (SELECT tag FROM marts.mart_threat_tags LIMIT 1) AS a, "
            f"marts.mart_top_pulses AS p {_CAPPED}",
            id="after-a-subquery-in-from",
        ),
    ],
)
def test_comma_after_a_closed_limit_is_accepted(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


@pytest.mark.parametrize(
    "sql",
    [
        # In array(...) sqlglot drops the comma and what follows it.
        pytest.param(
            "select array(select 1 offset 1, information_schema.tables) from marts.mart_threat_tags",
            id="offset-in-array",
        ),
        pytest.param(
            "select array(select 1 offset 1, (select 1 from pg_shadow) fetch first 1 rows only)",
            id="offset-and-fetch-in-array",
        ),
        pytest.param(
            "select array(select 1 fetch first 1 rows only, pg_shadow)", id="fetch-in-array"
        ),
        pytest.param(
            "select array(table marts.mart_threat_tags offset 1 rows, pg_shadow)",
            id="offset-rows-after-table-in-array",
        ),
        pytest.param(
            "select array(select 1 offset coalesce(1, 2), 3)", id="after-a-call-in-the-count"
        ),
        pytest.param(
            "select array(select 1 offset array[1 as][1], 2)", id="after-a-dangling-as-in-the-count"
        ),
        # sqlglot reads the quoted name, and an ALL before the query, as the same array.
        pytest.param('select "array"(select 1 offset 1, pg_shadow)', id="in-a-quoted-array"),
        pytest.param("select array(all select 1 offset 1, pg_shadow)", id="after-all-in-array"),
        pytest.param("SELECT ARRAY(SELECT 1 OFFSET 1, pg_shadow)", id="in-an-upper-case-array"),
        # COUNT(*)'s own parentheses close before the count.
        pytest.param(
            "select array(select count(*) from marts.mart_threat_tags offset 1, pg_shadow)",
            id="after-a-call-before-the-count",
        ),
        # In in (...) it keeps the comma, which Postgres rejects.
        pytest.param("select 1 where 1 in (select 1 offset 1, 2)", id="offset-in-in"),
        pytest.param(
            "select 1 where 1 not in (select 1 offset 1, pg_shadow)", id="offset-in-not-in"
        ),
        pytest.param("select 1 where 1 in (select 1 fetch first 1 rows only, 2)", id="fetch-in-in"),
        pytest.param(
            "with c as (select 1 where 1 in (select 1 offset 1, 2)) select * from c",
            id="offset-in-in-in-a-cte",
        ),
    ],
)
def test_comma_after_an_offset_or_fetch_count_in_array_or_in_is_refused(sql: str) -> None:
    assert _reason(sql) == "comma after an OFFSET or FETCH count"


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        # At a query's own level sqlglot reads the comma as a join.
        pytest.param(
            "select 1 offset 1, marts.mart_threat_tags",
            f"SELECT 1, marts.mart_threat_tags {_CAPPED} OFFSET 1",
            id="own-level-offset",
        ),
        pytest.param(
            "select 1 fetch first 1 rows only, marts.mart_threat_tags",
            "SELECT 1, marts.mart_threat_tags FETCH FIRST 1 ROWS ONLY",
            id="own-level-fetch",
        ),
        pytest.param(
            "select array(select 1 from (select 1 offset 1, marts.mart_threat_tags) s)",
            "SELECT ARRAY(SELECT 1 FROM (SELECT 1, marts.mart_threat_tags OFFSET 1) AS s) "
            f"{_CAPPED}",
            id="own-level-of-a-subquery-in-array",
        ),
        # A comma inside the count, or after the parenthesis that holds it, isn't the count's.
        pytest.param(
            "select array(select 1 offset coalesce(0, 1)), 2",
            f"SELECT ARRAY(SELECT 1 OFFSET COALESCE(0, 1)), 2 {_CAPPED}",
            id="in-the-count-and-after-array",
        ),
        pytest.param(
            "select 1 where 1 in ((select 1 offset 0), 2)",
            f"SELECT 1 WHERE 1 IN ((SELECT 1 OFFSET 0), 2) {_CAPPED}",
            id="after-a-scalar-subquery-in-in",
        ),
        pytest.param(
            'select 1 in (select t.offset from (select 1 as "offset", 2 as fetch) t), 2',
            'SELECT 1 IN (SELECT t.offset FROM (SELECT 1 AS "offset", 2 AS fetch) AS t), 2 '
            f"{_CAPPED}",
            id="offset-and-fetch-as-names",
        ),
    ],
)
def test_comma_that_follows_no_count_in_array_or_in_is_accepted(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


@pytest.mark.parametrize(
    "sql",
    [
        # sqlglot writes an array that starts with a query as ARRAY(query): {1}, not {1,2}.
        pytest.param("select array[(select 1), 2]", id="more-elements"),
        pytest.param("select array[(select 1), (select 2)]", id="two-queries"),
        # And {} for {NULL}, or every row where Postgres takes one.
        pytest.param(
            "select array[(select tag from marts.mart_threat_tags where false)]", id="one-element"
        ),
        pytest.param("select array[[(select 1), 2]]", id="nested-brackets"),
        pytest.param("select array[(select 1 union select 2)]", id="a-union"),
        pytest.param("select 1 offset (array[(select 1), 2])[1]", id="in-an-offset"),
        # After array(query) Postgres takes nothing; sqlglot drops it.
        pytest.param("select array(select 1 where true, pg_shadow)", id="after-where"),
        pytest.param(
            "select array(select 1 union select 2 where true, pg_shadow)", id="after-a-union"
        ),
        pytest.param("select array((select 1), pg_shadow)", id="after-a-parenthesis"),
        pytest.param('select "array"((select 1), 2)', id="in-a-quoted-array"),
    ],
)
def test_array_that_starts_with_a_query_is_refused(sql: str) -> None:
    assert _reason(sql) == "rendering changes an array that starts with a query"


@pytest.mark.parametrize(
    ("array", "rendering"),
    [
        pytest.param("array(select 1)", "ARRAY(SELECT 1)", id="array-of-a-query"),
        pytest.param("array((select 1))", "ARRAY((SELECT 1))", id="array-of-a-wrapped-query"),
        pytest.param("array[1, (select 1)]", "ARRAY[1, (SELECT 1)]", id="query-after-a-value"),
        pytest.param(
            "array[(select 1)::int, 2]", "ARRAY[CAST((SELECT 1) AS INT), 2]", id="cast-query"
        ),
    ],
)
def test_array_the_rendering_keeps_is_accepted(array: str, rendering: str) -> None:
    assert _accepted(f"select {array}").sql == f"SELECT {rendering} {_CAPPED}"


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        # A VALUES list takes ORDER BY, LIMIT, OFFSET and FETCH FIRST, and a clause
        # word after AS or a dot is a name.
        pytest.param(
            "values (1), (2) order by 1 limit 1 offset 0",
            "VALUES (1), (2) ORDER BY 1 LIMIT 1 OFFSET 0",
            id="values-with-order-by-limit-and-offset",
        ),
        pytest.param(
            "values (1), (2) fetch first 1 rows only",
            "VALUES (1), (2) FETCH FIRST 1 ROWS ONLY",
            id="values-with-fetch-first",
        ),
        pytest.param(
            "select b.x from (values (1), (2) order by 1 limit 1) as b(x)",
            f"SELECT b.x FROM (VALUES (1), (2) ORDER BY 1 LIMIT 1) AS b(x) {_CAPPED}",
            id="values-subquery-with-order-by-and-limit",
        ),
        pytest.param(
            "select a, b from (values (1, 2)) v(a, b) order by a, b limit 1 offset 0",
            "SELECT a, b FROM (VALUES (1, 2)) AS v(a, b) ORDER BY a, b LIMIT 1 OFFSET 0",
            id="order-by-two-columns-limit-and-offset",
        ),
        pytest.param(
            "select 1 as limit, 2 as offset",
            f"SELECT 1 AS limit, 2 AS offset {_CAPPED}",
            id="clause-words-as-labels",
        ),
        pytest.param(
            "select t.order, t.fetch from (select 1 as order, 2 as fetch) t",
            f"SELECT t.order, t.fetch FROM (SELECT 1 AS order, 2 AS fetch) AS t {_CAPPED}",
            id="clause-words-after-a-dot",
        ),
    ],
)
def test_clause_word_where_postgres_takes_it_is_accepted(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


@pytest.mark.parametrize(
    "sql",
    [
        # sqlglot reads 10 ::interval '1.5 hour' as a size and its unit.
        pytest.param(
            "select now() - interval $$1.5$$ hour from marts.mart_top_pulses "
            "limit 1::numeric(10 ::interval '1.5 hour', 2)::int",
            id="interval-in-the-outer-limit",
        ),
        pytest.param("select tag::varchar(10 char) from marts.mart_threat_tags", id="size-unit"),
        # The precision is a modifier too; sqlglot drops one that isn't an integer.
        pytest.param(
            "select current_timestamp(interval '1.5 hour'), interval $$1.5$$ hour",
            id="current_timestamp-precision",
        ),
        pytest.param("select current_timestamp('3')", id="current_timestamp-string-precision"),
        pytest.param(
            "select current_t\N{LATIN SMALL LETTER DOTLESS I}mestamp(interval '1.5 hour'), "
            "interval $$1.5$$ hour",
            id="current_timestamp-with-a-dotless-i",
        ),
        # A json type's modifier never reaches the tree.
        pytest.param(
            "select tag::json((interval '1.5 hour')), interval $$1.5$$ hour "
            "from marts.mart_threat_tags",
            id="json",
        ),
        pytest.param("select 1::numeric('x')", id="string-that-is-no-integer"),
        pytest.param("select 1::numeric((1 + 2))", id="parenthesized-sum"),
        # Postgres would read each of these as an integer too; they stay refused, as
        # a model is very unlikely to write them.
        pytest.param("select 1::numeric(((3)))", id="two-pairs-of-parentheses"),
        pytest.param("select 1::numeric((('3')))", id="quoted-in-two-pairs-of-parentheses"),
        pytest.param("select 1::varchar(((10)))", id="varchar-in-two-pairs-of-parentheses"),
        pytest.param("select 1::numeric('+3')", id="signed-string"),
        pytest.param("select 1::numeric(' 3')", id="string-with-a-leading-space"),
        pytest.param("select 1::numeric('3 ')", id="string-with-a-trailing-space"),
        pytest.param("select 1::numeric(3, '-2')", id="negative-scale-string"),
        pytest.param("select 1::numeric('3x')", id="string-with-a-letter"),
        pytest.param("select 1::numeric('0x1F')", id="hexadecimal-string"),
        pytest.param("select 1::numeric('1_0')", id="string-with-an-underscore"),
    ],
)
def test_type_modifier_that_is_not_integers_is_refused(sql: str) -> None:
    assert _reason(sql) == "type modifier must be integer literals"


@pytest.mark.parametrize("modifier", ["(3)", "'3'", "('3')", "10, (2)"])
def test_quoted_or_parenthesized_integer_modifier_is_accepted(modifier: str) -> None:
    # Postgres reads each as the integer.
    assert _accepted(f"select 1::numeric({modifier})").sql == (
        f"SELECT CAST(1 AS DECIMAL({modifier})) {_CAPPED}"
    )


@pytest.mark.parametrize(
    "sql",
    [
        # Postgres reads the value under the empty key; sqlglot drops the operator.
        pytest.param("""select '{"":1}'::jsonb -> ''""", id="arrow"),
        pytest.param("""select '{"":1}'::jsonb ->> ''""", id="double-arrow"),
        pytest.param("""select '{"":1}'::json ->> ''""", id="json"),
        pytest.param("select tlp_distribution -> '' from marts.mart_data_quality", id="column"),
        pytest.param("""select '{"a":{"":1}}'::jsonb -> 'a' ->> ''""", id="after-a-key"),
        pytest.param("""select '{"":{"a":1}}'::jsonb -> '' ->> 'a'""", id="before-a-key"),
        # The same arrows, as functions: the path loses its empty key.
        pytest.param(
            """select json_extract_path('{"a":{"":1}}'::json, 'a', '')""", id="json_extract_path"
        ),
    ],
)
def test_empty_json_key_that_the_rendering_drops_is_refused(sql: str) -> None:
    assert _reason(sql) == "rendering drops an empty JSON key"


@pytest.mark.parametrize("key", ["'a'", "' '", "0", "('')", "''::text"])
def test_json_key_that_the_rendering_keeps_is_accepted(key: str) -> None:
    rendering = _accepted(f"select tlp_distribution -> {key} from marts.mart_data_quality").sql
    written = "CAST('' AS TEXT)" if key == "''::text" else key
    assert (
        rendering == f"SELECT tlp_distribution -> {written} FROM marts.mart_data_quality {_CAPPED}"
    )


@pytest.mark.parametrize(
    ("sql", "number"),
    [
        # Postgres 16 and later read these as numbers and 15 rejects them, while
        # sqlglot writes 0o17 as 0 AS o17.
        pytest.param("select 0x1F", "0x1F", id="hexadecimal"),
        pytest.param("select 0o17", "0o17", id="octal"),
        pytest.param("select 100 - 0o17", "0o17", id="octal-in-arithmetic"),
        pytest.param("select 1_000", "1_000", id="underscore"),
        pytest.param("select current_date - 0x1F days", "0x1F", id="hexadecimal-and-a-label"),
        pytest.param(
            "select now() - interval '1' day + 1_000 years", "1_000", id="underscore-and-a-label"
        ),
        # Postgres 15 and later reject a number run into a word.
        pytest.param("select 'é', 2days", "2days", id="number-run-into-a-word"),
        pytest.param("select .5_0", ".5_0", id="underscore-with-no-leading-digit"),
    ],
)
def test_number_that_is_not_plain_decimal_is_refused(sql: str, number: str) -> None:
    assert _reason(sql) == f"number must be plain decimal: '{number}'"


def test_binary_number_is_refused_by_its_class() -> None:
    assert _reason("select 0b101") == "syntax not allowed: BitString"


@pytest.mark.parametrize(
    ("cast", "type_name"),
    [
        ("'raw.pulses'::regclass", "regclass"),
        ("'pg_sleep'::regproc", "regproc"),
        ("1::oid", "oid"),
        ("'x'::xml", "xml"),
        ("'x'::bytea", "bytea"),
        ("'x'::marts.my_type", "marts.my_type"),
        ("'{1}'::int[]", "int[]"),
    ],
)
def test_cast_outside_the_built_in_types_is_refused(cast: str, type_name: str) -> None:
    assert _reason(f"select {cast}") == f"cast not allowed: {type_name}"


@pytest.mark.parametrize(
    "sql",
    [
        pytest.param(r"select E'\'; drop table x; --' as s", id="E-string-hiding-a-statement"),
        # sqlglot renders E'\\' as e'\', which Postgres reads as an escaped
        # quote, so the next string's contents would run as SQL.
        pytest.param(
            r"select E'\\' as a, ' , (select count(*) from raw.pulses), pg_sleep(4) -- ' as b "
            "from marts.mart_top_pulses",
            id="E-string-render-payload",
        ),
        pytest.param(
            r"select tag from marts.mart_threat_tags where tag ~ E'\\d'", id="E-string-regex"
        ),
        pytest.param(r"select U&'\0041' as s", id="U&-string"),
    ],
)
def test_escape_string_is_refused(sql: str) -> None:
    assert _reason(sql) == "escape strings are not allowed"


def test_semicolon_in_a_plain_string_with_a_backslash_counts_as_two_statements() -> None:
    # In a plain string a backslash is literal, so Postgres sees the string end
    # at the second quote and a DROP after it.
    assert (
        _reason(r"select '\'; drop table marts.mart_top_pulses; --'") == "more than one statement"
    )


def test_unclosed_comment_is_refused_as_a_parse_error() -> None:
    assert _reason("select 1 /* unclosed ; drop table x").startswith("parse error: ")


def test_malformed_number_is_refused() -> None:
    # sqlglot writes .100.0 back as 0.100.0, which reads again as 0.100 and 0
    # joined by a Dot (sqlglot 30.21.0 raised a plain ValueError here instead).
    sql = "select round(.100.0 * 2, 1) from marts.mart_cve_enrichment"
    assert _reason(sql) == "rendering is not stable: syntax not allowed: Dot"


def test_plain_error_from_sqlglot_is_refused_as_a_parse_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """sqlglot.parse raising ValueError (a test double), as 30.21.0 did on .100.0."""

    def raise_value_error(*args: object, **kwargs: object) -> None:
        raise ValueError("Invalid numeric literal: '0.100.0'")

    monkeypatch.setattr(sqlglot, "parse", raise_value_error)
    assert _reason("select 1") == "parse error: Invalid numeric literal: '0.100.0'"


# --- rule 8: rendering, cap and fixpoint ------------------------------------------


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        # A unit sqlglot reads from a string or a word must be one plain word.
        # sqlglot 30.40.0 writes date_part's unit string back as a string, so
        # these would only fail in Postgres; 30.21.0 wrote it back as bare SQL
        # (EXTRACT(EPOCH FROM CURRENT_DATE), PG_SLEEP(4), ...), and a quoted
        # EXTRACT unit still is (below), so the unit is refused at the source.
        pytest.param(
            "select date_part('epoch from current_date), pg_sleep(4), extract(year', created) "
            "as a from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="date_part-unit-pg_sleep-text-fixpoint",
        ),
        pytest.param(
            "select date_part('epoch from x), (select count(*) from raw.pulses), pg_sleep(4), "
            "extract(year', created) as a from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="date_part-unit-pg_sleep",
        ),
        pytest.param(
            "select date_part('epoch from x), (select count(*) from raw.pulses), "
            "extract(year', created) as a from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="date_part-unit-raw",
        ),
        pytest.param(
            "select extract('epoch from x), pg_sleep(4), extract(year' from created) "
            "as a from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="extract-unit-pg_sleep",
        ),
        # sqlglot reads a quoted EXTRACT unit as a word and writes it back bare:
        # EXTRACT(EPOCH FROM X), PG_SLEEP(4), EXTRACT(YEAR FROM created).
        pytest.param(
            'select extract("epoch from x), pg_sleep(4), extract(year" from created) '
            "as a from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="extract-quoted-unit-pg_sleep",
        ),
        pytest.param(
            "select date_part($$epoch from x), pg_sleep(4), extract(year$$, created) "
            "as a from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="date_part-dollar-quoted-unit-pg_sleep",
        ),
        pytest.param(
            "select date_part(' day ', created) from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="date_part-unit-with-spaces",
        ),
        pytest.param(
            "select date_part('a1', created) from marts.mart_top_pulses",
            "date_part or extract unit must be one plain word",
            id="date_part-unit-with-a-digit",
        ),
    ],
)
def test_date_part_or_extract_unit_that_is_not_one_word_is_refused(sql: str, reason: str) -> None:
    assert _reason(sql) == reason


def test_rendering_that_changes_when_rendered_again_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The fixpoint check, with a patched renderer (a test double)."""
    real_render: Callable[[exp.Expr, list[exp.Table]], str] = guard._render
    calls: list[str] = []

    def second_rendering_differs(tree: exp.Expr, tables: list[exp.Table]) -> str:
        rendering = real_render(tree, tables)
        calls.append(rendering)
        return rendering if len(calls) == 1 else rendering + " "

    monkeypatch.setattr(guard, "_render", second_rendering_differs)
    assert _reason(_GOLD[0]["sql"]) == "rendering is not stable"
    assert len(calls) == 2


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        ("select 1 -- ; drop table x", f"SELECT 1 {_CAPPED}"),
        ("select 1 /* ; drop table x */", f"SELECT 1 {_CAPPED}"),
        ("select 1 /* a /* nested */ ; drop table x */", f"SELECT 1 {_CAPPED}"),
        ("select ';drop table x' as s", f"SELECT ';drop table x' AS s {_CAPPED}"),
        ("select $$;drop table x;$$ as s", f"SELECT ';drop table x;' AS s {_CAPPED}"),
        ("select $t$;drop$t$ as s", f"SELECT ';drop' AS s {_CAPPED}"),
        ("select 1; -- trailing comment", f"SELECT 1 {_CAPPED}"),
    ],
)
def test_hidden_text_is_accepted_and_rendered_as_data(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


@pytest.mark.parametrize(
    ("sql", "rendering", "marts"),
    [
        pytest.param(
            "with pulses as (select 1 as x) select * from pulses",
            f"WITH pulses AS (SELECT 1 AS x) SELECT * FROM pulses {_CAPPED}",
            (),
            id="cte-named-like-a-raw-table",
        ),
        pytest.param(
            "SELECT * FROM MARTS.MART_TOP_PULSES",
            f"SELECT * FROM marts.mart_top_pulses {_CAPPED}",
            ("mart_top_pulses",),
            id="unquoted-names-fold",
        ),
        pytest.param(
            "select tag from mart_threat_tags",
            f"SELECT tag FROM marts.mart_threat_tags {_CAPPED}",
            ("mart_threat_tags",),
            id="unqualified-mart",
        ),
        pytest.param(
            "select v.x from (values (1), (2)) as v(x)",
            f"SELECT v.x FROM (VALUES (1), (2)) AS v(x) {_CAPPED}",
            (),
            id="values-subquery",
        ),
        pytest.param(
            "select e.elem ->> 'type' as type from marts.brief_input b "
            "cross join lateral jsonb_array_elements(b.top_types) as e(elem)",
            "SELECT e.elem ->> 'type' AS type FROM marts.brief_input AS b "
            f"CROSS JOIN LATERAL JSONB_ARRAY_ELEMENTS(b.top_types) AS e(elem) {_CAPPED}",
            ("brief_input",),
            id="lateral-jsonb_array_elements",
        ),
        pytest.param(
            "select tag, rank() over (order by pulse_count desc) as r from marts.mart_threat_tags",
            "SELECT tag, RANK() OVER (ORDER BY pulse_count DESC) AS r "
            f"FROM marts.mart_threat_tags {_CAPPED}",
            ("mart_threat_tags",),
            id="window-function",
        ),
        pytest.param(
            "select count(*) filter (where in_kev) from marts.mart_cve_enrichment",
            f"SELECT COUNT(*) FILTER(WHERE in_kev) FROM marts.mart_cve_enrichment {_CAPPED}",
            ("mart_cve_enrichment",),
            id="filter",
        ),
        pytest.param(
            "select e.ord from marts.brief_input b "
            "cross join lateral jsonb_array_elements(b.top_types) with ordinality as e(elem, ord)",
            "SELECT e.ord FROM marts.brief_input AS b CROSS JOIN LATERAL "
            f"JSONB_ARRAY_ELEMENTS(b.top_types) WITH ORDINALITY AS e(elem, ord) {_CAPPED}",
            ("brief_input",),
            id="with-ordinality",
        ),
        pytest.param(
            "select e.value from marts.brief_input b, jsonb_array_elements(b.top_types) e",
            "SELECT e.value FROM marts.brief_input AS b, "
            f"JSONB_ARRAY_ELEMENTS(b.top_types) AS e {_CAPPED}",
            ("brief_input",),
            id="function-in-from",
        ),
        pytest.param(
            "select make_date(2024, 1, 31)",
            f"SELECT MAKE_DATE(2024, 1, 31) {_CAPPED}",
            (),
            id="make_date",
        ),
        pytest.param(
            "select date_part('Month', created) from marts.mart_top_pulses",
            f"SELECT DATE_PART('month', created) FROM marts.mart_top_pulses {_CAPPED}",
            ("mart_top_pulses",),
            id="date_part-unit-word",
        ),
        pytest.param(
            "select extract('timezone_hour' from created) from marts.mart_top_pulses",
            f"SELECT EXTRACT('timezone_hour' FROM created) FROM marts.mart_top_pulses {_CAPPED}",
            ("mart_top_pulses",),
            id="extract-unit-string-word",
        ),
        pytest.param(
            "select extract(epoch from created) from marts.mart_top_pulses",
            f"SELECT EXTRACT(EPOCH FROM created) FROM marts.mart_top_pulses {_CAPPED}",
            ("mart_top_pulses",),
            id="extract-unit-word",
        ),
    ],
)
def test_acceptance_case_is_accepted(sql: str, rendering: str, marts: tuple[str, ...]) -> None:
    checked = _accepted(sql)
    assert checked.sql == rendering
    assert checked.marts == marts


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        pytest.param(
            "select tag from marts.mart_threat_tags limit 5000",
            f"SELECT tag FROM marts.mart_threat_tags {_CAPPED}",
            id="limit-5000",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags",
            f"SELECT tag FROM marts.mart_threat_tags {_CAPPED}",
            id="no-limit",
        ),
        # sqlglot drops LIMIT ALL as no limit (with no FROM it can't parse it).
        pytest.param(
            "select tag from marts.mart_threat_tags limit all",
            f"SELECT tag FROM marts.mart_threat_tags {_CAPPED}",
            id="limit-all",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags limit null",
            f"SELECT tag FROM marts.mart_threat_tags {_CAPPED}",
            id="limit-null",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags limit 1 + 1",
            f"SELECT tag FROM marts.mart_threat_tags {_CAPPED}",
            id="limit-expression",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags limit 10",
            "SELECT tag FROM marts.mart_threat_tags LIMIT 10",
            id="limit-10-kept",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags limit 1001 offset 5",
            "SELECT tag FROM marts.mart_threat_tags LIMIT 1001 OFFSET 5",
            id="limit-at-the-cap-kept",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags fetch first 5000 rows only",
            "SELECT tag FROM marts.mart_threat_tags FETCH FIRST 1001 ROWS ONLY",
            id="fetch-first-5000",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags fetch first 10 rows only",
            "SELECT tag FROM marts.mart_threat_tags FETCH FIRST 10 ROWS ONLY",
            id="fetch-first-10-kept",
        ),
        pytest.param(
            "select tag from mart_threat_tags union select industry from mart_top_industries",
            "SELECT tag FROM marts.mart_threat_tags UNION "
            f"SELECT industry FROM marts.mart_top_industries {_CAPPED}",
            id="set-operation",
        ),
        pytest.param("values (1), (2)", f"VALUES (1), (2) {_CAPPED}", id="values"),
        pytest.param(
            "select * from (select tag from marts.mart_threat_tags limit 5000) t",
            f"SELECT * FROM (SELECT tag FROM marts.mart_threat_tags LIMIT 5000) AS t {_CAPPED}",
            id="inner-limit-untouched",
        ),
    ],
)
def test_outer_limit_is_capped(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


@pytest.mark.parametrize(
    "sql",
    [
        # WITH TIES returns every row tied with the last, so the count caps nothing.
        pytest.param(
            "select g from generate_series(1, 5000) g order by g * 0 fetch first 1 rows with ties",
            id="with-ties-1",
        ),
        pytest.param(
            "select g from generate_series(1, 5000) g order by g * 0 "
            "fetch first 5000 rows with ties",
            id="with-ties-5000",
        ),
        pytest.param(
            "select tag from marts.mart_threat_tags fetch first 5 percent rows only", id="percent"
        ),
    ],
)
def test_fetch_with_ties_or_percent_is_refused(sql: str) -> None:
    assert _reason(sql) == "FETCH WITH TIES and PERCENT are not allowed"


def test_fetch_rows_only_is_accepted_and_capped() -> None:
    sql = "select g from generate_series(1, 5000) g order by g fetch first 5 rows only"
    assert _accepted(sql).sql == (
        "SELECT g FROM GENERATE_SERIES(1, 5000) AS g ORDER BY g FETCH FIRST 5 ROWS ONLY"
    )


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        # sqlglot writes interval text it reads as one number and unit its own way
        # ('1 DAY'); Postgres reads the same interval, but the text differs.
        pytest.param(
            "select interval 'P1D'",
            "rendering changes an interval literal: 'p1d'",
            id="interval-iso-8601",
        ),
        pytest.param(
            "select interval '+1 day'",
            "rendering changes an interval literal: '+1 day'",
            id="interval-plus-sign",
        ),
        pytest.param(
            "select interval '@ 1 day'",
            "rendering changes an interval literal: '@ 1 day'",
            id="interval-at-sign",
        ),
        pytest.param(
            "select interval '- 1 day'",
            "rendering changes an interval literal: '- 1 day'",
            id="interval-spaced-minus",
        ),
        # A field word after a string that doesn't follow INTERVAL: Postgres
        # rejects the text (the word needs AS as a column label), while sqlglot
        # 30.40.0 writes it as an alias ('12' AS hour) and the rendering runs
        # with '12' read as 12 seconds (30.21.0 folded it into an interval).
        pytest.param(
            "select count(*) from marts.mart_top_pulses "
            "where created > (select now() - interval '7' day + '12' hour)",
            "rendering changes an interval literal: '12 hour'",
            id="field-word-after-a-second-string-in-a-filter",
        ),
        pytest.param(
            "select interval '1' day + '2' hour",
            "rendering changes an interval literal: '2 hour'",
            id="field-word-after-a-second-string-hour",
        ),
        pytest.param(
            "select interval '1' day + '30' minute",
            "rendering changes an interval literal: '30 minute'",
            id="field-word-after-a-second-string-minute",
        ),
        pytest.param(
            "select now() + '1' day",
            "rendering changes an interval literal: '1 day'",
            id="field-word-after-a-plain-string",
        ),
        pytest.param(
            "select created + '1' day from marts.mart_top_pulses",
            "rendering changes an interval literal: '1 day'",
            id="field-word-after-a-plain-string-and-a-column",
        ),
        pytest.param(
            "select now() + $$1$$ day",
            "rendering changes an interval literal: '1 day'",
            id="field-word-after-a-dollar-quoted-string",
        ),
        # A quoted "day" is a column alias to Postgres (1 second), never a field
        # word; sqlglot reads it as the unit and writes '1 DAY'.
        pytest.param(
            "select interval '1' \"day\"",
            "rendering changes an interval literal: '1'",
            id="quoted-field-word",
        ),
        pytest.param(
            "select now() - interval '7' \"day\"",
            "rendering changes an interval literal: '7'",
            id="quoted-field-word-in-arithmetic",
        ),
        # Rule 9 compares counts of literals, with no position, so an interval
        # only the rendering has (interval ('12') hour or interval $$12$$ hour,
        # which the token scan can't read, become INTERVAL '12 HOUR') would cancel
        # one only the model's text has. Both field-word cases are refused outright.
        pytest.param(
            "select count(*), interval ('12') hour from marts.mart_top_pulses "
            "where created > (select now() - interval '7' day + '12' hour)",
            "rendering changes an interval literal: '12 hour'",
            id="field-word-after-a-string-beside-a-parenthesized-interval",
        ),
        pytest.param(
            "select count(*), interval $$12$$ hour from marts.mart_top_pulses "
            "where created > (select now() - interval '7' day + '12' hour)",
            "rendering changes an interval literal: '12 hour'",
            id="field-word-after-a-string-beside-a-dollar-quoted-interval",
        ),
        pytest.param(
            "select now() + '1' day, interval ('1') day",
            "rendering changes an interval literal: '1 day'",
            id="field-word-after-a-plain-string-beside-a-parenthesized-interval",
        ),
        pytest.param(
            "select created + '1' day, interval $$1$$ day from marts.mart_top_pulses",
            "rendering changes an interval literal: '1 day'",
            id="field-word-after-a-plain-string-beside-a-dollar-quoted-interval",
        ),
        pytest.param(
            "select now() - interval '7' \"day\", '7' day, interval $$7$$",
            "rendering changes an interval literal: '7'",
            id="quoted-field-word-beside-an-alias-and-a-dollar-quoted-interval",
        ),
        # A second string after an interval's field word: Postgres rejects the
        # text, while sqlglot folds it into a second interval, so now() -
        # interval '1' day '1' hour runs as CURRENT_TIMESTAMP - INTERVAL '1 DAY'
        # + INTERVAL '1 HOUR' (now minus 23 hours).
        pytest.param(
            "select now() - interval '1' day '1' hour",
            "rendering changes an interval literal: '1 hour'",
            id="juxtaposed-interval-in-arithmetic",
        ),
        pytest.param(
            "select interval '1' day '2' hour",
            "rendering changes an interval literal: '2 hour'",
            id="juxtaposed-interval",
        ),
        pytest.param(
            "select count(*) from marts.mart_top_pulses "
            "where created > now() - interval '7' day '12' hour",
            "rendering changes an interval literal: '12 hour'",
            id="juxtaposed-interval-in-a-filter",
        ),
        pytest.param(
            "select now() - interval '1' day '30' minute '5' second",
            "rendering changes an interval literal: '30 minute'",
            id="juxtaposed-interval-three-parts",
        ),
        # A field word after a number: Postgres rejects the text (the word needs AS
        # as a column label), while sqlglot 30.40.0 writes it as an alias (2 AS
        # hour) and the rendering runs (current_date - 7 day as 7 days ago).
        pytest.param(
            "select now() - interval '1' day + 2 hour",
            "rendering changes an interval literal: '2 hour'",
            id="field-word-after-a-number-beside-an-interval",
        ),
        pytest.param(
            "select now() - interval '1' day + 2.5 hour",
            "rendering changes an interval literal: '2.5 hour'",
            id="field-word-after-a-decimal",
        ),
        pytest.param(
            "select interval '1' day * 2 hour",
            "rendering changes an interval literal: '2 hour'",
            id="field-word-after-a-factor",
        ),
        pytest.param(
            "select current_date - 7 day",
            "rendering changes an interval literal: '7 day'",
            id="field-word-after-a-number-and-a-date",
        ),
        pytest.param(
            "select created + 2 day from marts.mart_top_pulses",
            "rendering changes an interval literal: '2 day'",
            id="field-word-after-a-number-and-a-column",
        ),
        pytest.param(
            "select current_date - 0x1F day",
            "number must be plain decimal: '0x1F'",
            id="field-word-after-a-hexadecimal-number",
        ),
        pytest.param(
            "select current_date - .5 day",
            "rendering changes an interval literal: '.5 day'",
            id="field-word-after-a-decimal-with-no-leading-digit",
        ),
        # The same after a cast's type name (CAST(7 AS INT) AS day).
        pytest.param(
            "select now() - interval '1' day + 2::int day",
            "rendering changes an interval literal: '2::int day'",
            id="field-word-after-a-cast-beside-an-interval",
        ),
        pytest.param(
            "select now() - interval '1' day + 2::int year",
            "rendering changes an interval literal: '2::int year'",
            id="field-word-after-a-cast-year",
        ),
        pytest.param(
            "select current_date - 7::int day",
            "rendering changes an interval literal: '7::int day'",
            id="field-word-after-a-cast-and-a-date",
        ),
        pytest.param(
            "select created + '2'::int hour from marts.mart_top_pulses",
            """rendering changes an interval literal: "'2'::int hour\"""",
            id="field-word-after-a-cast-string",
        ),
        pytest.param(
            "select - (t.a + abs(2))::int::Double  Precision DAY from marts.mart_top_pulses t",
            "rendering changes an interval literal: '(t.a + abs(2))::int::double precision day'",
            id="field-word-after-a-chained-cast",
        ),
        pytest.param(
            "select 1 + t.created::timestamp with time zone day from marts.mart_top_pulses t",
            "rendering changes an interval literal: 't.created::timestamp with time zone day'",
            id="field-word-after-a-cast-to-a-four-word-type",
        ),
        pytest.param(
            "select created::timestamp(3) with time zone day from marts.mart_top_pulses",
            "rendering changes an interval literal: 'created::timestamp(3) with time zone day'",
            id="field-word-after-a-four-word-type-with-a-precision",
        ),
        pytest.param(
            "select created::timestamp with t\N{LATIN SMALL LETTER DOTLESS I}me zone day "
            "from marts.mart_top_pulses",
            "rendering changes an interval literal: "
            "'created::timestamp with t\N{LATIN SMALL LETTER DOTLESS I}me zone day'",
            id="field-word-after-a-four-word-type-with-a-dotless-i",
        ),
        # The same after the type's modifier.
        pytest.param(
            "select 2::numeric(10, 2) day",
            "rendering changes an interval literal: '2::numeric(10, 2) day'",
            id="field-word-after-a-modifier",
        ),
        pytest.param(
            "select now() - interval '1' day + 2::numeric(10, 2) day",
            "rendering changes an interval literal: '2::numeric(10, 2) day'",
            id="field-word-after-a-modifier-beside-an-interval",
        ),
        pytest.param(
            "select current_date - 2::numeric(10, 2) day",
            "rendering changes an interval literal: '2::numeric(10, 2) day'",
            id="field-word-after-a-modifier-and-a-date",
        ),
        pytest.param(
            "select created + 2::numeric(10, 2) hour from marts.mart_top_pulses",
            "rendering changes an interval literal: '2::numeric(10, 2) hour'",
            id="field-word-after-a-modifier-hour",
        ),
        pytest.param(
            "select created::timestamp(3) day from marts.mart_top_pulses",
            "rendering changes an interval literal: 'created::timestamp(3) day'",
            id="field-word-after-a-precision",
        ),
        pytest.param(
            "select interval $$1$$ day",
            "rendering changes an interval literal: '1 day'",
            id="field-word-after-a-dollar-quoted-interval",
        ),
        # The same quoted "day" after a dollar-quoted interval string.
        pytest.param(
            'select interval $$1$$ "day"',
            "rendering changes an interval literal: '1'",
            id="quoted-field-word-after-a-dollar-quoted-interval",
        ),
        pytest.param(
            'select now() - interval $$7$$ "day"',
            "rendering changes an interval literal: '7'",
            id="quoted-field-word-after-a-dollar-quoted-interval-in-arithmetic",
        ),
        # Right after an interval's string or number, sqlglot reads MINUTE with a
        # dotless i as the field, where Postgres rejects the text.
        pytest.param(
            "select now() - interval '1' day '1' m\N{LATIN SMALL LETTER DOTLESS I}nute",
            "rendering changes an interval literal: '1 m\N{LATIN SMALL LETTER DOTLESS I}nute'",
            id="dotless-i-field-word-after-a-second-string",
        ),
        pytest.param(
            "select interval 1 m\N{LATIN SMALL LETTER DOTLESS I}nute",
            "rendering changes an interval literal: '1 m\N{LATIN SMALL LETTER DOTLESS I}nute'",
            id="dotless-i-field-word-after-a-number",
        ),
        # Postgres prints '%Y' as '%6'; the rendering would print the year.
        pytest.param(
            "select to_char(current_date, '%Y')",
            "rendering changes a to_char format: '%Y'",
            id="to_char-format-converted",
        ),
        # Postgres cuts '1.5' at the field (1 hour); the rendering's '1.5 HOUR' is 1:30.
        pytest.param(
            "select interval '1.5' hour",
            "rendering changes an interval literal: '1.5' hour",
            id="interval-fraction-hour",
        ),
        pytest.param(
            "select interval '0.5' day",
            "rendering changes an interval literal: '0.5' day",
            id="interval-fraction-day",
        ),
        pytest.param(
            "select interval '1.5' month",
            "rendering changes an interval literal: '1.5' month",
            id="interval-fraction-month",
        ),
        pytest.param(
            "select interval '-1.5' hour",
            "rendering changes an interval literal: '-1.5' hour",
            id="interval-negative-fraction-hour",
        ),
        # Postgres reads the field word as a limit and drops the smaller units (0 here);
        # the rendering writes it as a column alias and keeps them (36 hours).
        pytest.param(
            "select interval '36 hours' day",
            "rendering changes an interval literal: '36 hours' day",
            id="interval-units-then-day",
        ),
        pytest.param(
            "select interval '2 hours 30 minutes' hour",
            "rendering changes an interval literal: '2 hours 30 minutes' hour",
            id="interval-units-then-hour",
        ),
        pytest.param(
            "select now() - interval '1 day 12 hours' day",
            "rendering changes an interval literal: '1 day 12 hours' day",
            id="interval-units-then-day-in-arithmetic",
        ),
    ],
)
def test_literal_the_rendering_changes_is_refused(sql: str, reason: str) -> None:
    assert _reason(sql) == reason


@pytest.mark.parametrize(
    "sql",
    [
        # Rule 8 replaces each of these counts, so a literal inside one is in the
        # model's text only and would cancel the one only the rendering has:
        # Postgres reads interval $$1.5$$ hour as 1 hour, the rendering as 1:30.
        pytest.param(
            "select now() - interval $$1.5$$ hour from marts.mart_top_pulses "
            "limit (extract(epoch from interval '1.5 hour'))::int",
            id="fraction-after-a-dollar-quoted-interval",
        ),
        pytest.param(
            'select now() - interval $$1$$ "day" from marts.mart_top_pulses '
            "limit extract(day from interval '1 day')::int",
            id="quoted-field-word",
        ),
        pytest.param(
            "select now() - interval '7' days, interval $$7$$ from marts.mart_top_pulses "
            "limit (extract(epoch from interval '7 days'))::int",
            id="plural-unit-read-as-a-label",
        ),
        pytest.param(
            "select count(*) from marts.mart_top_pulses "
            "where created > now() - interval '1' day '12' hours "
            "limit (extract(epoch from interval '12 hours'))::int",
            id="juxtaposed-interval-with-a-plural-unit",
        ),
        pytest.param(
            "select now() - interval $$36 hours$$ day "
            "limit (extract(epoch from interval '36 hours day'))::int",
            id="units-then-day-in-a-dollar-quoted-interval",
        ),
        pytest.param(
            "select now() - interval ('36 hours') day "
            "limit (extract(epoch from interval '36 hours day'))::int",
            id="units-then-day-in-a-parenthesized-interval",
        ),
        pytest.param(
            "select now() - interval $$1.5$$ hour from marts.mart_top_pulses "
            "fetch first (extract(epoch from interval '1.5 hour')::int) rows only",
            id="fetch-count",
        ),
        pytest.param(
            "select to_char(created, 'YYYY') from marts.mart_top_pulses "
            "limit length(to_char(current_date, 'YYYY'))",
            id="to_char-format",
        ),
    ],
)
def test_replaced_outer_limit_that_holds_a_literal_is_refused(sql: str) -> None:
    assert _reason(sql) == "outer limit holds an interval or to_char literal"


@pytest.mark.parametrize(
    "sql",
    [
        # sqlglot converts a string anywhere in the format argument ('%Y' to 'YYYY'),
        # which the token check can't see once the string is nested.
        pytest.param("select to_char(current_date, ('%Y'))", id="parenthesized"),
        pytest.param("select to_char(current_date, '%Y'::text)", id="cast-operator"),
        pytest.param("select to_char(current_date, cast('%Y' as text))", id="cast"),
        pytest.param("select to_char(current_date, coalesce('%Y', 'x'))", id="coalesce"),
    ],
)
def test_to_char_format_that_is_not_one_string_literal_is_refused(sql: str) -> None:
    assert _reason(sql) == "to_char format must be one string literal"


@pytest.mark.parametrize(
    "sql",
    [
        # The rendering drops the first interval literal and writes the dollar-quoted
        # one as INTERVAL '1.5 HOUR', so each cancels the other in the comparison.
        pytest.param(
            "select fetch interval '1.5 hour', * from (select interval $$1.5$$ hour) s",
            id="beside-fetch-as-a-column",
        ),
        pytest.param(
            "select array::numeric(interval '1.5 hour')[1, 2], interval $$1.5$$ hour",
            id="beside-a-modifier-of-array",
        ),
        pytest.param(
            "select * from (select 1 union with x as (select interval '1.5 hour') select 2 "
            "except select 3) t, (select interval $$1.5$$ hour) s",
            id="beside-a-with-after-union",
        ),
    ],
)
def test_interval_literal_that_is_not_one_plain_string_is_refused(sql: str) -> None:
    assert _reason(sql) == "interval literal must be one plain string"


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        # The check is the last one, so these keep the reasons they had before it.
        ("select interval $$1.5$$ hour", "rendering changes an interval literal: '1.5 hour'"),
        ("select interval ('1.5 hour')", "rendering is not stable"),
    ],
    ids=["dollar-quoted", "parenthesized"],
)
def test_interval_literal_refused_by_an_earlier_rule_keeps_its_reason(
    sql: str, reason: str
) -> None:
    assert _reason(sql) == reason


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        ("select '1 day'::interval", f"SELECT CAST('1 day' AS INTERVAL) {_CAPPED}"),
        ("select cast('1 day' as interval)", f"SELECT CAST('1 day' AS INTERVAL) {_CAPPED}"),
        ("select interval '1 day'", f"SELECT INTERVAL '1 DAY' {_CAPPED}"),
        ("select interval '7' day", f"SELECT INTERVAL '7 DAY' {_CAPPED}"),
        # INTERVAL as a name starts no literal.
        (
            "select interval from (select 1 as interval) t",
            f"SELECT interval FROM (SELECT 1 AS interval) AS t {_CAPPED}",
        ),
        (
            "select t.interval from (select 1 as interval) t order by interval",
            f"SELECT t.interval FROM (SELECT 1 AS interval) AS t ORDER BY interval {_CAPPED}",
        ),
        (
            "select now() - interval from (select interval '1 day' as interval) t",
            "SELECT CURRENT_TIMESTAMP - interval "
            f"FROM (SELECT INTERVAL '1 DAY' AS interval) AS t {_CAPPED}",
        ),
        (
            "with interval as (select 1 as a) select * from interval",
            f"WITH interval AS (SELECT 1 AS a) SELECT * FROM interval {_CAPPED}",
        ),
    ],
    ids=[
        "cast-operator",
        "cast",
        "plain-string",
        "whole-number-and-a-field-word",
        "name",
        "name-after-a-dot-and-in-order-by",
        "name-in-arithmetic",
        "cte-name",
    ],
)
def test_interval_that_starts_no_literal_or_one_plain_string_is_accepted(
    sql: str, rendering: str
) -> None:
    assert _accepted(sql).sql == rendering


@pytest.mark.parametrize(
    ("sql", "rendering"),
    [
        # A change of case alone doesn't count: Postgres reads interval text either way.
        ("select interval '7 days'", f"SELECT INTERVAL '7 DAYS' {_CAPPED}"),
        ("select interval '1 day 2 hours'", f"SELECT INTERVAL '1 day 2 hours' {_CAPPED}"),
        ("select interval '1' day", f"SELECT INTERVAL '1 DAY' {_CAPPED}"),
        ("select interval '-1' hour", f"SELECT INTERVAL '-1 HOUR' {_CAPPED}"),
        (
            "select to_char(current_date, 'YYYY-MM')",
            f"SELECT TO_CHAR(CURRENT_DATE, 'YYYY-MM') {_CAPPED}",
        ),
        # sqlglot 30.40.0 writes interval text that isn't one number and unit back
        # as the model wrote it, so Postgres reads what the model wrote (1 day
        # 12:00:00, -7 days, an input error). A sqlglot that rewrites them again
        # fails here first, and rule 9 refuses the rewritten query.
        pytest.param(
            "select interval '1 day 12:00'",
            f"SELECT INTERVAL '1 day 12:00' {_CAPPED}",
            id="interval-time-part-kept",
        ),
        pytest.param(
            "select now() - interval '7 days ago'",
            f"SELECT CURRENT_TIMESTAMP - INTERVAL '7 days ago' {_CAPPED}",
            id="interval-ago-kept",
        ),
        pytest.param(
            "select interval '1 day x'",
            f"SELECT INTERVAL '1 day x' {_CAPPED}",
            id="interval-bad-text-kept",
        ),
        # A field word after AS is a column label to Postgres too, and a number
        # with no field word after it stays a number beside an interval.
        pytest.param("select 2 as day", f"SELECT 2 AS day {_CAPPED}", id="number-as-field-word"),
        pytest.param(
            'select 2 "day"', f'SELECT 2 AS "day" {_CAPPED}', id="quoted-label-after-a-number"
        ),
        pytest.param(
            "select 2::int as day",
            f"SELECT CAST(2 AS INT) AS day {_CAPPED}",
            id="cast-as-field-word",
        ),
        pytest.param(
            "select current_date - 7::int",
            f"SELECT CURRENT_DATE - CAST(7 AS INT) {_CAPPED}",
            id="cast-in-arithmetic",
        ),
        pytest.param(
            "select cast(2 as int) day",
            f"SELECT CAST(2 AS INT) AS day {_CAPPED}",
            id="field-word-after-a-parenthesis",
        ),
        pytest.param(
            "select 2::numeric(10, 2) as day",
            f"SELECT CAST(2 AS DECIMAL(10, 2)) AS day {_CAPPED}",
            id="modifier-as-field-word",
        ),
        pytest.param(
            "select 2::numeric(10, 2) days",
            f"SELECT CAST(2 AS DECIMAL(10, 2)) AS days {_CAPPED}",
            id="label-after-a-modifier",
        ),
        pytest.param(
            'select 2::numeric(10, 2) "day"',
            f'SELECT CAST(2 AS DECIMAL(10, 2)) AS "day" {_CAPPED}',
            id="quoted-label-after-a-modifier",
        ),
        pytest.param(
            "select created::timestamp(3) with time zone from marts.mart_top_pulses",
            f"SELECT CAST(created AS TIMESTAMPTZ(3)) FROM marts.mart_top_pulses {_CAPPED}",
            id="four-word-type-with-a-precision",
        ),
        # With a dotless i it is no field word, so Postgres takes it as a label.
        pytest.param(
            "select 2 m\N{LATIN SMALL LETTER DOTLESS I}nute",
            f"SELECT 2 AS m\N{LATIN SMALL LETTER DOTLESS I}nute {_CAPPED}",
            id="label-that-only-upper-cases-to-a-field-word",
        ),
        # The same after a cast, whatever its operand.
        pytest.param(
            "select hour::int m\N{LATIN SMALL LETTER DOTLESS I}nute from (select 1 as hour) t",
            f"SELECT CAST(hour AS INT) AS m\N{LATIN SMALL LETTER DOTLESS I}nute "
            f"FROM (SELECT 1 AS hour) AS t {_CAPPED}",
            id="label-that-only-upper-cases-to-a-field-word-after-a-cast",
        ),
        pytest.param(
            "select created - interval '1' day * 2 from marts.mart_top_pulses",
            f"SELECT created - INTERVAL '1 DAY' * 2 FROM marts.mart_top_pulses {_CAPPED}",
            id="interval-times-a-number",
        ),
    ],
)
def test_literal_the_rendering_keeps_is_accepted(sql: str, rendering: str) -> None:
    assert _accepted(sql).sql == rendering


def test_attribute_notation_is_read_as_a_column() -> None:
    """Postgres runs t.pg_typeof as pg_typeof(t); the guard sees a column (module docstring)."""
    checked = _accepted("select t.pg_typeof from marts.mart_top_pulses t")
    assert checked.sql == f"SELECT t.pg_typeof FROM marts.mart_top_pulses AS t {_CAPPED}"
    assert checked.functions == ()


# --- the gold set ---------------------------------------------------------------


def _outer_limit(sql: str) -> int:
    limit = sqlglot.parse_one(sql, read="postgres").args["limit"]
    count = limit.args["count"] if isinstance(limit, exp.Fetch) else limit.expression
    return int(count.this)


@pytest.mark.parametrize("question", _GOLD, ids=[q["id"] for q in _GOLD])
def test_gold_query_passes_the_guard(question: dict[str, Any]) -> None:
    checked = _accepted(question["sql"])
    assert checked.marts == tuple(sorted(question["marts"]))
    rendered = sqlglot.parse_one(checked.sql, read="postgres")
    for table in rendered.find_all(exp.Table):
        if table.name in MART_NAMES:
            assert table.db == "marts", checked.sql
    assert _outer_limit(checked.sql) <= guard.ROW_CAP + 1
    # Stable: the rendering, checked again, renders to itself.
    assert _accepted(checked.sql).sql == checked.sql


_FIELDS = {
    "id",
    "question",
    "marts",
    "kind",
    "difficulty",
    "ordered",
    "tolerance",
    "sql",
    "checkable",
}
_REQUIRED = _FIELDS - {"tolerance"}


def test_gold_file_fields() -> None:
    assert len(_GOLD) == 30
    for q in _GOLD:
        assert _REQUIRED <= q.keys() <= _FIELDS, q["id"]
        assert re.fullmatch(r"q[0-9]{2}", q["id"])
        assert isinstance(q["question"], str) and q["question"].strip()
        assert isinstance(q["sql"], str) and q["sql"].strip()
        assert isinstance(q["checkable"], str) and q["checkable"].strip()
        assert q["marts"] and set(q["marts"]) <= MART_NAMES, q["id"]
        assert q["kind"] == ("join" if len(q["marts"]) > 1 else "single"), q["id"]
        assert q["difficulty"] in {"easy", "medium", "hard"}
        assert isinstance(q["ordered"], bool)
        tolerance = q.get("tolerance", 0)
        assert isinstance(tolerance, int | float) and tolerance >= 0, q["id"]


def test_gold_ids_are_unique_and_in_order() -> None:
    ids = [q["id"] for q in _GOLD]
    assert ids == sorted(set(ids))


def test_gold_set_covers_every_mart() -> None:
    assert {mart for q in _GOLD for mart in q["marts"]} == MART_NAMES


def test_gold_checkable_names_no_private_ids() -> None:
    for q in _GOLD:
        assert not re.search(r"\b(D|G|DM)-[0-9]", q["checkable"]), q["id"]


def test_mart_names_match_the_dbt_mart_models() -> None:
    models = {path.stem for path in (_REPO / "transform" / "models" / "marts").glob("*.sql")}
    assert models == MART_NAMES
