"""The analyst's read-only runner: one checked query, in one READ ONLY transaction.

The runner connects with ``ANALYST_DATABASE_URL`` only (the caller passes it),
never ``NEON_DATABASE_URL``. ``check_session`` refuses a session whose
``current_user`` isn't a member of ``analyst_ro``, or has USAGE on ``raw`` or
``pipeline``; a superuser or the owner fails the second test, so an owner URL is
refused before any query.

``run`` opens ``BEGIN READ ONLY`` (``REPEATABLE READ`` for the eval), sets three
``SET LOCAL`` limits, sends the guard's rendering by the extended protocol
(``cursor.stream(..., binary=True)``), where the server refuses a second
command, reads at most ``cap + 1`` rows as the server sends them, and rolls
back. The simple protocol, which ``execute()`` uses for a query with no
parameters and text results, runs every statement in the text, and a
client-side cursor receives the whole result before ``fetchmany`` slices it, so
neither is used. No model call happens inside the transaction: the caller makes
the SQL call before ``run`` and the explanation call after it.

Before a rendering runs, ``_check_plan`` has Postgres plan it, with ``EXPLAIN
(VERBOSE, FORMAT JSON)`` in the same transaction and under the same limits, and
raises ``PlanRefused`` if the plan shows a table that isn't one of the 11 marts, or
a function, a cast or a piece of syntax that isn't on the lists below:
Postgres's own names for what the guard allows. The guard reads a query as
sqlglot does; the plan is how Postgres reads it. EXPLAIN doesn't run the query,
though Postgres may work out a function of constants as it plans.

A plan doesn't show every call. EXPLAIN leaves some parts of a query out, and
Postgres can move a call into one of them from another part. A call the guard misses
runs unseen there: for it the plan check is no second wall, and the guard alone
decides. The ways known so far, with no claim that there are no others:

- a function or a cast Postgres works out while planning: an immutable one of
  constants, which by Postgres's definition reads no table;
- a function or a cast in a LIMIT or OFFSET count, in a window frame's bounds, or
  in a VALUES list of several rows, or of one row with a volatile function in it
  (``values (pg_advisory_lock(7)::text)``);
- before Postgres 17, also a function or a cast compared with a subquery: on the
  left of IN, or of an operator with ANY or ALL; in a row compared with a subquery
  that uses the outer query's columns; or compared with ``=`` inside an EXISTS that
  uses them. EXPLAIN there can print only ``(SubPlan 1)``. Production runs 17; CI
  and ``make analyst-check`` run 15;
- a function or a cast in a column of a subquery or a CTE, when one of the places
  above reads the column (``select v.x from (select current_setting('port') as s) m
  cross join lateral (values (m.s), ('b')) v(x)``);
- a function or a cast in a later arm of a UNION ALL, when a subquery reads its
  column: EXPLAIN can print that subquery once, with the first arm's value;
- a function or a cast in an aggregate of the outer query, when the aggregate stands
  in a part of a subquery that Postgres leaves out.

In every way tried, a table that a subquery reads there does show.

The check doesn't look at operators, which a plan does show, so it doesn't see a
function that Postgres writes as one: ``textanycat(tag, 1)`` shows as ``||``.

Nor does a plan show what Postgres leaves out because no result needs it, such as
a CTE nothing reads. That part doesn't run, except that an aggregate of the outer
query in it can.

``transaction`` is the same transaction for several reads in one snapshot: the
eval runs a question's gold query, then the model's, in one ``REPEATABLE READ``
transaction, so both see the same rows and the same ``now()``.

Statements are never prepared (``prepare_threshold=None``) and every limit is
``SET LOCAL``, so the runner works through a transaction-mode pooler.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Generator, Iterator
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from typing import Any, cast

import psycopg

from cyber_threat_pipeline.analyst.guard import ROW_CAP
from cyber_threat_pipeline.analyst.schema import MART_NAMES, MART_SCHEMA

STATEMENT_TIMEOUT = "5s"
CONNECT_TIMEOUT_SECONDS = 30  # Neon's cold start
QUERY_CANCELED = "57014"

# What a plan may show, by Postgres's own names (_check_shown): first the functions the
# guard allows, and similar_to_escape, which substring(text, text, text) calls.
_PLAN_FUNCTIONS = frozenset(
    re.findall(
        r"\w+",
        """
        abs age array_agg avg bool_and bool_or btrim ceil ceiling concat count date_part
        date_trunc dense_rank every first_value floor generate_series json_extract_path
        json_extract_path_text jsonb_agg jsonb_array_elements jsonb_array_elements_text
        jsonb_array_length jsonb_each jsonb_each_text jsonb_object_keys jsonb_typeof lag
        last_value lead left length lower ltrim make_date max min mod now ntile
        percentile_cont percentile_disc position pow power rank replace right round
        row_number rtrim similar_to_escape split_part sqrt string_agg strpos substr
        substring sum to_char trunc unnest upper
        """,
    )
)
# The other functions that take a whole row: the guard reads t.pg_typeof as a column.
_ROW_FUNCTIONS = frozenset(
    re.findall(
        r"\w+",
        """
        any_out any_value anycompatible_out anycompatiblenonarray_out anyelement_out
        anynonarray_out hash_record json_agg json_agg_strict json_build_array
        json_build_object jsonb_agg_strict jsonb_build_array jsonb_build_object
        num_nonnulls num_nulls pg_collation_for pg_column_compression pg_column_size
        pg_column_toast_chunk_id pg_typeof quote_literal quote_nullable record_out
        record_send row_to_json to_json to_jsonb
        """,
    )
)
# Postgres writes its own syntax in capitals and quotes any name that has one, so a word
# with a capital is here or refused: CURRENT_USER is a function with no parentheses.
_PLAN_WORDS = frozenset(
    re.findall(
        r"\w+",
        """
        ALL AND ANY ARRAY BOTH BY CASE CASE_TEST_EXPR COALESCE CURRENT_DATE
        CURRENT_TIMESTAMP DESC DISTINCT ELSE END EXISTS EXTRACT FALSE FILTER FIRST FOR
        FROM GREATEST GROUP IN InitPlan IS LAST LEADING LEAST NOT NULL NULLIF NULLS OR
        ORDER OVER PARTIAL POSITION ROW SUBSTRING SubPlan THEN TRAILING TRIM TRUE VARIADIC WHEN
        WHERE WITHIN
        """,
    )
)
# One piece of a plan's expression. A cast is to one of the guard's types, to a mart's row,
# or to a type Postgres itself gives a literal, a NULL or a row.
_PLAN_TOKEN = re.compile(
    r"""\s+
    | '[^']*'
    | ::(?P<type>
        (?: smallint | integer | bigint | numeric | real | double\ precision | text
          | character\ varying | boolean | date | interval | jsonb? | record | unknown
          | bytea | name | cstring
          | timestamp(?:\(\d\))?\ with(?:out)?\ time\ zone
          | """
    + MART_SCHEMA
    + r"\.(?:"
    + "|".join(sorted(MART_NAMES))
    + r""") )
        (?:\(\d+(?:,\d+)?\))? (?:\[\])* (?![\w."(]) )?
    | (?P<name>(?:(?:"(?:[^"]|"")*"|[^\W\d]\w*)\.)?(?:"(?:[^"]|"")*"|[^\W\d]\w*))(?P<call>\()?
    | \d[\w.]*
    | [^\w\s'":]
    """,
    re.VERBOSE,
)
_PLAN_TABLES = frozenset((MART_SCHEMA, name) for name in MART_NAMES)
# The parts of a plan that hold a bare name or a word of Postgres's own, never an expression.
_PLAN_LABELS = frozenset(
    {
        "Node Type",
        "Parent Relationship",
        "Subplan Name",
        "Join Type",
        "Strategy",
        "Partial Mode",
        "Command",
        "Scan Direction",
        "Schema",
        "Relation Name",
        "Index Name",
        "CTE Name",
        "Alias",
    }
)


@dataclass(frozen=True)
class Result:
    """The rows read, at most ``cap + 1``; ``cut`` when there were more than ``cap``.

    ``columns`` is empty when there are no rows: psycopg's stream sets no
    description until a row arrives.
    """

    columns: tuple[str, ...]
    rows: list[tuple[Any, ...]]
    cut: bool


class SessionRefused(Exception):
    """The connection's role isn't a plain member of analyst_ro."""


class QueryFailed(Exception):
    """Postgres refused or cancelled the query, or psycopg's read of it failed.

    ``sqlstate`` is the server's code, or None when there is none, such as for a
    value psycopg can't load (an infinity date) or a connection that dropped
    during the query. A session an administrator ended during the query gives
    the server's 57P01.
    """

    def __init__(self, sqlstate: str | None, message: str) -> None:
        super().__init__(f"{sqlstate}: {message}")
        self.sqlstate = sqlstate
        self.message = message

    @property
    def timed_out(self) -> bool:
        return self.sqlstate == QUERY_CANCELED


class PlanRefused(Exception):
    """Postgres's plan for the query shows a table or a function the guard doesn't allow."""


def connect(url: str) -> psycopg.Connection[tuple[Any, ...]]:
    """Open the analyst's connection (autocommit; the runner opens its own transaction)."""
    return psycopg.connect(
        url,
        autocommit=True,
        prepare_threshold=None,
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
    )


def check_session(conn: psycopg.Connection[tuple[Any, ...]]) -> None:
    """Refuse a session that isn't a member of analyst_ro, or can use raw or pipeline."""
    row = conn.execute(
        "select current_user,"
        " exists (select 1 from pg_roles where rolname = 'analyst_ro')"
        "   and pg_has_role(current_user, 'analyst_ro', 'member'),"
        " has_schema_privilege(current_user, 'raw', 'usage'),"
        " has_schema_privilege(current_user, 'pipeline', 'usage')",
        prepare=False,
    ).fetchone()
    assert row is not None
    user, member, raw, pipeline = row
    if not member:
        raise SessionRefused(f"{user} is not a member of analyst_ro")
    if raw or pipeline:
        raise SessionRefused(f"{user} can use the raw or pipeline schema")


def run(
    conn: psycopg.Connection[tuple[Any, ...]],
    sql: str,
    *,
    cap: int = ROW_CAP,
    repeatable_read: bool = False,
) -> Result:
    """Check one rendering's plan and run it in a READ ONLY transaction; roll back.

    It reads at most cap + 1 rows, and raises PlanRefused without running the query.
    """
    with transaction(conn, cap=cap, repeatable_read=repeatable_read) as read:
        return read(sql)


@contextmanager
def transaction(
    conn: psycopg.Connection[tuple[Any, ...]],
    *,
    cap: int = ROW_CAP,
    repeatable_read: bool = False,
) -> Iterator[Callable[[str], Result]]:
    """One READ ONLY transaction with its limits; yields a read that runs one rendering.

    Each read checks its rendering's plan, sends the rendering by the extended
    protocol and reads at most cap + 1 rows. The transaction is rolled back when the block ends.
    """
    isolation = " ISOLATION LEVEL REPEATABLE READ" if repeatable_read else ""
    conn.execute(f"BEGIN{isolation} READ ONLY", prepare=False)
    try:
        try:
            for statement in (
                f"SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT}'",
                "SET LOCAL search_path = pg_catalog",
                "SET LOCAL standard_conforming_strings = on",
            ):
                conn.execute(statement, prepare=False)
        except psycopg.Error as error:
            raise QueryFailed(error.sqlstate, _message(error)) from None
        yield lambda sql: _read(conn, sql, cap)
    finally:
        _rollback(conn)


def _check_plan(conn: psycopg.Connection[tuple[Any, ...]], sql: str) -> None:
    """Refuse the query unless its plan shows only the marts and the guard's functions."""
    try:
        # binary=True sends it by the extended protocol: one statement, like the query.
        row = conn.execute(
            f"EXPLAIN (VERBOSE, FORMAT JSON) {sql}", prepare=False, binary=True
        ).fetchone()
    except psycopg.Error as error:
        raise QueryFailed(error.sqlstate, _message(error)) from None
    assert row is not None
    parts: list[Any] = [row[0]]
    while parts:
        part = parts.pop(0)
        if isinstance(part, str):
            _check_shown(part)
        elif isinstance(part, list):
            parts += part
        elif isinstance(part, dict):
            table = part.get("Relation Name")
            if table is not None and (part.get("Schema"), table) not in _PLAN_TABLES:
                raise PlanRefused(f"plan: table not allowed: {part.get('Schema')}.{table}")
            parts += [value for key, value in part.items() if key not in _PLAN_LABELS]


def _check_shown(expression: str) -> None:
    """Refuse an expression of a plan that calls a function, or casts to a type, not allowed."""
    at = 0
    while at < len(expression):
        token = _PLAN_TOKEN.match(expression, at)
        if token is None:
            raise PlanRefused(f"plan: cannot read: {expression[at:]}")
        at = token.end()
        name = token["name"]
        if token[0] == "::":
            type_name = re.split(r'[^\w." ]| [A-Z]', expression[at:], maxsplit=1)[0]
            raise PlanRefused(f"plan: cast not allowed: {type_name}")
        if name is None:
            continue
        if '"' not in name and name != name.lower():
            if name not in _PLAN_WORDS:
                raise PlanRefused(f"plan: syntax not allowed: {name}")
        elif token["call"] and name.strip('"') not in _PLAN_FUNCTIONS | _ROW_FUNCTIONS:
            raise PlanRefused(f"plan: function not allowed: {name}")


def _read(conn: psycopg.Connection[tuple[Any, ...]], sql: str, cap: int) -> Result:
    _check_plan(conn, sql)
    rows: list[tuple[Any, ...]] = []
    try:
        with conn.cursor() as cur:
            stream = cast(Generator[tuple[Any, ...], None, None], cur.stream(sql, binary=True))
            with closing(stream):
                for row in stream:
                    rows.append(row)
                    if len(rows) > cap:
                        break
                columns = tuple(column.name for column in cur.description or ())
    except psycopg.Error as error:
        raise QueryFailed(error.sqlstate, _message(error)) from None
    return Result(columns=columns, rows=rows, cut=len(rows) > cap)


def _message(error: psycopg.Error) -> str:
    return error.diag.message_primary or str(error).splitlines()[0]


def _rollback(conn: psycopg.Connection[tuple[Any, ...]]) -> None:
    if conn.closed:
        return
    # If the connection broke, the caller's error says why.
    with suppress(psycopg.Error):
        conn.execute("ROLLBACK", prepare=False)
