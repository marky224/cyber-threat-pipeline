"""The analyst's guard against Postgres's own names for a function in FROM.

Postgres runs g.f as f(g) when g names a function in FROM, so the guard has to know
that name where the query gives none (guard.py, rule 7). These tests ask Postgres.

DB-integration (gated on NEON_DATABASE_URL, see conftest.py).
"""

from __future__ import annotations

import psycopg
import pytest

from cyber_threat_pipeline.analyst import guard


@pytest.mark.parametrize(
    "call",
    [
        "unnest(array['a'])",
        "generate_series(1, 1)",
        """jsonb_object_keys('{"a":1}'::jsonb)""",
        "lower('A')",
        "length('a')",
        "substring('abc' from 2)",
        "position('a' in 'ab')",
        "extract(year from now())",
        "date_part('year', now())",
        "current_timestamp(3)",
        "coalesce('a', 'b')",
        "greatest(1, 2)",
        "nullif('a', 'b')",
        "json_extract_path_text('{\"a\":1}'::json, 'a')",
        "make_date(2026, 12, 26)",
        # Postgres names these btrim, ltrim, text, int4 and lower.
        "trim(' a ')",
        "trim(leading ' ' from ' a ')",
        "cast('a' as text)",
        "cast('1' as integer)",
        "cast(lower('A') as text)",
    ],
)
def test_function_call_on_the_name_postgres_gives_is_refused(
    _pg_session: psycopg.Connection, call: str
) -> None:
    cur = _pg_session.execute(f"select * from {call}")
    assert cur.description is not None
    # One column, named like the function's own name in FROM.
    name = cur.description[0].name
    _pg_session.execute(f'select "{name}"."{name}", "{name}".pg_typeof from {call}')
    result = guard.check(f'select "{name}".pg_typeof from {call}')
    assert isinstance(result, guard.Refusal), f"accepted: {result}"
    assert result.reason == f'not a column of a function in FROM: "{name}".pg_typeof'


@pytest.mark.parametrize(
    ("call", "columns"),
    [
        ("jsonb_array_elements('[1]'::jsonb)", ["value"]),
        ("jsonb_array_elements_text('[1]'::jsonb)", ["value"]),
        ("""jsonb_each('{"a":1}'::jsonb)""", ["key", "value"]),
        ("""jsonb_each_text('{"a":1}'::jsonb)""", ["key", "value"]),
        ("unnest(array['a'], array['b'])", ["unnest", "unnest"]),
        ("generate_series(1, 1)", ["g"]),
        ("lower('A')", ["g"]),
    ],
)
def test_columns_postgres_gives_are_the_guards(
    _pg_session: psycopg.Connection, call: str, columns: list[str]
) -> None:
    cur = _pg_session.execute(f"select * from {call} with ordinality g")
    assert [column.name for column in cur.description or ()] == [*columns, "ordinality"]
    for column in [*columns, "ordinality"]:
        sql = f"select g.{column} from {call} with ordinality g"
        assert isinstance(guard.check(sql), guard.Checked)
