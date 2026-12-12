"""Shared fixtures.

DB-integration tests gate on ``NEON_DATABASE_URL`` (set locally to a docker
postgres:15, set in CI by the postgres service). Tests requesting ``pg_conn``
are skipped if the URL isn't set.
"""

from __future__ import annotations

import inspect
import os
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from anthropic.resources import Messages
from anthropic.types import TextBlock

SQL_DIR = Path(__file__).resolve().parent.parent / "sql"
SQL_FILES = (
    "00_schemas.sql",
    "10_raw.sql",
    "20_pipeline.sql",
    "21_runs_dbt_tests_warned.sql",
    "30_grafana_role.sql",
    "31_brief_evals.sql",
    "32_kev_epss.sql",
    "33_analyst_role.sql",
)


def _apply_sql(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        for name in SQL_FILES:
            cur.execute((SQL_DIR / name).read_text())


def _truncate(conn: psycopg.Connection) -> None:
    """Wipe raw + pipeline.runs and re-seed pipeline.state singleton."""
    with conn.cursor() as cur:
        # CASCADE on pipeline.runs also truncates pipeline.state
        # (state.updated_by_run_id references runs.id), so we re-seed below.
        cur.execute(
            "TRUNCATE raw.indicators, raw.pulses, raw.kev_vulnerabilities, raw.epss_scores,"
            " pipeline.runs RESTART IDENTITY CASCADE;"
        )
        cur.execute(
            "INSERT INTO pipeline.state (singleton, modified_since) "
            "VALUES (true, NULL) "
            "ON CONFLICT (singleton) DO UPDATE "
            "SET modified_since = NULL, updated_by_run_id = NULL;"
        )


@pytest.fixture(scope="session")
def pg_url() -> str:
    url = os.environ.get("NEON_DATABASE_URL")
    if not url:
        pytest.skip("NEON_DATABASE_URL not set; integration tests require a Postgres instance")
    return url


@pytest.fixture(scope="session")
def _pg_session(pg_url: str) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(pg_url)
    conn.autocommit = True
    _apply_sql(conn)
    yield conn
    conn.close()


@pytest.fixture()
def pg_conn(_pg_session: psycopg.Connection) -> Iterator[psycopg.Connection]:
    _truncate(_pg_session)
    yield _pg_session


# Every keyword the installed SDK's messages.create() takes. The fake clients
# reject any other with a TypeError, as the real method does, so a keyword the
# SDK has dropped fails the tests instead of the weekly run.
_CREATE_KWARGS = frozenset(inspect.signature(Messages.create).parameters) - {"self"}


def check_create_kwargs(kwargs: Mapping[str, object]) -> None:
    """Raise TypeError, as ``Messages.create`` does, for a keyword it doesn't take."""
    if unknown := sorted(kwargs.keys() - _CREATE_KWARGS):
        raise TypeError(f"messages.create() got unexpected keyword arguments {unknown}")


def recorded_keys(raw: Mapping[str, Any], body: Mapping[str, Any]) -> dict[str, Any]:
    """A Claude reply's ``raw`` cut to the keys its recorded ``body`` holds, top level and usage.

    A recorded Claude body is the installed anthropic's ``Message.model_dump(mode="json")``,
    so a release that adds an optional field to Message or Usage adds a key to ``raw`` with no
    change in behaviour. Comparing the cut ``raw`` with ``body`` ignores such a key, and still
    fails on a recorded key that is missing or holds another value.
    """
    kept = {key: raw[key] for key in body if key in raw}
    if isinstance(body.get("usage"), Mapping) and isinstance(raw.get("usage"), Mapping):
        kept["usage"] = {key: raw["usage"][key] for key in body["usage"] if key in raw["usage"]}
    return kept


class FakeJudgeClient:
    """Stands in for ``anthropic.Anthropic`` inside analysis/judge.py. No network.

    ``inits`` records the client's constructor kwargs, ``requests`` each
    ``messages.create`` call. ``reply`` is the text returned, or an exception
    to raise.
    """

    def __init__(self, reply: str | Exception) -> None:
        self.reply = reply
        self.inits: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []
        self.messages = self

    def __call__(self, **kwargs: Any) -> FakeJudgeClient:
        self.inits.append(kwargs)
        return self

    def create(self, **kwargs: Any) -> SimpleNamespace:
        check_create_kwargs(kwargs)
        self.requests.append(kwargs)
        if isinstance(self.reply, Exception):
            raise self.reply
        return SimpleNamespace(content=[TextBlock(type="text", text=self.reply)])


@pytest.fixture()
def fake_judge_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[[str | Exception], FakeJudgeClient]:
    """Install a FakeJudgeClient as the judge's Anthropic client; returns it."""

    def install(reply: str | Exception) -> FakeJudgeClient:
        fake = FakeJudgeClient(reply)
        monkeypatch.setattr("cyber_threat_pipeline.analysis.judge.anthropic.Anthropic", fake)
        return fake

    return install
