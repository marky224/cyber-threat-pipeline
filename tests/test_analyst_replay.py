"""Replay: replies recorded in the two live evals, run through the live code offline.

The fixtures in ``tests/fixtures/analyst_replies/`` are reply bodies copied byte
for byte from the ``RECORD=1`` folders of the live evals of 2026-12-11 (CT): run
20261212T042522Z (``grok/``: Grok writes the SQL and the explanation) and run
20261212T042957Z (``claude/``: Claude Sonnet does). Claude Haiku judges both.
Three gold questions per run, each with its sql, explanation and judge reply:

- q01, a plain pass;
- q13, the one miss: the gold query also returns ``indicator_count``, and the
  model's query returns only ``type``;
- q16, a pass against an empty gold result (weak).

Each body goes through the code the eval runs: the provider's completion call as
``ask`` and the eval bind it (``requests.post`` or ``anthropic.Anthropic`` faked
to return the body), ``extract_sql`` and the guard, ``judge_answer`` and
``prices.dollars``. The expected values are what the runs' JSON reports recorded
for each call. The one difference is the judge's dollars: the reports left every
judge call unpriced ("no price for model claude-haiku-4-5-20251001"), and
``prices.py`` now prices a dated id at its model's row, claude-haiku-4-5's $1
input and $5 output per 1M tokens.

``compare`` runs on rows, not on a body: the q13 and q16 tests feed it the rows
the reports recorded (q13's gold and model samples; q16's empty results). q01's
compare isn't replayed: a report keeps rows only for a failed question.

No network, no key, no database.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from anthropic.types import Message

from cyber_threat_pipeline.analysis import judge
from cyber_threat_pipeline.analysis.completion import Completion
from cyber_threat_pipeline.analyst import __main__ as cli
from cyber_threat_pipeline.analyst import evaluate, guard, prices, prompt
from cyber_threat_pipeline.analyst.compare import compare
from cyber_threat_pipeline.core.config import Settings
from tests.conftest import check_create_kwargs, recorded_keys

_REPLIES = Path(__file__).parent / "fixtures" / "analyst_replies"


class _Recorded(NamedTuple):
    """One call as its run's report recorded it."""

    model: str
    stop_reason: str
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    reasoning_tokens: int | None
    dollars: str


# The judge's dollars are claude-haiku-4-5's row on the recorded tokens: input x $1 + output x $5,
# per 1M tokens. Every other value is the report's.
_CALLS: dict[tuple[str, str, str], _Recorded] = {
    ("grok", "q01", "sql"): _Recorded("grok-4.7", "stop", 3343, 1152, 179, 144, "0.006032"),
    ("grok", "q01", "explanation"): _Recorded("grok-4.7", "stop", 1331, 1152, 298, 264, "0.002722"),
    ("grok", "q01", "judge"): _Recorded(
        "claude-haiku-4-5-20251001", "end_turn", 265, 0, 127, None, "0.000900"
    ),
    ("grok", "q13", "sql"): _Recorded("grok-4.7", "stop", 3349, 3328, 531, 485, "0.004892"),
    ("grok", "q13", "explanation"): _Recorded("grok-4.7", "stop", 1342, 1152, 262, 208, "0.002528"),
    ("grok", "q13", "judge"): _Recorded(
        "claude-haiku-4-5-20251001", "end_turn", 298, 0, 167, None, "0.001133"
    ),
    ("grok", "q16", "sql"): _Recorded("grok-4.7", "stop", 3349, 1152, 406, 353, "0.007406"),
    ("grok", "q16", "explanation"): _Recorded("grok-4.7", "stop", 1351, 1152, 115, 97, "0.001664"),
    ("grok", "q16", "judge"): _Recorded(
        "claude-haiku-4-5-20251001", "end_turn", 271, 0, 75, None, "0.000646"
    ),
    ("claude", "q01", "sql"): _Recorded(
        "claude-sonnet-4-6", "end_turn", 2315, 0, 38, None, "0.007515"
    ),
    ("claude", "q01", "explanation"): _Recorded(
        "claude-sonnet-4-6", "end_turn", 131, 0, 35, None, "0.000918"
    ),
    ("claude", "q01", "judge"): _Recorded(
        "claude-haiku-4-5-20251001", "end_turn", 260, 0, 107, None, "0.000795"
    ),
    ("claude", "q13", "sql"): _Recorded(
        "claude-sonnet-4-6", "end_turn", 2322, 0, 54, None, "0.007776"
    ),
    ("claude", "q13", "explanation"): _Recorded(
        "claude-sonnet-4-6", "end_turn", 146, 0, 57, None, "0.001293"
    ),
    ("claude", "q13", "judge"): _Recorded(
        "claude-haiku-4-5-20251001", "end_turn", 297, 0, 107, None, "0.000832"
    ),
    ("claude", "q16", "sql"): _Recorded(
        "claude-sonnet-4-6", "end_turn", 2324, 0, 61, None, "0.007887"
    ),
    ("claude", "q16", "explanation"): _Recorded(
        "claude-sonnet-4-6", "end_turn", 145, 0, 52, None, "0.001215"
    ),
    ("claude", "q16", "judge"): _Recorded(
        "claude-haiku-4-5-20251001", "end_turn", 291, 0, 136, None, "0.000971"
    ),
}

# The model's SQL as extract_sql read it, and the guard's rendering that ran, from the reports.
_SQL: dict[tuple[str, str], tuple[str, str]] = {
    ("grok", "q01"): (
        "SELECT type, indicator_count\nFROM marts.mart_indicator_types\n"
        "ORDER BY indicator_count DESC, type ASC\nLIMIT 1;",
        "SELECT type, indicator_count FROM marts.mart_indicator_types "
        "ORDER BY indicator_count DESC, type ASC LIMIT 1",
    ),
    ("grok", "q13"): (
        "SELECT type\nFROM marts.mart_indicator_freshness\n"
        "WHERE freshness_bucket = 'expiring_le_30d'\n"
        "ORDER BY indicator_count DESC, type ASC\nLIMIT 1;",
        "SELECT type FROM marts.mart_indicator_freshness "
        "WHERE freshness_bucket = 'expiring_le_30d' "
        "ORDER BY indicator_count DESC, type ASC LIMIT 1",
    ),
    ("grok", "q16"): (
        "SELECT month, pulse_count\nFROM marts.mart_pulse_trends_monthly\n"
        "WHERE month >= DATE '2025-01-01'\n  AND month < DATE '2026-01-01'\nORDER BY month ASC",
        "SELECT month, pulse_count FROM marts.mart_pulse_trends_monthly "
        "WHERE month >= CAST('2025-01-01' AS DATE) AND month < CAST('2026-01-01' AS DATE) "
        "ORDER BY month ASC LIMIT 1001",
    ),
    ("claude", "q01"): (
        "SELECT type, indicator_count\nFROM marts.mart_indicator_types\n"
        "ORDER BY indicator_count DESC, type\nLIMIT 1;",
        "SELECT type, indicator_count FROM marts.mart_indicator_types "
        "ORDER BY indicator_count DESC, type LIMIT 1",
    ),
    ("claude", "q13"): (
        "SELECT type\nFROM marts.mart_indicator_freshness\n"
        "WHERE freshness_bucket = 'expiring_le_30d'\n"
        "ORDER BY indicator_count DESC, type ASC\nLIMIT 1;",
        "SELECT type FROM marts.mart_indicator_freshness "
        "WHERE freshness_bucket = 'expiring_le_30d' "
        "ORDER BY indicator_count DESC, type ASC LIMIT 1",
    ),
    ("claude", "q16"): (
        "SELECT\n    month,\n    pulse_count\nFROM marts.mart_pulse_trends_monthly\n"
        "WHERE month >= '2025-01-01'\n  AND month < '2026-01-01'\nORDER BY month ASC;",
        "SELECT month, pulse_count FROM marts.mart_pulse_trends_monthly "
        "WHERE month >= '2025-01-01' AND month < '2026-01-01' ORDER BY month ASC LIMIT 1001",
    ),
}

# The judge's supported claims out of all claims, from the reports.
_JUDGED: dict[tuple[str, str], tuple[int, int]] = {
    ("grok", "q01"): (4, 4),
    ("grok", "q13"): (5, 5),
    ("grok", "q16"): (2, 2),
    ("claude", "q01"): (3, 3),
    ("claude", "q13"): (2, 2),
    ("claude", "q16"): (2, 4),
}


def _path(provider: str, qid: str, call: str) -> Path:
    return _REPLIES / provider / f"{qid}-{call}.json"


def _body(provider: str, qid: str, call: str) -> dict[str, Any]:
    body: dict[str, Any] = json.loads(_path(provider, qid, call).read_text("utf-8"))
    return body


def _message_text(body: dict[str, Any]) -> str:
    """The reply's answer as each API documents it: never Grok's ``reasoning_content``."""
    if "choices" in body:
        return str(body["choices"][0]["message"]["content"]).strip()
    return str(body["content"][0]["text"]).strip()


class _Served:
    """The fakes' state: the recorded body to serve, and what each request asked for."""

    def __init__(self) -> None:
        self.body: dict[str, Any] = {}
        self.models: list[str] = []


class _Response:
    def __init__(self, body: dict[str, Any]) -> None:
        self.body = body

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self.body


class _FakeAnthropic:
    """Stands in for ``anthropic.Anthropic``: returns the recorded Message."""

    def __init__(self, served: _Served) -> None:
        self.served = served
        self.messages = self

    def __call__(self, **_kwargs: Any) -> _FakeAnthropic:
        return self

    def create(self, **kwargs: Any) -> Message:
        check_create_kwargs(kwargs)
        self.served.models.append(kwargs["model"])
        return Message.model_validate(self.served.body)


@pytest.fixture()
def served(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> _Served:
    monkeypatch.chdir(tmp_path)  # no .env
    state = _Served()

    def post(url: str, *, json: dict[str, Any], headers: Any, timeout: int) -> _Response:
        state.models.append(json["model"])
        return _Response(state.body)

    monkeypatch.setattr("cyber_threat_pipeline.analysis.grok.requests.post", post)
    monkeypatch.setattr(
        "cyber_threat_pipeline.analysis.claude.anthropic.Anthropic", _FakeAnthropic(state)
    )
    return state


def _cfg() -> Settings:
    return Settings.model_validate(
        {
            "NEON_DATABASE_URL": "postgresql://u:p@h/db",
            "OTX_API_KEY": "x",
            "XAI_API_KEY": "k",
            "ANTHROPIC_API_KEY": "k",
            "ANALYST_GROK_MODEL": "grok-4.7",
        }
    )


def _replay(served: _Served, provider: str, qid: str, call: str) -> Completion:
    """The recorded body through the call the eval makes for it."""
    served.body = _body(provider, qid, call)
    if call == "judge":
        score = _judge(served, provider, qid)
        assert score is not None
        return score.completion
    return cli._completer(_cfg(), provider)("the prompt")


def _judge(served: _Served, provider: str, qid: str) -> judge.AnswerScore | None:
    # The fake returns the recorded reply whatever the prompt says; the rows the judge saw
    # aren't recorded, so the prompt carries the question, the rendering and the explanation.
    served.body = _body(provider, qid, "judge")
    question = next(q.question for q in evaluate.load_gold() if q.id == qid)
    explanation = _message_text(_body(provider, qid, "explanation"))
    return judge.judge_answer(question, _SQL[provider, qid][1], "", explanation, _cfg())


def test_every_fixture_has_its_recorded_values() -> None:
    on_disk = {(p.parent.name, *p.stem.split("-", 1)) for p in _REPLIES.glob("*/*.json")}
    assert on_disk == set(_CALLS)


@pytest.mark.parametrize("key", sorted(_CALLS), ids="-".join)
def test_a_recorded_reply_reads_and_prices_as_its_report_recorded(
    served: _Served, key: tuple[str, str, str]
) -> None:
    provider, qid, call = key
    completion = _replay(served, provider, qid, call)
    expected = _CALLS[key]
    assert (
        completion.model,
        completion.stop_reason,
        completion.input_tokens,
        completion.cached_input_tokens,
        completion.output_tokens,
        completion.reasoning_tokens,
    ) == expected[:6]
    assert prices.dollars(completion) == Decimal(expected.dollars)
    assert completion.text == _message_text(served.body)
    if "choices" in served.body:
        # xAI: requests returns the JSON as sent, so RECORD=1 writes the reply back byte for byte.
        assert json.dumps(completion.raw, indent=2) + "\n" == _path(*key).read_text("utf-8")
    else:
        # Claude: raw is the installed anthropic's model_dump; see recorded_keys.
        assert recorded_keys(completion.raw, served.body) == served.body


@pytest.mark.parametrize(
    ("provider", "model"), [("grok", "grok-4.7"), ("claude", "claude-sonnet-4-6")]
)
def test_the_analyst_calls_ask_for_the_run_s_model(
    served: _Served, provider: str, model: str
) -> None:
    _replay(served, provider, "q01", "sql")
    assert served.models == [model]


@pytest.mark.parametrize("key", sorted(_SQL), ids="-".join)
def test_a_recorded_sql_reply_passes_the_guard_with_the_rendering_that_ran(
    served: _Served, key: tuple[str, str]
) -> None:
    completion = _replay(served, *key, "sql")
    model_sql, rendering = _SQL[key]
    assert prompt.extract_sql(completion.text) == model_sql
    checked = guard.check(model_sql)
    assert isinstance(checked, guard.Checked)
    assert checked.sql == rendering


@pytest.mark.parametrize("key", sorted(_JUDGED), ids="-".join)
def test_a_recorded_judge_reply_scores_as_it_did_live(
    served: _Served, key: tuple[str, str]
) -> None:
    score = _judge(served, *key)
    assert score is not None
    assert (score.supported, score.total) == _JUDGED[key]
    # The judge asks for claude-haiku-4-5; the reply names the dated id, priced at that row.
    assert served.models == [judge.DEFAULT_CLAUDE_JUDGE_MODEL] == ["claude-haiku-4-5"]
    assert score.model == "claude-haiku-4-5-20251001"
    assert prices.dollars(score.completion) == Decimal(_CALLS[(*key, "judge")].dollars)


def _ordered(qid: str) -> bool:
    return next(q.ordered for q in evaluate.load_gold() if q.id == qid)


def test_q13_fails_on_the_column_the_replies_left_out() -> None:
    # The reports' samples (values as text): the gold has type and indicator_count; both
    # providers' queries returned type only.
    gold, model = [("IPv4", "334")], [("IPv4",)]
    verdict = compare(gold, model, ordered=_ordered("q13"))
    assert (verdict.passed, verdict.reason, verdict.weak) == (
        False,
        "model returned 1 columns, gold has 2",
        False,
    )


def test_q16_passes_weak_against_the_empty_gold_result() -> None:
    # Both reports: gold rows 0, model rows 0.
    verdict = compare([], [], ordered=_ordered("q16"))
    assert (verdict.passed, verdict.reason, verdict.weak) == (True, None, True)
