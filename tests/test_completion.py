"""complete_claude and complete_grok: the reply's tokens, counted the same way for both.

No network and no key. The replies are bodies recorded in the live analyst
evals of 2026-12-11 (``tests/fixtures/analyst_replies/``; see
test_analyst_replay.py). The Anthropic client is a fake that records its
constructor arguments and returns the recorded ``anthropic.types.Message``, and
a fake ``requests.post`` serves the recorded xAI body. A case the recordings
don't hold (cache tokens, a usage that doesn't add up, a cut reply) changes the
fields of a recorded body that the test names.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from anthropic.types import Message

from cyber_threat_pipeline.analysis import claude, grok, providers
from tests.conftest import check_create_kwargs, recorded_keys

_REPLIES = Path(__file__).parent / "fixtures" / "analyst_replies"


def _recorded(provider: str, name: str) -> dict[str, Any]:
    body: dict[str, Any] = json.loads((_REPLIES / provider / f"{name}.json").read_text("utf-8"))
    return body


# --- Anthropic ---------------------------------------------------------------


class _FakeAnthropic:
    """Stands in for ``anthropic.Anthropic``; records constructor and create() kwargs."""

    def __init__(self, message: Message) -> None:
        self.message = message
        self.client_kwargs: dict[str, Any] = {}
        self.requests: list[dict[str, Any]] = []
        self.messages = self

    def __call__(self, **kwargs: Any) -> _FakeAnthropic:
        self.client_kwargs = kwargs
        return self

    def create(self, **kwargs: Any) -> Message:
        check_create_kwargs(kwargs)
        self.requests.append(kwargs)
        return self.message


def _install_claude(monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]) -> _FakeAnthropic:
    fake = _FakeAnthropic(Message.model_validate(body))
    monkeypatch.setattr("cyber_threat_pipeline.analysis.claude.anthropic.Anthropic", fake)
    return fake


def _claude_sql(**usage: int | None) -> dict[str, Any]:
    """Claude's recorded SQL reply to q01 (2,315 input and 38 output tokens), usage fields changed."""
    body = _recorded("claude", "q01-sql")
    body["usage"].update(usage)
    return body


def test_complete_claude_reads_a_recorded_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    body = _claude_sql()
    fake = _install_claude(monkeypatch, body)
    completion = claude.complete_claude("q", api_key="k", model="claude-sonnet-4-6", max_tokens=50)
    assert completion.text == body["content"][0]["text"].strip()
    assert completion.model == "claude-sonnet-4-6"
    assert completion.stop_reason == "end_turn"
    assert (completion.input_tokens, completion.cached_input_tokens) == (2315, 0)
    assert completion.output_tokens == 38
    assert completion.reasoning_tokens is None
    assert recorded_keys(completion.raw, body) == body  # raw is the SDK's model_dump
    (request,) = fake.requests
    assert request["max_tokens"] == 50
    assert not {"temperature", "top_p", "top_k"} & request.keys()


def test_complete_claude_strips_whitespace_around_the_reply_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The recorded texts have none, so this body's text gains two spaces before it and a newline after.
    body = _recorded("claude", "q01-explanation")
    body["content"][0]["text"] = "  " + body["content"][0]["text"] + "\n"
    _install_claude(monkeypatch, body)
    completion = claude.complete_claude("q", api_key="k", model="claude-sonnet-4-6", max_tokens=50)
    assert completion.text == (
        "The indicator type with the most indicators is **domain**, which has **10,604** "
        "indicators. This makes it the most common indicator type in the dataset."
    )


def test_complete_claude_counts_cache_reads_and_writes_as_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The recorded calls sent no cache_control, so this body gains 30 cache reads and 5 writes.
    _install_claude(
        monkeypatch, _claude_sql(cache_read_input_tokens=30, cache_creation_input_tokens=5)
    )
    completion = claude.complete_claude("q", api_key="k", model="claude-sonnet-4-6", max_tokens=50)
    assert completion.input_tokens == 2315 + 30 + 5
    assert completion.cached_input_tokens == 30
    assert completion.output_tokens == 38
    assert completion.raw["usage"]["input_tokens"] == 2315


def test_complete_claude_reads_missing_cache_counts_as_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_claude(
        monkeypatch, _claude_sql(cache_read_input_tokens=None, cache_creation_input_tokens=None)
    )
    completion = claude.complete_claude("q", api_key="k", model="m", max_tokens=50)
    assert (completion.input_tokens, completion.cached_input_tokens) == (2315, 0)


def test_complete_claude_passes_no_none_timeout_or_max_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _install_claude(monkeypatch, _claude_sql())
    claude.complete_claude("q", api_key="k", model="m", max_tokens=5)
    assert fake.client_kwargs == {"api_key": "k"}
    claude.complete_claude("q", api_key="k", model="m", max_tokens=5, timeout=60, max_retries=0)
    assert fake.client_kwargs == {"api_key": "k", "timeout": 60, "max_retries": 0}


def test_query_claude_logs_its_stop_reason_before_failing_on_a_reply_with_no_text(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # The brief's log lines say why the call failed: it stopped at max_tokens. The recorded
    # reply is cut here: no content, and a max_tokens stop at its 38 output tokens.
    body = _claude_sql()
    body.update(content=[], stop_reason="max_tokens")
    _install_claude(monkeypatch, body)
    caplog.set_level(logging.INFO, logger=claude.__name__)
    with pytest.raises(RuntimeError, match="no text block"):
        claude.query_claude("q", api_key="k", max_tokens=38)
    assert [(r.levelname, r.getMessage()) for r in caplog.records if r.name == claude.__name__] == [
        ("INFO", "Claude stop_reason=max_tokens: 38 of 38 output tokens"),
        ("WARNING", "Claude stopped at max_tokens (38): the brief is cut off"),
    ]


# --- xAI ---------------------------------------------------------------------


def _xai_body() -> dict[str, Any]:
    """Grok's recorded SQL reply to q13: prompt 3,349 (3,328 cached), completion 46, reasoning
    485, total 3,880, so the reasoning is reported apart."""
    return _recorded("grok", "q13-sql")


def _xai_text(body: dict[str, Any]) -> str:
    return str(body["choices"][0]["message"]["content"]).strip()


class _FakeResponse:
    def __init__(self, body: dict[str, Any]) -> None:
        self.body = body

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self.body


def _install_xai(monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    def post(url: str, *, json: dict[str, Any], headers: dict[str, str], timeout: int) -> Any:
        sent.append({"url": url, "body": json, "headers": headers, "timeout": timeout})
        return _FakeResponse(body)

    monkeypatch.setattr("cyber_threat_pipeline.analysis.grok.requests.post", post)
    return sent


def _complete_grok(**kwargs: Any) -> Any:
    return grok.complete_grok("q", api_key="k", model="grok-4.7", max_tokens=4000, **kwargs)


def test_complete_grok_bills_reasoning_reported_apart(monkeypatch: pytest.MonkeyPatch) -> None:
    body = _xai_body()
    _install_xai(monkeypatch, body)
    completion = _complete_grok(temperature=0)
    assert completion.text == _xai_text(body)
    assert completion.model == "grok-4.7"
    assert completion.stop_reason == "stop"
    assert completion.input_tokens == 3349
    assert completion.cached_input_tokens == 3328
    assert completion.output_tokens == 46 + 485
    assert completion.reasoning_tokens == 485
    assert completion.raw == body


def test_complete_grok_strips_whitespace_around_the_reply_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The recorded texts have none, so this body's text gains two spaces before it and a newline after.
    body = _recorded("grok", "q16-explanation")
    message = body["choices"][0]["message"]
    message["content"] = "  " + message["content"] + "\n"
    _install_xai(monkeypatch, body)
    assert _complete_grok(temperature=0).text == (
        "No pulses were created in any month of 2025. The query returned no rows."
    )


def test_complete_grok_bills_completion_when_reasoning_is_inside_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Every recorded reply reports reasoning apart; here completion_tokens holds it, and the
    # total, 3,880, is prompt + completion.
    body = _xai_body()
    body["usage"]["completion_tokens"] = 46 + 485
    _install_xai(monkeypatch, body)
    completion = _complete_grok(temperature=0)
    assert (completion.output_tokens, completion.reasoning_tokens) == (531, 485)


def _without_usage(body: dict[str, Any]) -> dict[str, Any]:
    del body["usage"]
    return body


def _with_total(body: dict[str, Any], total: int | None) -> dict[str, Any]:
    body["usage"]["total_tokens"] = total
    return body


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(_with_total(_xai_body(), 999), id="total-adds-up-to-neither"),
        pytest.param(_with_total(_xai_body(), None), id="no-total"),
        pytest.param(_without_usage(_xai_body()), id="no-usage"),
    ],
)
def test_complete_grok_leaves_doubtful_usage_unpriced(
    monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]
) -> None:
    _install_xai(monkeypatch, body)
    completion = _complete_grok(temperature=0)
    assert completion.text == _xai_text(body)
    assert (
        completion.input_tokens,
        completion.cached_input_tokens,
        completion.output_tokens,
        completion.reasoning_tokens,
    ) == (None, None, None, None)


def test_complete_grok_reports_a_length_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    body = _xai_body()
    body["choices"][0]["finish_reason"] = "length"
    _install_xai(monkeypatch, body)
    assert _complete_grok(temperature=0).stop_reason == "length"


def test_complete_grok_sends_the_temperature_it_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = _install_xai(monkeypatch, _xai_body())
    _complete_grok(temperature=0)
    (request,) = sent
    assert request["body"] == {
        "model": "grok-4.7",
        "messages": [{"role": "user", "content": "q"}],
        "max_tokens": 4000,
        "temperature": 0,
    }


def test_query_grok_request_body_keeps_temperature_0_3(monkeypatch: pytest.MonkeyPatch) -> None:
    body = _xai_body()
    sent = _install_xai(monkeypatch, body)
    assert grok.query_grok("q", api_key="k") == _xai_text(body)
    (request,) = sent
    assert request["body"] == {
        "model": grok.DEFAULT_MODEL,
        "messages": [{"role": "user", "content": "q"}],
        "max_tokens": grok.DEFAULT_MAX_TOKENS,
        "temperature": 0.3,
    }
    assert request["url"] == grok.DEFAULT_ENDPOINT
    assert request["timeout"] == grok.DEFAULT_TIMEOUT_SECONDS


# --- the registry ------------------------------------------------------------


def test_only_claude_and_grok_have_a_complete_call() -> None:
    assert providers.PROVIDERS["claude"].complete is claude.complete_claude
    assert providers.PROVIDERS["grok"].complete is grok.complete_grok
    for name in ("gpt", "gemini", "local"):
        assert providers.PROVIDERS[name].complete is None
