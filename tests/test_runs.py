"""Integration tests for sweep_stale + run() context manager + RunHandle.

Requires NEON_DATABASE_URL pointing at a postgres:15 with sql/ applied
(handled by tests/conftest.py)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest

from cyber_threat_pipeline.core.runs import RunHandle, run, sweep_stale


def _insert_stale_running(conn: psycopg.Connection, minutes_old: int) -> int:
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO pipeline.runs (status, trigger, started_at)
            VALUES ('running', 'test', now() - (%s || ' minutes')::interval)
            RETURNING id;
            """,
            (str(minutes_old),),
        )
        row = cur.fetchone()
        assert row is not None
    return int(row[0])


def _status(conn: psycopg.Connection, run_id: int) -> tuple[str, str | None, int | None]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT status, error_message, duration_seconds FROM pipeline.runs WHERE id = %s;",
            (run_id,),
        )
        row = cur.fetchone()
        assert row is not None
    return row[0], row[1], row[2]


def test_sweep_stale_orphans_old_running_rows(pg_conn: psycopg.Connection) -> None:
    old = _insert_stale_running(pg_conn, minutes_old=120)
    fresh = _insert_stale_running(pg_conn, minutes_old=5)

    swept = sweep_stale(pg_conn, threshold_minutes=60)
    assert swept == 1

    old_status, old_err, old_dur = _status(pg_conn, old)
    assert old_status == "orphaned"
    assert old_err == "stale-running sweep"
    assert old_dur is not None and old_dur > 0

    fresh_status, _, _ = _status(pg_conn, fresh)
    assert fresh_status == "running"


def test_sweep_stale_returns_zero_when_nothing_to_sweep(pg_conn: psycopg.Connection) -> None:
    assert sweep_stale(pg_conn, threshold_minutes=60) == 0


def test_run_context_marks_success_on_clean_exit(pg_conn: psycopg.Connection) -> None:
    with run(pg_conn, trigger="local", git_sha="abc123", notes={"k": "v"}) as handle:
        assert isinstance(handle, RunHandle)
        assert handle.status == "running"
        run_id = handle.id

    status, err, duration = _status(pg_conn, run_id)
    assert status == "success"
    assert err is None
    assert duration is not None and duration >= 0


def test_run_context_marks_failed_on_exception(pg_conn: psycopg.Connection) -> None:
    with (
        pytest.raises(RuntimeError, match="boom"),
        run(pg_conn, trigger="local", git_sha=None) as handle,
    ):
        run_id = handle.id
        raise RuntimeError("boom")

    status, err, _ = _status(pg_conn, run_id)
    assert status == "failed"
    assert err is not None and "boom" in err


def test_run_handle_set_and_flush(pg_conn: psycopg.Connection) -> None:
    with run(pg_conn, trigger="local", git_sha=None) as handle:
        handle.set(pulses_fetched=10, pulses_upserted=10, pulses_inserted=7)
        handle.flush()

    with pg_conn.cursor() as cur:
        cur.execute(
            "SELECT pulses_fetched, pulses_upserted, pulses_inserted "
            "FROM pipeline.runs WHERE id = %s;",
            (handle.id,),
        )
        row = cur.fetchone()
    assert row == (10, 10, 7)


def test_run_handle_error_message_truncated_to_2048(pg_conn: psycopg.Connection) -> None:
    long_msg = "x" * 5000
    with (
        pytest.raises(RuntimeError),
        run(pg_conn, trigger="local", git_sha=None) as handle,
    ):
        run_id = handle.id
        raise RuntimeError(long_msg)
    _, err, _ = _status(pg_conn, run_id)
    assert err is not None
    assert len(err) == 2048


# ---------------------------------------------------------------------------
# Phase 7 helpers: latest_run_id + record_dbt_results
# ---------------------------------------------------------------------------


def test_latest_run_id_returns_id_of_most_recent_row(
    pg_conn: psycopg.Connection,
) -> None:
    from cyber_threat_pipeline.core.runs import latest_run_id

    expected_id = _insert_stale_running(pg_conn, minutes_old=1)
    assert latest_run_id(pg_conn) == expected_id


def test_latest_run_id_returns_none_when_table_empty(
    pg_conn: psycopg.Connection,
) -> None:
    from cyber_threat_pipeline.core.runs import latest_run_id

    assert latest_run_id(pg_conn) is None


def test_latest_run_id_status_agnostic(
    pg_conn: psycopg.Connection,
) -> None:
    """The most-recent row wins even if it's already closed to status='success'.

    Real-world case: ingest's run() context manager closes the row to
    'success' on clean exit, so by the time record_dbt_results runs the
    row is no longer 'running'. The helper must still find it.
    """
    from cyber_threat_pipeline.core.runs import latest_run_id

    with pg_conn.transaction(), pg_conn.cursor() as cur:
        cur.execute(
            "INSERT INTO pipeline.runs (status, trigger, finished_at) "
            "VALUES ('success', 'test', now()) "
            "RETURNING id;"
        )
        row = cur.fetchone()
        assert row is not None
        expected_id = int(row[0])
    assert latest_run_id(pg_conn) == expected_id


def test_latest_run_id_picks_most_recent_when_multiple(
    pg_conn: psycopg.Connection,
) -> None:
    from cyber_threat_pipeline.core.runs import latest_run_id

    _insert_stale_running(pg_conn, minutes_old=30)
    newer_id = _insert_stale_running(pg_conn, minutes_old=1)
    assert latest_run_id(pg_conn) == newer_id


def test_record_dbt_results_writes_counts_to_run_row(
    pg_conn: psycopg.Connection,
    tmp_path: object,
) -> None:
    import json
    from pathlib import Path

    from cyber_threat_pipeline.core.runs import record_dbt_results

    run_id = _insert_stale_running(pg_conn, minutes_old=1)

    # Minimal run_results.json shape — only the fields the helper reads.
    results = {
        "results": [
            {"unique_id": "test.foo.not_null_x", "status": "pass"},
            {"unique_id": "test.foo.unique_x", "status": "pass"},
            {"unique_id": "test.foo.not_null_y", "status": "pass"},
            {"unique_id": "test.foo.unique_y", "status": "pass"},
            {"unique_id": "test.foo.accepted_y", "status": "fail"},
            {"unique_id": "test.foo.relationships_y", "status": "fail"},
            {"unique_id": "test.foo.compile_err", "status": "error"},
            {"unique_id": "test.foo.skipped_z", "status": "skipped"},
            {"unique_id": "test.foo.accepted_type", "status": "warn"},
            {"unique_id": "test.foo.accepted_tlp", "status": "warn"},
            # Non-test nodes are ignored. The error and skipped ones would land in
            # the failed / skipped buckets if the unique_id filter were dropped,
            # so this pins the filter (dbt build writes model and seed results
            # to the same file).
            {"unique_id": "model.foo.mart_x", "status": "success"},
            {"unique_id": "model.foo.mart_broken", "status": "error"},
            {"unique_id": "seed.foo.ref_data", "status": "skipped"},
        ]
    }
    p = Path(str(tmp_path)) / "run_results.json"
    p.write_text(json.dumps(results), encoding="utf-8")

    assert record_dbt_results(pg_conn, run_id=run_id, results_path=str(p)) == (4, 3, 1, 2)

    with pg_conn.cursor() as cur:
        cur.execute(
            "SELECT dbt_tests_passed, dbt_tests_failed, dbt_tests_skipped, dbt_tests_warned "
            "FROM pipeline.runs WHERE id = %s;",
            (run_id,),
        )
        row = cur.fetchone()
    assert row == (4, 3, 1, 2)


def test_record_dbt_results_counts_unit_tests(
    pg_conn: psycopg.Connection,
    tmp_path: object,
) -> None:
    """dbt unit tests (unique_id prefix "unit_test.") count alongside data tests."""
    import json
    from pathlib import Path

    from cyber_threat_pipeline.core.runs import record_dbt_results

    run_id = _insert_stale_running(pg_conn, minutes_old=1)
    results = {
        "results": [
            {"unique_id": "test.foo.not_null_x", "status": "pass"},
            {"unique_id": "unit_test.foo.mart_x.test_logic", "status": "pass"},
            {"unique_id": "unit_test.foo.mart_x.test_edge", "status": "fail"},
            {"unique_id": "unit_test.foo.mart_x.test_skip", "status": "skipped"},
        ]
    }
    p = Path(str(tmp_path)) / "run_results.json"
    p.write_text(json.dumps(results), encoding="utf-8")

    assert record_dbt_results(pg_conn, run_id=run_id, results_path=str(p)) == (2, 1, 1, 0)


def test_record_dbt_results_handles_empty_results(
    pg_conn: psycopg.Connection,
    tmp_path: object,
) -> None:
    import json
    from pathlib import Path

    from cyber_threat_pipeline.core.runs import record_dbt_results

    run_id = _insert_stale_running(pg_conn, minutes_old=1)
    p = Path(str(tmp_path)) / "run_results.json"
    p.write_text(json.dumps({"results": []}), encoding="utf-8")

    assert record_dbt_results(pg_conn, run_id=run_id, results_path=str(p)) == (0, 0, 0, 0)


# ---------------------------------------------------------------------------
# `make record-dbt` entrypoint: runs.main()
# ---------------------------------------------------------------------------


def test_main_exits_when_no_run_row(
    pg_conn: psycopg.Connection,
    pg_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from cyber_threat_pipeline.core.runs import main

    monkeypatch.setenv("NEON_DATABASE_URL", pg_url)
    with pytest.raises(SystemExit) as exc:
        main(results_path="unused-because-no-row.json")
    assert exc.value.code == "no pipeline.runs row to update — ingest step must have failed"


def test_main_records_counts_on_latest_row(
    pg_conn: psycopg.Connection,
    pg_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: object,
) -> None:
    import json
    from pathlib import Path

    from cyber_threat_pipeline.core.runs import main

    run_id = _insert_stale_running(pg_conn, minutes_old=1)
    # A different count per bucket, so swapping any two of them fails the test.
    statuses = ["pass"] + ["fail"] * 2 + ["skipped"] * 3 + ["warn"] * 4
    results = [{"unique_id": f"test.foo.t{i}", "status": s} for i, s in enumerate(statuses)]
    p = Path(str(tmp_path)) / "run_results.json"
    p.write_text(json.dumps({"results": results}), encoding="utf-8")

    monkeypatch.setenv("NEON_DATABASE_URL", pg_url)
    main(results_path=str(p))

    assert capsys.readouterr().out.strip() == (
        f"recorded dbt tests on run {run_id}: passed=1 failed=2 skipped=3 warned=4"
    )

    # Fresh connection: an uncommitted write from main() would not be visible.
    with psycopg.connect(pg_url) as fresh, fresh.cursor() as cur:
        cur.execute(
            "SELECT dbt_tests_passed, dbt_tests_failed, dbt_tests_skipped, dbt_tests_warned "
            "FROM pipeline.runs WHERE id = %s;",
            (run_id,),
        )
        assert cur.fetchone() == (1, 2, 3, 4)


# ---------------------------------------------------------------------------
# `make record-failure`: a step after ingest failed
# ---------------------------------------------------------------------------

REPO = Path(__file__).resolve().parent.parent


def _run_failure_alert_count(conn: psycopg.Connection) -> int:
    """What the committed ctp-run-failure alert query returns."""
    text = (REPO / "monitoring" / "alerts.yaml").read_text(encoding="utf-8")
    rule = text[text.index("uid: ctp-run-failure") :]
    sql = re.search(r"rawSql: \|\n((?:\s{16}.*\n)+)", rule)
    assert sql is not None
    with conn.cursor() as cur:
        cur.execute(sql.group(1))
        row = cur.fetchone()
    assert row is not None
    return int(row[0])


def test_record_failure_turns_a_closed_success_into_failed(pg_conn: psycopg.Connection) -> None:
    from cyber_threat_pipeline.core.runs import record_failure

    # An hour-old run that took 90 seconds, so a rewritten end time or duration shows.
    with pg_conn.cursor() as cur:
        cur.execute(
            "INSERT INTO pipeline.runs (status, trigger, started_at, finished_at, duration_seconds) "
            "VALUES ('success', 'local', now() - interval '1 hour', "
            "now() - interval '1 hour' + interval '90 seconds', 90) RETURNING id, finished_at;"
        )
        row = cur.fetchone()
    assert row is not None
    run_id, finished_at = row
    assert _run_failure_alert_count(pg_conn) == 0

    assert record_failure(pg_conn, run_id=run_id, error_message="x" * 5000) is True

    assert _status(pg_conn, run_id) == ("failed", "x" * 2048, 90)
    with pg_conn.cursor() as cur:
        cur.execute("SELECT finished_at FROM pipeline.runs WHERE id = %s;", (run_id,))
        assert cur.fetchone() == (finished_at,)
    assert _run_failure_alert_count(pg_conn) == 1


def test_record_failure_keeps_the_error_ingest_wrote(pg_conn: psycopg.Connection) -> None:
    from cyber_threat_pipeline.core.runs import record_failure

    with (
        pytest.raises(RuntimeError),
        run(pg_conn, trigger="local", git_sha=None) as handle,
    ):
        run_id = handle.id
        raise RuntimeError("otx down")

    assert record_failure(pg_conn, run_id=run_id, error_message="later step") is False
    assert _status(pg_conn, run_id)[:2] == ("failed", "otx down")


def test_record_failure_command_marks_only_the_latest_row(
    pg_conn: psycopg.Connection, pg_url: str
) -> None:
    ids = []
    for _ in range(2):
        with run(pg_conn, trigger="local", git_sha=None) as handle:
            ids.append(handle.id)

    out = subprocess.run(
        [sys.executable, "-m", "cyber_threat_pipeline.core.runs", "record-failure"],
        env={**os.environ, "NEON_DATABASE_URL": pg_url, "RUN_URL": "https://example.test/runs/7"},
        capture_output=True,
        text=True,
        check=True,
    )

    assert out.stdout.strip() == f"run {ids[1]}: marked failed"
    assert _status(pg_conn, ids[0])[0] == "success"
    assert _status(pg_conn, ids[1])[:2] == (
        "failed",
        "a step after ingest failed; see https://example.test/runs/7",
    )


def test_record_failure_exits_when_no_run_row(
    pg_conn: psycopg.Connection, pg_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cyber_threat_pipeline.core.runs import main_failure

    monkeypatch.setenv("NEON_DATABASE_URL", pg_url)
    with pytest.raises(SystemExit) as exc:
        main_failure()
    assert exc.value.code == "no pipeline.runs row to update — ingest step must have failed"


def test_weekly_workflow_marks_the_run_failed_only_after_ingest_succeeded() -> None:
    """The step is the job's last, so it sees every later failure, and it needs ingest's outcome."""
    text = (REPO / ".github" / "workflows" / "pipeline.yml").read_text(encoding="utf-8")
    steps = re.split(r"\n      - name: ", text)
    assert steps[-1].startswith("Mark the run failed\n")
    assert "if: ${{ (failure() || cancelled()) && steps.ingest.outcome == 'success' }}" in steps[-1]
    assert "run: make record-failure" in steps[-1]
    assert "NEON_DATABASE_URL: ${{ secrets.NEON_DATABASE_URL }}" in steps[-1]
    [ingest] = [s for s in steps if "run: make ingest" in s]
    assert "\n        id: ingest\n" in ingest
