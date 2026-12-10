"""Worker heartbeats, the container health check script, and the heartbeat ages in metrics and the health API."""

import json
import signal
import socket
import sqlite3
import threading
from datetime import timedelta
from pathlib import Path

import pytest

from scripts import healthcheck
from scripts.run_autopsy_worker import serve as serve_autopsy
from scripts.run_import_worker import serve as serve_imports
from socify.analysis_transport import MAX_REQUEST, MAX_RESPONSE, ping, receive, send
from socify.timeutils import utc_now
from socify.version import VERSION
from socify.worker_health import Heartbeat, heartbeat_ages, record_heartbeat, worker_healthy
from tests.conftest import linux_only


def _stamp(moment):
    return moment.isoformat().replace("+00:00", "Z")


def _age(database, name, seconds):
    database.execute("UPDATE worker_heartbeats SET last_beat_at = ? WHERE name = ?", (_stamp(utc_now() - timedelta(seconds=seconds)), name))


def test_each_worker_records_a_heartbeat_when_it_starts_and_after_each_poll(app, database):
    serve_imports(app, "import-test-instance", 60, 0.1, once=True)
    serve_autopsy(app, "autopsy-test-instance", 0.1, once=True)
    rows = {row["name"]: row for row in database.execute("SELECT * FROM worker_heartbeats").fetchall()}
    assert set(rows) == {"import-worker", "autopsy-worker"}
    assert rows["import-worker"]["instance"] == "import-test-instance" and rows["autopsy-worker"]["instance"] == "autopsy-test-instance"
    assert all(row["state"] == "idle" and row["version"] == VERSION and row["pid"] and row["started_at"] <= row["last_beat_at"] for row in rows.values())


def test_idle_beats_are_written_at_most_once_per_interval_and_forced_beats_always(database):
    heartbeat = Heartbeat("backup", "backup-test", interval=30)
    heartbeat.beat(database, "idle")
    _age(database, "backup", 10)
    stale = database.execute("SELECT last_beat_at FROM worker_heartbeats WHERE name = 'backup'").fetchone()[0]
    heartbeat.beat(database, "idle")
    assert database.execute("SELECT last_beat_at FROM worker_heartbeats WHERE name = 'backup'").fetchone()[0] == stale
    heartbeat.beat(database, "failed")
    assert database.execute("SELECT state FROM worker_heartbeats WHERE name = 'backup'").fetchone()[0] == "failed"
    _age(database, "backup", 10)
    stale = database.execute("SELECT last_beat_at FROM worker_heartbeats WHERE name = 'backup'").fetchone()[0]
    heartbeat.beat(database, "active", force=True)
    row = database.execute("SELECT last_beat_at, state FROM worker_heartbeats WHERE name = 'backup'").fetchone()
    assert row["last_beat_at"] > stale and row["state"] == "active"


def test_unknown_worker_names_are_refused(database):
    with pytest.raises(ValueError):
        record_heartbeat(database, "anything", "instance", "2026-01-01T00:00:00Z", "idle")


def test_a_busy_database_skips_the_beat_instead_of_stopping_the_worker(app, tmp_path):
    holder = sqlite3.connect(app.config["DATABASE"], isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    worker = sqlite3.connect(app.config["DATABASE"], isolation_level=None, timeout=0)
    try:
        assert record_heartbeat(worker, "import-worker", "instance", "2026-01-01T00:00:00Z", "idle") is False
    finally:
        holder.rollback()
        holder.close()
        worker.close()


def test_health_accepts_a_recent_beat_or_a_live_lease_and_refuses_a_stale_one(database, user_ids):
    record_heartbeat(database, "import-worker", "import-test-instance", "2026-01-01T00:00:00Z", "active")
    assert worker_healthy(database, "import-worker", 120)
    _age(database, "import-worker", 600)
    assert not worker_healthy(database, "import-worker", 120)
    job = database.execute(
        """INSERT INTO ingestion_jobs (job_id, workspace_id, filename, format, content_hash, status, parser_version, created_by, worker_id, lease_expires_at, created_at)
        VALUES ('heartbeat-lease-job', 1, 'large.csv', 'csv', ?, 'processing', 'socify-1', ?, 'import-test-instance', ?, ?)""",
        ("0" * 64, user_ids["analyst"], _stamp(utc_now() + timedelta(seconds=60)), _stamp(utc_now())),
    ).lastrowid
    assert worker_healthy(database, "import-worker", 120)
    database.execute("UPDATE ingestion_jobs SET lease_expires_at = ? WHERE id = ?", (_stamp(utc_now() - timedelta(seconds=1)), job))
    assert not worker_healthy(database, "import-worker", 120)
    assert not worker_healthy(database, "autopsy-worker", 120)


def test_healthcheck_script_exit_status_follows_the_heartbeat(app, database, monkeypatch):
    monkeypatch.setenv("SOCIFY_DATABASE", app.config["DATABASE"])
    assert healthcheck.main(["worker", "--name", "import-worker"]) == 1
    record_heartbeat(database, "import-worker", "instance", "2026-01-01T00:00:00Z", "idle")
    assert healthcheck.main(["worker", "--name", "import-worker", "--max-age", "120"]) == 0
    _age(database, "import-worker", 300)
    assert healthcheck.main(["worker", "--name", "import-worker", "--max-age", "120"]) == 1
    monkeypatch.setenv("SOCIFY_DATABASE", str(Path(app.config["DATABASE"]).with_name("missing.db")))
    assert healthcheck.main(["worker", "--name", "import-worker"]) == 1


def test_ping_reports_an_absent_service_as_unavailable(tmp_path):
    assert ping(str(tmp_path / "absent.sock"), 0.5) is None
    assert healthcheck.main(["analysis", "--socket", str(tmp_path / "absent.sock"), "--timeout", "0.5"]) == 1


@linux_only
def test_ping_returns_the_service_version_without_work(tmp_path):
    path = str(tmp_path / "analysis.sock")
    received = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        server.listen(1)

        def answer():
            stream, _ = server.accept()
            with stream:
                received.append(receive(stream, MAX_REQUEST))
                send(stream, {"version": "9.9.9"}, MAX_RESPONSE)

        thread = threading.Thread(target=answer)
        thread.start()
        assert ping(path, 2) == "9.9.9"
        thread.join(2)
    assert received == [{"operation": "ping", "payload": {}}]


def test_metrics_and_health_api_report_heartbeat_ages(app, client, database, login_as):
    record_heartbeat(database, "import-worker", "instance", "2026-01-01T00:00:00Z", "idle")
    record_heartbeat(database, "autopsy-worker", "instance", "2026-01-01T00:00:00Z", "idle")
    _age(database, "autopsy-worker", 90)
    with app.app_context():
        from socify.db import get_db

        ages = heartbeat_ages(get_db())
    assert ages["import-worker"] < 30 and 85 <= ages["autopsy-worker"] < 120
    app.config.update(METRICS_TOKEN="m" * 32)
    metrics = client.get("/health/metrics", headers={"Authorization": "Bearer " + "m" * 32}).get_data(as_text=True)
    assert "# TYPE socify_worker_heartbeat_age_seconds gauge" in metrics
    assert 'socify_worker_heartbeat_age_seconds{worker="import-worker"}' in metrics
    assert 'socify_worker_heartbeat_age_seconds{worker="autopsy-worker"}' in metrics
    login_as("soc_manager")
    workers = client.get("/api/health").json["workers"]
    assert set(workers) == {"import-worker", "autopsy-worker"} and workers["autopsy-worker"]["heartbeat_age_seconds"] >= 85
    assert workers["import-worker"]["healthy"] and workers["autopsy-worker"]["healthy"]
    # Anyone else learns only whether every service is healthy, not which ones run or how they are doing.
    login_as("analyst")
    summary = client.get("/api/health").json
    assert "workers" not in summary and summary["workers_healthy"] is True
    _age(database, "autopsy-worker", 600)
    assert client.get("/api/health").json["workers_healthy"] is False
    login_as("soc_manager")
    assert client.get("/api/health").json["workers"]["autopsy-worker"]["healthy"] is False


def test_a_stop_signal_ends_the_worker_loop_after_the_job_in_hand(app, database):
    import os
    import signal
    import subprocess
    import sys

    from socify.worker_health import StopRequest

    # The signal itself, in a process of its own: caught and recorded, never killing the worker mid-job.
    code = (
        "import os, signal; from socify.worker_health import StopRequest; stop = StopRequest().install(); "
        "os.kill(os.getpid(), signal.SIGTERM); stop.wait(5); print('stopped' if stop() else 'running')"
    )
    root = Path(__file__).resolve().parents[2]
    # A fixed command running this repository's own module.
    answer = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, check=False, timeout=30, env=os.environ.copy())  # noqa: S603
    assert answer.returncode == 0 and answer.stdout.strip() == "stopped", answer.stderr
    # A worker whose stop was asked for leaves its loop and says so in its heartbeat.
    stop = StopRequest()
    stop._ask(signal.SIGTERM, None)
    serve_imports(app, "import-stopping-instance", 60, 0.1, stop=stop)
    serve_autopsy(app, "autopsy-stopping-instance", 0.1, stop=stop)
    states = {row["name"]: row["state"] for row in database.execute("SELECT name, state FROM worker_heartbeats")}
    assert states == {"import-worker": "stopped", "autopsy-worker": "stopped"}


def test_a_worker_whose_last_beat_says_stopped_is_reported_stopped_not_healthy(app, client, database, login_as, monkeypatch):
    record_heartbeat(database, "import-worker", "instance", "2026-01-01T00:00:00Z", "stopped")
    # However recent the beat, the worker left its loop: not running, and its state tells it apart from a dead one.
    assert not worker_healthy(database, "import-worker", 120)
    monkeypatch.setenv("SOCIFY_DATABASE", app.config["DATABASE"])
    assert healthcheck.main(["worker", "--name", "import-worker", "--max-age", "120"]) == 1
    login_as("soc_manager")
    assert client.get("/api/health").json["workers"]["import-worker"] | {"heartbeat_age_seconds": 0} == {
        "heartbeat_age_seconds": 0,
        "state": "stopped",
        "healthy": False,
    }
    login_as("analyst")
    assert client.get("/api/health").json["workers_healthy"] is False


def test_workers_are_not_reported_healthy_before_any_has_reported(client, login_as):
    login_as("analyst")
    assert client.get("/api/health").json["workers_healthy"] is False


def test_a_second_interrupt_stops_the_worker_at_once(app):
    import os
    import subprocess
    import sys

    # The first Ctrl+C asks the worker to finish what it holds; the second one is Python's own again and stops it.
    code = (
        "import os, signal; from socify.worker_health import StopRequest; stop = StopRequest().install(); "
        "os.kill(os.getpid(), signal.SIGINT); stop.wait(1); print('asked' if stop() else 'running')\n"
        "try:\n    os.kill(os.getpid(), signal.SIGINT); stop.wait(1); print('ignored')\nexcept KeyboardInterrupt:\n    print('stopped at once')"
    )
    root = Path(__file__).resolve().parents[2]
    # A fixed command running this repository's own module.
    answer = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, check=False, timeout=30, env=os.environ.copy())  # noqa: S603
    assert answer.stdout.split("\n")[:2] == ["asked", "stopped at once"], answer.stderr


def _states(connection):
    return {row[0]: row[1] for row in connection.execute("SELECT name, state FROM worker_heartbeats")}


def _job_that_asks_to_stop(stop, calls, result):
    """A stand-in for one job: the stop is asked for while it runs, as a SIGTERM arriving mid-job would."""

    def job(*args, **kwargs):
        calls.append(args)
        stop._ask(signal.SIGTERM, None)
        return result

    return job


def test_an_import_worker_asked_to_stop_mid_job_finishes_it_and_claims_no_second(app, client, database, login_as, autopsy_case, monkeypatch):
    from socify import import_worker
    from socify.worker_health import StopRequest

    jobs = [
        client.post(
            f"/api/cases/{autopsy_case}/imports?defer=1", json={"filename": f"queued-{index}.json", "content": json.dumps([{"title": f"Queued {index}"}])}
        ).json["id"]
        for index in range(2)
    ]
    stop, calls = StopRequest(), []
    original = import_worker._process_job

    def processing(job_id, *args, **kwargs):
        calls.append(job_id)
        stop._ask(signal.SIGTERM, None)
        return original(job_id, *args, **kwargs)

    monkeypatch.setattr(import_worker, "_process_job", processing)
    serve_imports(app, "import-mid-job-instance", 60, 0.1, stop=stop)
    statuses = dict(database.execute("SELECT id, status FROM ingestion_jobs WHERE id IN (?, ?)", jobs).fetchall())
    # One job claimed and finished (it had no batch after the stop to hand back), the other never claimed.
    assert len(calls) == 1 and statuses[calls[0]] == "completed"
    assert [status for job, status in statuses.items() if job != calls[0]] == ["queued"]
    assert _states(database)["import-worker"] == "stopped"


def test_a_case_worker_asked_to_stop_mid_job_or_during_its_sweeps_claims_nothing_more(app, database, monkeypatch):
    from scripts import run_autopsy_worker
    from socify.worker_health import StopRequest

    stop, calls = StopRequest(), []
    monkeypatch.setattr(run_autopsy_worker, "run_autopsy_worker_once", _job_that_asks_to_stop(stop, calls, {"id": 1}))
    serve_autopsy(app, "autopsy-mid-job-instance", 0.1, stop=stop)
    assert len(calls) == 1 and _states(database)["autopsy-worker"] == "stopped"
    # A stop asked for while it reads containment results back claims no job at all.
    stop, calls = StopRequest(), []
    monkeypatch.setattr(run_autopsy_worker, "run_autopsy_worker_once", lambda *args: calls.append(args))
    monkeypatch.setattr(run_autopsy_worker, "sync_all_teams", lambda: stop._ask(signal.SIGTERM, None))
    serve_autopsy(app, "autopsy-sweep-instance", 0.1, stop=stop)
    assert calls == [] and _states(database)["autopsy-worker"] == "stopped"


def test_an_ai_worker_asked_to_stop_mid_run_finishes_it_and_takes_no_second(app, database, monkeypatch):
    from scripts import run_ai_worker
    from socify.worker_health import StopRequest

    stop, calls = StopRequest(), []
    monkeypatch.setattr(run_ai_worker, "run_once", _job_that_asks_to_stop(stop, calls, 7))
    run_ai_worker.serve(app, "ai-mid-run-instance", 0.1, stop=stop)
    assert len(calls) == 1 and _states(database)["ai-worker"] == "stopped"


def test_the_egress_service_asked_to_stop_mid_delivery_finishes_it_and_takes_no_second(tmp_path, monkeypatch):
    from scripts import run_egress_worker
    from socify.config import EgressSettings
    from socify.outbox import connect_outbox
    from socify.worker_health import StopRequest

    settings = EgressSettings(str(tmp_path / "outbox.db"), frozenset(), {}, {}, 3, {}, None, 8081)
    stop, calls = StopRequest(), []
    monkeypatch.setattr(run_egress_worker, "deliver_one", _job_that_asks_to_stop(stop, calls, True))
    run_egress_worker.serve(settings, sleep=lambda _seconds: None, stop=stop)
    outbox = connect_outbox(settings.outbox)
    try:
        assert len(calls) == 1 and _states(outbox)["egress"] == "stopped"
    finally:
        outbox.close()


def test_the_backup_service_asked_to_stop_mid_backup_finishes_it_and_takes_no_second(app, database, tmp_path, monkeypatch):
    from scripts import backup_scheduler
    from socify.config import BackupSettings
    from socify.worker_health import StopRequest

    settings = BackupSettings(database=app.config["DATABASE"], directory=str(tmp_path / "backups"), interval_hours=0.0001, keep=3, key=None)
    stop, calls = StopRequest(), []
    monkeypatch.setattr(backup_scheduler, "run_once", _job_that_asks_to_stop(stop, calls, True))
    backup_scheduler.serve(settings, sleep=lambda _seconds: None, stop=stop)
    assert len(calls) == 1 and _states(database)["backup"] == "stopped"
