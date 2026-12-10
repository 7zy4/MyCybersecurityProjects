import pytest

from scripts.environment import load_environment
from scripts.local_services import local_worker_services
from tests.waiting import wait_until


def test_local_worker_process_shares_case_database_and_encryption_keys(autopsy_case, app, client):
    created = client.post(
        f"/api/cases/{autopsy_case}/imports?defer=1", json={"filename": "background.jsonl", "content": '{"title":"Separate process evidence"}\n'}
    )
    assert created.status_code == 202
    with local_worker_services(app.config) as processes:
        # Spawned workers import the whole app; the wait ends as soon as the job settles.
        status = wait_until(
            lambda: (
                (job := client.get(f"/api/cases/{autopsy_case}/imports/{created.json['id']}").json)["status"]
                in {"completed", "completed_with_errors", "failed"}
                and job
            ),
            60,
        )
        assert status["status"] == "completed", status
        assert status["accepted"] == 1
        assert client.get(f"/api/cases/{autopsy_case}/logs").json["items"][0]["title"] == "Separate process evidence"
    assert all(not process.is_alive() for process in processes)


def test_environment_loader_preserves_existing_root_database_and_saved_keys(monkeypatch, tmp_path):
    for key in ("SOCIFY_ENV", "SOCIFY_DATABASE", "SOCIFY_SECRET_KEY", "SOCIFY_CREDENTIAL_KEY"):
        monkeypatch.delenv(key, raising=False)
    database = tmp_path / "socify.db"
    database.write_bytes(b"Existing database marker")
    load_environment(tmp_path)
    import os

    assert os.environ["SOCIFY_DATABASE"] == str(database)
    saved = (tmp_path / "instance" / "codespaces.env").read_bytes()
    load_environment(tmp_path)
    assert (tmp_path / "instance" / "codespaces.env").read_bytes() == saved
    assert database.read_bytes() == b"Existing database marker"


@pytest.mark.parametrize(("kind", "swept"), [("autopsy", True), ("import", False)])
def test_the_checkout_case_worker_runs_the_deadline_checks_as_the_compose_one_does(app, monkeypatch, kind, swept):
    import os
    import signal
    import threading

    from scripts import local_services, run_autopsy_worker

    stop = threading.Event()
    calls: list[str] = []

    def sweep():
        calls.append("sla")
        stop.set()

    monkeypatch.setattr(run_autopsy_worker, "check_sla_deadlines", sweep)
    # The import worker never sweeps, so its loop is ended from outside; the case worker's loop ends at its first sweep,
    # and its outside stop only waits long enough for a busy test machine to reach that sweep.
    timer = threading.Timer(30 if swept else 1.5, stop.set)
    timer.start()
    previous = signal.getsignal(signal.SIGINT)
    configuration = {name: app.config[name] for name in ("DATABASE", "SECRET_KEY", "CREDENTIAL_KEY", "TESTING")}
    try:
        local_services.worker_loop(configuration, stop, os.getppid(), kind)
    finally:
        timer.cancel()
        signal.signal(signal.SIGINT, previous)
    assert (calls == ["sla"]) is swept and (calls == []) is not swept
