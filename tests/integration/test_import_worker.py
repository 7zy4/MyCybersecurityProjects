import json

from socify.db import get_db
from socify.import_worker import claim_import_job, run_import_worker_once


def _queue_import(autopsy_case, client, app, content: str, filename: str):
    app.config["IMPORT_INLINE_EXECUTION"] = False
    response = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": filename, "format": "jsonl", "content": content})
    assert response.status_code == 202
    assert response.json["status"] == "queued"
    return response.json["id"]


def _json_lines(count: int, source: str) -> str:
    return "\n".join(
        json.dumps(
            {
                "source": source,
                "event_time": f"2026-10-20T10:{index // 60:02d}:{index % 60:02d}Z",
                "event_type": "worker_fixture",
                "severity": "low",
                "title": f"Worker fixture {index}",
            }
        )
        for index in range(count)
    )


def test_import_worker_processes_queue_and_reports_health(autopsy_case, client, app, login_as):
    job_id = _queue_import(autopsy_case, client, app, _json_lines(3, "worker-import"), "worker.jsonl")
    health = client.get("/api/health").json["import_jobs"]
    assert health == {"queued": 1, "processing": 0, "failed": 0, "expired_leases": 0}
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-one", lease_seconds=10) == job_id
        assert run_import_worker_once(get_db(), "import-worker-one", lease_seconds=10) is None
    completed = client.get(f"/api/cases/{autopsy_case}/imports/{job_id}").json
    assert completed["status"] == "completed"
    assert completed["accepted"] == 3
    assert completed["checkpoint"] == 3


def test_import_worker_recovers_checkpoint_after_crash(autopsy_case, client, app, login_as, database, monkeypatch):
    job_id = _queue_import(autopsy_case, client, app, _json_lines(150, "checkpoint-worker"), "checkpoint.jsonl")
    from socify import ingestion

    original = ingestion.ingest_event
    calls = 0

    def interrupted(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 101:
            raise RuntimeError("simulated worker termination")
        return original(*args, **kwargs)

    monkeypatch.setattr(ingestion, "ingest_event", interrupted)
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-crashed", lease_seconds=10) == job_id
    interrupted_job = database.execute("SELECT status, accepted, checkpoint, retry_count FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    assert dict(interrupted_job) == {"status": "interrupted", "accepted": 100, "checkpoint": 100, "retry_count": 1}

    monkeypatch.setattr(ingestion, "ingest_event", original)
    database.execute("UPDATE ingestion_jobs SET available_at = '2000-01-01T00:00:00Z' WHERE id = ?", (job_id,))
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-restarted", lease_seconds=10) == job_id
    completed = database.execute("SELECT status, accepted, checkpoint FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    assert dict(completed) == {"status": "completed", "accepted": 150, "checkpoint": 150}
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE import_job_id = ?", (job_id,)).fetchone()[0] == 150


def test_import_workers_claim_distinct_jobs(autopsy_case, client, app, login_as, database):
    first = _queue_import(autopsy_case, client, app, _json_lines(1, "claim-first"), "claim-first.jsonl")
    second = _queue_import(autopsy_case, client, app, _json_lines(1, "claim-second"), "claim-second.jsonl")
    claimed_a = claim_import_job(database, "import-worker-a", lease_seconds=10)
    claimed_b = claim_import_job(database, "import-worker-b", lease_seconds=10)
    assert claimed_a is not None
    assert claimed_b is not None
    assert {claimed_a, claimed_b} == {first, second}
    assert claim_import_job(database, "import-worker-c", lease_seconds=10) is None


def test_import_queue_enforces_backpressure(autopsy_case, client, app, login_as):
    app.config["MAX_PENDING_IMPORT_JOBS"] = 1
    _queue_import(autopsy_case, client, app, _json_lines(1, "bounded-first"), "bounded-first.jsonl")
    rejected = client.post(
        f"/api/cases/{autopsy_case}/imports",
        json={"filename": "bounded-second.jsonl", "format": "jsonl", "content": _json_lines(1, "bounded-second")},
    )
    assert rejected.status_code == 429
    assert rejected.json["error"]["code"] == "IMPORT_QUEUE_FULL"


def test_the_queue_limit_is_counted_again_where_the_job_is_added(autopsy_case, client, app, database, monkeypatch):
    from socify import ingestion

    app.config.update(MAX_PENDING_IMPORT_JOBS=1, IMPORT_INLINE_EXECUTION=False)
    parse = ingestion.parse_records

    def another_upload_lands_meanwhile(*args, **kwargs):
        # A second upload sent at the same moment is queued while this one's file is being read.
        database.execute(
            "INSERT INTO ingestion_jobs(job_id, workspace_id, case_id, filename, format, content_hash, status, parser_version, created_by, created_at) "
            "VALUES ('IMP-meanwhile', 1, ?, 'meanwhile.jsonl', 'jsonl', ?, 'queued', 'test', 1, '2026-11-21T00:00:00Z')",
            (autopsy_case, "1" * 64),
        )
        monkeypatch.setattr(ingestion, "parse_records", parse)
        return parse(*args, **kwargs)

    monkeypatch.setattr(ingestion, "parse_records", another_upload_lands_meanwhile)
    refused = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "late.jsonl", "format": "jsonl", "content": _json_lines(1, "late")})
    assert refused.status_code == 429 and refused.json["error"]["code"] == "IMPORT_QUEUE_FULL"
    assert database.execute("SELECT COUNT(*) FROM ingestion_jobs WHERE filename = 'late.jsonl'").fetchone()[0] == 0


def test_a_worker_asked_to_stop_hands_its_import_back_at_the_next_committed_batch(autopsy_case, client, app, database):
    job_id = _queue_import(autopsy_case, client, app, _json_lines(150, "stopping-worker"), "stopping.jsonl")
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-stopping", lease_seconds=10, should_stop=lambda: True) == job_id
    handed_back = database.execute(
        "SELECT status, worker_id, lease_expires_at, accepted, checkpoint, retry_count FROM ingestion_jobs WHERE id = ?", (job_id,)
    ).fetchone()
    # Not a failure: no retry is counted, and the next worker may take it at once.
    assert dict(handed_back) == {"status": "interrupted", "worker_id": None, "lease_expires_at": None, "accepted": 100, "checkpoint": 100, "retry_count": 0}
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-next", lease_seconds=10) == job_id
    completed = database.execute("SELECT status, accepted, checkpoint FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    assert dict(completed) == {"status": "completed", "accepted": 150, "checkpoint": 150}
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE import_job_id = ?", (job_id,)).fetchone()[0] == 150


def test_an_import_cancelled_while_its_worker_reads_the_next_batch_ends_cancelled_and_is_not_retried(autopsy_case, client, app, database, monkeypatch):
    from socify import ingestion

    job_id = _queue_import(autopsy_case, client, app, _json_lines(150, "cancel-between-batches"), "cancel-between.jsonl")
    read_batch, reads = ingestion._next_batch, []

    def cancel_while_reading(*args, **kwargs):
        reads.append(1)
        if len(reads) == 2:
            # The person cancels after the first batch was committed, while the worker parses the next one.
            cancelled = client.post(f"/api/cases/{autopsy_case}/imports/{job_id}/cancel")
            assert cancelled.status_code == 200 and cancelled.json["status"] == "cancel_requested"
        return read_batch(*args, **kwargs)

    monkeypatch.setattr(ingestion, "_next_batch", cancel_while_reading)
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-cancelled", lease_seconds=10) == job_id
    row = database.execute("SELECT status, worker_id, accepted, retry_count, completed_at FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    assert (row["status"], row["worker_id"], row["accepted"], row["retry_count"]) == ("cancelled", None, 100, 0)
    assert row["completed_at"] is not None
    database.execute("UPDATE ingestion_jobs SET available_at = '2000-01-01T00:00:00Z' WHERE id = ?", (job_id,))
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-next", lease_seconds=10) is None
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE import_job_id = ?", (job_id,)).fetchone()[0] == 100


def test_a_worker_that_lost_its_claim_leaves_the_new_holders_claim_alone(autopsy_case, client, app, database, monkeypatch):
    from socify import import_worker

    job_id = _queue_import(autopsy_case, client, app, _json_lines(1, "lost-claim"), "lost-claim.jsonl")

    def taken_over(job, *_args, **_kwargs):
        # The lease ran out while this worker stalled, and a second worker claimed the job.
        database.execute(
            "UPDATE ingestion_jobs SET worker_id = 'import-worker-b', lease_expires_at = '2999-01-01T00:00:00Z' WHERE id = ?",
            (job,),
        )
        raise RuntimeError("import worker lease was lost")

    monkeypatch.setattr(import_worker, "_process_job", taken_over)
    with app.app_context():
        assert run_import_worker_once(get_db(), "import-worker-a", lease_seconds=10) == job_id
    row = database.execute("SELECT status, worker_id, retry_count FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    assert dict(row) == {"status": "processing", "worker_id": "import-worker-b", "retry_count": 0}


def test_cancel_and_resume_change_only_the_state_they_read(autopsy_case, client, app, database, monkeypatch):
    from socify import ingestion

    job_id = _queue_import(autopsy_case, client, app, _json_lines(1, "state-guard"), "state-guard.jsonl")
    read_queued = dict(database.execute("SELECT * FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone())
    # A worker claims the job between the person's read and their write.
    assert claim_import_job(database, "import-worker-a", lease_seconds=10) == job_id
    monkeypatch.setattr(ingestion, "_job_access", lambda *_args, **_kwargs: read_queued)
    refused = client.post(f"/api/cases/{autopsy_case}/imports/{job_id}/cancel")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "IMPORT_STATE_CHANGED"
    monkeypatch.setattr(ingestion, "_job_access", lambda *_args, **_kwargs: {**read_queued, "status": "interrupted"})
    refused = client.post(f"/api/cases/{autopsy_case}/imports/{job_id}/resume")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "IMPORT_STATE_CHANGED"
    row = database.execute("SELECT status, worker_id, retry_count FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    assert dict(row) == {"status": "processing", "worker_id": "import-worker-a", "retry_count": 0}


def test_a_cancellation_left_by_a_dead_processor_is_recorded_by_the_next_sweep(autopsy_case, client, app, database):
    from socify.schema import ensure_schema

    first = _queue_import(autopsy_case, client, app, _json_lines(1, "dead-cancel-a"), "dead-cancel-a.jsonl")
    second = _queue_import(autopsy_case, client, app, _json_lines(1, "dead-cancel-b"), "dead-cancel-b.jsonl")
    database.execute(
        "UPDATE ingestion_jobs SET status = 'cancel_requested', worker_id = 'import-worker-dead', lease_expires_at = '2000-01-01T00:00:00Z' WHERE id IN (?, ?)",
        (first, second),
    )
    database.execute("UPDATE ingestion_jobs SET lease_expires_at = NULL WHERE id = ?", (second,))
    assert claim_import_job(database, "import-worker-a", lease_seconds=10) is None
    assert tuple(database.execute("SELECT status, worker_id FROM ingestion_jobs WHERE id = ?", (first,)).fetchone()) == ("cancelled", None)
    assert database.execute("SELECT status FROM ingestion_jobs WHERE id = ?", (second,)).fetchone()[0] == "cancelled"
    # A process start records it too.
    third = _queue_import(autopsy_case, client, app, _json_lines(1, "dead-cancel-c"), "dead-cancel-c.jsonl")
    database.execute("UPDATE ingestion_jobs SET status = 'cancel_requested', worker_id = 'import-worker-dead' WHERE id = ?", (third,))
    with app.app_context():
        ensure_schema(get_db())
    row = database.execute("SELECT status, completed_at FROM ingestion_jobs WHERE id = ?", (third,)).fetchone()
    assert row["status"] == "cancelled" and row["completed_at"] is not None


def test_a_cancelled_import_does_not_stop_the_same_file_being_imported_again(autopsy_case, client, app, database):
    content = _json_lines(2, "reimport-after-cancel")
    first = _queue_import(autopsy_case, client, app, content, "again.jsonl")
    assert client.post(f"/api/cases/{autopsy_case}/imports/{first}/cancel").json["status"] == "cancelled"
    again = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "again.jsonl", "format": "jsonl", "content": content})
    assert again.status_code == 202 and "duplicate" not in again.json
    assert again.json["id"] != first and again.json["status"] == "queued"
    # A job still waiting is the same upload, and is answered as such.
    repeat = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "again.jsonl", "format": "jsonl", "content": content})
    assert repeat.status_code == 200 and repeat.json["duplicate"] is True and repeat.json["id"] == again.json["id"]


def test_a_cancelled_job_is_not_processed_inline(autopsy_case, client, app, database):
    from socify import ingestion

    job_id = _queue_import(autopsy_case, client, app, _json_lines(2, "inline-cancelled"), "inline-cancelled.jsonl")
    assert client.post(f"/api/cases/{autopsy_case}/imports/{job_id}/cancel").json["status"] == "cancelled"
    with app.test_request_context():
        assert ingestion._process_job(job_id)["status"] == "cancelled"
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE import_job_id = ?", (job_id,)).fetchone()[0] == 0


def test_an_inline_import_keeps_its_claim_while_a_local_worker_polls(autopsy_case, client, app, database, monkeypatch):
    from socify import ingestion

    app.config["IMPORT_INLINE_EXECUTION"] = True
    read_batch, seen = ingestion._next_batch, []

    def worker_polls_between_batches(*args, **kwargs):
        if args[1] == 100:
            # The import worker started beside the app polls while the request runs the second batch.
            assert claim_import_job(database, "import-worker-local", lease_seconds=10) is None
            seen.append(dict(database.execute("SELECT status, worker_id, retry_count FROM ingestion_jobs WHERE filename = 'inline.jsonl'").fetchone()))
        return read_batch(*args, **kwargs)

    monkeypatch.setattr(ingestion, "_next_batch", worker_polls_between_batches)
    created = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "inline.jsonl", "format": "jsonl", "content": _json_lines(150, "inline")})
    assert created.status_code == 201, created.json
    assert seen[0]["status"] == "processing" and seen[0]["worker_id"].startswith("inline-") and seen[0]["retry_count"] == 0
    assert (created.json["status"], created.json["accepted"], created.json["retry_count"]) == ("completed", 150, 0)
    # The address given for the job is the one that answers for it.
    assert created.headers["Location"] == f"/api/cases/{autopsy_case}/imports/{created.json['id']}"
    assert client.get(created.headers["Location"]).status_code == 200
