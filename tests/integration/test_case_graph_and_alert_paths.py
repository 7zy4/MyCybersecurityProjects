"""Case graph, alert and import-attachment paths that the product serves, exercised on a real case."""

import json


def _failed_logins(client, case_id, count=5):
    rows = [
        {
            "event_type": "failed_login",
            "category": "authentication",
            "severity": "high" if index == 0 else "medium",
            "title": f"Failed login {index}",
            "event_time": f"2026-10-19T10:0{index}:00Z",
            "source_ip": "198.51.100.20",
            "username": "amina",
            "action": "login",
            "outcome": "failed",
            "mitre_ids": ["T1110"],
        }
        for index in range(count)
    ]
    imported = client.post(
        f"/api/cases/{case_id}/imports", json={"filename": "logins.jsonl", "format": "jsonl", "content": "\n".join(json.dumps(row) for row in rows)}
    )
    assert imported.status_code == 201 and imported.json["accepted"] == count, imported.json
    return imported.json["id"]


def test_graph_links_events_to_their_technique_alert_and_case(autopsy_case, client, database):
    _failed_logins(client, autopsy_case)
    alert = database.execute("SELECT id FROM alerts WHERE owner_case_id = ?", (autopsy_case,)).fetchone()
    assert alert is not None, "five failed logins from one address raise the threshold alert"
    graph = client.get(f"/api/cases/{autopsy_case}/graph")
    assert graph.status_code == 200
    kinds = {node["type"] for node in graph.json["nodes"]}
    assert {"Event", "Incident"} <= kinds
    assert any(node["id"] == "technique:T1110" for node in graph.json["nodes"])
    assert any(edge["source"].startswith("event:") and edge["target"] == "technique:T1110" for edge in graph.json["edges"])
    assert database.execute("SELECT 1 FROM case_alerts WHERE case_id = ? AND alert_id = ?", (autopsy_case, alert["id"])).fetchone()
    assert any(node["id"] == f"alert:{alert['id']}" for node in graph.json["nodes"])
    assert any(edge["target"] == f"alert:{alert['id']}" and edge["type"] == "triggered_rule" for edge in graph.json["edges"])


def test_graph_filters_narrow_events_and_reject_unknown_values(autopsy_case, client):
    _failed_logins(client, autopsy_case)
    base = f"/api/cases/{autopsy_case}/graph"
    assert client.get(base).json["event_count"] == 5
    assert client.get(base + "?severity=high").json["event_count"] == 1
    assert client.get(base + "?start=2026-10-19T10:02:00Z").json["event_count"] == 3
    assert client.get(base + "?start=2026-10-19T10:01:00Z&end=2026-10-19T10:02:00Z").json["event_count"] == 2
    assert client.get(base + "?severity=urgent").status_code == 422
    assert client.get(base + "?unknown=1").status_code == 422


def test_case_opened_from_an_alert_carries_the_alert_and_its_technique(autopsy_case, client, database):
    _failed_logins(client, autopsy_case)
    alert = database.execute("SELECT id, reason, severity FROM alerts WHERE owner_case_id = ? ORDER BY id LIMIT 1", (autopsy_case,)).fetchone()
    created = client.post(f"/api/alerts/{alert['id']}/case", json={})
    assert created.status_code == 201, created.json
    assert created.json["id"] != autopsy_case
    # The case is named in Arabic, with the English name beside it when the alert's reason is English.
    assert created.json["title_ar"] == f"تحقيق: {alert['reason'][:180]}"
    assert created.json["title_en"] == (f"Investigation: {alert['reason'][:180]}" if alert["reason"].isascii() else "")
    assert created.json["severity"] == alert["severity"]
    assert database.execute("SELECT 1 FROM case_alerts WHERE case_id = ? AND alert_id = ?", (created.json["id"], alert["id"])).fetchone()
    assert client.post("/api/alerts/999999/case", json={}).status_code == 404


def test_attaching_a_case_import_lists_its_events_once(autopsy_case, client, database):
    job = _failed_logins(client, autopsy_case)
    url = f"/api/incidents/{autopsy_case}/imports"
    attached = client.post(url, json={"job_id": job})
    assert attached.status_code == 200, attached.json
    # The import already belongs to the case, so every event is attached and nothing is added twice.
    assert attached.json == {"added": 0, "has_more": False, "next_after_id": attached.json["next_after_id"]}
    assert database.execute("SELECT COUNT(*) FROM case_events WHERE case_id = ?", (autopsy_case,)).fetchone()[0] == 5
    assert client.post(url, json={"job_id": 999999}).status_code == 404
    assert client.post("/api/incidents/999999/imports", json={"job_id": job}).status_code == 404
    assert client.get(f"/api/incidents/{autopsy_case}/report?revision=invalid").status_code == 422


def test_attaching_a_team_import_attaches_every_event_it_stored_whatever_key_each_row_got(app, autopsy_case, client, database):
    from socify.ingestion import _process_job

    # Rows that name their own event ID are keyed by it, the last one by its place in the file.
    rows = [{"event_id": 1001 + index, "title": f"Team import row {index}", "hostname": "WS-7"} for index in range(3)] + [{"title": "Row without an ID"}]
    queued = client.post(
        f"/api/cases/{autopsy_case}/imports?defer=1",
        json={"filename": "team.jsonl", "format": "jsonl", "content": "\n".join(json.dumps(row) for row in rows)},
    )
    assert queued.status_code == 202, queued.json
    job = queued.json["id"]
    # A team import: the job of an earlier release, made before every import belonged to a case.
    database.execute("UPDATE ingestion_jobs SET case_id = NULL WHERE id = ?", (job,))
    database.execute("DELETE FROM autopsy_case_imports WHERE job_id = ?", (job,))
    with app.test_request_context():
        finished = _process_job(job)
    assert (finished["status"], finished["accepted"], finished["rejected"]) == ("completed", 4, 0)
    keys = [
        row[0] for row in database.execute("SELECT idempotency_key FROM security_events WHERE title LIKE 'Team import row %' OR title = 'Row without an ID'")
    ]
    assert sorted(key.split(":")[0] for key in keys) == ["event", "event", "event", "import"]

    attached = client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job})
    assert attached.status_code == 200, attached.json
    assert attached.json["added"] == 4 and attached.json["has_more"] is False
    linked = database.execute(
        "SELECT COUNT(*) FROM case_events ce JOIN security_events e ON e.id = ce.event_id WHERE ce.case_id = ? AND (e.title LIKE 'Team import row %' OR e.title = 'Row without an ID')",
        (autopsy_case,),
    ).fetchone()[0]
    assert linked == 4
    # Attaching it again adds nothing twice.
    assert client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job}).json["added"] == 0


def _team_import(app, client, database, case_id, rows, source_id=None):
    """A team import of ``rows`` (no case), through the registered source ``source_id`` if given, processed now."""
    from socify.ingestion import _process_job

    queued = client.post(
        f"/api/cases/{case_id}/imports?defer=1",
        json={"filename": "team.jsonl", "format": "jsonl", "content": "\n".join(json.dumps(row) for row in rows)},
    )
    assert queued.status_code == 202, queued.json
    job = queued.json["id"]
    database.execute("UPDATE ingestion_jobs SET case_id = NULL, source_id = ? WHERE id = ?", (source_id, job))
    database.execute("DELETE FROM autopsy_case_imports WHERE job_id = ?", (job,))
    with app.test_request_context():
        return job, _process_job(job)


def test_a_team_import_row_that_repeats_a_pushed_event_is_attached_with_the_file(app, autopsy_case, client, database, login_as):
    login_as("soc_manager")
    source = client.post(
        "/api/sources", json={"name": "Edge gateway", "type": "http", "endpoint": "https://siem.corp.example/events", "generate_ingest_key": True}
    ).json
    repeated = {"event_id": 4625, "title": "Logon failure pushed first", "hostname": "WS-9"}
    pushed = client.post(f"/api/sources/{source['id']}/ingest", json={"events": [repeated]}, headers={"X-SOCify-Source-Key": source["ingest_key"]})
    assert pushed.status_code == 201 and pushed.json["accepted"] == 1, pushed.json
    # The analyst imports a file through the same source: it repeats the pushed event and adds one of its own.
    login_as("analyst")
    job, finished = _team_import(
        app, client, database, autopsy_case, [repeated, {"event_id": 4626, "title": "Imported only", "hostname": "WS-9"}], source["id"]
    )
    assert (finished["status"], finished["accepted"], finished["skipped"]) == ("completed", 1, 1)
    attached = client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job})
    assert attached.status_code == 200, attached.json
    # Both events the file holds reach the case: the repeated one is the event stored by the push, not a copy.
    assert attached.json["added"] == 2
    titles = {
        row[0]
        for row in database.execute("SELECT e.title FROM case_events ce JOIN security_events e ON e.id = ce.event_id WHERE ce.case_id = ?", (autopsy_case,))
    }
    assert {"Logon failure pushed first", "Imported only"} <= titles
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE title = 'Logon failure pushed first'").fetchone()[0] == 1


def test_a_team_import_with_a_rejected_row_is_attached_with_the_rows_it_stored(app, autopsy_case, client, database, login_as):
    login_as("analyst")
    job, finished = _team_import(app, client, database, autopsy_case, [{"title": "Kept team row"}, {"title": "Bad severity", "severity": "urgent"}])
    assert (finished["status"], finished["accepted"], finished["rejected"]) == ("completed_with_errors", 1, 1)
    attached = client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job})
    assert attached.status_code == 200, attached.json
    assert attached.json["added"] == 1
    # A job still waiting is refused as before.
    database.execute("UPDATE ingestion_jobs SET status = 'queued' WHERE id = ?", (job,))
    waiting = client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job})
    assert waiting.status_code == 409 and waiting.json["error"]["code"] == "IMPORT_NOT_READY"


def test_a_member_attaching_a_colleagues_team_import_is_refused_not_failed(app, autopsy_case, client, database, login_as, user_ids):
    login_as("analyst")
    job, finished = _team_import(app, client, database, autopsy_case, [{"title": "Colleague team row"}])
    assert finished["status"] == "completed"
    # The import and the event it stored are a colleague's.
    database.execute("UPDATE ingestion_jobs SET created_by = ? WHERE id = ?", (user_ids["instructor"], job))
    database.execute("UPDATE security_events SET created_by = ? WHERE title = 'Colleague team row'", (user_ids["instructor"],))
    refused = client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PERMISSION_DENIED"
    # A manager may attach it.
    login_as("soc_manager")
    assert client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job}).json["added"] == 1


def test_an_own_team_import_holding_a_colleagues_event_is_refused_whole(app, autopsy_case, client, database, login_as, user_ids):
    login_as("analyst")
    job, finished = _team_import(app, client, database, autopsy_case, [{"title": "Own team row"}, {"title": "Matched by the file only"}])
    assert finished["accepted"] == 2
    # One event is found only by the file's content (an earlier import of the same file), and a colleague stored it.
    event = database.execute("SELECT id FROM security_events WHERE title = 'Matched by the file only'").fetchone()["id"]
    database.execute("DELETE FROM ingestion_job_events WHERE job_id = ? AND event_id = ?", (job, event))
    database.execute("UPDATE security_events SET created_by = ? WHERE id = ?", (user_ids["instructor"], event))
    refused = client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "IMPORT_EVENTS_UNAVAILABLE"
    assert (
        database.execute("SELECT COUNT(*) FROM case_events ce JOIN security_events e ON e.id = ce.event_id WHERE e.title = 'Own team row'").fetchone()[0] == 0
    )


def test_a_case_gone_before_the_import_is_attached_answers_not_found(app, autopsy_case, client, database, login_as, monkeypatch):
    from socify import cases

    login_as("analyst")
    job, _finished = _team_import(app, client, database, autopsy_case, [{"title": "Late case row"}])
    read_case, reads = cases._case_row, []

    def archived_after_first_read(case_id):
        reads.append(case_id)
        return read_case(case_id) if len(reads) == 1 else None

    monkeypatch.setattr(cases, "_case_row", archived_after_first_read)
    gone = client.post(f"/api/incidents/{autopsy_case}/imports", json={"job_id": job})
    assert gone.status_code == 404 and gone.json["error"]["code"] == "CASE_NOT_FOUND"


def test_a_retried_case_from_an_alert_returns_the_case_the_first_attempt_opened(autopsy_case, client, database):
    _failed_logins(client, autopsy_case)
    alert = database.execute("SELECT id FROM alerts WHERE owner_case_id = ? ORDER BY id LIMIT 1", (autopsy_case,)).fetchone()["id"]
    headers = {"Idempotency-Key": "alert-case-retry-0001"}
    first = client.post(f"/api/alerts/{alert}/case", json={}, headers=headers)
    retried = client.post(f"/api/alerts/{alert}/case", json={}, headers=headers)
    assert first.status_code == retried.status_code == 201
    assert retried.json["id"] == first.json["id"]
    assert database.execute("SELECT COUNT(*) FROM case_alerts WHERE alert_id = ? AND case_id != ?", (alert, autopsy_case)).fetchone()[0] == 1
    # The same key for a different request is refused, not taken for a retry.
    changed = client.post(f"/api/alerts/{alert}/case", json={"severity": "low"}, headers=headers)
    assert changed.status_code == 409 and changed.json["error"]["code"] == "CASE_REQUEST_CONFLICT"


def test_graph_time_bounds_read_a_whole_second_and_its_fractions_as_times(autopsy_case, client):
    rows = [{"title": "Whole second", "event_time": "2026-10-19T10:00:05Z"}, {"title": "A quarter past", "event_time": "2026-10-19T10:00:05.250Z"}]
    imported = client.post(
        f"/api/cases/{autopsy_case}/imports", json={"filename": "seconds.jsonl", "format": "jsonl", "content": "\n".join(json.dumps(row) for row in rows)}
    )
    assert imported.status_code == 201 and imported.json["accepted"] == 2, imported.json
    base = f"/api/cases/{autopsy_case}/graph"
    # As text "…:05Z" sorts after "…:05.250000Z"; as times the whole second comes first.
    assert client.get(base + "?end=2026-10-19T10:00:05Z").json["event_count"] == 1
    assert client.get(base + "?start=2026-10-19T10:00:05.100Z").json["event_count"] == 1
    assert client.get(base + "?start=2026-10-19T10:00:05Z&end=2026-10-19T10:00:05.250Z").json["event_count"] == 2
