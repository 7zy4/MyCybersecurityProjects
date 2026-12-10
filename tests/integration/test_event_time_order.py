"""Event times are stored without a zero fraction ("10:00:05Z" beside "10:00:05.250000Z"), so as text a whole second
sorts after every fraction of it. The case log, its export, the report's evidenced timeline and the dossier order events
by the instant their times name."""

import json


def _import_same_second(client, case_id):
    events = [
        {"title": "Later in the second", "event_time": "2026-10-22T10:00:05.250000Z", "source_ip": "192.0.2.90"},
        {"title": "Start of the second", "event_time": "2026-10-22T10:00:05Z", "source_ip": "192.0.2.90"},
        {"title": "Before the second", "event_time": "2026-10-22T10:00:04.900000Z", "source_ip": "192.0.2.90"},
    ]
    imported = client.post(f"/api/cases/{case_id}/imports", json={"filename": "same-second.json", "content": json.dumps(events)})
    assert imported.status_code == 201, imported.json


IN_ORDER = ["Before the second", "Start of the second", "Later in the second"]


def test_the_case_log_and_its_export_list_a_whole_second_before_its_fractions(autopsy_case, client):
    _import_same_second(client, autopsy_case)
    assert [item["title"] for item in client.get(f"/api/cases/{autopsy_case}/logs").json["items"]] == IN_ORDER
    exported = client.get(f"/api/cases/{autopsy_case}/logs/export?format=json&redacted=0").json
    assert [item["title"] for item in exported] == IN_ORDER


def test_the_reports_evidenced_timeline_follows_the_instants(app, autopsy_case, client, database):
    from flask import session

    from socify.autopsy_reports import build_snapshot
    from socify.cases import _case_row

    _import_same_second(client, autopsy_case)
    # Each event's first selection as an exhibit: the case has none yet.
    assert not database.execute("SELECT 1 FROM case_evidence WHERE case_id = ? AND evidence_type = 'event'", (autopsy_case,)).fetchone()
    for item in client.get(f"/api/cases/{autopsy_case}/logs").json["items"]:
        assert client.post(f"/api/cases/{autopsy_case}/logs/{item['id']}/exhibit", json={"reason": "Part of the sequence"}).status_code == 201
    with app.test_request_context():
        with client.session_transaction() as saved:
            session.update(dict(saved))
        snapshot = build_snapshot(_case_row(autopsy_case), 1, "full")
    assert [item["title"] for item in snapshot["evidenced_timeline"]] == IN_ORDER
