"""A case's alerts are those it owns and those linked to it: a team alert a case was opened from is listed, reviewed
and reported in that case, and each case keeps its own review of an alert."""


def _team_alert(client, store_event, event_payload, database, address="198.51.100.250"):
    """A team alert (no owning case): a team event matches an indicator on the watchlist."""
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": address, "severity": "high"}).status_code == 201
    # The watchlist leaves synthetic training events alone, so this one comes from a firewall.
    store_event({**event_payload, "source_type": "firewall", "source_ip": address, "title": f"Team event from {address}"})
    row = database.execute("SELECT id FROM alerts WHERE owner_case_id IS NULL AND reason LIKE ? ORDER BY id DESC LIMIT 1", (f"%{address}%",)).fetchone()
    assert row is not None
    return row["id"]


def _review(client, case_id, alert_id, version, verdict):
    return client.patch(
        f"/api/cases/{case_id}/alerts/{alert_id}",
        json={"version": version, "verdict": verdict, "attack_outcome": "unknown", "group": "", "suppressed_until": None, "reason": "Reviewed in this case"},
    )


def test_a_team_alert_a_case_was_opened_from_is_listed_reviewed_and_reported_there(client, login_as, store_event, event_payload, database):
    login_as("soc_manager")
    alert_id = _team_alert(client, store_event, event_payload, database)
    case_id = client.post(f"/api/alerts/{alert_id}/case", json={}).json["id"]
    listed = client.get(f"/api/cases/{case_id}/alerts").json
    assert [item["id"] for item in listed["items"]] == [alert_id] and listed["total"] == 1
    reviewed = _review(client, case_id, alert_id, 0, "malicious")
    assert reviewed.status_code == 200, reviewed.json
    assert client.get(f"/api/cases/{case_id}/alerts").json["items"][0]["review"]["verdict"] == "malicious"
    dossier = client.get(f"/api/cases/{case_id}/alerts/{alert_id}/dossier")
    assert dossier.status_code == 200 and dossier.json["review"]["verdict"] == "malicious"
    assert [event["source_ip"] for event in dossier.json["events"]] == ["198.51.100.250"]
    monitored = client.get(f"/api/soc/monitoring?case_id={case_id}").json
    assert [item["id"] for item in monitored["items"]] == [alert_id] and monitored["items"][0]["verdict"] == "malicious"


def test_each_case_keeps_its_own_review_of_a_shared_alert(client, login_as, store_event, event_payload, database):
    login_as("soc_manager")
    alert_id = _team_alert(client, store_event, event_payload, database, "198.51.100.251")
    first = client.post(f"/api/alerts/{alert_id}/case", json={}).json["id"]
    second = client.post(f"/api/alerts/{alert_id}/case", json={"title": "Second look at the same alert"}).json["id"]
    assert _review(client, first, alert_id, 0, "false_positive").status_code == 200
    # The second case has not reviewed it: its own review starts from nothing.
    item = client.get(f"/api/cases/{second}/alerts").json["items"][0]
    assert item["review"]["verdict"] == "undetermined" and item["review_version"] == 0
    assert _review(client, second, alert_id, 0, "malicious").status_code == 200
    verdicts = dict(
        database.execute("SELECT case_id, json_extract(payload, '$.verdict') FROM autopsy_alert_reviews WHERE alert_id = ?", (alert_id,)).fetchall()
    )
    assert verdicts == {first: "false_positive", second: "malicious"}


def test_the_report_lists_and_counts_the_alerts_the_case_alert_tab_shows(app, client, login_as, store_event, event_payload, database):
    from flask import session

    from socify.autopsy_reports import build_snapshot
    from socify.cases import _case_row

    login_as("soc_manager")
    alert_id = _team_alert(client, store_event, event_payload, database, "198.51.100.252")
    case_id = client.post(f"/api/alerts/{alert_id}/case", json={}).json["id"]
    # An alert the case owns without a link row (raised on an event a case-bound source pushed into it).
    owned = database.execute(
        "INSERT INTO alerts(alert_id, workspace_id, rule_id, rule_version, reason, evidence, severity, confidence, detected_at, status, mitre_technique_ids, dedup_key, trace, owner_case_id) "
        "SELECT 'ALT-owned-only', workspace_id, rule_id, rule_version, 'Owned only', '{}', 'low', 0.5, detected_at, 'untriaged', '[]', ?, '{}', ? FROM alerts WHERE id = ?",
        ("f" * 64, case_id, alert_id),
    ).lastrowid
    assert _review(client, case_id, alert_id, 0, "benign").status_code == 200
    tab = client.get(f"/api/cases/{case_id}/alerts").json
    with app.test_request_context():
        with client.session_transaction() as saved:
            session.update(dict(saved))
        snapshot = build_snapshot(_case_row(case_id), 1, "full")
    assert sorted(alert["id"] for alert in snapshot["alerts"]) == sorted(item["id"] for item in tab["items"]) == sorted([alert_id, owned])
    assert snapshot["summary"]["counts"]["alerts"] == tab["total"] == 2
    assert next(alert for alert in snapshot["alerts"] if alert["id"] == alert_id)["review"]["verdict"] == "benign"


def test_an_alert_attached_by_hand_is_recorded_as_evidence_like_one_an_import_raised(client, login_as, store_event, event_payload, database):
    login_as("soc_manager")
    alert_id = _team_alert(client, store_event, event_payload, database, "198.51.100.253")
    case_id = client.post(f"/api/alerts/{alert_id}/case", json={}).json["id"]
    alert = database.execute("SELECT reason, dedup_key, evidence FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    evidence = database.execute(
        "SELECT title, sha256, provenance FROM case_evidence WHERE case_id = ? AND evidence_type = 'alert' AND reference_id = ?", (case_id, str(alert_id))
    ).fetchone()
    assert tuple(evidence) == (alert["reason"][:255], alert["dedup_key"], alert["evidence"])
