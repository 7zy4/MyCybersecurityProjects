"""Who sees a case record is its author's choice, or a manager's: another member cannot make a colleague's war-room note
private (hiding it from the team) or publish one meant to stay private, and the custody chain records each change."""

import json


def _note(client, case_id, visibility="team"):
    created = client.post(
        f"/api/cases/{case_id}/records/war_room", json={"title": "Containment decision", "body": "Isolate WS-12 first", "visibility": visibility}
    )
    assert created.status_code == 201, created.json
    return created.json


def _edit(client, case_id, record, **changes):
    return client.patch(f"/api/cases/{case_id}/records/{record['id']}", json={"version": record["version"], "payload": {**record["payload"], **changes}})


def test_only_the_author_or_a_manager_changes_who_sees_a_record(client, login_as, autopsy_case, database):
    login_as("soc_manager")
    managers = _note(client, autopsy_case)
    login_as("analyst")
    hidden = _edit(client, autopsy_case, managers, visibility="private")
    assert hidden.status_code == 403 and hidden.json["error"]["code"] == "PERMISSION_DENIED"
    # Editing the text and leaving the visibility as it is stays open to the case's members.
    edited = _edit(client, autopsy_case, managers, body="Isolate WS-12 first, then WS-14")
    assert edited.status_code == 200 and edited.json["payload"]["visibility"] == "team"
    own = _note(client, autopsy_case)
    made_private = _edit(client, autopsy_case, own, visibility="private")
    assert made_private.status_code == 200
    login_as("soc_manager")
    shared = _edit(client, autopsy_case, {**own, "version": made_private.json["version"], "payload": made_private.json["payload"]}, visibility="team")
    assert shared.status_code == 200
    changes = [
        json.loads(row[0])
        for row in database.execute("SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'record_updated' ORDER BY id", (autopsy_case,))
    ]
    assert [(change.get("visibility"), change.get("previous_visibility")) for change in changes] == [(None, None), ("private", "team"), ("team", "private")]


def test_a_record_without_a_stored_visibility_counts_as_shared_with_the_team(client, login_as, autopsy_case, database):
    login_as("soc_manager")
    record = _note(client, autopsy_case)
    stored = {key: value for key, value in record["payload"].items() if key != "visibility"}
    database.execute("UPDATE autopsy_records SET payload = ? WHERE id = ?", (json.dumps(stored), record["id"]))
    login_as("analyst")
    hidden = _edit(client, autopsy_case, {**record, "payload": stored}, visibility="private")
    assert hidden.status_code == 403
