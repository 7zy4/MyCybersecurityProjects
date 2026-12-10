import pytest


@pytest.mark.parametrize(
    ("payload", "status", "code"),
    [
        ([], 400, "INVALID_JSON"),
        ({}, 422, "INVALID_TECHNIQUE_ANNOTATION"),
        ({"technique_id": []}, 422, "INVALID_TECHNIQUE_ANNOTATION"),
        ({"technique_id": "T999999", "reason": "Invalid catalog", "assessment": "suggested"}, 422, "TECHNIQUE_NOT_FOUND"),
        ({"technique_id": "T1110", "reason": "Missing evidence", "assessment": "verified"}, 422, "TECHNIQUE_EVIDENCE_REQUIRED"),
        ({"technique_id": "T1110", "reason": "Unrelated evidence", "assessment": "verified", "event_id": 999999}, 422, "CASE_EVENT_NOT_FOUND"),
    ],
)
def test_invalid_annotation_does_not_mutate_case(client, login_as, database, payload, status, code):
    login_as("analyst")
    case_id = client.post("/api/incidents", json={"title": "Validation exercise"}).json["id"]
    response = client.post(f"/api/incidents/{case_id}/techniques", json=payload)
    assert (response.status_code, response.json["error"]["code"]) == (status, code)
    assert database.execute("SELECT COUNT(*) FROM case_technique_annotations WHERE case_id = ?", (case_id,)).fetchone()[0] == 0


@pytest.mark.parametrize("closing", ["archived", "closed"])
def test_an_annotation_made_while_the_case_is_archived_or_closed_is_not_stored(client, login_as, database, monkeypatch, closing):
    from contextlib import contextmanager

    from socify.db import transaction

    login_as("analyst")
    case_id = client.post("/api/incidents", json={"title": "Annotated while archived"}).json["id"]

    @contextmanager
    def interleave():
        # Between the route's first read and its write, another person archives the case or closes it.
        column = "archived_at = '2026-11-20T00:00:00Z'" if closing == "archived" else "status = 'closed'"
        database.execute(f"UPDATE incident_cases SET {column} WHERE id = ?", (case_id,))
        with transaction() as connection:
            yield connection

    monkeypatch.setattr("socify.cases.transaction", interleave)
    response = client.post(
        f"/api/incidents/{case_id}/techniques", json={"technique_id": "T1110", "reason": "Repeated failed logons", "assessment": "suggested"}
    )
    expected = (404, "CASE_NOT_FOUND") if closing == "archived" else (409, "CASE_EVIDENCE_LOCKED")
    assert (response.status_code, response.json["error"]["code"]) == expected
    assert database.execute("SELECT COUNT(*) FROM case_technique_annotations WHERE case_id = ?", (case_id,)).fetchone()[0] == 0


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [("title_en", "VPN\x00guessing", "اسم القضية بالإنجليزية غير صالح"), ("description", "First line\x1bthen an escape", "وصف القضية غير صالح")],
)
def test_control_characters_in_the_english_name_or_the_description_are_refused_on_creation_and_on_a_change(client, login_as, database, field, value, message):
    login_as("analyst")
    refused = client.post("/api/incidents", json={"title": "Control characters", field: value})
    assert refused.status_code == 422 and (refused.json["error"]["code"], refused.json["error"]["message"]) == ("INVALID_CASE", message)
    case = client.post("/api/incidents", json={"title": "Control characters"}).json
    changed = client.patch(f"/api/incidents/{case['id']}", json={"version": case["version"], field: value})
    assert changed.status_code == 422 and (changed.json["error"]["code"], changed.json["error"]["message"]) == ("INVALID_CASE_FIELD", message)
    # A line break and a tab are text, in the description as in the Arabic name.
    if field == "description":
        kept = client.patch(f"/api/incidents/{case['id']}", json={"version": case["version"], "description": "First line\n\tindented"})
        assert kept.status_code == 200 and kept.json["description"] == "First line\n\tindented", kept.json


def test_the_reason_for_a_change_is_stored_whole_and_a_longer_one_is_refused(client, login_as, database):
    login_as("analyst")
    case = client.post("/api/incidents", json={"title": "Renamed with a reason"}).json
    url = f"/api/incidents/{case['id']}"
    reason = "Renamed after the second host was found. " * 36
    assert 1400 < len(reason.strip()) < 2000
    changed = client.patch(url, json={"version": case["version"], "title": "Renamed case", "reason": reason})
    assert changed.status_code == 200, changed.json
    stored = database.execute("SELECT reason FROM case_history WHERE case_id = ? AND action = 'case_updated' ORDER BY id DESC LIMIT 1", (case["id"],))
    assert stored.fetchone()[0] == reason.strip()
    for bad in ("r" * 2001, "Renamed\x00quietly"):
        refused = client.patch(url, json={"version": changed.json["version"], "title": "Renamed again", "reason": bad})
        assert refused.status_code == 422, bad
        assert (refused.json["error"]["code"], refused.json["error"]["message"]) == ("INVALID_CASE_FIELD", "سبب التغيير يجب ألا يتجاوز 2000 محرف")
    assert database.execute("SELECT title FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0] == "Renamed case"


def test_case_enum_inputs_are_rejected_without_server_error(client, login_as):
    login_as("analyst")
    case_id = client.post("/api/incidents", json={"title": "Enum validation"}).json["id"]
    url = f"/api/incidents/{case_id}"
    assert client.patch(url, json={"severity": []}).status_code == 422
    assert client.post(url + "/notes", json={"body": "Invalid scope", "visibility": []}).status_code == 422
    task_id = client.get(url).json["tasks"][0]["id"]
    assert client.patch(f"{url}/tasks/{task_id}", json={"status": []}).status_code == 422
    assert client.post(url + "/imports", json={"job_id": True}).status_code == 422
