import json

from socify.config import build_config


def test_v6_default_config_disables_approval_and_selection_gates(monkeypatch):
    monkeypatch.delenv("SOCIFY_REQUIRE_CASE_APPROVAL", raising=False)
    monkeypatch.delenv("SOCIFY_REQUIRE_INVESTIGATION_SELECTION", raising=False)
    cfg = build_config()
    assert cfg["REQUIRE_CASE_APPROVAL"] is False
    assert cfg["REQUIRE_INVESTIGATION_SELECTION"] is False

    monkeypatch.setenv("SOCIFY_REQUIRE_CASE_APPROVAL", "true")
    monkeypatch.setenv("SOCIFY_REQUIRE_INVESTIGATION_SELECTION", "1")
    strict_cfg = build_config()
    assert strict_cfg["REQUIRE_CASE_APPROVAL"] is True
    assert strict_cfg["REQUIRE_INVESTIGATION_SELECTION"] is True


def test_analyst_creates_case_with_tactical_defaults_and_works_immediately(app, client, login_as, user_ids):
    app.config.update(
        REQUIRE_CASE_APPROVAL=False,
        REQUIRE_INVESTIGATION_SELECTION=False,
    )
    login_as("analyst")
    created = client.post("/api/cases", json={"title": "Urgent off-hours VPN brute force"})
    assert created.status_code == 201, created.json
    body = created.json
    case_id = body["id"]
    assert body["assignee"] == user_ids["analyst"]
    assert body["approval"]["state"] == "approved"
    assert body["approval"]["source"] == "direct_investigation"
    assert body["context"]["reason"]
    assert body["context"]["objective"]

    # Immediately import logs and query case logs without manager approval or manual selection
    imported = client.post(
        f"/api/cases/{case_id}/imports",
        json={"filename": "vpn.json", "content": '[{"title":"Failed VPN login","source_ip":"198.51.100.42"}]'},
    )
    assert imported.status_code == 201, imported.json
    logs = client.get(f"/api/cases/{case_id}/logs")
    assert logs.status_code == 200
    assert logs.json["total"] == 1


def test_unassigned_case_queue_and_claim_ownership_workflow(app, client, database, login_as, user_ids):
    app.config.update(
        REQUIRE_CASE_APPROVAL=False,
        REQUIRE_INVESTIGATION_SELECTION=False,
    )
    login_as("soc_manager")
    open_case = client.post(
        "/api/cases",
        json={"title": "Unassigned SIEM alert batch", "assignee": None, "classification": "confidential"},
    )
    assert open_case.status_code == 201, open_case.json
    case_id = open_case.json["id"]
    assert open_case.json["assignee"] is None

    restricted_case = client.post(
        "/api/cases",
        json={"title": "Executive restricted case", "assignee": None, "classification": "restricted"},
    )
    assert restricted_case.status_code == 201

    other_ws = database.execute("INSERT INTO workspaces(public_id,name,created_at) VALUES ('v6-other-tenant','Other WS','2026-11-01T00:00:00Z')").lastrowid
    other_case = client.post("/api/cases", json={"title": "Other tenant unassigned", "assignee": None}).json["id"]
    database.execute("UPDATE incident_cases SET workspace_id = ? WHERE id = ?", (other_ws, other_case))

    # Auditor cannot view claimable queue or claim cases
    login_as("auditor")
    assert client.get("/api/cases/claimable").status_code == 403
    assert client.post(f"/api/cases/{case_id}/claim").status_code == 403

    # Analyst sees only non-restricted unassigned cases in their own workspace
    login_as("analyst")
    queue = client.get("/api/cases/claimable")
    assert queue.status_code == 200, queue.json
    claimable_ids = {item["id"] for item in queue.json["items"]}
    assert case_id in claimable_ids
    assert restricted_case.json["id"] not in claimable_ids
    assert other_case not in claimable_ids

    # Restricted and cross-tenant cases cannot be claimed
    assert client.post(f"/api/cases/{restricted_case.json['id']}/claim").status_code == 404
    assert client.post(f"/api/cases/{other_case}/claim").status_code == 404

    # Analyst claims ownership of open_case
    claimed = client.post(f"/api/cases/{case_id}/claim")
    assert claimed.status_code == 200, claimed.json
    assert claimed.json["assignee"] == user_ids["analyst"]
    assert claimed.json["status"] == "investigating"
    assert any(m["user_id"] == user_ids["analyst"] and m["responsibility"] == "owner" for m in claimed.json["members"])

    # Idempotent re-claim by the same owner succeeds
    reclaimed = client.post(f"/api/cases/{case_id}/claim")
    assert reclaimed.status_code == 200

    # Another user attempting to claim an already-owned case receives 409
    login_as("soc_manager")
    conflict = client.post(f"/api/cases/{case_id}/claim")
    assert conflict.status_code == 409
    assert conflict.json["error"]["code"] == "CASE_ALREADY_CLAIMED"


def _owners(client, case_id):
    return sorted(member["user_id"] for member in client.get(f"/api/cases/{case_id}").json["members"] if member["responsibility"] == "owner")


def test_a_case_has_one_owner_whichever_way_it_changes_hands(client, database, login_as, user_ids):
    login_as("soc_manager")
    case_id = client.post("/api/cases", json={"title": "Ownership passes along", "assignee": None}).json["id"]

    def reassign(assignee):
        version = client.get(f"/api/cases/{case_id}").json["version"]
        assert client.patch(f"/api/incidents/{case_id}", json={"version": version, "assignee": assignee}).status_code == 200

    reassign(user_ids["analyst"])
    assert _owners(client, case_id) == [user_ids["analyst"]]
    reassign(user_ids["instructor"])
    assert _owners(client, case_id) == [user_ids["instructor"]]
    members = {member["user_id"]: member["responsibility"] for member in client.get(f"/api/cases/{case_id}").json["members"]}
    assert members[user_ids["analyst"]] == "investigator"
    assert client.post(f"/api/cases/{case_id}/members", json={"user_id": user_ids["analyst"], "responsibility": "owner"}).status_code == 200
    assert _owners(client, case_id) == [user_ids["analyst"]]
    # The person ownership was taken from holds no work there, so their access can be withdrawn.
    version = client.get(f"/api/cases/{case_id}").json["version"]
    removed = client.delete(f"/api/cases/{case_id}/members/{user_ids['instructor']}", json={"version": version, "reason": "Moved to another case"})
    assert removed.status_code == 200, removed.json
    reassign(None)
    assert _owners(client, case_id) == []


def test_claiming_a_new_case_is_recorded_as_a_status_change(client, database, login_as, user_ids):
    login_as("soc_manager")
    case_id = client.post("/api/cases", json={"title": "Claimed from the queue", "assignee": None}).json["id"]
    login_as("analyst")
    claimed = client.post(f"/api/cases/{case_id}/claim")
    assert claimed.status_code == 200 and claimed.json["status"] == "investigating"
    history = database.execute("SELECT previous_value, new_value FROM case_history WHERE case_id = ? AND action = 'status_changed'", (case_id,)).fetchall()
    assert [tuple(row) for row in history] == [('"new"', '"investigating"')]
    transition = database.execute("SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'case_transition'", (case_id,)).fetchone()
    assert transition is not None and '"to":"investigating"' in transition[0].replace(" ", "")
    assert _owners(client, case_id) == [user_ids["analyst"]]


def test_the_owner_keeps_the_owner_role_until_the_case_is_handed_over_and_a_handover_is_recorded(client, database, login_as, user_ids):
    login_as("soc_manager")
    case_id = client.post("/api/cases", json={"title": "Owner keeps the case", "assignee": user_ids["analyst"]}).json["id"]
    refused = client.post(f"/api/cases/{case_id}/members", json={"user_id": user_ids["analyst"], "responsibility": "l1"})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_OWNER_UNCHANGED"
    assert _owners(client, case_id) == [user_ids["analyst"]] and client.get(f"/api/cases/{case_id}").json["assignee"] == user_ids["analyst"]
    # Handing the case over from the members form is a reassignment, recorded as one made from the case form is.
    handed = client.post(f"/api/cases/{case_id}/members", json={"user_id": user_ids["instructor"], "responsibility": "owner"})
    assert handed.status_code == 200, handed.json
    assert client.get(f"/api/cases/{case_id}").json["assignee"] == user_ids["instructor"]
    history = database.execute("SELECT previous_value, new_value FROM case_history WHERE case_id = ? AND action = 'case_updated'", (case_id,)).fetchall()
    assert [tuple(row) for row in history] == [(f'{{"assignee":{user_ids["analyst"]}}}', f'{{"assignee":{user_ids["instructor"]}}}')]
    audits = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'case' AND resource_id = ?", (str(case_id),)
    ).fetchall()
    assert [json.loads(row[0])["fields"] for row in audits] == [["assignee"]]
    # The analyst stays on the case as an investigator and may now be given another responsibility.
    assert client.post(f"/api/cases/{case_id}/members", json={"user_id": user_ids["analyst"], "responsibility": "l1"}).status_code == 200


def test_a_new_case_records_its_creator_as_an_investigator_and_its_assignee_as_its_owner(client, login_as, user_ids):
    login_as("soc_manager")
    case_id = client.post("/api/cases", json={"title": "Opened for an analyst", "assignee": user_ids["analyst"]}).json["id"]
    members = {member["user_id"]: member["responsibility"] for member in client.get(f"/api/cases/{case_id}").json["members"]}
    assert members == {user_ids["soc_manager"]: "investigator", user_ids["analyst"]: "owner"}
    login_as("analyst")
    own = client.post("/api/cases", json={"title": "Opened for myself"}).json["id"]
    assert {member["user_id"]: member["responsibility"] for member in client.get(f"/api/cases/{own}").json["members"]} == {user_ids["analyst"]: "owner"}
