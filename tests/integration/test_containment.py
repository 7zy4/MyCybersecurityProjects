"""Governed containment: request, independent approval, step-up for critical assets, dry run, egress execution, rollback."""

import hashlib
import json
import sqlite3

import pytest

from scripts import run_egress_worker
from socify.config import EgressSettings
from socify.containment import connectors
from socify.outbox import connect_outbox
from tests.conftest import DEMO_LOGIN_VALUE, refusal

ALL_ACTIONS = list(connectors.ACTIONS)


@pytest.fixture
def containment(app, tmp_path):
    app.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": ALL_ACTIONS}, "wazuh-lab": {"kind": "wazuh", "actions": ["block_indicator"]}},
        OUTBOX_DATABASE=str(tmp_path / "outbox.db"),
    )
    return app


def _asset(client, case_id, name, importance):
    # Through the records API, so the test sees the same fields a real asset has.
    created = client.post(f"/api/cases/{case_id}/records/asset", json={"name": name, "type": "database", "role": "affected", "importance": importance})
    assert created.status_code == 201, created.json
    return created.json["id"]


def _enable(client, login_as, name="edge-fw", dry_run=True):
    login_as("soc_manager")
    # Turning a connector live asks for the manager's password; a simulation does not.
    password = {} if dry_run else {"current_password": DEMO_LOGIN_VALUE}
    answer = client.put(f"/api/containment/connectors/{name}", json={"enabled": True, "dry_run": dry_run, **password})
    assert answer.status_code == 200, answer.json


def _ask(client, case_id, **body):
    return client.post(
        f"/api/cases/{case_id}/containment",
        json={
            "action": "isolate_host",
            "connector": "edge-fw",
            "target_type": "host",
            "target_value": "web-01",
            "reason": "Ransomware spreading from web-01",
            **body,
        },
    )


def test_connectors_start_off_in_dry_run_and_only_the_manager_turns_them_on(containment, client, login_as, autopsy_case):
    login_as("analyst")
    catalog = client.get("/api/containment/catalog").json
    assert [(entry["name"], entry["enabled"], entry["dry_run"]) for entry in catalog["connectors"]] == [("edge-fw", False, True), ("wazuh-lab", False, True)]
    assert catalog["actions"]["isolate_host"]["d3fend"]["id"] == "D3-NI" and catalog["can_manage"] is False
    assert refusal(client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": False})) == (403, "PERMISSION_DENIED")
    assert _ask(client, autopsy_case).json["error"]["code"] == "CONNECTOR_UNAVAILABLE"
    login_as("soc_manager")
    assert refusal(client.put("/api/containment/connectors/unknown", json={"enabled": True, "dry_run": True})) == (404, "CONNECTOR_NOT_FOUND")
    assert refusal(client.put("/api/containment/connectors/edge-fw", json={"enabled": "yes", "dry_run": True})) == (422, "INVALID_CONNECTOR_SETTINGS")


def test_a_request_is_approved_by_another_person_and_a_dry_run_records_what_would_be_sent(containment, client, login_as, autopsy_case, database, user_ids):
    _enable(client, login_as)
    login_as("analyst")
    for bad, code in (
        ({"target_value": "web 01"}, "INVALID_CONTAINMENT_REQUEST"),
        ({"target_type": "ip"}, "INVALID_CONTAINMENT_REQUEST"),
        ({"reason": "short"}, "INVALID_CONTAINMENT_REQUEST"),
        ({"host": "web-01"}, "INVALID_CONTAINMENT_REQUEST"),
        ({"script": "rm -rf"}, "UNKNOWN_FIELDS"),
    ):
        assert refusal(_ask(client, autopsy_case, **bad)) == (422, code), bad
    created = _ask(client, autopsy_case)
    assert created.status_code == 201 and created.json["action"]["state"] == "pending_approval" and created.json["action"]["dry_run"] is True
    action_id = created.json["action"]["id"]
    assert _ask(client, autopsy_case).json["error"]["code"] == "CONTAINMENT_DUPLICATE"
    assert refusal(client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})) == (
        403,
        "PERMISSION_DENIED",
    )
    login_as("soc_manager")
    inbox = client.get("/api/containment/pending").json["items"]
    assert [item["id"] for item in inbox] == [action_id] and inbox[0]["case_reference"]
    assert refusal(client.post(f"/api/containment/{action_id}/decision", json={"decision": "reject"})) == (422, "INVALID_CONTAINMENT_DECISION")
    approved = client.post(
        f"/api/containment/{action_id}/decision", json={"decision": "approve", "reason": "Contain now", "current_password": DEMO_LOGIN_VALUE}
    )
    action = approved.json["action"]
    assert action["state"] == "succeeded" and action["reference"]["simulated"] is True and action["reference"]["would_send"]["target_value"] == "web-01"
    assert action["decided_by"] == user_ids["soc_manager"] and len(action["request_sha256"]) == 64
    events = [
        row[0] for row in database.execute("SELECT action FROM autopsy_custody WHERE case_id = ? AND action LIKE 'containment_%' ORDER BY id", (autopsy_case,))
    ]
    assert events == ["containment_requested", "containment_approved", "containment_succeeded"]
    login_as("analyst")
    kinds = {item["kind"] for item in client.get("/api/notifications").json["items"]}
    assert "containment_decided" in kinds


def test_the_requester_cannot_approve_and_critical_assets_need_the_password(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    record = _asset(client, autopsy_case, "dc-01", "critical")
    login_as("soc_manager")
    mine = _ask(client, autopsy_case, target_value="db-02").json["action"]["id"]
    assert (
        client.post(f"/api/containment/{mine}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["error"]["code"]
        == "CONTAINMENT_SELF_APPROVAL"
    )
    login_as("analyst")
    critical = _ask(client, autopsy_case, target_value="dc-01", record_id=record).json["action"]
    assert (
        critical["criticality"] == "critical" and critical["blast_radius"]["asset_type"] == "database" and critical["blast_radius"]["asset_role"] == "affected"
    )
    login_as("soc_manager")
    refused = client.post(f"/api/containment/{critical['id']}/decision", json={"decision": "approve"})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "REAUTHENTICATION_REQUIRED"
    approved = client.post(f"/api/containment/{critical['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    assert approved.status_code == 200 and approved.json["action"]["state"] == "succeeded"


def test_real_execution_needs_egress_and_runs_through_the_egress_service(containment, client, login_as, autopsy_case, monkeypatch, tmp_path):
    _enable(client, login_as, dry_run=False)
    login_as("analyst")
    action_id = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.8").json["action"]["id"]
    login_as("soc_manager")
    blocked = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    assert blocked.json["error"]["code"] == "EGRESS_DISABLED"
    containment.config.update(EGRESS_ENABLED=True)
    queued = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert queued["state"] == "executing" and queued["outbox_id"]
    sent = []

    def fake_transport(settings, config):
        def transport(method, url, headers, body):
            sent.append((method, url, json.loads(body)))
            return 202, {"reference": "rule-55"}

        return transport

    monkeypatch.setattr(run_egress_worker, "connector_transport", fake_transport)
    settings = EgressSettings(
        outbox=containment.config["OUTBOX_DATABASE"],
        allowlist=frozenset({"fw.lab"}),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        connectors={"edge-fw": connectors.ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32)},
    )
    outbox = connect_outbox(settings.outbox)
    assert run_egress_worker.deliver_one(outbox, settings) is True
    assert sent[0][0] == "POST" and sent[0][2]["action"] == "block_indicator" and sent[0][2]["operation"] == "execute"
    listed = client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]
    assert listed["state"] == "succeeded" and listed["reference"] == {"remote": "rule-55"} and len(listed["response_sha256"]) == 64
    assert refusal(client.post(f"/api/containment/{action_id}/rollback", json={"reason": "no"})) == (422, "INVALID_CONTAINMENT_ROLLBACK")
    rolling = client.post(f"/api/containment/{action_id}/rollback", json={"reason": "False positive on the CDN"}).json["action"]
    assert rolling["state"] == "rolling_back" and rolling["rollback_outbox_id"]
    assert run_egress_worker.deliver_one(outbox, settings) is True and sent[1][2]["operation"] == "rollback"
    assert client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]["state"] == "rolled_back"
    assert refusal(client.post(f"/api/containment/{action_id}/rollback", json={"reason": "again please"})) == (409, "CONTAINMENT_STATE_CONFLICT")
    outbox.close()


def test_a_failed_execution_is_recorded_and_unknown_connectors_fail_alone(containment, client, login_as, autopsy_case, monkeypatch):
    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    login_as("soc_manager")
    client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    settings = EgressSettings(
        outbox=containment.config["OUTBOX_DATABASE"],
        allowlist=frozenset(),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        connectors={},
    )
    outbox = connect_outbox(settings.outbox)
    run_egress_worker.deliver_one(outbox, settings)
    item = client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]
    assert item["state"] == "failed" and "not configured" in item["error_code"]
    outbox.close()


def test_requests_can_be_cancelled_and_stay_inside_the_case_team(containment, client, login_as, autopsy_case):
    _enable(client, login_as)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    login_as("instructor")
    assert refusal(client.get(f"/api/cases/{autopsy_case}/containment")) == (404, "CASE_NOT_FOUND")
    assert refusal(client.post(f"/api/containment/{action_id}/cancel")) == (404, "CONTAINMENT_NOT_FOUND")
    login_as("analyst")
    assert client.post(f"/api/containment/{action_id}/cancel").json["action"]["state"] == "cancelled"
    assert refusal(client.post(f"/api/containment/{action_id}/cancel")) == (409, "CONTAINMENT_STATE_CONFLICT")
    login_as("soc_manager")
    assert refusal(client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})) == (
        409,
        "CONTAINMENT_STATE_CONFLICT",
    )


def test_containment_messages_are_validated_and_old_outbox_databases_are_upgraded(app, tmp_path):
    from socify import outbox

    with pytest.raises(ValueError):
        outbox.validate_message(
            "containment",
            "edge-fw",
            {"operation": "execute", "action": "isolate_host", "target_type": "host", "target_value": "web 01", "comment": "x", "action_id": 1},
        )
    with pytest.raises(ValueError):
        outbox.validate_message(
            "containment",
            "Edge FW",
            {"operation": "execute", "action": "isolate_host", "target_type": "host", "target_value": "web-01", "comment": "x", "action_id": 1},
        )
    path = tmp_path / "old-outbox.db"
    old = sqlite3.connect(path)
    old.executescript(
        outbox.SCHEMA.replace("'webhook', 'email', 'containment'", "'webhook', 'email'").replace(
            ",\n    detail TEXT CHECK (detail IS NULL OR json_valid(detail))", ""
        )
    )
    old.execute(
        "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) VALUES (1, 'webhook', 'ops', '{}', 'pending', 'x', 'x', 'x')"
    )
    old.commit()
    old.close()
    upgraded = connect_outbox(str(path))
    assert upgraded.execute("SELECT kind, target FROM outbox_messages").fetchone()[:] == ("webhook", "ops")
    upgraded.execute(
        "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) VALUES (1, 'containment', 'edge-fw', '{}', 'pending', 'x', 'x', 'x')"
    )
    assert "detail" in {row[1] for row in upgraded.execute("PRAGMA table_info(outbox_results)")}
    assert {row[1] for row in upgraded.execute("PRAGMA index_list(outbox_messages)")} >= {"idx_outbox_due", "idx_outbox_workspace"}
    upgraded.close()


def test_a_false_positive_verdict_waits_until_containment_on_the_case_is_settled(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]

    def verdict():
        version = client.get(f"/api/cases/{autopsy_case}").json["version"]
        return client.post(f"/api/cases/{autopsy_case}/transitions", json={"status": "false_positive", "reason": "Benign admin script", "version": version})

    # A request still waiting for a decision: refused, telling the analyst what to do, and the case does not move.
    refused = verdict()
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_CONTAINMENT_UNSETTLED"
    assert "تراجع عنها" in refused.json["error"]["message"]
    assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0] != "false_positive"
    # Once it is cancelled nothing is left to decide or roll back, and the verdict is recorded.
    assert client.post(f"/api/containment/{action_id}/cancel").json["action"]["state"] == "cancelled"
    accepted = verdict()
    assert accepted.status_code == 200, accepted.json
    assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0] == "false_positive"


def _move(client, case_id, status, reason="Closing out the case"):
    version = client.get(f"/api/cases/{case_id}").json["version"]
    return client.post(f"/api/cases/{case_id}/transitions", json={"status": status, "reason": reason, "version": version})


def test_a_simulated_success_never_holds_the_case(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    action_id = _ask(client, autopsy_case, target_value="db-07").json["action"]["id"]
    login_as("soc_manager")
    approved = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert approved["state"] == "succeeded" and approved["dry_run"] is True
    # Nothing reached a vendor, so nothing is left to roll back: the verdict is recorded, and a manual rollback is refused.
    manual = client.post(f"/api/containment/{action_id}/manual-rollback", json={"reason": "Nothing to undo"})
    assert manual.status_code == 409 and manual.json["error"]["code"] == "CONTAINMENT_SIMULATED"
    accepted = _move(client, autopsy_case, "false_positive")
    assert accepted.status_code == 200, accepted.json


def test_a_manager_records_a_manual_rollback_and_the_case_can_then_take_the_verdict(containment, client, login_as, autopsy_case, database, user_ids):
    action = _live(containment, client, login_as, autopsy_case)
    database.execute("UPDATE containment_actions SET state = 'succeeded' WHERE id = ?", (action["id"],))
    # The connector is no longer declared, so no rollback can run through it.
    containment.config["CONTAINMENT_CONNECTORS"] = {"wazuh-lab": {"kind": "wazuh", "actions": ["block_indicator"]}}
    refused = _move(client, autopsy_case, "false_positive")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_CONTAINMENT_UNSETTLED"
    assert client.post(f"/api/containment/{action['id']}/rollback", json={"reason": "Lift the block"}).json["error"]["code"] == "CONTAINMENT_CONNECTOR_DISABLED"
    login_as("analyst")
    assert refusal(client.post(f"/api/containment/{action['id']}/manual-rollback", json={"reason": "Lifted it myself"})) == (403, "PERMISSION_DENIED")
    login_as("soc_manager")
    assert refusal(client.post(f"/api/containment/{action['id']}/manual-rollback", json={"reason": "no"})) == (422, "INVALID_CONTAINMENT_ROLLBACK")
    settled = client.post(f"/api/containment/{action['id']}/manual-rollback", json={"reason": "Removed the block rule on the firewall console"})
    assert settled.status_code == 200, settled.json
    row = _stored(database, action["id"])
    assert (row["state"], row["rollback_by"], row["rollback_reason"]) == (
        "rolled_back",
        user_ids["soc_manager"],
        "Removed the block rule on the firewall console",
    )
    assert row["rolled_back_at"] and row["rollback_outbox_id"] is None
    custody = database.execute(
        "SELECT actor_id, details FROM autopsy_custody WHERE case_id = ? AND action = 'containment_rolled_back_manually'", (autopsy_case,)
    ).fetchone()
    assert custody["actor_id"] == user_ids["soc_manager"] and "firewall console" in custody["details"]
    assert (
        database.execute(
            "SELECT actor_id FROM security_audit_logs WHERE action = 'containment_rolled_back_manually' AND resource_type = 'containment_action' AND resource_id = ?",
            (str(action["id"]),),
        ).fetchone()[0]
        == user_ids["soc_manager"]
    )
    again = client.post(f"/api/containment/{action['id']}/manual-rollback", json={"reason": "Removed it twice"})
    assert again.status_code == 409 and again.json["error"]["code"] == "CONTAINMENT_STATE_CONFLICT"
    accepted = _move(client, autopsy_case, "false_positive")
    assert accepted.status_code == 200, accepted.json


def test_an_unknown_outcome_can_be_recorded_as_rolled_back_by_hand(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case, value="198.51.100.31")
    database.execute("UPDATE containment_actions SET state = 'outcome_unknown', error_code = 'CONTAINMENT_RESULT_LOST' WHERE id = ?", (action["id"],))
    assert _move(client, autopsy_case, "cancelled").json["error"]["code"] == "CASE_CONTAINMENT_UNSETTLED"
    assert client.post(f"/api/containment/{action['id']}/manual-rollback", json={"reason": "Checked the console and removed it"}).status_code == 200
    assert _stored(database, action["id"])["state"] == "rolled_back"
    assert _move(client, autopsy_case, "cancelled").status_code == 200


def test_cancelling_the_case_waits_until_containment_on_it_is_settled(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case, value="198.51.100.32")
    assert _stored(database, action["id"])["state"] == "executing"
    refused = _move(client, autopsy_case, "cancelled", "Opened by mistake")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_CONTAINMENT_UNSETTLED"
    assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0] != "cancelled"


def test_closing_the_case_from_the_quick_report_waits_until_containment_on_it_is_settled(containment, client, login_as, autopsy_case, database, monkeypatch):
    from socify.quick_reports import QUICK_REPORT_QUESTIONS

    _enable(client, login_as)
    login_as("analyst")
    action_id = _ask(client, autopsy_case, target_value="db-08").json["action"]["id"]
    database.execute("UPDATE incident_cases SET status = 'awaiting_review' WHERE id = ?", (autopsy_case,))
    answers = {question["id"]: question["options"][0]["value"] for question in QUICK_REPORT_QUESTIONS}
    assert client.post(f"/api/cases/{autopsy_case}/quick-report/escalate", json={"answers": answers}).status_code == 200
    # Every other closure requirement is met, so only the open request stands in the way.
    monkeypatch.setattr("socify.autopsy_reports.closure_gaps", lambda case_id, version: [])
    login_as("soc_manager")

    def close():
        version = client.get(f"/api/cases/{autopsy_case}").json["version"]
        return client.post(f"/api/cases/{autopsy_case}/quick-report/acknowledge", json={"decision": "closed", "case_version": version})

    refused = close()
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_CONTAINMENT_UNSETTLED"
    assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0] == "awaiting_review"
    assert client.post(f"/api/containment/{action_id}/cancel").json["action"]["state"] == "cancelled"
    closed = close()
    assert closed.status_code == 200, closed.json
    assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0] == "closed"


def test_typing_a_critical_asset_by_name_still_needs_the_password(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    _asset(client, autopsy_case, "dc-01", "critical")
    low = _asset(client, autopsy_case, "kiosk-03", "low")
    assert _ask(client, autopsy_case, target_value="dc-01", record_id=low).json["error"]["code"] == "INVALID_CONTAINMENT_REQUEST"
    typed = _ask(client, autopsy_case, target_value="DC-01").json["action"]
    assert typed["criticality"] == "critical" and typed["record_id"]
    login_as("soc_manager")
    assert client.post(f"/api/containment/{typed['id']}/decision", json={"decision": "approve"}).json["error"]["code"] == "REAUTHENTICATION_REQUIRED"


def test_an_asset_raised_to_critical_after_the_request_needs_the_password(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    record = _asset(client, autopsy_case, "app-02", "medium")
    action = _ask(client, autopsy_case, target_value="app-02").json["action"]
    assert action["criticality"] == "medium"
    database.execute("UPDATE autopsy_records SET payload = json_set(payload, '$.importance', 'critical') WHERE id = ?", (record,))
    login_as("soc_manager")
    assert client.post(f"/api/containment/{action['id']}/decision", json={"decision": "approve"}).json["error"]["code"] == "REAUTHENTICATION_REQUIRED"


def test_an_approval_uses_the_connector_as_the_team_has_it_at_decision_time(containment, client, login_as, autopsy_case):
    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    live = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.9").json["action"]
    other = _ask(client, autopsy_case).json["action"]
    assert live["dry_run"] is False
    # Back to simulation after the request: the old request must not run live.
    _enable(client, login_as, dry_run=True)
    simulated = client.post(f"/api/containment/{live['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert simulated["state"] == "succeeded" and simulated["dry_run"] is True and simulated["reference"]["simulated"] is True and not simulated["outbox_id"]
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": False, "dry_run": True}).status_code == 200
    refused = client.post(f"/api/containment/{other['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CONTAINMENT_CONNECTOR_DISABLED"
    assert (
        client.post(f"/api/containment/{other['id']}/decision", json={"decision": "reject", "reason": "Connector is off"}).json["action"]["state"] == "rejected"
    )
    containment.config.update(CONTAINMENT_CONNECTORS={"wazuh-lab": {"kind": "wazuh", "actions": ["block_indicator"]}})
    gone = client.post(f"/api/containment/{live['id']}/rollback", json={"reason": "Connector was removed"})
    assert gone.status_code == 409 and gone.json["error"]["code"] == "CONTAINMENT_CONNECTOR_DISABLED"


def _second_client(app, client):
    """Another browser of the same signed-in person, for two requests sent at once."""
    other = app.test_client()
    other.set_cookie("session", client.get_cookie("session").value)
    return other


def test_two_requests_sent_at_once_for_one_target_create_one(containment, client, login_as, autopsy_case, monkeypatch, database):
    """The open-request check and the insert share one write transaction: with a step between them (here the
    blast-radius lookup), the second request waits and then sees the first. Before the fix both were created."""
    import threading

    from socify import containment as module

    _enable(client, login_as)
    login_as("analyst")
    answers = []
    threads = [
        threading.Thread(target=lambda browser=browser: answers.append(_ask(browser, autopsy_case)))
        for browser in (client, _second_client(containment, client))
    ]
    # The first request is held inside its transaction, between the check and the insert, until the second has done all
    # it does before its own transaction and is about to open it: the overlap is certain, whatever the load. Each wait
    # gives up after 10 s, so a broken test fails instead of hanging.
    first_inside, second_at_transaction = threading.Event(), threading.Event()
    original_radius, original_transaction = module._blast_radius, module.transaction

    def held_radius(*args):
        if threading.current_thread() is threads[0]:
            first_inside.set()
            assert second_at_transaction.wait(10), "the second request never reached its transaction"
        return original_radius(*args)

    def watched_transaction(*args, **kwargs):
        if threading.current_thread() is threads[1]:
            second_at_transaction.set()
        return original_transaction(*args, **kwargs)

    monkeypatch.setattr(module, "_blast_radius", held_radius)
    monkeypatch.setattr(module, "transaction", watched_transaction)
    threads[0].start()
    assert first_inside.wait(10), "the first request never reached the blast-radius lookup"
    threads[1].start()
    for thread in threads:
        thread.join(30)
    assert sorted(answer.status_code for answer in answers) == [201, 409]
    assert next(answer for answer in answers if answer.status_code == 409).json["error"]["code"] == "CONTAINMENT_DUPLICATE"
    assert database.execute("SELECT COUNT(*) FROM containment_actions WHERE case_id = ? AND state = 'pending_approval'", (autopsy_case,)).fetchone()[0] == 1


def test_the_database_itself_holds_one_open_request_per_target(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    row = database.execute("SELECT * FROM containment_actions WHERE id = ?", (_ask(client, autopsy_case).json["action"]["id"],)).fetchone()
    columns = [key for key in dict(row) if key != "id"]
    duplicate = {**dict(row), "target_value": "WEB-01"}
    with pytest.raises(sqlite3.IntegrityError):
        database.execute(
            f"INSERT INTO containment_actions({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})", [duplicate[key] for key in columns]
        )
    # A closed request does not block a new one.
    database.execute("UPDATE containment_actions SET state = 'rejected' WHERE id = ?", (row["id"],))
    assert _ask(client, autopsy_case).status_code == 201


def test_an_upgrade_with_duplicate_open_requests_starts_and_adds_the_index_once_they_are_decided(containment, client, login_as, autopsy_case, database):
    from socify import containment as module
    from socify.db import get_db

    _enable(client, login_as)
    login_as("analyst")
    first = database.execute("SELECT * FROM containment_actions WHERE id = ?", (_ask(client, autopsy_case).json["action"]["id"],)).fetchone()
    database.execute("DROP INDEX idx_containment_active_unique")
    columns = [key for key in dict(first) if key != "id"]
    database.execute(f"INSERT INTO containment_actions({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})", [first[key] for key in columns])
    indexes = lambda: {row[1] for row in database.execute("PRAGMA index_list(containment_actions)")}  # noqa: E731
    with containment.app_context():
        module.migrate(get_db())
    assert "idx_containment_active_unique" not in indexes()
    database.execute("UPDATE containment_actions SET state = 'cancelled' WHERE id = ?", (first["id"],))
    with containment.app_context():
        module.migrate(get_db())
    assert "idx_containment_active_unique" in indexes()


def test_an_approval_records_the_importance_it_was_decided_on(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    record = _asset(client, autopsy_case, "app-07", "medium")
    action = _ask(client, autopsy_case, target_value="app-07").json["action"]
    database.execute("UPDATE autopsy_records SET payload = json_set(payload, '$.importance', 'critical') WHERE id = ?", (record,))
    login_as("soc_manager")
    approved = client.post(f"/api/containment/{action['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert approved["criticality"] == "critical"
    custody = database.execute(
        "SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'containment_approved' ORDER BY id DESC LIMIT 1", (autopsy_case,)
    ).fetchone()[0]
    audit = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'containment_approved' AND resource_id = ? ORDER BY id DESC LIMIT 1", (str(action["id"]),)
    ).fetchone()[0]
    assert json.loads(custody)["criticality"] == json.loads(audit)["criticality"] == "critical"


def test_the_connector_is_read_inside_the_write_transaction_of_every_decision(containment, client, login_as, autopsy_case, monkeypatch):
    """Requesting, approving and rolling back read the team's connector inside the transaction that acts on it, so a
    connector switched off by another manager at the same moment is never acted on from a stale read."""
    from socify import containment as module
    from socify.db import get_db

    _enable(client, login_as)
    seen = []
    original = module.team_connectors

    def spy(workspace):
        seen.append(get_db().in_transaction)
        return original(workspace)

    login_as("analyst")
    monkeypatch.setattr(module, "team_connectors", spy)
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    login_as("soc_manager")
    assert (
        client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]["state"]
        == "succeeded"
    )
    assert client.post(f"/api/containment/{action_id}/rollback", json={"reason": "Host cleaned and verified"}).json["action"]["state"] == "rolled_back"
    assert seen == [True, True, True]


def test_rollback_follows_the_connector_as_the_team_has_it_now(containment, client, login_as, autopsy_case, database):
    containment.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": ALL_ACTIONS}, "defender": {"kind": "microsoft", "actions": ALL_ACTIONS}},
        EGRESS_ENABLED=True,
    )
    _enable(client, login_as)
    _enable(client, login_as, name="defender")
    login_as("analyst")
    sha1 = "a" * 40
    quarantined = _ask(client, autopsy_case, action="quarantine_artifact", connector="defender", target_type="sha1", target_value=sha1, host="ws-07").json[
        "action"
    ]
    assert quarantined["rollback_plan"] == "quarantine_artifact:manual"
    isolated = _ask(client, autopsy_case).json["action"]
    assert isolated["rollback_plan"] == "isolate_host"
    login_as("soc_manager")
    for action in (quarantined, isolated):
        assert (
            client.post(f"/api/containment/{action['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]["state"]
            == "succeeded"
        )
    # Defender cannot restore a quarantined file: refused up front, never queued or simulated as done.
    manual = client.post(f"/api/containment/{quarantined['id']}/rollback", json={"reason": "File proved benign"})
    assert manual.status_code == 409 and manual.json["error"]["code"] == "CONTAINMENT_ROLLBACK_MANUAL"
    # A real action, with the connector now back in simulation: a simulated rollback would leave the host isolated. The
    # host's importance was never recorded, so rolling back the real isolation asks for the password first.
    database.execute("UPDATE containment_actions SET dry_run = 0 WHERE id = ?", (isolated["id"],))
    undo = {"reason": "Host cleaned and verified", "current_password": DEMO_LOGIN_VALUE}
    assert refusal(client.post(f"/api/containment/{isolated['id']}/rollback", json={"reason": "Host cleaned and verified"})) == (
        403,
        "REAUTHENTICATION_REQUIRED",
    )
    simulated = client.post(f"/api/containment/{isolated['id']}/rollback", json=undo)
    assert simulated.status_code == 409 and simulated.json["error"]["code"] == "CONTAINMENT_CONNECTOR_SIMULATION"
    # Switched off by the team: nothing runs through it.
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": False, "dry_run": False}).status_code == 200
    disabled = client.post(f"/api/containment/{isolated['id']}/rollback", json=undo)
    assert disabled.status_code == 409 and disabled.json["error"]["code"] == "CONTAINMENT_CONNECTOR_DISABLED"
    states = {row[0]: row[1] for row in database.execute("SELECT id, state FROM containment_actions WHERE case_id = ?", (autopsy_case,))}
    assert states[quarantined["id"]] == states[isolated["id"]] == "succeeded"


def test_a_finished_result_read_by_two_requests_is_recorded_once(containment, client, login_as, autopsy_case, database, monkeypatch, user_ids):
    """Two case views open at once both read a finished outbox message. Only the one that moves the action on records
    it; before the fix both wrote the custody entry, the audit entry and the notifications."""
    from flask import g

    from socify import containment as module
    from socify import outbox

    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.10").json["action"]["id"]
    login_as("soc_manager")
    message = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"][
        "outbox_id"
    ]
    finished = connect_outbox(containment.config["OUTBOX_DATABASE"])
    finished.execute("UPDATE outbox_messages SET status = 'sent' WHERE id = ?", (message,))
    finished.commit()
    finished.close()
    original = outbox.connect_outbox
    nested: list[int] = []
    started = []

    def other_request_first(path):
        # The other view reads and records the same result while this one holds its stale list of pending actions.
        if not started:
            started.append(True)
            nested.append(module.sync_results())
        return original(path)

    monkeypatch.setattr(outbox, "connect_outbox", other_request_first)
    with containment.test_request_context():
        g.current_user = {"id": user_ids["soc_manager"], "workspace_id": 1, "role": "soc_manager"}
        assert module.sync_results() == 0
    assert nested == [1]
    count = lambda sql: database.execute(sql, (str(action_id),) if "resource_id" in sql else (autopsy_case,)).fetchone()[0]  # noqa: E731
    assert count("SELECT COUNT(*) FROM autopsy_custody WHERE case_id = ? AND action = 'containment_succeeded'") == 1
    assert (
        count("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'containment_succeeded' AND resource_type = 'containment_action' AND resource_id = ?")
        == 1
    )
    # One notification each for the requester and the approver.
    recipients = database.execute("SELECT user_id FROM notifications WHERE kind = 'containment_completed' AND case_id = ? ORDER BY user_id", (autopsy_case,))
    assert [row[0] for row in recipients] == sorted([user_ids["analyst"], user_ids["soc_manager"]])


def test_legacy_english_rollback_plans_become_keys(containment, client, login_as, autopsy_case, database):
    from socify import containment as module
    from socify.db import get_db

    _enable(client, login_as)
    login_as("analyst")
    first = _ask(client, autopsy_case).json["action"]["id"]
    second = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.11").json["action"]["id"]
    database.execute(
        "UPDATE containment_actions SET rollback_plan = ? WHERE id = ?", ("Release the host from isolation (unisolate) once eradication is verified.", first)
    )
    database.execute(
        "UPDATE containment_actions SET rollback_plan = ? WHERE id = ?",
        ("Restore the file from quarantine by hand on the endpoint console if it proves benign. Rollback is manual for this action.", second),
    )
    with containment.app_context():
        module.migrate(get_db())
    plans = dict(database.execute("SELECT id, rollback_plan FROM containment_actions WHERE id IN (?, ?)", (first, second)).fetchall())
    assert plans == {first: "isolate_host", second: "quarantine_artifact:manual"}


def _egress_settings(app, max_attempts=3):
    return EgressSettings(
        outbox=app.config["OUTBOX_DATABASE"],
        allowlist=frozenset({"fw.lab"}),
        webhooks={},
        webhook_secrets={},
        max_attempts=max_attempts,
        smtp={},
        connectors={"edge-fw": connectors.ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32)},
    )


def _live(containment, client, login_as, case_id, value="198.51.100.20"):
    """A live block approved by the manager: the order is in the outbox and the action executing. Returns the action row."""
    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, case_id, action="block_indicator", target_type="ip", target_value=value).json["action"]["id"]
    login_as("soc_manager")
    action = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert action["state"] == "executing" and action["outbox_id"] and "dispatch_id" not in action
    return action


def _stored(database, action_id):
    return database.execute("SELECT * FROM containment_actions WHERE id = ?", (action_id,)).fetchone()


def _outbox(containment):
    return connect_outbox(containment.config["OUTBOX_DATABASE"])


def _age(database, action_id, seconds=400):
    from datetime import timedelta

    from socify.timeutils import utc_now

    stamp = (utc_now() - timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")
    database.execute("UPDATE containment_actions SET updated_at = ? WHERE id = ?", (stamp, action_id))


def _sync(containment):
    from socify import containment as module

    with containment.app_context():
        return module.sync_all_teams()


def test_the_order_carries_the_token_stored_on_its_action_and_the_request_hash_covers_it(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case)
    row = _stored(database, action["id"])
    assert len(row["dispatch_id"]) == 32 and row["rollback_dispatch_id"] is None
    outbox = _outbox(containment)
    payload = json.loads(outbox.execute("SELECT payload FROM outbox_messages WHERE id = ?", (row["outbox_id"],)).fetchone()[0])
    outbox.close()
    assert payload["dispatch_id"] == row["dispatch_id"]
    assert row["request_sha256"] == hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def test_the_case_worker_records_a_finished_order_with_no_request_and_notifies_both_people(
    containment, client, login_as, autopsy_case, database, monkeypatch, user_ids
):
    from flask import has_request_context

    from scripts import run_autopsy_worker

    action = _live(containment, client, login_as, autopsy_case)
    monkeypatch.setattr(run_egress_worker, "connector_transport", lambda settings, config: lambda method, url, headers, body: (202, {"reference": "rule-9"}))
    outbox = _outbox(containment)
    assert run_egress_worker.deliver_one(outbox, _egress_settings(containment)) is True
    outbox.close()
    assert _stored(database, action["id"])["state"] == "executing"
    seen = []
    original = run_autopsy_worker.sync_all_teams

    def watched():
        seen.append(has_request_context())
        return original()

    monkeypatch.setattr(run_autopsy_worker, "sync_all_teams", watched)
    # Nobody opens the panel: the case worker's own loop reads the result back.
    run_autopsy_worker.serve(containment, "containment-sync-test", 0.1, once=True)
    assert seen == [False]
    row = _stored(database, action["id"])
    assert row["state"] == "succeeded" and json.loads(row["reference"]) == {"remote": "rule-9"}
    custody = database.execute("SELECT actor_id FROM autopsy_custody WHERE case_id = ? AND action = 'containment_succeeded'", (autopsy_case,)).fetchall()
    audits = database.execute(
        "SELECT actor_id, workspace_id, ip_address FROM security_audit_logs WHERE action = 'containment_succeeded' ORDER BY id"
    ).fetchall()
    assert [tuple(entry) for entry in custody] == [(None,)]
    assert [tuple(entry) for entry in audits] == [(None, 1, None), (None, 1, None)]
    recipients = database.execute("SELECT user_id FROM notifications WHERE kind = 'containment_completed' AND case_id = ? ORDER BY user_id", (autopsy_case,))
    assert [entry[0] for entry in recipients] == sorted([user_ids["analyst"], user_ids["soc_manager"]])
    # Custody verification accepts the entry recorded with no person.
    login_as("analyst")
    assert client.get(f"/api/cases/{autopsy_case}/custody").json["integrity_valid"] is True


def test_a_reader_opening_one_case_writes_nothing_under_their_name_in_another(containment, client, login_as, autopsy_case, database, user_ids):
    action = _live(containment, client, login_as, autopsy_case)
    login_as("analyst")
    other = client.post("/api/cases", json={"title": "Another review", "reason": "alert_review", "objective": "Separate case of the same team"}).json["id"]
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'sent' WHERE id = ?", (action["outbox_id"],))
    outbox.close()
    before = database.execute("SELECT MAX(id) FROM security_audit_logs").fetchone()[0]
    # The analyst opens the other case's panel; the team's sync records the first case's result.
    login_as("analyst")
    assert client.get(f"/api/cases/{other}/containment").status_code == 200
    assert _stored(database, action["id"])["state"] == "succeeded"
    written = database.execute("SELECT actor_id, details FROM security_audit_logs WHERE id > ?", (before,)).fetchall()
    assert written and all(entry["actor_id"] is None for entry in written)
    custody = database.execute("SELECT actor_id FROM autopsy_custody WHERE case_id = ? AND action = 'containment_succeeded'", (autopsy_case,)).fetchall()
    assert [entry[0] for entry in custody] == [None]
    assert not database.execute(
        "SELECT 1 FROM autopsy_custody WHERE case_id = ? AND actor_id = ? AND action IN ('containment_succeeded', 'containment_failed')",
        (autopsy_case, user_ids["analyst"]),
    ).fetchone()
    # What the people asked for keeps their names.
    named = dict(
        database.execute(
            "SELECT action, actor_id FROM autopsy_custody WHERE case_id = ? AND action IN ('containment_requested', 'containment_approved')", (autopsy_case,)
        ).fetchall()
    )
    assert named == {"containment_requested": user_ids["analyst"], "containment_approved": user_ids["soc_manager"]}


def test_a_linked_message_that_now_carries_another_token_is_never_read_and_ends_as_an_unknown_outcome(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case)
    # The outbox was restored to an older copy: the linked id now names another team's finished order.
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'sent', payload = json_set(payload, '$.dispatch_id', ?) WHERE id = ?", ("f" * 32, action["outbox_id"]))
    outbox.close()
    assert _sync(containment) == 0 and _stored(database, action["id"])["state"] == "executing"
    _age(database, action["id"])
    assert _sync(containment) == 1
    row = _stored(database, action["id"])
    assert row["state"] == "outcome_unknown" and row["error_code"] == "CONTAINMENT_RESULT_LOST"
    entry = database.execute(
        "SELECT actor_id, details FROM autopsy_custody WHERE case_id = ? AND action = 'containment_outcome_unknown'", (autopsy_case,)
    ).fetchone()
    assert entry["actor_id"] is None and json.loads(entry["details"])["error_code"] == "CONTAINMENT_RESULT_LOST"


def test_a_missing_linked_message_ends_as_an_unknown_outcome_after_the_grace_period(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case)
    outbox = _outbox(containment)
    outbox.execute("DELETE FROM outbox_messages WHERE id = ?", (action["outbox_id"],))
    outbox.close()
    assert _sync(containment) == 0 and _stored(database, action["id"])["state"] == "executing"
    _age(database, action["id"])
    assert _sync(containment) == 1 and _stored(database, action["id"])["state"] == "outcome_unknown"


def test_an_unlinked_order_with_a_token_and_no_message_ends_as_an_unknown_outcome_not_failed(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case)
    # The link to the queued message was lost in a crash, and the outbox was replaced since: the order may have run.
    outbox = _outbox(containment)
    outbox.execute("DELETE FROM outbox_messages WHERE id = ?", (action["outbox_id"],))
    outbox.close()
    database.execute("UPDATE containment_actions SET state = 'approved', outbox_id = NULL WHERE id = ?", (action["id"],))
    assert _sync(containment) == 0 and _stored(database, action["id"])["state"] == "approved"
    _age(database, action["id"])
    assert _sync(containment) == 1
    row = _stored(database, action["id"])
    assert row["state"] == "outcome_unknown" and row["error_code"] == "CONTAINMENT_RESULT_LOST"
    entry = database.execute(
        "SELECT actor_id, details FROM autopsy_custody WHERE case_id = ? AND action = 'containment_outcome_unknown'", (autopsy_case,)
    ).fetchone()
    assert entry["actor_id"] is None and json.loads(entry["details"])["error_code"] == "CONTAINMENT_RESULT_LOST"
    # It may have run, so it may be rolled back.
    login_as("soc_manager")
    rolling = client.post(f"/api/containment/{action['id']}/rollback", json={"reason": "Check showed the block stands"})
    assert rolling.status_code == 200 and rolling.json["action"]["state"] == "rolling_back"


def test_one_team_whose_sync_fails_never_holds_back_the_next_team(containment, client, login_as, autopsy_case, database, user_ids, monkeypatch, caplog):
    from socify import containment as module

    action = _live(containment, client, login_as, autopsy_case)
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'sent' WHERE id = ?", (action["outbox_id"],))
    outbox.close()
    # A team that sorts before this one, with a live order of its own, whose sync raises.
    database.execute("INSERT INTO workspaces(id,name,public_id,created_at) VALUES (0,'Earlier','sync-earlier','2026-11-03T00:00:00Z')")
    columns = [row[1] for row in database.execute("PRAGMA table_info(containment_actions)") if row[1] not in {"id", "workspace_id", "target_value"}]
    database.execute(
        f"INSERT INTO containment_actions (workspace_id, target_value, {', '.join(columns)}) "
        f"SELECT 0, '198.51.100.99', {', '.join(columns)} FROM containment_actions WHERE id = ?",
        (action["id"],),
    )
    original = module.sync_team

    def failing_first(team):
        if team == 0:
            raise sqlite3.OperationalError("details of case CASE-1")
        return original(team)

    monkeypatch.setattr(module, "sync_team", failing_first)
    with caplog.at_level("ERROR", logger="socify.containment"):
        assert _sync(containment) == 1
    assert _stored(database, action["id"])["state"] == "succeeded"
    recipients = database.execute("SELECT user_id FROM notifications WHERE kind = 'containment_completed' AND case_id = ? ORDER BY user_id", (autopsy_case,))
    assert [entry[0] for entry in recipients] == sorted([user_ids["analyst"], user_ids["soc_manager"]])
    logged = [record.getMessage() for record in caplog.records if "containment_sync_team_failed" in record.getMessage()]
    assert logged == ["containment_sync_team_failed workspace_id=0 error_type=OperationalError"]


def test_reconcile_links_the_message_by_its_token_with_the_same_request_hash(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case)
    recorded = _stored(database, action["id"])
    outbox = _outbox(containment)
    # The link was lost between the two writes; a newer message of the same action and operation (an older outbox, say)
    # carries another token and must not be taken for it.
    decoy = json.loads(outbox.execute("SELECT payload FROM outbox_messages WHERE id = ?", (recorded["outbox_id"],)).fetchone()[0])
    outbox.execute(
        "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) "
        "VALUES (1, 'containment', 'edge-fw', ?, 'sent', 'x', 'x', 'x')",
        (json.dumps({**decoy, "dispatch_id": "e" * 32}),),
    )
    outbox.close()
    database.execute("UPDATE containment_actions SET state = 'approved', outbox_id = NULL, request_sha256 = NULL WHERE id = ?", (action["id"],))
    assert _sync(containment) == 1
    row = _stored(database, action["id"])
    assert row["state"] == "executing" and row["outbox_id"] == recorded["outbox_id"] and row["request_sha256"] == recorded["request_sha256"]
    queued = database.execute(
        "SELECT actor_id FROM autopsy_custody WHERE case_id = ? AND action = 'containment_execute_queued' ORDER BY id", (autopsy_case,)
    ).fetchall()
    # The first entry is the approver's own dispatch; the one found again is the system's.
    assert [entry[0] for entry in queued][-1] is None


def test_an_action_stored_before_tokens_is_still_synced_by_its_message_id(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case)
    database.execute("UPDATE containment_actions SET dispatch_id = NULL WHERE id = ?", (action["id"],))
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'sent', payload = json_remove(payload, '$.dispatch_id') WHERE id = ?", (action["outbox_id"],))
    outbox.close()
    assert _sync(containment) == 1 and _stored(database, action["id"])["state"] == "succeeded"


def test_an_unknown_outcome_is_recorded_shown_and_may_be_rolled_back_and_a_failed_rollback_asked_for_again(
    containment, client, login_as, autopsy_case, database
):
    action = _live(containment, client, login_as, autopsy_case)
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'failed', last_error = 'CONTAINMENT_OUTCOME_UNKNOWN' WHERE id = ?", (action["outbox_id"],))
    outbox.close()
    listed = client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]
    assert listed["state"] == "outcome_unknown" and listed["error_code"] == "CONTAINMENT_OUTCOME_UNKNOWN"
    assert database.execute("SELECT COUNT(*) FROM notifications WHERE kind = 'containment_completed' AND case_id = ?", (autopsy_case,)).fetchone()[0] == 2
    rolling = client.post(f"/api/containment/{action['id']}/rollback", json={"reason": "Check showed the block stands"}).json["action"]
    assert rolling["state"] == "rolling_back" and rolling["rollback_outbox_id"]
    assert len(_stored(database, action["id"])["rollback_dispatch_id"]) == 32
    # The rollback order ends the same way: a failed rollback that carries the code.
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'failed', last_error = 'CONTAINMENT_OUTCOME_UNKNOWN' WHERE id = ?", (rolling["rollback_outbox_id"],))
    outbox.close()
    row = client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]
    assert row["state"] == "rollback_failed" and row["error_code"] == "CONTAINMENT_OUTCOME_UNKNOWN" and row["rollback_allowed"] is True
    # The block may still stand at the vendor, so the rollback may be asked for again: a new order with its own message
    # and token, never read from the failed one.
    first_token = _stored(database, action["id"])["rollback_dispatch_id"]
    again = client.post(f"/api/containment/{action['id']}/rollback", json={"reason": "Once more please"})
    assert again.status_code == 200, again.json
    retried = again.json["action"]
    assert retried["state"] == "rolling_back" and retried["rollback_outbox_id"] not in (None, rolling["rollback_outbox_id"])
    assert retried["rollback_allowed"] is False
    stored = _stored(database, action["id"])
    assert len(stored["rollback_dispatch_id"]) == 32 and stored["rollback_dispatch_id"] != first_token
    outbox = _outbox(containment)
    payload = json.loads(outbox.execute("SELECT payload FROM outbox_messages WHERE id = ?", (retried["rollback_outbox_id"],)).fetchone()[0])
    outbox.execute("UPDATE outbox_messages SET status = 'sent' WHERE id = ?", (retried["rollback_outbox_id"],))
    outbox.close()
    assert payload["operation"] == "rollback" and payload["dispatch_id"] == stored["rollback_dispatch_id"]
    assert client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]["state"] == "rolled_back"


def test_a_real_action_whose_rollback_failed_holds_the_case_until_it_is_rolled_back_by_hand(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case, value="198.51.100.33")
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'sent' WHERE id = ?", (action["outbox_id"],))
    outbox.close()
    assert client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]["state"] == "succeeded"
    rolling = client.post(f"/api/containment/{action['id']}/rollback", json={"reason": "Lift the block now"}).json["action"]
    outbox = _outbox(containment)
    outbox.execute("UPDATE outbox_messages SET status = 'failed', last_error = 'HTTP 500' WHERE id = ?", (rolling["rollback_outbox_id"],))
    outbox.close()
    assert client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]["state"] == "rollback_failed"
    # The block is still in place at the vendor: the case takes no verdict, closure or cancellation while it stands.
    refused = _move(client, autopsy_case, "false_positive")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_CONTAINMENT_UNSETTLED"
    settled = client.post(f"/api/containment/{action['id']}/manual-rollback", json={"reason": "Removed the block rule on the firewall console"})
    assert settled.status_code == 200, settled.json
    assert settled.json["action"]["state"] == "rolled_back" and settled.json["action"]["rollback_allowed"] is False
    accepted = _move(client, autopsy_case, "false_positive")
    assert accepted.status_code == 200, accepted.json


def test_the_team_records_a_request_is_weighed_against_leave_out_archived_and_finished_cases(containment, client, login_as, autopsy_case, database):
    from socify import containment as module

    login_as("analyst")
    _asset(client, autopsy_case, "web-01", "low")
    others = {}
    for name in ("open", "archived", "cancelled"):
        others[name] = client.post("/api/cases", json={"title": f"{name.title()} neighbour", "reason": "alert_review", "objective": "Establish impact"}).json[
            "id"
        ]
        _asset(client, others[name], f"{name}-host", "critical")
    database.execute("UPDATE incident_cases SET archived_at = '2026-11-20T00:00:00Z' WHERE id = ?", (others["archived"],))
    database.execute("UPDATE incident_cases SET status = 'cancelled' WHERE id = ?", (others["cancelled"],))
    with containment.app_context():
        weighed = {int(row["case_id"]) for row, _payload, _takes_work in module.team_records(1, (autopsy_case,))}
        # A listed case's own records are read even once it is finished; another finished case's never are.
        listed = {int(row["case_id"]) for row, _payload, _takes_work in module.team_records(1, (others["cancelled"],))}
    assert weighed == {autopsy_case, others["open"]}
    assert listed == {autopsy_case, others["open"], others["cancelled"]}


def test_the_compose_case_worker_reads_the_outbox_without_a_network_and_the_backup_copies_it():
    from pathlib import Path

    import yaml

    services = yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    worker, web, backup = services["autopsy-worker"], services["socify"], services["backup"]
    assert worker["network_mode"] == "none" and "networks" not in worker
    assert "socify-outbox:/outbox" in worker["volumes"] and "socify-outbox:/outbox" in backup["volumes"]
    for name in ("SOCIFY_EGRESS_ENABLED", "SOCIFY_OUTBOX_DATABASE"):
        assert worker["environment"][name] == web["environment"][name], name
    assert backup["environment"]["SOCIFY_OUTBOX_DATABASE"] == web["environment"]["SOCIFY_OUTBOX_DATABASE"]


def test_the_pending_inbox_filters_cases_in_its_query_and_reads_the_team_records_once(containment, client, login_as, autopsy_case, database, monkeypatch):
    from socify import containment as module

    _enable(client, login_as)
    login_as("analyst")
    visible = [_ask(client, autopsy_case, target_value=f"web-{index:02d}").json["action"]["id"] for index in range(3)]
    archived = client.post("/api/cases", json={"title": "Archived review", "reason": "alert_review", "objective": "Establish impact"}).json["id"]
    # A hundred requests waiting in a case that has since been archived come first, and none of them may be shown.
    database.execute(
        """WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100)
        INSERT INTO containment_actions(workspace_id, case_id, connector, action, target_type, target_value, criticality, blast_radius, reason,
        rollback_plan, dry_run, state, requested_by, requested_at, updated_at)
        SELECT workspace_id, ?, connector, action, target_type, 'old-' || i, criticality, blast_radius, reason, rollback_plan, dry_run, state,
        requested_by, requested_at, updated_at FROM containment_actions, n WHERE id = ?""",
        (archived, visible[0]),
    )
    database.execute("UPDATE containment_actions SET id = id + 1000 WHERE case_id = ?", (autopsy_case,))
    database.execute("UPDATE incident_cases SET archived_at = '2026-11-20T00:00:00Z' WHERE id = ?", (archived,))
    reads = []
    original = module.team_records
    monkeypatch.setattr(module, "team_records", lambda *args, **kwargs: reads.append(args) or original(*args, **kwargs))
    login_as("soc_manager")
    inbox = client.get("/api/containment/pending").json["items"]
    assert sorted(item["target_value"] for item in inbox) == ["web-00", "web-01", "web-02"]
    assert len(reads) == 1


def _connector_names(client):
    return [entry["name"] for entry in client.get("/api/containment/catalog").json["connectors"]]


def test_a_connector_is_offered_only_to_the_teams_it_is_bound_to(containment, app, client, login_as, database):
    from tests.conftest import create_team, issue_session

    containment.config.update(
        CONTAINMENT_CONNECTORS={
            "edge-fw": {"kind": "webhook", "actions": ALL_ACTIONS, "teams": frozenset({1})},
            "spare-fw": {"kind": "webhook", "actions": ALL_ACTIONS, "teams": None},
        }
    )
    # A server with one team: a connector bound to none is that team's.
    login_as("analyst")
    assert _connector_names(client) == ["edge-fw", "spare-fw"]
    other_manager = create_team(app, "lead@second-team.test", "Second Lead", "Second team", "A-long-unique-pass-2026!")
    other_team = database.execute("SELECT workspace_id FROM users WHERE id = ?", (other_manager,)).fetchone()[0]
    # Two teams: a connector holds one customer's credentials, so one bound to no team is offered to neither.
    assert _connector_names(client) == ["edge-fw"]
    login_as("soc_manager")
    unbound = client.put("/api/containment/connectors/spare-fw", json={"enabled": True, "dry_run": True})
    assert unbound.status_code == 404 and unbound.json["error"]["code"] == "CONNECTOR_NOT_FOUND"
    with client.session_transaction() as state:
        state.clear()
        state.update(user_id=other_manager, workspace_id=other_team, user_role="soc_manager", session_id=issue_session(app, other_manager, other_team))
    assert _connector_names(client) == []
    assert refusal(client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True})) == (404, "CONNECTOR_NOT_FOUND")


def test_going_live_needs_the_managers_password_and_the_audit_keeps_only_the_settings(containment, client, login_as, database):
    login_as("soc_manager")
    refused = client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": False})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "REAUTHENTICATION_REQUIRED"
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    live = client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": False, "current_password": DEMO_LOGIN_VALUE})
    assert live.status_code == 200 and [(item["enabled"], item["dry_run"]) for item in live.json["connectors"] if item["name"] == "edge-fw"] == [(True, False)]
    # Saving a live connector again, or switching it off, sends nothing to the vendor: no password.
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": False}).status_code == 200
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": False, "dry_run": False}).status_code == 200
    # Switched back on live, it asks again.
    assert refusal(client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": False})) == (403, "REAUTHENTICATION_REQUIRED")
    details = [
        json.loads(row[0])
        for row in database.execute(
            "SELECT details FROM security_audit_logs WHERE action = 'configure' AND resource_type = 'containment_connector' ORDER BY id"
        )
    ]
    assert details == [
        {"enabled": True, "dry_run": True},
        {"enabled": True, "dry_run": False},
        {"enabled": True, "dry_run": False},
        {"enabled": False, "dry_run": False},
    ]


def test_the_order_names_its_team_for_the_egress_service(containment, client, login_as, autopsy_case, database):
    action = _live(containment, client, login_as, autopsy_case)
    row = _stored(database, action["id"])
    outbox = _outbox(containment)
    payload = json.loads(outbox.execute("SELECT payload FROM outbox_messages WHERE id = ?", (row["outbox_id"],)).fetchone()[0])
    outbox.close()
    assert payload["workspace_id"] == 1 and payload["dispatch_id"] == row["dispatch_id"]


def test_rolling_back_a_real_action_weighs_the_target_as_its_approval_did(containment, client, login_as, autopsy_case, database):
    containment.config.update(EGRESS_ENABLED=True)
    _enable(client, login_as)
    # Rated by someone who neither asks nor approves: the critical host needs the password, the low one does not.
    login_as("admin")
    _asset(client, autopsy_case, "dc-01", "critical")
    _asset(client, autopsy_case, "kiosk-01", "low")
    login_as("analyst")
    critical = _ask(client, autopsy_case, target_value="dc-01").json["action"]
    low = _ask(client, autopsy_case, target_value="kiosk-01").json["action"]
    login_as("soc_manager")
    for action in (critical, low):
        decided = client.post(f"/api/containment/{action['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
        assert decided.json["action"]["state"] == "succeeded"
    views = {item["id"]: item for item in client.get(f"/api/cases/{autopsy_case}/containment").json["items"]}
    # A simulation left nothing at the vendor: rolling it back needs no password.
    assert views[critical["id"]]["rollback_step_up_required"] is False
    # Both actions ran for real, and the connector is live now.
    database.execute("UPDATE containment_actions SET dry_run = 0 WHERE id IN (?, ?)", (critical["id"], low["id"]))
    _enable(client, login_as, dry_run=False)
    views = {item["id"]: item for item in client.get(f"/api/cases/{autopsy_case}/containment").json["items"]}
    assert views[critical["id"]]["rollback_step_up_required"] is True and views[low["id"]]["rollback_step_up_required"] is False
    refused = client.post(f"/api/containment/{critical['id']}/rollback", json={"reason": "Host cleaned and verified"})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "REAUTHENTICATION_REQUIRED"
    assert _stored(database, critical["id"])["state"] == "succeeded"
    undone = client.post(f"/api/containment/{critical['id']}/rollback", json={"reason": "Host cleaned and verified", "current_password": DEMO_LOGIN_VALUE})
    assert undone.status_code == 200 and undone.json["action"]["state"] == "rolling_back"
    plain = client.post(f"/api/containment/{low['id']}/rollback", json={"reason": "Kiosk reimaged and verified"})
    assert plain.status_code == 200 and plain.json["action"]["state"] == "rolling_back"
