"""Containment governance holds on every path: a failed order is never re-sent from the outbox, closed cases take no
new step, the outbox is written only after the decision is committed, and a connector's own target limits apply
before anything is queued or simulated."""

import json

import pytest

from scripts import run_egress_worker
from socify.config import EgressSettings
from socify.containment import connectors
from socify.outbox import connect_outbox
from tests.conftest import DEMO_LOGIN_VALUE

ALL_ACTIONS = list(connectors.ACTIONS)


@pytest.fixture
def containment(app, tmp_path):
    app.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": ALL_ACTIONS}, "defender": {"kind": "microsoft", "actions": ALL_ACTIONS}},
        OUTBOX_DATABASE=str(tmp_path / "outbox.db"),
    )
    return app


def _enable(client, login_as, name="edge-fw", dry_run=True):
    login_as("soc_manager")
    # Turning a connector live asks for the manager's password; a simulation does not.
    password = {} if dry_run else {"current_password": DEMO_LOGIN_VALUE}
    assert client.put(f"/api/containment/connectors/{name}", json={"enabled": True, "dry_run": dry_run, **password}).status_code == 200


def _ask(client, case_id, **body):
    return client.post(
        f"/api/cases/{case_id}/containment",
        json={
            "action": "block_indicator",
            "connector": "edge-fw",
            "target_type": "ip",
            "target_value": "198.51.100.44",
            "reason": "Command and control address",
            **body,
        },
    )


def _settings(outbox_path, connectors_map=None):
    return EgressSettings(
        outbox=outbox_path,
        allowlist=frozenset(),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        connectors=connectors_map or {},
    )


def _failed_live_action(containment, client, login_as, case_id):
    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, case_id).json["action"]["id"]
    login_as("soc_manager")
    queued = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    outbox = connect_outbox(containment.config["OUTBOX_DATABASE"])
    # No connector configured in egress: the order fails permanently.
    run_egress_worker.deliver_one(outbox, _settings(containment.config["OUTBOX_DATABASE"]))
    outbox.close()
    item = client.get(f"/api/cases/{case_id}/containment").json["items"][0]
    assert item["state"] == "failed"
    return action_id, queued["outbox_id"]


def test_a_failed_containment_order_is_never_re_sent_from_the_outbox(containment, client, login_as, autopsy_case, database):
    action_id, message_id = _failed_live_action(containment, client, login_as, autopsy_case)
    refused = client.post(f"/api/outbox/{message_id}/retry")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CONTAINMENT_RETRY_FORBIDDEN"
    assert "طلب احتواء جديد" in refused.json["error"]["message"]
    outbox = connect_outbox(containment.config["OUTBOX_DATABASE"])
    assert outbox.execute("SELECT status FROM outbox_messages WHERE id = ?", (message_id,)).fetchone()[0] == "failed"
    outbox.close()
    assert database.execute("SELECT state FROM containment_actions WHERE id = ?", (action_id,)).fetchone()[0] == "failed"
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'retry' AND resource_type = 'outbox_message'").fetchone()[0] == 0
    # A fresh governed request is the way forward: the failed one no longer blocks the target.
    login_as("analyst")
    assert _ask(client, autopsy_case).status_code == 201


def test_other_failed_messages_can_still_be_sent_again(containment, client, login_as, database):
    from socify.outbox import enqueue

    containment.config.update(EGRESS_ENABLED=True)
    with containment.test_request_context():
        message_id = enqueue(1, "enrichment", "virustotal", {"provider": "virustotal", "indicator_type": "ip", "indicator_value": "8.8.8.8"})
    outbox = connect_outbox(containment.config["OUTBOX_DATABASE"])
    outbox.execute("UPDATE outbox_messages SET status = 'failed' WHERE id = ?", (message_id,))
    outbox.commit()
    outbox.close()
    login_as("soc_manager")
    assert client.post(f"/api/outbox/{message_id}/retry").json == {"id": message_id, "status": "pending"}


@pytest.mark.parametrize("status", ["closed", "cancelled", "false_positive"])
def test_a_closed_or_cancelled_case_takes_no_containment_step(containment, client, login_as, autopsy_case, database, status):
    _enable(client, login_as)
    login_as("analyst")
    pending = _ask(client, autopsy_case).json["action"]["id"]
    done = _ask(client, autopsy_case, target_value="198.51.100.45").json["action"]["id"]
    login_as("soc_manager")
    assert (
        client.post(f"/api/containment/{done}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]["state"]
        == "succeeded"
    )
    database.execute("UPDATE incident_cases SET status = ? WHERE id = ?", (status, autopsy_case))
    for answer in (
        client.post(f"/api/containment/{pending}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}),
        client.post(f"/api/containment/{pending}/decision", json={"decision": "reject", "reason": "No longer needed"}),
        client.post(f"/api/containment/{done}/rollback", json={"reason": "Host cleaned and verified"}),
    ):
        assert answer.status_code == 409 and answer.json["error"]["code"] == "CASE_CLOSED"
    login_as("analyst")
    assert _ask(client, autopsy_case, target_value="198.51.100.46").json["error"]["code"] == "CASE_CLOSED"
    # A stale request can still be cancelled, so it does not wait for ever.
    assert client.post(f"/api/containment/{pending}/cancel").json["action"]["state"] == "cancelled"


def test_a_case_closed_between_the_first_read_and_the_write_is_seen(containment, client, login_as, autopsy_case, database, monkeypatch):
    from socify import containment as module

    _enable(client, login_as)
    original = module._case

    def read_then_close(case_id):
        # The first read sees an open case; another request closes it before this one starts its write transaction.
        row = original(case_id)
        database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (case_id,))
        return row

    login_as("analyst")
    monkeypatch.setattr(module, "_case", read_then_close)
    assert _ask(client, autopsy_case).json["error"]["code"] == "CASE_CLOSED"
    assert database.execute("SELECT COUNT(*) FROM containment_actions WHERE case_id = ?", (autopsy_case,)).fetchone()[0] == 0


def test_the_outbox_is_written_only_after_the_approval_is_committed(containment, client, login_as, autopsy_case, database, monkeypatch):
    from socify import outbox as outbox_module
    from socify.db import get_db

    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    seen = []
    original = outbox_module.enqueue

    def spy(*args, **kwargs):
        seen.append((get_db().in_transaction, database.execute("SELECT state FROM containment_actions WHERE id = ?", (action_id,)).fetchone()[0]))
        return original(*args, **kwargs)

    monkeypatch.setattr(outbox_module, "enqueue", spy)
    login_as("soc_manager")
    answer = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    # Outside SOCify's transaction, with the approval already visible to another connection.
    assert seen == [(False, "approved")]
    assert answer["state"] == "executing" and answer["outbox_id"]


def test_an_order_that_cannot_be_queued_fails_the_action_at_once(containment, client, login_as, autopsy_case, database, monkeypatch):
    import sqlite3

    from socify import outbox as outbox_module

    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]

    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(outbox_module, "enqueue", broken)
    login_as("soc_manager")
    answer = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert answer["state"] == "failed" and answer["error_code"] == "CONTAINMENT_QUEUE_FAILED" and answer["outbox_id"] is None
    assert database.execute("SELECT COUNT(*) FROM autopsy_custody WHERE case_id = ? AND action = 'containment_failed'", (autopsy_case,)).fetchone()[0] == 1


def test_an_approval_left_without_its_message_is_linked_or_failed_by_the_next_read(containment, client, login_as, autopsy_case, database):
    from socify.outbox import enqueue

    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    first = _ask(client, autopsy_case).json["action"]["id"]
    second = _ask(client, autopsy_case, target_value="198.51.100.47").json["action"]["id"]
    # Both approved in SOCify, but the process stopped before linking: one message reached the outbox, one did not. The
    # dispatch token is stored before the order is queued, so the one that reached the outbox is found by it.
    database.execute(
        "UPDATE containment_actions SET state = 'approved', dry_run = 0, decided_by = 1, updated_at = '2026-01-01T00:00:00Z' WHERE id IN (?, ?)",
        (first, second),
    )
    database.execute("UPDATE containment_actions SET dispatch_id = ? WHERE id = ?", ("a" * 32, first))
    with containment.test_request_context():
        body = {
            "dispatch_id": "a" * 32,
            "action_id": first,
            "operation": "execute",
            "action": "block_indicator",
            "target_type": "ip",
            "target_value": "198.51.100.44",
            "host": None,
            "comment": "x",
            "case_reference": "CASE-1",
            "reference": None,
        }
        message = enqueue(1, "containment", "edge-fw", body)
    login_as("soc_manager")
    items = {item["id"]: item for item in client.get(f"/api/cases/{autopsy_case}/containment").json["items"]}
    assert items[first]["state"] == "executing" and items[first]["outbox_id"] == message and len(items[first]["request_sha256"]) == 64
    assert items[second]["state"] == "failed" and items[second]["error_code"] == "CONTAINMENT_QUEUE_LOST"


def test_defender_quarantines_by_sha1_only_on_every_path(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as, name="defender")
    login_as("analyst")
    catalog = client.get(f"/api/cases/{autopsy_case}/containment").json
    defender = next(entry for entry in catalog["connectors"] if entry["name"] == "defender")
    assert defender["targets"]["quarantine_artifact"] == ["sha1"] and "sha256" in catalog["actions"]["quarantine_artifact"]["targets"]
    refused = _ask(client, autopsy_case, action="quarantine_artifact", connector="defender", target_type="sha256", target_value="c" * 64, host="ws-07")
    assert refused.status_code == 422 and refused.json["error"]["code"] == "CONTAINMENT_TARGET_UNSUPPORTED"
    assert database.execute("SELECT COUNT(*) FROM containment_actions WHERE case_id = ?", (autopsy_case,)).fetchone()[0] == 0
    accepted = _ask(client, autopsy_case, action="quarantine_artifact", connector="defender", target_type="sha1", target_value="d" * 40, host="ws-07")
    assert accepted.status_code == 201
    # The live run applies the same table, so a message built any other way is refused there too.
    config = connectors.ConnectorConfig("defender", "microsoft", tenant="t", client_id="c", client_secret="s")  # noqa: S106  # pragma: allowlist secret - synthetic
    request = {"operation": "execute", "action": "quarantine_artifact", "target_type": "sha256", "target_value": "c" * 64, "host": "ws-07", "comment": "x"}
    with pytest.raises(connectors.ConnectorFailure) as failure:
        connectors.run(config, lambda *_: (200, {}), request)
    assert failure.value.code == "CONTAINMENT_TARGET_INVALID"


def test_the_live_execution_records_the_request_hash_it_was_queued_with(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    login_as("soc_manager")
    queued = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    outbox = connect_outbox(containment.config["OUTBOX_DATABASE"])
    payload = json.loads(outbox.execute("SELECT payload FROM outbox_messages WHERE id = ?", (queued["outbox_id"],)).fetchone()[0])
    outbox.close()
    assert payload["action_id"] == action_id and payload["operation"] == "execute" and len(queued["request_sha256"]) == 64
