"""Intake claims and case states: one claim rule for every intake action, written inside its transaction; an integration
opens cases only as a creator who is still allowed to, and a failed follow-up never fails an accepted batch; and
one definition of the case states that take no new work, and of those that lock evidence."""

import hashlib
import hmac
import json
import re
import time
from pathlib import Path

import pytest

from socify import intake

ROOT = Path(__file__).parents[2]
BATCH = {"alerts": [{"id": "claim-1", "title": "Suspicious PowerShell on WS-12", "severity": "high", "time": "2026-11-30T10:00:00Z"}]}


def _integration(client, login_as, auto_case=None):
    login_as("soc_manager")
    body = {"kind": "generic", "name": "Lab SIEM", "auth_mode": "hmac", **({"auto_case": auto_case} if auto_case else {})}
    created = client.post("/api/intake/integrations", json=body)
    assert created.status_code == 201, created.json
    with client.session_transaction() as state:
        state.clear()
    return created.json


def _send(client, created, body=BATCH):
    raw = json.dumps(body).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(created["hmac_secret"].encode(), stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
    return client.post(
        created["item"]["endpoint"],
        data=raw,
        headers={"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}", "Content-Type": "application/json"},
    )


def _alert(client, login_as):
    answer = _send(client, _integration(client, login_as))
    assert answer.status_code == 202, answer.json
    return answer.json["items"][0]["id"]


def _code(answer):
    return answer.status_code, answer.json["error"]["code"] if answer.status_code >= 400 else None


# Claims ------------------------------------------------------------------------------------------------------------------


def test_only_the_holder_or_a_manager_acts_on_a_claimed_alert(client, login_as, database, autopsy_case):
    alert_id = _alert(client, login_as)
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{alert_id}/claim").status_code == 200
    login_as("instructor")
    for path, body in (("case", {}), ("link", {"case_id": autopsy_case}), ("dismiss", {"reason": "Noise from a test host"}), ("release", {})):
        assert _code(client.post(f"/api/intake/alerts/{alert_id}/{path}", json=body)) == (409, "INTAKE_ALERT_CLAIMED"), path
    assert tuple(database.execute("SELECT status, case_id FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()) == ("triaging", None)
    login_as("soc_manager")
    assert client.post(f"/api/intake/alerts/{alert_id}/dismiss", json={"reason": "Noise from a test host"}).status_code == 200


def test_the_holder_links_and_an_unclaimed_alert_is_open_to_anyone(client, login_as, autopsy_case):
    held = _alert(client, login_as)
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{held}/claim").status_code == 200
    assert client.post(f"/api/intake/alerts/{held}/link", json={"case_id": autopsy_case}).status_code == 200
    free = _alert(client, login_as)
    login_as("instructor")
    assert client.post(f"/api/intake/alerts/{free}/dismiss", json={"reason": "Known scanner traffic"}).status_code == 200


@pytest.mark.parametrize("path", ["case", "link", "dismiss"])
def test_a_claim_taken_while_acting_is_seen_by_the_write(client, login_as, database, user_ids, autopsy_case, monkeypatch, path):
    alert_id = _alert(client, login_as)
    original = intake._open

    def claimed_meanwhile(identifier):
        row, refusal = original(identifier)
        database.execute("UPDATE intake_alerts SET claimed_by = ?, status = 'triaging' WHERE id = ?", (user_ids["auditor"], identifier))
        return row, refusal

    monkeypatch.setattr(intake, "_open", claimed_meanwhile)
    login_as("analyst")
    body = {"case": {}, "link": {"case_id": autopsy_case}, "dismiss": {"reason": "Noise from a test host"}}[path]
    assert _code(client.post(f"/api/intake/alerts/{alert_id}/{path}", json=body)) == (409, "INTAKE_ALERT_CLAIMED")
    assert tuple(database.execute("SELECT status, claimed_by, case_id FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()) == (
        "triaging",
        user_ids["auditor"],
        None,
    )


def test_a_release_never_wipes_a_takeover_made_a_moment_earlier(client, login_as, database, user_ids, monkeypatch):
    alert_id = _alert(client, login_as)
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{alert_id}/claim").status_code == 200
    original = intake._open

    def taken_over_meanwhile(identifier):
        row, refusal = original(identifier)
        database.execute("UPDATE intake_alerts SET claimed_by = ? WHERE id = ?", (user_ids["soc_manager"], identifier))
        return row, refusal

    monkeypatch.setattr(intake, "_open", taken_over_meanwhile)
    assert _code(client.post(f"/api/intake/alerts/{alert_id}/release")) == (409, "INTAKE_ALERT_CLAIMED")
    assert database.execute("SELECT claimed_by FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()[0] == user_ids["soc_manager"]


# Integrations that open cases --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("change", ["UPDATE users SET role = 'auditor' WHERE id = ?", "UPDATE users SET is_active = 0 WHERE id = ?"])
def test_an_integration_opens_no_case_for_a_creator_no_longer_allowed(client, login_as, database, user_ids, change):
    created = _integration(client, login_as, {"min_severity": "low"})
    database.execute(change, (user_ids["soc_manager"],))
    answer = _send(client, created)
    assert answer.status_code == 202
    assert tuple(database.execute("SELECT status, case_id FROM intake_alerts").fetchone()) == ("new", None)
    assert database.execute("SELECT COUNT(*) FROM incident_cases WHERE title = 'Suspicious PowerShell on WS-12'").fetchone()[0] == 0
    audit = database.execute("SELECT result, details FROM security_audit_logs WHERE action = 'auto_case_actor_invalid'").fetchone()
    assert audit["result"] == "denied" and json.loads(audit["details"]) == {"creator": user_ids["soc_manager"], "alerts": 1}


def test_a_creator_still_managing_the_team_opens_the_case(client, login_as, database, user_ids):
    created = _integration(client, login_as, {"min_severity": "low"})
    assert _send(client, created).status_code == 202
    row = database.execute("SELECT a.status, c.creator FROM intake_alerts a JOIN incident_cases c ON c.id = a.case_id").fetchone()
    assert tuple(row) == ("linked", user_ids["soc_manager"])


def test_a_failed_case_or_follow_up_never_fails_the_accepted_batch(client, login_as, database, monkeypatch):
    created = _integration(client, login_as, {"min_severity": "low"})

    def broken(*_args, **_kwargs):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(intake, "create_case_from_alert", broken)
    monkeypatch.setattr(intake, "_notify_severe", broken)
    answer = _send(client, created)
    assert answer.status_code == 202 and answer.json["accepted"] == 1
    assert database.execute("SELECT status FROM intake_alerts").fetchone()[0] == "new"
    actions = {row[0] for row in database.execute("SELECT action FROM security_audit_logs WHERE result = 'failure'")}
    assert {"auto_case_failed", "intake_follow_up_failed"} <= actions


# Case states -------------------------------------------------------------------------------------------------------------


def test_a_false_positive_takes_no_new_work_but_still_takes_evidence(client, login_as, database, autopsy_case):
    database.execute("UPDATE incident_cases SET status = 'false_positive' WHERE id = ?", (autopsy_case,))
    login_as("analyst")
    assert autopsy_case not in {item["id"] for item in client.get("/api/cases/claimable").json["items"]}
    assert _code(client.post(f"/api/cases/{autopsy_case}/claim")) == (409, "CASE_CLOSED")
    alert_id = _alert(client, login_as)
    login_as("analyst")
    # An alert linked as evidence of the false positive: evidence is locked only once the case is closed.
    assert client.post(f"/api/intake/alerts/{alert_id}/link", json={"case_id": autopsy_case}).status_code == 200
    database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (autopsy_case,))
    other = _alert(client, login_as)
    login_as("analyst")
    assert _code(client.post(f"/api/intake/alerts/{other}/link", json={"case_id": autopsy_case})) == (409, "CASE_EVIDENCE_LOCKED")


def test_terminal_states_are_named_in_one_module_only():
    """No module lists the terminal case states itself: socify.case_states holds NO_NEW_WORK and EVIDENCE_LOCKED."""
    literal = re.compile(r"""["']closed["']\s*,\s*["']cancelled["']""")
    offenders = [
        f"{path.relative_to(ROOT)}:{number}"
        for path in sorted((ROOT / "socify").rglob("*.py"))
        if path.name != "case_states.py"
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if literal.search(line)
    ]
    assert offenders == []


def _move(client, case_id, status, reason="The alert matched an authorised scanner run"):
    version = client.get(f"/api/cases/{case_id}").json["version"]
    return client.post(f"/api/cases/{case_id}/transitions", json={"status": status, "version": version, **({"reason": reason} if reason else {})})


@pytest.mark.parametrize("source", ["new", "open", "triaged", "investigating", "escalated"])
def test_a_case_is_marked_false_positive_with_a_reason_from_every_state_before_containment(client, login_as, database, autopsy_case, source):
    database.execute("UPDATE incident_cases SET status = ? WHERE id = ?", (source, autopsy_case))
    login_as("analyst")
    # The case page offers the transitions the catalogue lists.
    assert "false_positive" in client.get("/api/autopsy/catalog").json["case_transitions"][source]
    # The reason every transition carries is required here too.
    assert _code(_move(client, autopsy_case, "false_positive", reason=None))[0] == 422
    moved = _move(client, autopsy_case, "false_positive")
    assert moved.status_code == 200, moved.json
    assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0] == "false_positive"
    history = database.execute(
        "SELECT previous_value, new_value FROM case_history WHERE case_id = ? AND action = 'status_changed' ORDER BY id DESC LIMIT 1", (autopsy_case,)
    ).fetchone()
    assert [json.loads(value) for value in history] == [source, "false_positive"]


@pytest.mark.parametrize("source", ["contained", "remediated", "recovered", "awaiting_review", "closed", "reopened", "cancelled", "resolved"])
def test_false_positive_is_refused_from_the_other_states(client, login_as, database, autopsy_case, source):
    database.execute("UPDATE incident_cases SET status = ? WHERE id = ?", (source, autopsy_case))
    login_as("analyst")
    assert _code(_move(client, autopsy_case, "false_positive")) == (409, "ILLEGAL_CASE_TRANSITION")


def test_a_false_positive_goes_to_review_and_closure_as_the_table_says(client, login_as, database, autopsy_case):
    login_as("analyst")
    assert _move(client, autopsy_case, "false_positive").status_code == 200
    assert _code(_move(client, autopsy_case, "investigating")) == (409, "ILLEGAL_CASE_TRANSITION")
    assert _move(client, autopsy_case, "awaiting_review").status_code == 200
    # Closure is a legal next step; it still asks for what every closure asks for.
    login_as("soc_manager")
    assert _code(_move(client, autopsy_case, "closed")) == (409, "CASE_CLOSURE_INCOMPLETE")
    database.execute("UPDATE incident_cases SET status = 'false_positive' WHERE id = ?", (autopsy_case,))
    assert _move(client, autopsy_case, "reopened").status_code == 200


def test_a_stored_resolved_case_still_moves_on_as_before(client, login_as, database, autopsy_case):
    database.execute("UPDATE incident_cases SET status = 'resolved' WHERE id = ?", (autopsy_case,))
    login_as("analyst")
    assert _move(client, autopsy_case, "investigating").status_code == 200
    database.execute("UPDATE incident_cases SET status = 'resolved' WHERE id = ?", (autopsy_case,))
    assert _move(client, autopsy_case, "awaiting_review").status_code == 200
    # Nothing leads into it.
    assert not [source for source, targets in client.get("/api/autopsy/catalog").json["case_transitions"].items() if "resolved" in targets]


# Linking an alert to a case named in the body -----------------------------------------------------------------------------


def _evidence(database, case_id):
    return database.execute("SELECT COUNT(*) FROM case_evidence WHERE case_id = ? AND evidence_type = 'raw_log'", (case_id,)).fetchone()[0]


def test_linking_to_a_case_pending_approval_is_refused_like_every_case_route(app, client, login_as, database):
    app.config.update(REQUIRE_CASE_APPROVAL=True)
    login_as("analyst")
    case_id = client.post("/api/cases", json={"title": "Pending review", "reason": "alert_review", "objective": "Establish impact from evidence"}).json["id"]
    alert_id = _alert(client, login_as)
    login_as("analyst")
    # The sibling route that adds evidence to the same case answers the same.
    assert _code(client.post(f"/api/cases/{case_id}/records/asset", json={"name": "WS-12", "type": "workstation", "role": "affected"})) == (
        409,
        "CASE_APPROVAL_REQUIRED",
    )
    assert _code(client.post(f"/api/intake/alerts/{alert_id}/link", json={"case_id": case_id})) == (409, "CASE_APPROVAL_REQUIRED")
    assert _evidence(database, case_id) == 0
    assert database.execute("SELECT status, case_id FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()[:] == ("new", None)
    login_as("soc_manager")
    approved = client.post(f"/api/cases/{case_id}/approval", json={"decision": "approved", "version": 1, "reason": "Authorized investigation scope"})
    assert approved.status_code == 200, approved.json
    login_as("analyst")
    linked = client.post(f"/api/intake/alerts/{alert_id}/link", json={"case_id": case_id})
    assert linked.status_code == 200, linked.json
    assert _evidence(database, case_id) == 1


def test_linking_from_the_intake_queue_does_not_need_the_case_chosen_into_the_workspace(app, client, login_as, database):
    app.config.update(REQUIRE_INVESTIGATION_SELECTION=True)
    login_as("analyst")
    case_id = client.post("/api/cases", json={"title": "Queue target", "reason": "alert_review", "objective": "Establish impact from evidence"}).json["id"]
    alert_id = _alert(client, login_as)
    login_as("analyst")
    # The case's own tools still ask for it to be chosen first.
    assert _code(client.post(f"/api/cases/{case_id}/records/asset", json={"name": "WS-12", "type": "workstation", "role": "affected"})) == (
        403,
        "CASE_SELECTION_REQUIRED",
    )
    linked = client.post(f"/api/intake/alerts/{alert_id}/link", json={"case_id": case_id})
    assert linked.status_code == 200, linked.json
    assert _evidence(database, case_id) == 1


def test_a_member_scoped_to_some_batches_cannot_link_to_the_case(client, login_as, database, autopsy_case):
    from tests.security.test_quick_report_evidence import upload

    login_as("soc_manager")
    job, _ = upload(client, autopsy_case)
    restricted = client.put(
        f"/api/cases/{autopsy_case}/imports/{job['id']}/access", json={"restricted": True, "members": [], "reason": "Evidence scope review"}
    )
    assert restricted.status_code == 200, restricted.json
    alert_id = _alert(client, login_as)
    login_as("analyst")
    assert _code(client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "WS-12", "type": "workstation", "role": "affected"})) == (
        403,
        "BATCH_SCOPE_REQUIRED",
    )
    assert _code(client.post(f"/api/intake/alerts/{alert_id}/link", json={"case_id": autopsy_case})) == (403, "BATCH_SCOPE_REQUIRED")
    assert _evidence(database, autopsy_case) == 0
    # The manager sees every batch and links as before.
    login_as("soc_manager")
    assert client.post(f"/api/intake/alerts/{alert_id}/link", json={"case_id": autopsy_case}).status_code == 200
    assert _evidence(database, autopsy_case) == 1
