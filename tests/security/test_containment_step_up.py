"""Approving containment on an important target needs the approver's password, however the target is reached:
from another case of the team, by a fully qualified or short host name, by another spelling of
an IP address, as an account recorded under its principal name, or by blocking its parent domain or a URL on it. A host
or account whose importance nobody recorded is treated as important; a target named only in a finished case lends
nothing."""

import pytest

from socify.containment import connectors, targets
from tests.conftest import DEMO_LOGIN_VALUE


@pytest.fixture
def containment(app, tmp_path, client, login_as):
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}}, OUTBOX_DATABASE=str(tmp_path / "outbox.db"))
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    return app


def _record(client, case_id, kind, body):
    created = client.post(f"/api/cases/{case_id}/records/{kind}", json=body)
    assert created.status_code == 201, created.json
    return created.json["id"]


def _asset(client, case_id, name, importance, asset_type="database", **extra):
    return _record(client, case_id, "asset", {"name": name, "type": asset_type, "role": "affected", "importance": importance, **extra})


def _case(client, title="Second incident review"):
    created = client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Establish impact from retained evidence"})
    assert created.status_code == 201, created.json
    return created.json["id"]


def _ask(client, case_id, action, target_type, value):
    answer = client.post(
        f"/api/cases/{case_id}/containment",
        json={"action": action, "connector": "edge-fw", "target_type": target_type, "target_value": value, "reason": "Contain the target now"},
    )
    assert answer.status_code == 201, answer.json
    return answer.json["action"]


def _decide(client, login_as, action, password=None):
    login_as("soc_manager")
    body = {"decision": "approve", **({"current_password": password} if password else {})}
    answer = client.post(f"/api/containment/{action['id']}/decision", json=body)
    login_as("analyst")
    return answer


def _needs_password(client, login_as, action):
    assert action["step_up_required"] is True
    refused = _decide(client, login_as, action)
    assert (refused.status_code, refused.json["error"]["code"]) == (403, "REAUTHENTICATION_REQUIRED")
    approved = _decide(client, login_as, action, DEMO_LOGIN_VALUE)
    assert approved.status_code == 200 and approved.json["action"]["state"] == "succeeded"


def test_a_critical_asset_of_another_case_needs_the_password(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "dc-01", "critical")
    other = _case(client)
    action = _ask(client, other, "isolate_host", "host", "dc-01")
    assert action["criticality"] == "critical"
    assert action["blast_radius"]["criticality_from_other_case"] is True and action["blast_radius"]["other_open_cases"] == 1
    _needs_password(client, login_as, action)


@pytest.mark.parametrize(
    ("recorded", "typed"),
    [("dc-01", "dc-01.corp.example"), ("dc-01.corp.example", "DC-01"), ("DC-01.corp.example.", "dc-01.CORP.example")],
)
def test_a_host_written_another_way_is_the_same_host(containment, client, login_as, autopsy_case, recorded, typed):
    login_as("analyst")
    _asset(client, autopsy_case, recorded, "high")
    action = _ask(client, autopsy_case, "isolate_host", "host", typed)
    assert action["criticality"] == "high" and action["record_id"]
    _needs_password(client, login_as, action)


def test_an_address_written_another_way_is_the_same_address(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "core-db", "critical", address="10.20.30.40")
    other = _case(client)
    for value in ("10.20.30.40", "::ffff:10.20.30.40"):
        action = _ask(client, other, "block_indicator", "ip", value)
        assert action["criticality"] == "critical", value
        _needs_password(client, login_as, action)


@pytest.mark.parametrize("recorded", ["administrator@corp.example", "CORP\\administrator", "Administrator"])
def test_a_recorded_critical_account_needs_the_password(containment, client, login_as, autopsy_case, recorded):
    login_as("analyst")
    _asset(client, autopsy_case, recorded, "critical", asset_type="user_account")
    action = _ask(client, _case(client), "disable_user_and_revoke_sessions", "user", "administrator")
    assert action["criticality"] == "critical"
    _needs_password(client, login_as, action)


def test_an_unrated_host_or_account_needs_the_password_an_unrated_indicator_does_not(containment, client, login_as, autopsy_case):
    login_as("analyst")
    for action_name, target_type, value in (("isolate_host", "host", "unrated-host"), ("disable_user_and_revoke_sessions", "user", "nobody.rated")):
        action = _ask(client, autopsy_case, action_name, target_type, value)
        assert action["criticality"] == "unknown"
        _needs_password(client, login_as, action)
    blocked = _ask(client, autopsy_case, "block_indicator", "ip", "198.51.100.77")
    assert blocked["criticality"] == "unknown" and blocked["step_up_required"] is False
    assert _decide(client, login_as, blocked).status_code == 200


def test_a_low_target_needs_no_password_and_a_finished_case_lends_no_importance(containment, client, login_as, autopsy_case, database):
    # Rated by someone other than the requester and the approver.
    login_as("admin")
    _asset(client, autopsy_case, "kiosk-03", "low")
    login_as("analyst")
    low = _ask(client, autopsy_case, "isolate_host", "host", "kiosk-03.corp.example")
    assert low["criticality"] == "low" and low["step_up_required"] is False
    assert _decide(client, login_as, low).status_code == 200
    finished = _case(client, "Finished review")
    _asset(client, finished, "203.0.113.9", "critical")
    database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (finished,))
    action = _ask(client, autopsy_case, "block_indicator", "ip", "203.0.113.9")
    assert action["criticality"] == "unknown" and action["blast_radius"]["other_open_cases"] == 0
    assert _decide(client, login_as, action).status_code == 200


def test_a_low_importance_the_requester_recorded_themselves_still_needs_the_password(containment, client, login_as, autopsy_case, database, user_ids):
    login_as("analyst")
    record = _asset(client, autopsy_case, "fin-db-01", "low")
    action = _ask(client, autopsy_case, "isolate_host", "host", "fin-db-01")
    # What the record says is shown as recorded; only the re-check treats the requester's own rating as unknown.
    assert action["criticality"] == "low"
    _needs_password(client, login_as, action)
    # Rated low by someone who neither asks nor approves, the same request needs no password.
    database.execute("UPDATE autopsy_records SET updated_by = ? WHERE id = ?", (user_ids["admin"], record))
    again = _ask(client, autopsy_case, "isolate_host", "host", "fin-db-01")
    assert again["step_up_required"] is False
    assert _decide(client, login_as, again).status_code == 200
    # A high rating by the requester still counts: it only raises the bar.
    critical = _asset(client, autopsy_case, "fin-db-02.corp.example", "high")
    raised = _ask(client, autopsy_case, "block_indicator", "domain", "fin-db-02.corp.example")
    assert database.execute("SELECT updated_by FROM autopsy_records WHERE id = ?", (critical,)).fetchone()[0] == user_ids["analyst"]
    _needs_password(client, login_as, raised)


def test_blocking_the_parent_domain_or_a_url_of_a_critical_asset_needs_the_password(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "dc-01.corp.example", "critical")
    _asset(client, autopsy_case, "core-db", "critical", address="10.20.30.40")
    for target_type, value, covered in (
        ("domain", "corp.example", "dc-01.corp.example"),
        ("url", "https://dc-01.corp.example/login", "dc-01.corp.example"),
        ("url", "https://CORP.example:8443/portal", "dc-01.corp.example"),
        ("url", "https://[::ffff:10.20.30.40]/admin", "core-db"),
    ):
        action = _ask(client, autopsy_case, "block_indicator", target_type, value)
        assert action["criticality"] == "critical", value
        # The approver sees which of the case's assets the block reaches.
        assert action["blast_radius"]["covered_assets"] == [{"name": covered, "importance": "critical"}], value
        assert action["blast_radius"]["criticality_from_other_case"] is False
        _needs_password(client, login_as, action)
    # Recorded in another case of the team: its importance counts, its asset's name is not shown here.
    action = _ask(client, _case(client), "block_indicator", "domain", "corp.example")
    assert action["criticality"] == "critical" and action["blast_radius"]["criticality_from_other_case"] is True
    assert action["blast_radius"]["covered_assets"] == [] and action["blast_radius"]["other_open_cases"] == 1
    _needs_password(client, login_as, action)


def test_a_block_of_an_unrelated_or_look_alike_domain_needs_no_password(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "dc-01.corp.example", "critical")
    for target_type, value in (
        ("domain", "other.example"),
        ("domain", "xcorp.example"),
        ("domain", "corp.example.org"),
        ("domain", "dc-02.corp.example"),
        ("domain", "login.dc-01.corp.example"),
        ("url", "https://xcorp.example/dc-01.corp.example"),
        ("url", "https://dc-01.corp.example@evil.example/"),
    ):
        action = _ask(client, autopsy_case, "block_indicator", target_type, value)
        assert action["criticality"] == "unknown" and action["step_up_required"] is False, value
        assert action["blast_radius"]["covered_assets"] == [], value
        assert _decide(client, login_as, action).status_code == 200


def test_isolating_a_host_keeps_to_the_host_itself(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "dc-01.corp.example", "critical")
    login_as("admin")
    _asset(client, autopsy_case, "corp.example", "low")
    login_as("analyst")
    isolate = _ask(client, autopsy_case, "isolate_host", "host", "corp.example")
    assert isolate["criticality"] == "low" and isolate["step_up_required"] is False
    assert isolate["blast_radius"]["covered_assets"] == [{"name": "corp.example", "importance": "low"}]
    assert _decide(client, login_as, isolate).status_code == 200
    # Blocking the same name as a domain reaches the critical host below it; what the target is stays its own record.
    block = _ask(client, autopsy_case, "block_indicator", "domain", "corp.example")
    assert block["criticality"] == "critical" and block["step_up_required"] is True
    assert block["blast_radius"]["covered_assets"] == [{"name": "dc-01.corp.example", "importance": "critical"}, {"name": "corp.example", "importance": "low"}]
    assert block["record_id"] and block["blast_radius"]["asset_type"] == "database"


def test_importance_raised_in_another_case_after_the_request_is_read_at_the_decision(containment, client, login_as, autopsy_case):
    login_as("soc_manager")
    _asset(client, autopsy_case, "app-07", "medium")
    login_as("analyst")
    action = _ask(client, autopsy_case, "isolate_host", "host", "app-07")
    assert action["criticality"] == "medium" and action["step_up_required"] is False
    _asset(client, _case(client), "app-07.corp.example", "critical")
    refused = _decide(client, login_as, action)
    assert refused.json["error"]["code"] == "REAUTHENTICATION_REQUIRED"


@pytest.mark.parametrize(
    ("kind", "first", "second", "same"),
    [
        ("host", "dc-01", "DC-01.corp.example.", True),
        ("host", "dc-01.corp-a.example", "dc-01.corp-b.example", False),
        ("host", "10.0.0.5", "::ffff:10.0.0.5", True),
        ("account", "jdoe@corp.example", "CORP\\jdoe", True),
        ("account", "jdoe", "jane", False),
        ("exact", "ABC", "abc", True),
    ],
)
def test_identities(kind, first, second, same):
    assert targets.same(targets.identity(kind, first), targets.identity(kind, second)) is same


@pytest.mark.parametrize(
    ("target_type", "value", "recorded", "reached"),
    [
        ("domain", "corp.example", "dc-01.corp.example", True),
        ("domain", "CORP.example.", "dc-01.Corp.Example.", True),
        ("domain", "corp.example", "corp.example", True),
        ("url", "https://corp.example/login", "dc-01.corp.example", True),
        ("url", "https://dc-01.corp.example:8443/login", "dc-01", True),
        ("url", "https://[::ffff:10.0.0.5]/", "10.0.0.5", True),
        ("domain", "corp.example", "xcorp.example", False),
        ("domain", "corp.example", "corp.example.org", False),
        ("domain", "dc-01.corp.example", "corp.example", False),
        ("url", "mailto:dc-01.corp.example", "dc-01.corp.example", False),
        # Isolating a host keeps to the host itself.
        ("host", "corp.example", "dc-01.corp.example", False),
    ],
)
def test_a_block_reaches_the_host_names_below_its_domain(target_type, value, recorded, reached):
    assert targets.reaches(target_type, targets.target_identity(target_type, value), "asset", {"name": recorded, "type": "server"}) is reached


def test_a_url_is_still_the_same_url_recorded_as_an_indicator():
    target = targets.target_identity("url", "https://Evil.example/a?b=1")
    assert targets.matches(target, "indicator", {"type": "url", "value": "https://evil.example/a?b=1"})
    assert not targets.matches(target, "indicator", {"type": "url", "value": "https://evil.example/other"})


def test_a_low_importance_the_approver_recorded_themselves_still_needs_the_password(containment, client, login_as, autopsy_case):
    # The manager who will decide rates the target low: their own rating cannot spare them the re-check.
    login_as("soc_manager")
    _asset(client, autopsy_case, "kiosk-07", "low")
    login_as("analyst")
    action = _ask(client, autopsy_case, "isolate_host", "host", "kiosk-07")
    assert action["criticality"] == "low"
    # The requester sees no re-check (the rating is not theirs); the approver whose rating it is does.
    assert action["step_up_required"] is False
    login_as("soc_manager")
    pending = {item["id"]: item for item in client.get("/api/containment/pending").json["items"]}
    assert pending[action["id"]]["step_up_required"] is True
    _needs_password(client, login_as, pending[action["id"]])


def test_a_rating_recorded_after_the_request_was_filed_does_not_lower_the_bar(containment, client, login_as, autopsy_case):
    login_as("analyst")
    action = _ask(client, autopsy_case, "isolate_host", "host", "pay-db-01")
    assert action["criticality"] == "unknown" and action["step_up_required"] is True
    # Rated low once the request is waiting, even by someone who neither asks nor approves: the request is weighed as filed.
    login_as("admin")
    _asset(client, autopsy_case, "pay-db-01", "low")
    login_as("analyst")
    _needs_password(client, login_as, action)
