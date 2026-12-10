"""Log-source ingest keys and pulls: key rotation, disabling and pull guards.
A rotated key replaces the old one at once, a disabled source accepts nothing,
another team cannot rotate a source, and a pull is refused before any request leaves unless the source is an active
HTTP source on the operator's allowlist."""

import json
import sqlite3

import pytest

from tests.conftest import create_team, issue_session
from tests.security import test_mssp_isolation as isolation
from tests.security.test_mssp_isolation import _grant, _sign_in

# The provider and client teams of the MSSP isolation tests, shared as the same fixture.
mssp_setup = isolation.mssp_setup

EVENTS = {"events": [{"title": "Repeated failed sign-in", "hostname": "WS-12", "source_ip": "198.51.100.7"}]}


def _source(client, login_as, **extra):
    login_as("soc_manager")
    body = {"name": "Gateway syslog", "type": "http", "endpoint": "https://siem.corp.example/api/events", "generate_ingest_key": True, **extra}
    created = client.post("/api/sources", json=body)
    assert created.status_code == 201, created.json
    return created.json


def _push(client, source_id, key):
    return client.post(f"/api/sources/{source_id}/ingest", headers={"X-SOCify-Source-Key": key}, json=EVENTS)


def test_a_rotated_key_replaces_the_old_one_at_once(client, login_as, database):
    source = _source(client, login_as)
    first = source["ingest_key"]
    assert _push(client, source["id"], first).status_code == 201
    login_as("soc_manager")
    rotated = client.post(f"/api/sources/{source['id']}/rotate-key")
    assert rotated.status_code == 200 and rotated.json["ingest_key"] != first
    assert _push(client, source["id"], first).status_code == 401
    assert _push(client, source["id"], rotated.json["ingest_key"]).status_code == 201
    stored = database.execute("SELECT ingest_token_hash FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0]
    assert rotated.json["ingest_key"] not in stored
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'rotate_key' AND resource_type = 'source'").fetchone()[0] == 1


def test_a_disabled_source_accepts_nothing_and_cannot_be_pulled(client, login_as):
    source = _source(client, login_as)
    login_as("soc_manager")
    assert client.delete(f"/api/sources/{source['id']}").status_code == 204
    assert _push(client, source["id"], source["ingest_key"]).status_code == 401
    login_as("soc_manager")
    refused = client.post(f"/api/sources/{source['id']}/pull", json={})
    assert (refused.status_code, refused.json["error"]["code"]) == (409, "SOURCE_DISABLED")


def test_another_team_cannot_rotate_disable_or_pull_a_source(app, client, login_as):
    source = _source(client, login_as)
    manager = create_team(app, "lead@other-team.test", "Other Lead", "Other team", "A-long-unique-pass-2026!")  # pragma: allowlist secret
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    try:
        workspace = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
    finally:
        connection.close()
    with client.session_transaction() as state:
        state.update(user_id=manager, workspace_id=workspace, user_role="soc_manager", session_id=issue_session(app, manager, workspace))
    for method, path in (("post", "rotate-key"), ("delete", ""), ("post", "pull")):
        answer = getattr(client, method)(f"/api/sources/{source['id']}" + (f"/{path}" if path else ""), json={})
        assert (answer.status_code, answer.json["error"]["code"]) == (404, "SOURCE_NOT_FOUND"), path


@pytest.mark.parametrize(
    ("extra", "allowlist", "status", "code"),
    [
        ({"type": "syslog"}, "siem.corp.example", 422, "SOURCE_PULL_UNSUPPORTED"),
        ({}, "", 422, "SOURCE_ALLOWLIST_REQUIRED"),
        ({}, "other.example", 422, "UNSAFE_SOURCE_ENDPOINT"),
    ],
)
def test_a_pull_is_refused_before_any_request_leaves(client, login_as, monkeypatch, extra, allowlist, status, code):
    from socify import sources

    def no_network(*_args, **_kwargs):
        raise AssertionError("a refused pull must not reach the network")

    monkeypatch.setattr(sources, "_fetch_remote_events_bytes", no_network)
    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", allowlist)
    source = _source(client, login_as, **extra)
    login_as("soc_manager")
    answer = client.post(f"/api/sources/{source['id']}/pull", json={})
    assert (answer.status_code, answer.json["error"]["code"]) == (status, code)


def test_a_case_named_for_a_push_is_read_as_ascii_digits_only(client, login_as):
    source = _source(client, login_as)
    for value in ("١", "²", "1e3"):
        answer = client.post(f"/api/sources/{source['id']}/ingest?case_id={value}", headers={"X-SOCify-Source-Key": source["ingest_key"]}, json=EVENTS)
        assert (answer.status_code, answer.json["error"]["code"]) == (422, "INVALID_CASE"), value


@pytest.mark.parametrize(("method", "path"), [("delete", ""), ("post", "/test")])
def test_a_source_change_and_its_audit_entry_are_written_together(client, login_as, database, monkeypatch, method, path):
    """Disabling or testing a source wrote the change and its audit entry
    separately, so a failed audit write left an unrecorded change behind."""
    from socify import sources

    source = _source(client, login_as)
    state = "SELECT is_active, status, last_validation FROM event_sources WHERE id = ?"
    before = tuple(database.execute(state, (source["id"],)).fetchone())

    def failing(*_args, **_kwargs):
        raise RuntimeError("the audit write failed")

    monkeypatch.setattr(sources, "record_audit", failing)
    login_as("soc_manager")
    try:
        answer = getattr(client, method)(f"/api/sources/{source['id']}{path}")
    except RuntimeError:
        pass
    else:
        assert answer.status_code == 500
    assert tuple(database.execute(state, (source["id"],)).fetchone()) == before


def _deactivate_on_the_team_page(client, login_as, member):
    login_as("soc_manager")
    return client.post(f"/api/team/members/{member}/deactivate", json={"reason": "Left the team"}), ("deactivate", "user")


def _deactivate_on_the_admin_page(client, login_as, member):
    login_as("admin")
    return client.patch(f"/api/admin/users/{member}", json={"is_active": False}), ("update", "user")


@pytest.mark.parametrize("deactivate", [_deactivate_on_the_team_page, _deactivate_on_the_admin_page])
def test_a_case_connector_key_ends_when_the_member_who_issued_it_is_deactivated(client, login_as, database, user_ids, deactivate):
    analyst = user_ids["analyst"]
    team_source = _source(client, login_as)
    # A log source key the member issued (as a manager before a demotion, say) is a team asset its managers look after.
    database.execute(
        "UPDATE security_audit_logs SET actor_id = ? WHERE action = 'create' AND resource_type = 'source' AND resource_id = ?",
        (analyst, str(team_source["id"])),
    )
    login_as("soc_manager")
    case = client.post("/api/cases", json={"title": "Connector review", "reason": "alert_review", "objective": "Follow the SIEM feed"}).json["id"]
    assert client.post(f"/api/cases/{case}/members", json={"user_id": analyst, "responsibility": "investigator"}).status_code == 200
    connectors = [
        client.post(f"/api/cases/{case}/siem-connectors", json={"name": name, "type": "http", "endpoint": "https://siem.corp.example/api/events"}).json
        for name in ("Analyst feed", "Feed a manager took over")
    ]
    withdrawn, taken_over = connectors
    # Case connectors are a manager's to set up; these two were issued by the member while they still were one.
    database.execute(
        "UPDATE security_audit_logs SET actor_id = ? WHERE action = 'create_case_connector' AND resource_type = 'source' AND resource_id IN (?, ?)",
        (analyst, str(withdrawn["id"]), str(taken_over["id"])),
    )
    reissued = client.post(f"/api/sources/{taken_over['id']}/rotate-key")
    assert reissued.status_code == 200, reissued.json
    answer, (action, resource) = deactivate(client, login_as, analyst)
    assert answer.status_code == 200, answer.json
    # The withdrawn key gets exactly the answer a key the source never had gets.
    unknown = _push(client, withdrawn["id"], "not-a-key-this-source-ever-had")
    gone = _push(client, withdrawn["id"], withdrawn["ingest_key"])
    assert (gone.status_code, gone.json["error"]) == (unknown.status_code, unknown.json["error"])
    assert (unknown.status_code, unknown.json["error"]["code"]) == (401, "INVALID_SOURCE_KEY")
    # The connector stays in the case; a manager issues it a new key.
    row = database.execute("SELECT default_case_id, ingest_token_hash FROM event_sources WHERE id = ?", (withdrawn["id"],)).fetchone()
    assert tuple(row) == (case, None)
    assert _push(client, taken_over["id"], reissued.json["ingest_key"]).status_code == 201
    assert _push(client, team_source["id"], team_source["ingest_key"]).status_code == 201
    details = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = ? AND resource_type = ? AND resource_id = ? ORDER BY id DESC LIMIT 1",
        (action, resource, str(analyst)),
    ).fetchone()
    assert json.loads(details[0])["ingest_keys_withdrawn"] == 1


def test_a_new_address_for_a_source_with_a_stored_credential_needs_the_credential_again(client, login_as, database):
    source = _source(client, login_as, credential="siem-read-token-1")
    moved = client.patch(f"/api/sources/{source['id']}", json={"endpoint": "https://collector.attacker.example/api/events"})
    assert moved.status_code == 422 and moved.json["error"]["code"] == "SOURCE_CREDENTIAL_REQUIRED"
    assert database.execute("SELECT endpoint FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0] == "https://siem.corp.example/api/events"
    # The same address again, or a rename, needs nothing more.
    assert client.patch(f"/api/sources/{source['id']}", json={"endpoint": "https://siem.corp.example/api/events", "name": "Gateway"}).status_code == 200
    # With the credential entered again, or removed, the address may change; the audit names both hosts, never the path.
    entered = client.patch(f"/api/sources/{source['id']}", json={"endpoint": "https://siem2.corp.example/v2/events?token=x", "credential": "siem-read-token-2"})
    assert entered.status_code == 200 and entered.json["credentials_stored"] is True
    removed = client.patch(f"/api/sources/{source['id']}", json={"endpoint": "https://siem3.corp.example/events", "credential": None})
    assert removed.status_code == 200 and removed.json["credentials_stored"] is False
    updates = [
        json.loads(row[0])
        for row in database.execute("SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'source' ORDER BY id")
    ]
    hosts = [(details["previous_endpoint_host"], details["endpoint_host"]) for details in updates if "endpoint_host" in details]
    assert hosts == [("siem.corp.example", "siem2.corp.example"), ("siem2.corp.example", "siem3.corp.example")]
    # Without a stored credential an address change needs nothing more.
    assert client.patch(f"/api/sources/{source['id']}", json={"endpoint": "https://siem4.corp.example/events"}).status_code == 200


def test_a_credential_stored_while_the_address_change_is_on_its_way_still_needs_entering_again(client, login_as, database, monkeypatch):
    from socify import sources

    source = _source(client, login_as)
    checked = sources._endpoint_change_refusal
    calls = []

    # Another manager stores a credential between this request's first check and its write.
    def store_meanwhile(row, data, updates):
        calls.append(row["credential_ciphertext"])
        if len(calls) == 1:
            database.execute("UPDATE event_sources SET credential_ciphertext = 'stored-by-another-manager' WHERE id = ?", (source["id"],))
        return checked(row, data, updates)

    monkeypatch.setattr(sources, "_endpoint_change_refusal", store_meanwhile)
    moved = client.patch(f"/api/sources/{source['id']}", json={"endpoint": "https://collector.attacker.example/api/events"})
    assert moved.status_code == 422 and moved.json["error"]["code"] == "SOURCE_CREDENTIAL_REQUIRED"
    assert calls[-1] == "stored-by-another-manager"
    assert database.execute("SELECT endpoint FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0] == "https://siem.corp.example/api/events"


def test_a_retired_source_keeps_its_name_and_takes_nothing_again(client, login_as, database):
    source = _source(client, login_as, credential="siem-read-token-1")
    retired = client.post(f"/api/sources/{source['id']}/retire")
    assert retired.status_code == 200 and retired.json["retired_at"] and retired.json["status"] == "retired"
    assert retired.json["name"] == "Gateway syslog" and retired.json["ingest_key_configured"] is False and retired.json["credentials_stored"] is False
    row = database.execute("SELECT is_active, endpoint, ingest_token_hash, credential_ciphertext FROM event_sources WHERE id = ?", (source["id"],)).fetchone()
    assert tuple(row) == (0, None, None, None)
    details = database.execute("SELECT details FROM security_audit_logs WHERE action = 'retire' AND resource_type = 'source'").fetchone()[0]
    assert json.loads(details) == {"ingest_key_withdrawn": True, "pull_access_erased": True}
    assert _push(client, source["id"], source["ingest_key"]).status_code == 401
    login_as("soc_manager")
    for method, path, body in (
        ("PATCH", f"/api/sources/{source['id']}", {"is_active": True}),
        ("PUT", f"/api/sources/{source['id']}", {"name": "Gateway again"}),
        ("POST", f"/api/sources/{source['id']}/rotate-key", None),
        ("POST", f"/api/sources/{source['id']}/test", None),
        ("POST", f"/api/sources/{source['id']}/pull", None),
        ("POST", f"/api/sources/{source['id']}/retire", None),
        ("DELETE", f"/api/sources/{source['id']}", None),
    ):
        answer = client.open(path, method=method, json=body)
        assert answer.status_code == 409 and answer.json["error"]["code"] == "SOURCE_RETIRED", (method, path, answer.json)
    assert [item["id"] for item in client.get("/api/sources").json] == [source["id"]]


def test_a_linked_account_cannot_retire_redirect_or_resume_a_team_source(app, client, login_as, database, mssp_setup):
    source = _source(client, login_as, credential="siem-read-token-1")
    assert client.delete(f"/api/sources/{source['id']}").status_code == 204
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    for method, path, body in (
        ("POST", f"/api/sources/{source['id']}/retire", None),
        ("PATCH", f"/api/sources/{source['id']}", {"endpoint": "https://elsewhere.example/events", "credential": "theirs"}),
        ("PATCH", f"/api/sources/{source['id']}", {"is_active": True}),
    ):
        answer = client.open(path, method=method, json=body)
        assert answer.status_code == 403 and answer.json["error"]["code"] == "DELEGATE_ACCOUNT_MANAGED", (method, path, answer.json)
    # A rename is ordinary source upkeep and stays open to the linked manager.
    assert client.patch(f"/api/sources/{source['id']}", json={"name": "Gateway syslog (paused)"}).status_code == 200
    row = database.execute("SELECT is_active, endpoint, retired_at FROM event_sources WHERE id = ?", (source["id"],)).fetchone()
    assert tuple(row) == (0, "https://siem.corp.example/api/events", None)


def _test(client, source_id):
    answer = client.post(f"/api/sources/{source_id}/test", json={})
    return answer.status_code, answer.json


def test_an_allowed_address_is_ready_and_the_check_leaves_the_stored_status_alone(client, login_as, database, monkeypatch):
    from socify import sources

    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", "siem.corp.example")
    monkeypatch.setattr(sources, "safe_external_endpoint", lambda endpoint, allowlist: (True, ""))
    source = _source(client, login_as)
    before = database.execute("SELECT status FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0]
    status, body = _test(client, source["id"])
    # Nothing is fetched, so the source is not called connected; the answer says so and how to check.
    assert (status, body["status"]) == (200, "ready") and "السحب" in body["message"]
    assert database.execute("SELECT status FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0] == before
    details = json.loads(database.execute("SELECT details FROM security_audit_logs WHERE action = 'test' ORDER BY id DESC LIMIT 1").fetchone()[0])
    assert details == {"status": "ready"}


def test_a_check_keeps_a_paused_source_paused_and_a_receiving_one_connected(client, login_as, database):
    paused = _source(client, login_as)
    database.execute("UPDATE event_sources SET is_active = 0, status = 'disabled' WHERE id = ?", (paused["id"],))
    assert _test(client, paused["id"])[0] == 200
    assert tuple(database.execute("SELECT status, is_active FROM event_sources WHERE id = ?", (paused["id"],)).fetchone()) == ("disabled", 0)
    pushed = _source(client, login_as, name="Branch push", type="syslog")
    assert _push(client, pushed["id"], pushed["ingest_key"]).status_code == 201
    login_as("soc_manager")
    assert database.execute("SELECT status FROM event_sources WHERE id = ?", (pushed["id"],)).fetchone()[0] == "connected"
    status, body = _test(client, pushed["id"])
    assert (status, body["status"]) == (200, "unsupported")
    assert database.execute("SELECT status FROM event_sources WHERE id = ?", (pushed["id"],)).fetchone()[0] == "connected"


def test_a_failed_check_is_audited_as_a_failure(client, login_as, database, monkeypatch):
    from socify import sources

    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", "siem.corp.example")
    monkeypatch.setattr(sources, "safe_external_endpoint", lambda endpoint, allowlist: (False, "العنوان غير مسموح"))
    source = _source(client, login_as)
    status, body = _test(client, source["id"])
    assert (status, body["status"]) == (422, "failed")
    result = database.execute("SELECT result FROM security_audit_logs WHERE action = 'test' ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert result == "failure"
