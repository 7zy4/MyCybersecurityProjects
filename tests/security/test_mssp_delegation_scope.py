"""MSSP delegation limits: the command view shows only what the linked account may read in each client team, a linked
manager confirms high-impact approvals with their own (home) password, and deactivating a provider member ends every
client access they held, including work a background job would still run for them."""

import json

import pytest

from socify import mssp
from socify.auth import step_up_account
from socify.autopsy_worker import job_authorized
from socify.containment import connectors
from socify.db import get_db
from tests.security import test_mssp_isolation as isolation
from tests.security.test_mssp_isolation import PASSWORD, _delegate_id, _grant, _sign_in

ALL_ACTIONS = list(connectors.ACTIONS)
# The provider and client teams of the isolation tests, shared as the same fixture.
mssp_setup = isolation.mssp_setup


def _case(database, reference, severity, creator, members=()):
    case_id = database.execute(
        "INSERT INTO incident_cases(reference, workspace_id, title, title_en, case_type, severity, priority, status, creator, assignee, created_at, updated_at, version) "
        "VALUES (?, 1, ?, ?, 'incident', ?, 'high', 'open', ?, ?, '2026-11-30T00:00:00Z', '2026-11-30T00:00:00Z', 1)",
        (reference, f"قضية {reference}", f"Case {reference}", severity, creator, creator),
    ).lastrowid
    for member in members:
        database.execute(
            "INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'analyst', ?, '2026-11-30T00:00:00Z')",
            (case_id, member, creator),
        )
    return case_id


def _overview(client, app, setup):
    _sign_in(client, app, setup["analyst"], setup["provider"], "l2_responder")
    items = client.get("/api/mssp/overview").json["items"]
    assert [item["workspace_id"] for item in items] == [1]
    return items[0]


# Command view ---------------------------------------------------------------------------------------------------------


def test_a_manager_grant_held_without_the_required_mfa_shows_nothing_of_the_client(app, client, mssp_setup, database, user_ids):
    # The provider member's own role manages nothing, so their session is not held; the grant is a manager's.
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _case(database, "CASE-HELD-GRANT", "critical", user_ids["analyst"])
    app.config.update(REQUIRE_MFA_FOR_MANAGERS=True)
    item = _overview(client, app, mssp_setup)
    assert item == {"workspace_id": 1, "name": item["name"], "role": "soc_manager", "case_access": "none", "restriction": "mfa_enrolment"}
    assert "CASE-HELD-GRANT" not in json.dumps(item)
    # No read happened, so the client team is not told of one.
    assert not database.execute("SELECT 1 FROM security_audit_logs WHERE action = 'overview' AND workspace_id = 1").fetchone()
    # Once the home account has MFA, the overview opens as the switch does.
    database.execute(
        "INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at) VALUES (?, 'x', 1, '2026-11-22T00:00:00Z')", (mssp_setup["analyst"],)
    )
    opened = _overview(client, app, mssp_setup)
    assert opened["case_access"] != "none" and opened["open_cases"] >= 1 and "restriction" not in opened


@pytest.mark.parametrize("role", ["l1_analyst", "l2_responder", "investigator"])
def test_a_scoped_delegate_counts_only_the_client_cases_it_is_a_member_of(app, client, mssp_setup, database, user_ids, role):
    assert _grant(client, app, mssp_setup, role=role).status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    _case(database, "CASE-SCOPE-MEMBER", "high", user_ids["analyst"], members=[delegate])
    _case(database, "CASE-SCOPE-OTHER", "critical", user_ids["analyst"])
    item = _overview(client, app, mssp_setup)
    assert item["case_access"] == "member"
    assert item["open_cases"] == 1 and item["critical_cases"] == 0 and item["high_cases"] == 1
    assert [case["reference"] for case in item["top_cases"]] == ["CASE-SCOPE-MEMBER"]
    # The caseload covers the member case only: one case, whoever holds it.
    assert sum(item["load"].values()) == 1
    assert "CASE-SCOPE-OTHER" not in json.dumps(item)


def test_a_client_role_without_case_access_shows_no_client_case_at_all(app, client, mssp_setup, database, user_ids):
    assert _grant(client, app, mssp_setup, role="l1_analyst").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    _case(database, "CASE-HIDDEN", "critical", user_ids["analyst"], members=[delegate])
    # The client team's policy takes cases.read away from its L1 role.
    database.execute(
        "INSERT INTO team_role_permissions(workspace_id, role, permissions) VALUES (1, 'l1_analyst', ?) "
        "ON CONFLICT(workspace_id, role) DO UPDATE SET permissions = excluded.permissions",
        (json.dumps(["intake.read"]),),
    )
    item = _overview(client, app, mssp_setup)
    assert item == {"workspace_id": 1, "name": item["name"], "role": "l1_analyst", "case_access": "none"}


def test_a_delegated_manager_sees_every_open_client_case(app, client, mssp_setup, database, user_ids):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _case(database, "CASE-TEAM-1", "critical", user_ids["analyst"])
    open_cases = database.execute(
        "SELECT COUNT(*) FROM incident_cases WHERE workspace_id = 1 AND archived_at IS NULL AND status NOT IN ('closed', 'cancelled', 'false_positive')"
    ).fetchone()[0]
    item = _overview(client, app, mssp_setup)
    assert item["case_access"] == "team" and item["open_cases"] == open_cases
    # Newest first: the case just opened leads the critical and high list.
    assert item["top_cases"][0]["reference"] == "CASE-TEAM-1"


def test_the_command_view_counts_every_open_case_and_never_a_paused_clock_as_overdue(app, client, mssp_setup, database, user_ids):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    paused = _case(database, "CASE-PAUSED", "high", user_ids["analyst"])
    late = _case(database, "CASE-LATE", "high", user_ids["analyst"])
    database.execute("UPDATE incident_cases SET sla_due_at = '2026-01-01T00:00:00Z', sla_paused_at = '2025-12-31T00:00:00Z' WHERE id = ?", (paused,))
    database.execute("UPDATE incident_cases SET sla_due_at = '2026-01-01T00:00:00Z', sla_paused_at = NULL WHERE id = ?", (late,))
    database.execute("UPDATE incident_cases SET sla_due_at = '2999-01-01T00:00:00Z' WHERE workspace_id = 1 AND id NOT IN (?, ?)", (paused, late))
    item = _overview(client, app, mssp_setup)
    assert item["response_overdue"] == 1 and item["truncated"] is False
    # More open cases than the 500 read for the regulatory deadlines: the counts still cover all of them, and say so.
    database.execute(
        """WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500)
        INSERT INTO incident_cases(reference, workspace_id, title, title_en, case_type, severity, priority, status, creator, assignee, created_at, updated_at, version)
        SELECT 'CASE-BULK-' || i, 1, 'قضية', 'Case', 'incident', 'low', 'low', 'open', ?, ?, '2026-11-30T00:00:00Z', '2026-11-30T00:00:00Z', 1 FROM n""",
        (user_ids["analyst"], user_ids["analyst"]),
    )
    open_cases = database.execute(
        "SELECT COUNT(*) FROM incident_cases WHERE workspace_id = 1 AND archived_at IS NULL AND status NOT IN ('closed', 'cancelled', 'false_positive')"
    ).fetchone()[0]
    item = _overview(client, app, mssp_setup)
    assert open_cases > 500 and item["open_cases"] == open_cases and item["truncated"] is True
    assert item["high_cases"] >= 2 and item["response_overdue"] == 1


# Step-up for a linked manager -------------------------------------------------------------------------------------------


@pytest.fixture
def connectors_on(app, tmp_path):
    # Bound to the client team: with the provider's team the server has two, and an unbound connector is offered to none.
    connector = {"kind": "webhook", "actions": ALL_ACTIONS, "teams": frozenset({1})}
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": connector}, OUTBOX_DATABASE=str(tmp_path / "outbox.db"))
    return app


def _critical_request(client, login_as, case_id):
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    login_as("analyst")
    asset = client.post(f"/api/cases/{case_id}/records/asset", json={"name": "core-db-01", "type": "database", "role": "affected", "importance": "critical"})
    assert asset.status_code == 201, asset.json
    asked = client.post(
        f"/api/cases/{case_id}/containment",
        json={
            "action": "isolate_host",
            "connector": "edge-fw",
            "target_type": "host",
            "target_value": "core-db-01",
            "reason": "Ransomware spreading from core-db-01",
        },
    )
    assert asked.status_code == 201, asked.json
    return asked.json["action"]["id"]


def test_a_linked_manager_approves_a_critical_action_with_their_home_password(app, client, login_as, connectors_on, mssp_setup, autopsy_case, database):
    action_id = _critical_request(client, login_as, autopsy_case)
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    wrong = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": "Not-the-password-2026!"})
    assert wrong.status_code == 403 and wrong.json["error"]["code"] == "REAUTHENTICATION_FAILED"
    # The failure counts against the home account, the one whose password was tried; the session goes on.
    with app.test_request_context():
        from socify.auth import _account_failures, _reauthentication_identity

        assert _account_failures(_reauthentication_identity(mssp_setup["analyst"])) == 1
        assert _account_failures(_reauthentication_identity(_delegate_id(app, mssp_setup))) == 0
    approved = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": PASSWORD})
    assert approved.status_code == 200, approved.json
    assert approved.json["action"]["state"] == "succeeded" and approved.json["action"]["decided_by"] == _delegate_id(app, mssp_setup)


def test_the_home_password_stops_counting_once_the_grant_or_the_owner_is_gone(app, mssp_setup, client):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    with app.test_request_context():
        linked = {"id": delegate, "delegate_of": mssp_setup["analyst"]}
        account, stored = step_up_account(linked)
        assert account == mssp_setup["analyst"] and stored and stored.startswith("$2")
        get_db().execute("UPDATE users SET is_active = 0 WHERE id = ?", (mssp_setup["analyst"],))
        assert step_up_account(linked) == (mssp_setup["analyst"], None)
        get_db().execute("UPDATE users SET is_active = 1 WHERE id = ?", (mssp_setup["analyst"],))
        get_db().execute("UPDATE tenant_grants SET revoked_at = '2026-11-30T00:00:00Z' WHERE delegate_user_id = ?", (delegate,))
        assert step_up_account(linked) == (mssp_setup["analyst"], None)


# Deactivating a provider member -----------------------------------------------------------------------------------------


def test_deactivating_a_provider_member_ends_every_client_access_they_held(app, client, mssp_setup, autopsy_case, database):
    grant_id = _grant(client, app, mssp_setup, role="l2_responder").json["id"]
    delegate = _delegate_id(app, mssp_setup)
    database.execute("UPDATE incident_cases SET assignee = ? WHERE id = ?", (delegate, autopsy_case))
    # The member is acting in the client team when their provider deactivates them.
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    linked_cookie = client.get_cookie("session")
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    answer = client.post(f"/api/team/members/{mssp_setup['analyst']}/deactivate", json={"reason": "Left the provider team"})
    assert answer.status_code == 200, answer.json
    assert answer.json["grants_revoked"] == 1
    assert database.execute("SELECT revoked_at IS NOT NULL FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()[0] == 1
    assert database.execute("SELECT is_active FROM users WHERE id = ?", (delegate,)).fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked_at IS NULL", (delegate,)).fetchone()[0] == 0
    for workspace in (1, mssp_setup["provider"]):
        detail = database.execute(
            "SELECT details FROM security_audit_logs WHERE action = 'revoke' AND resource_type = 'mssp_tenant' AND workspace_id = ? ORDER BY id DESC LIMIT 1",
            (workspace,),
        ).fetchone()
        assert json.loads(detail[0])["origin"] == "member_deactivated" and json.loads(detail[0])["open_work"]["open_cases"] == 1
    # The client's own managers are told the work is left open.
    notified = database.execute("SELECT COUNT(*) FROM notifications WHERE kind = 'delegate_withdrawn_open_work' AND workspace_id = 1").fetchone()[0]
    assert notified >= 1
    client.set_cookie(linked_cookie.key, linked_cookie.value)
    assert client.get("/api/cases").status_code == 401


def test_the_admin_page_deactivation_cascades_the_same_way(app, client, mssp_setup, database):
    _grant(client, app, mssp_setup, role="reviewer")
    delegate = _delegate_id(app, mssp_setup)
    admin = database.execute(
        "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
        "VALUES ('admin@mssp.test', 'x', 'Provider Admin', 'admin', 'Provider SOC', ?, '2026-11-30T00:00:00Z', '2026-11-30T00:00:00Z', 1)",
        (mssp_setup["provider"],),
    ).lastrowid
    _sign_in(client, app, admin, mssp_setup["provider"], "admin")
    answer = client.patch(f"/api/admin/users/{mssp_setup['analyst']}", json={"is_active": False})
    assert answer.status_code == 200, answer.json
    assert database.execute("SELECT COUNT(*) FROM tenant_grants WHERE user_id = ? AND revoked_at IS NULL", (mssp_setup["analyst"],)).fetchone()[0] == 0
    assert database.execute("SELECT is_active FROM users WHERE id = ?", (delegate,)).fetchone()[0] == 0
    audit = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'user' AND resource_id = ? ORDER BY id DESC LIMIT 1",
        (str(mssp_setup["analyst"]),),
    ).fetchone()
    assert json.loads(audit[0])["grants_revoked"] == 1


def test_a_job_queued_through_a_linked_account_stops_when_its_owner_or_grant_ends(app, client, mssp_setup, autopsy_case, database):
    _grant(client, app, mssp_setup, role="soc_manager")
    delegate = _delegate_id(app, mssp_setup)
    job = {"case_id": autopsy_case, "created_by": delegate, "kind": "detection", "parameters": "{}"}
    with app.test_request_context():
        assert job_authorized(job) is True
        # Defence in depth: even if the linked row were still active, an inactive owner stops its jobs.
        get_db().execute("UPDATE users SET is_active = 0 WHERE id = ?", (mssp_setup["analyst"],))
        assert job_authorized(job) is False
        get_db().execute("UPDATE users SET is_active = 1 WHERE id = ?", (mssp_setup["analyst"],))
        assert job_authorized(job) is True and mssp.grant_active(delegate, mssp_setup["analyst"])
        get_db().execute("UPDATE tenant_grants SET revoked_at = '2026-11-30T00:00:00Z' WHERE delegate_user_id = ?", (delegate,))
        assert job_authorized(job) is False and not mssp.grant_active(delegate, mssp_setup["analyst"])


def test_a_linked_manager_cannot_change_the_teams_connectors(app, client, login_as, connectors_on, mssp_setup, database):
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    # A connector setting outlives the grant: switching it off, or live with the right home password, is the team's own call.
    for settings in ({"enabled": False, "dry_run": True}, {"enabled": True, "dry_run": False, "current_password": PASSWORD}):
        refused = client.put("/api/containment/connectors/edge-fw", json=settings)
        assert refused.status_code == 403 and refused.json["error"]["code"] == "DELEGATE_ACCOUNT_MANAGED", settings
    row = database.execute("SELECT enabled, dry_run FROM containment_settings WHERE workspace_id = 1 AND connector = 'edge-fw'").fetchone()
    assert tuple(row) == (1, 1)
