"""MSSP isolation: a provider's staff reach a client team only through an active grant, see only that team while acting
there, and lose access the moment the grant is revoked; linked accounts cannot be used any other way."""

import hashlib
import json
import sqlite3
from datetime import timedelta

import bcrypt
import pytest

from socify import mssp
from socify.db import get_db
from socify.security import encrypt_secret, totp_code
from socify.timeutils import utc_now
from tests.conftest import DEMO_LOGIN_VALUE, create_team, issue_session, refusal

PASSWORD = "A-long-unique-pass-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential


def _sign_in(client, app, user_id, workspace, role):
    with client.session_transaction() as browser_session:
        browser_session.clear()
        browser_session["user_id"] = user_id
        browser_session["workspace_id"] = workspace
        browser_session["user_role"] = role
        browser_session["session_id"] = issue_session(app, user_id)


@pytest.fixture
def mssp_setup(app):
    provider_manager = create_team(app, "lead@mssp.test", "MSSP Lead", "Provider SOC", PASSWORD)
    other_manager = create_team(app, "lead@other-client.test", "Other Lead", "Other client", PASSWORD)
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    try:
        provider = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (provider_manager,)).fetchone()[0]
        other = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (other_manager,)).fetchone()[0]
        encoded = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
        analyst = connection.execute(
            "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) VALUES (?, ?, ?, 'l2_responder', 'Provider SOC', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
            ("analyst@mssp.test", encoded, "MSSP Analyst", provider),
        ).lastrowid
        connection.execute(
            "INSERT INTO incident_cases(reference, workspace_id, title, case_type, severity, priority, status, creator, created_at, updated_at, version) "
            "VALUES ('CASE-PROVIDER-1', ?, 'Provider internal case', 'incident', 'critical', 'high', 'open', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
            (provider, provider_manager),
        )
        connection.commit()
    finally:
        connection.close()
    with app.app_context():
        mssp.link(get_db(), provider, 1)
        get_db().commit()
    return {"provider": provider, "other": other, "manager": provider_manager, "analyst": analyst, "other_manager": other_manager}


def _grant(client, app, setup, role="l2_responder", tenant=1):
    _sign_in(client, app, setup["manager"], setup["provider"], "soc_manager")
    # A manager role in the client is confirmed with the provider manager's password, as on the team page.
    confirmation = {"current_password": PASSWORD} if role == "soc_manager" else {}
    return client.post("/api/mssp/grants", json={"tenant_workspace_id": tenant, "user_id": setup["analyst"], "role": role, **confirmation})


def test_only_the_provider_manager_grants_and_only_to_linked_clients(app, client, login_as, mssp_setup):
    login_as("soc_manager")
    assert refusal(client.get("/api/mssp/grants")) == (403, "PERMISSION_DENIED")
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert refusal(client.get("/api/mssp/grants")) == (403, "PERMISSION_DENIED")
    assert _grant(client, app, mssp_setup, tenant=mssp_setup["other"]).json["error"]["code"] == "TENANT_NOT_LINKED"
    assert refusal(client.post("/api/mssp/grants", json={"tenant_workspace_id": 1, "user_id": mssp_setup["analyst"], "role": "admin"})) == (
        422,
        "INVALID_TENANT_GRANT",
    )
    view = client.get("/api/mssp/grants").json
    assert [item["workspace_id"] for item in view["tenants"]] == [1]
    created = _grant(client, app, mssp_setup)
    assert created.status_code == 201
    assert _grant(client, app, mssp_setup).json["error"]["code"] == "TENANT_GRANT_EXISTS"


def test_acting_in_a_client_shows_only_that_client_and_revoking_ends_it_at_once(app, client, mssp_setup, autopsy_case, database):
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).json["error"]["code"] == "TENANT_NOT_GRANTED"
    grant_id = _grant(client, app, mssp_setup).json["id"]
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    context = client.get("/api/mssp/context").json
    assert context["acting"] is None and context["tenants"] == [{"workspace_id": 1, "name": context["tenants"][0]["name"], "role": "l2_responder"}]
    assert refusal(client.post("/api/mssp/switch", json={"workspace_id": mssp_setup["other"]})) == (403, "TENANT_NOT_GRANTED")
    switched = client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert switched.status_code == 200
    acting = client.get("/api/mssp/context").json["acting"]
    assert acting["workspace_id"] == 1 and acting["role"] == "l2_responder"
    references = {item["reference"] for item in client.get("/api/cases?page_size=100").json["items"]}
    assert "CASE-PROVIDER-1" not in references
    members = client.get("/api/team").json["members"]
    linked = [member for member in members if member["is_delegate"]]
    # The linked account shows the person's own name and whom it acts for; its placeholder address is never sent.
    assert [(member["name"], member["provider_name"], member["email"]) for member in linked] == [("MSSP Analyst", "Provider SOC", None)]
    # A responder without users.read sees names, not addresses, for every member.
    assert all(member["email"] is None for member in members)
    assert "@delegate.invalid" not in client.get("/api/team").get_data(as_text=True)
    me = client.get("/api/auth/me").json["user"]
    assert me["name"] == "MSSP Analyst" and me["provider_name"] == "Provider SOC"
    # The linked account cannot hold an API token that would outlive the grant.
    assert refusal(client.post("/api/tokens", json={"name": "Linked token", "scopes": ["cases:read"]})) == (403, "PERMISSION_DENIED")
    with app.app_context():
        grant = get_db().execute("SELECT * FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()
        mssp.revoke(grant, mssp_setup["manager"])
        get_db().commit()
    assert refusal(client.get("/api/cases")) == (401, "AUTHENTICATION_REQUIRED")
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert refusal(client.post("/api/mssp/switch", json={"workspace_id": 1})) == (403, "TENANT_NOT_GRANTED")
    assert client.get("/api/mssp/overview").json["items"] == []
    audits = database.execute(
        "SELECT COUNT(*) FROM security_audit_logs WHERE resource_type = 'mssp_tenant' AND action IN ('grant', 'revoke') AND workspace_id = 1"
    ).fetchone()[0]
    assert audits == 2


def test_return_home_and_command_view_cover_only_granted_clients(app, client, mssp_setup, autopsy_case, database):
    _grant(client, app, mssp_setup)
    # The command view counts what the linked account may read in the client team: an l2 responder sees the cases it is
    # a member of (tests/security/test_mssp_overview_scope.py covers the scoping itself).
    database.execute(
        "INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'analyst', ?, '2026-11-30T00:00:00Z')",
        (autopsy_case, _delegate_id(app, mssp_setup), mssp_setup["manager"]),
    )
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    overview = client.get("/api/mssp/overview").json["items"]
    assert [item["workspace_id"] for item in overview] == [1] and overview[0]["open_cases"] >= 1
    assert all(case["reference"] != "CASE-PROVIDER-1" for case in overview[0]["top_cases"])
    client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert client.post("/api/mssp/return").status_code == 200
    assert client.get("/api/mssp/context").json["acting"] is None
    assert client.post("/api/mssp/return").json["error"]["code"] == "NOT_ACTING"


def test_a_linked_account_cannot_be_used_without_its_owner_session(app, client, mssp_setup):
    _grant(client, app, mssp_setup)
    with app.app_context():
        delegate = get_db().execute("SELECT id, email FROM users WHERE delegate_of = ?", (mssp_setup["analyst"],)).fetchone()
    assert delegate["email"].endswith("@delegate.invalid")
    # A session for the linked account that its owner did not start is refused.
    _sign_in(client, app, delegate["id"], 1, "l2_responder")
    assert refusal(client.get("/api/cases")) == (401, "AUTHENTICATION_REQUIRED")
    # It has no usable password, and password sign-in refuses linked accounts outright.
    with client.session_transaction() as browser_session:
        browser_session.clear()
    assert client.get("/api/auth/csrf").status_code == 200
    answer = client.post("/api/auth/login", json={"email": delegate["email"], "password": PASSWORD})
    # The same answer as a wrong password: nothing tells the sender the account exists.
    assert (answer.status_code, answer.json["error"]["code"]) == (401, "INVALID_CREDENTIALS")


def _delegate_id(app, setup, tenant=1):
    with app.app_context():
        return get_db().execute("SELECT id FROM users WHERE delegate_of = ? AND workspace_id = ?", (setup["analyst"], tenant)).fetchone()["id"]


def _act_in(client, app, setup, tenant):
    _sign_in(client, app, setup["analyst"], setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": tenant}).status_code == 200


def _session_hash(client):
    with client.session_transaction() as browser_session:
        return hashlib.sha256(browser_session["session_id"].encode()).hexdigest()


def _session_expiry(client, database):
    return database.execute("SELECT expires_at FROM auth_sessions WHERE session_hash = ? AND revoked_at IS NULL", (_session_hash(client),)).fetchone()[0]


def test_switching_to_a_client_and_back_keeps_the_absolute_lifetime_of_the_sign_in(app, client, mssp_setup, database):
    _grant(client, app, mssp_setup)
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    # A sign-in an hour from its absolute end: a switch opens a new session, but never a longer one.
    original = (utc_now() + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    database.execute("UPDATE auth_sessions SET expires_at = ? WHERE session_hash = ?", (original, _session_hash(client)))
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    assert _session_expiry(client, database) == original
    assert client.post("/api/mssp/return").status_code == 200
    assert _session_expiry(client, database) == original
    assert client.get("/api/auth/me").status_code == 200


def test_an_expired_session_is_not_revived_by_switching(app, client, mssp_setup, database):
    _grant(client, app, mssp_setup)
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    database.execute("UPDATE auth_sessions SET expires_at = '2026-01-01T00:00:00Z' WHERE session_hash = ?", (_session_hash(client),))
    answer = client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert refusal(answer) == (401, "AUTHENTICATION_REQUIRED")
    assert database.execute("SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?", (_delegate_id(app, mssp_setup),)).fetchone()[0] == 0


def test_a_client_team_cannot_change_a_linked_account_role(app, client, login_as, user_ids, mssp_setup, database):
    """Vector 1: the provider's grant alone sets a linked account's role; neither the client's manager, its admin nor
    another linked manager can raise an l1 linked account to manager."""
    assert _grant(client, app, mssp_setup, role="l1_analyst").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    login_as("soc_manager")
    answer = client.patch(f"/api/team/members/{delegate}", json={"role": "soc_manager"})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "DELEGATE_ROLE_MANAGED"
    login_as("admin")
    for body in ({"role": "soc_manager"}, {"role": "admin"}, {"is_active": True}):
        answer = client.patch(f"/api/admin/users/{delegate}", json=body)
        assert answer.status_code == 409 and answer.json["error"]["code"] == "DELEGATE_ROLE_MANAGED"
    roles = database.execute(
        "SELECT u.role, m.role FROM users u JOIN workspace_memberships m ON m.user_id = u.id AND m.workspace_id = u.workspace_id WHERE u.id = ?", (delegate,)
    ).fetchone()
    assert tuple(roles) == ("l1_analyst", "l1_analyst")
    grant = database.execute("SELECT role, revoked_at FROM tenant_grants WHERE delegate_user_id = ?", (delegate,)).fetchone()
    assert tuple(grant) == ("l1_analyst", None)
    # The team and admin lists mark the account as linked and never send its placeholder address.
    team = client.get("/api/admin/users").json["items"]
    row = next(item for item in team if item["id"] == delegate)
    assert row["is_delegate"] is True and row["email"] is None and row["provider_name"] == "Provider SOC"


def test_a_linked_manager_never_keeps_a_client_team_managed(app, client, login_as, user_ids, mssp_setup, database):
    """Vector 2: the client's only own manager cannot step down or leave while a linked manager is active, and the
    linked manager cannot remove them either, so revoking the grant never strands the team without a manager."""
    other = mssp_setup["other"]
    # A client team whose only own manager is a manager, not an administrator, as earlier releases created teams.
    database.execute("UPDATE users SET role = 'soc_manager' WHERE id = ?", (mssp_setup["other_manager"],))
    database.execute("UPDATE workspace_memberships SET role = 'soc_manager' WHERE user_id = ?", (mssp_setup["other_manager"],))
    with app.app_context():
        mssp.link(get_db(), mssp_setup["provider"], other)
        get_db().commit()
    assert _grant(client, app, mssp_setup, role="soc_manager", tenant=other).status_code == 201
    _act_in(client, app, mssp_setup, other)
    # The linked manager changes none of the team's own members (test_a_linked_manager_changes_no_native_member).
    answer = client.patch(f"/api/team/members/{mssp_setup['other_manager']}", json={"role": "l1_analyst"})
    assert answer.status_code == 403 and answer.json["error"]["code"] == "DELEGATE_ACCOUNT_MANAGED"
    answer = client.post(f"/api/team/members/{mssp_setup['other_manager']}/deactivate", json={"reason": "Leaving the team"})
    assert answer.status_code == 403 and answer.json["error"]["code"] == "DELEGATE_ACCOUNT_MANAGED"
    _sign_in(client, app, mssp_setup["other_manager"], other, "soc_manager")
    assert client.patch(f"/api/team/members/{mssp_setup['other_manager']}", json={"role": "l1_analyst"}).json["error"]["code"] == "LAST_MANAGER"
    # Switching one's own account off is refused before any other rule, so the team keeps its manager either way.
    assert (
        client.post(f"/api/team/members/{mssp_setup['other_manager']}/deactivate", json={"reason": "Leaving the team", "current_password": PASSWORD}).json[
            "error"
        ]["code"]
        == "SELF_DISABLE_DENIED"
    )
    native = database.execute(
        "SELECT COUNT(*) FROM users WHERE workspace_id = ? AND is_active = 1 AND role = 'soc_manager' AND delegate_of IS NULL", (other,)
    ).fetchone()[0]
    assert native == 1
    # The admin path keeps the same rule: the team's last own administrator, here also its last manager, cannot step
    # down; the administrator rule is checked first, since without one nobody could restore the team's accounts.
    login_as("admin")
    for manager_id in [row[0] for row in database.execute("SELECT id FROM users WHERE workspace_id = 1 AND role = 'soc_manager' AND delegate_of IS NULL")]:
        database.execute("UPDATE users SET role = 'l1_analyst' WHERE id = ?", (manager_id,))
    answer = client.patch(f"/api/admin/users/{user_ids['admin']}", json={"role": "auditor"})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "LAST_ADMIN"


def test_withdrawing_a_linked_account_in_the_client_ends_the_grant_everywhere(app, client, login_as, user_ids, mssp_setup, autopsy_case, database):
    """Vector 3: deactivating a linked account from the client team revokes the provider's grant in the same step, ends
    its sessions, hands its cases over and records the revocation in both teams; another linked account cannot do it."""
    grant_id = _grant(client, app, mssp_setup, role="soc_manager").json["id"]
    delegate = _delegate_id(app, mssp_setup)
    database.execute("UPDATE incident_cases SET assignee = ? WHERE id = ?", (delegate, autopsy_case))
    # A second provider member acting in the client as manager cannot end a grant from the same provider.
    second = database.execute(
        "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
        "VALUES ('second@mssp.test', 'x', 'Second Analyst', 'l2_responder', 'Provider SOC', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
        (mssp_setup["provider"],),
    ).lastrowid
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    body = {"tenant_workspace_id": 1, "user_id": second, "role": "soc_manager", "current_password": PASSWORD}
    assert client.post("/api/mssp/grants", json=body).status_code == 201
    _sign_in(client, app, second, mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    answer = client.post(f"/api/team/members/{delegate}/deactivate", json={"reason": "Withdraw provider access"})
    assert answer.status_code == 403 and answer.json["error"]["code"] == "DELEGATE_GRANT_MANAGED"
    # The linked account is in use: its owner switched in.
    _act_in(client, app, mssp_setup, 1)
    assert client.get("/api/cases").status_code == 200
    delegate_cookie = client.get_cookie("session")
    login_as("soc_manager")
    answer = client.post(f"/api/team/members/{delegate}/deactivate", json={"reason": "Withdraw provider access"})
    assert answer.json["error"]["code"] == "HANDOFF_REQUIRED"
    answer = client.post(f"/api/team/members/{delegate}/deactivate", json={"reason": "Withdraw provider access", "handoff_to": user_ids["soc_manager"]})
    assert answer.status_code == 200 and answer.json["grants_revoked"] == 1 and answer.json["cases_transferred"] == 1
    grant = database.execute("SELECT revoked_at, revoked_by FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()
    assert grant["revoked_at"] and grant["revoked_by"] == user_ids["soc_manager"]
    assert database.execute("SELECT is_active FROM users WHERE id = ?", (delegate,)).fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked_at IS NULL", (delegate,)).fetchone()[0] == 0
    assert database.execute("SELECT assignee FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0] == user_ids["soc_manager"]
    for workspace in (1, mssp_setup["provider"]):
        detail = database.execute(
            "SELECT details FROM security_audit_logs WHERE action = 'revoke' AND resource_type = 'mssp_tenant' AND workspace_id = ? ORDER BY id DESC LIMIT 1",
            (workspace,),
        ).fetchone()
        assert detail is not None and json.loads(detail[0])["origin"] == "client"
    # The provider's view no longer lists the grant, and the old linked session is gone.
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    assert grant_id not in {item["id"] for item in client.get("/api/mssp/grants").json["grants"]}
    if delegate_cookie is not None:
        client.set_cookie(delegate_cookie.key, delegate_cookie.value)
        assert refusal(client.get("/api/cases")) == (401, "AUTHENTICATION_REQUIRED")
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert refusal(client.post("/api/mssp/switch", json={"workspace_id": 1})) == (403, "TENANT_NOT_GRANTED")


def _second_delegate(client, app, setup, database, role="soc_manager"):
    """A second provider member granted into the client team, so two linked accounts from one provider exist."""
    second = database.execute(
        "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
        "VALUES ('third@mssp.test', 'x', 'Third Analyst', 'l2_responder', 'Provider SOC', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
        (setup["provider"],),
    ).lastrowid
    _sign_in(client, app, setup["manager"], setup["provider"], "soc_manager")
    confirmation = {"current_password": PASSWORD} if role == "soc_manager" else {}
    assert client.post("/api/mssp/grants", json={"tenant_workspace_id": 1, "user_id": second, "role": role, **confirmation}).status_code == 201
    return second


def test_the_admin_page_cannot_be_used_by_one_linked_account_to_withdraw_another(app, client, mssp_setup, database):
    """The administration endpoint applies the team page's rule: only the team's own manager withdraws a linked
    account. Even a linked account that somehow holds users.manage (an admin role) cannot end a grant of its provider."""
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    target = _delegate_id(app, mssp_setup)
    second = _second_delegate(client, app, mssp_setup, database)
    _sign_in(client, app, second, mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 200
    acting = database.execute("SELECT id FROM users WHERE delegate_of = ? AND workspace_id = 1", (second,)).fetchone()["id"]
    database.execute("UPDATE users SET role = 'admin' WHERE id = ?", (acting,))
    answer = client.patch(f"/api/admin/users/{target}", json={"is_active": False})
    assert answer.status_code == 403 and answer.json["error"]["code"] == "DELEGATE_GRANT_MANAGED"
    assert database.execute("SELECT is_active FROM users WHERE id = ?", (target,)).fetchone()[0] == 1
    assert database.execute("SELECT COUNT(*) FROM tenant_grants WHERE delegate_user_id = ? AND revoked_at IS NULL", (target,)).fetchone()[0] == 1


def test_the_admin_page_hands_open_work_over_before_deactivating_a_member(app, client, login_as, user_ids, autopsy_case, database):
    """No live work is orphaned: a member holding a case, task, log assignment, corrective action or escalation is
    deactivated only after a handoff, through the administration page exactly as through the team page."""
    analyst = user_ids["analyst"]
    database.execute("UPDATE incident_cases SET assignee = ? WHERE id = ?", (analyst, autopsy_case))
    login_as("admin")
    answer = client.patch(f"/api/admin/users/{analyst}", json={"is_active": False})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "HANDOFF_REQUIRED"
    details = answer.json["error"]["details"]
    assert set(details) == {"open_cases", "open_tasks", "open_assignments", "open_corrective", "open_escalations"} and details["open_cases"] >= 1
    assert database.execute("SELECT is_active FROM users WHERE id = ?", (analyst,)).fetchone()[0] == 1
    # The team page answers the same counts for the same member.
    login_as("soc_manager")
    team = client.post(f"/api/team/members/{analyst}/deactivate", json={"reason": "Leaving the team"})
    assert refusal(team) == (409, "HANDOFF_REQUIRED") and team.json["error"]["details"] == details
    # Once the case is handed over, the administration page deactivates the member.
    database.execute("UPDATE incident_cases SET assignee = ? WHERE assignee = ?", (user_ids["soc_manager"], analyst))
    database.execute("DELETE FROM autopsy_case_members WHERE user_id = ? AND responsibility = 'owner'", (analyst,))
    database.execute("UPDATE case_tasks SET assignee = ? WHERE assignee = ?", (user_ids["soc_manager"], analyst))
    login_as("admin")
    answer = client.patch(f"/api/admin/users/{analyst}", json={"is_active": False})
    assert answer.status_code == 200, answer.json
    assert answer.json["is_active"] == 0 and answer.json["email"].endswith("@socify.local")


def test_a_log_assignment_alone_needs_a_handoff_on_both_pages(app, client, login_as, user_ids, autopsy_case, database):
    analyst = user_ids["analyst"]
    database.execute("UPDATE incident_cases SET assignee = ? WHERE id = ?", (user_ids["soc_manager"], autopsy_case))
    database.execute("DELETE FROM autopsy_case_members WHERE user_id = ?", (analyst,))
    database.execute("UPDATE case_tasks SET assignee = ? WHERE assignee = ?", (user_ids["soc_manager"], analyst))
    job = database.execute(
        "INSERT INTO ingestion_jobs(job_id, workspace_id, case_id, filename, format, content_hash, status, parser_version, created_by, created_at) "
        "VALUES ('job-handoff-1', 1, ?, 'collected.jsonl', 'jsonl', ?, 'completed', 'test', ?, '2026-11-27T00:00:00Z')",
        (autopsy_case, "0" * 64, user_ids["soc_manager"]),
    ).lastrowid
    # The review task itself belongs to the manager: the analyst holds only the log assignment.
    task = database.execute(
        "INSERT INTO case_tasks(case_id, title, status, assignee, created_at) VALUES (?, 'Review the collected logs', 'pending', ?, '2026-11-27T00:00:00Z')",
        (autopsy_case, user_ids["soc_manager"]),
    ).lastrowid
    database.execute(
        "INSERT INTO team_log_assignments(workspace_id, job_id, case_id, task_id, assignee, assigned_by, instructions, state, created_at) "
        "VALUES (1, ?, ?, ?, ?, ?, 'Review the collected logs', 'assigned', '2026-11-27T00:00:00Z')",
        (job, autopsy_case, task, analyst, user_ids["soc_manager"]),
    )
    login_as("admin")
    answer = client.patch(f"/api/admin/users/{analyst}", json={"is_active": False})
    assert refusal(answer) == (409, "HANDOFF_REQUIRED") and answer.json["error"]["details"]["open_assignments"] == 1
    login_as("soc_manager")
    answer = client.post(f"/api/team/members/{analyst}/deactivate", json={"reason": "Leaving the team"})
    assert refusal(answer) == (409, "HANDOFF_REQUIRED") and answer.json["error"]["details"]["open_assignments"] == 1


def test_admin_rows_share_one_shape_and_never_carry_a_placeholder_address(app, client, login_as, mssp_setup, database):
    assert _grant(client, app, mssp_setup, role="l1_analyst").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    login_as("admin")
    listed = next(item for item in client.get("/api/admin/users").json["items"] if item["id"] == delegate)
    answer = client.patch(f"/api/admin/users/{delegate}", json={"is_active": False})
    assert answer.status_code == 200, answer.json
    assert "@delegate.invalid" not in answer.get_data(as_text=True)
    updated = answer.json
    assert (
        set(updated)
        == set(listed)
        >= {"id", "email", "name", "role", "team", "is_active", "created_at", "last_login", "is_delegate", "provider_name", "mfa_enabled"}
    )
    assert (updated["email"], updated["is_delegate"], updated["provider_name"], updated["is_active"]) == (None, True, "Provider SOC", 0)
    assert updated["mfa_enabled"] is False
    native = next(item for item in client.get("/api/admin/users").json["items"] if not item["is_delegate"])
    assert set(native) == set(listed) and native["provider_name"] is None and native["email"]
    assert "@delegate.invalid" not in client.get("/api/admin/users").get_data(as_text=True)


def test_a_linked_account_cannot_change_its_identity_or_credentials(app, client, login_as, mssp_setup, database):
    """A linked account is a passwordless copy kept in step from the provider-side account: its name, password and MFA
    are changed there. Every self-service change is refused up front, and an admin cannot reset its MFA either."""
    assert _grant(client, app, mssp_setup).status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    before = tuple(database.execute("SELECT name, name_ar, name_en, password_hash FROM users WHERE id = ?", (delegate,)).fetchone())
    _act_in(client, app, mssp_setup, 1)
    me = client.get("/api/auth/me")
    assert me.json["user"]["is_delegate"] is True and me.json["user"]["email"] is None
    assert "@delegate.invalid" not in me.get_data(as_text=True)
    attempts = [
        ("put", "/api/profile/display-name", {"name_ar": "اسم آخر", "name_en": "Another name"}),
        ("post", "/api/profile/password", {"current_password": PASSWORD, "new_password": "Another-long-pass-2026!"}),  # pragma: allowlist secret
        ("post", "/api/auth/mfa/enroll", {"current_password": PASSWORD}),  # pragma: allowlist secret
        ("post", "/api/auth/mfa/verify", {"code": "123456"}),
        ("delete", "/api/auth/mfa", {"current_password": PASSWORD, "code": "123456"}),  # pragma: allowlist secret
    ]
    for method, path, body in attempts:
        answer = getattr(client, method)(path, json=body)
        assert answer.status_code == 409 and answer.json["error"]["code"] == "DELEGATE_ACCOUNT_MANAGED", (path, answer.json)
    assert tuple(database.execute("SELECT name, name_ar, name_en, password_hash FROM users WHERE id = ?", (delegate,)).fetchone()) == before
    assert database.execute("SELECT COUNT(*) FROM mfa_enrollments WHERE user_id = ?", (delegate,)).fetchone()[0] == 0
    login_as("admin")
    answer = client.delete(f"/api/admin/users/{delegate}/mfa", json={"reason": "Lost the authenticator device"})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "DELEGATE_ACCOUNT_MANAGED"
    # A team's own member keeps every self-service path.
    login_as("analyst")
    assert client.get("/api/auth/me").json["user"]["is_delegate"] is False
    assert client.put("/api/profile/display-name", json={"name_ar": "محلل", "name_en": "Analyst"}).status_code == 200


def test_renaming_the_provider_account_renames_its_linked_copies(app, client, mssp_setup, database):
    """A linked account cannot change its own name; its owner's change reaches it at once, not at the next restart."""
    assert _grant(client, app, mssp_setup).status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.put("/api/profile/display-name", json={"name_ar": "محلل المزود", "name_en": "Provider analyst"}).status_code == 200
    assert tuple(database.execute("SELECT name_ar, name_en FROM users WHERE id = ?", (delegate,)).fetchone()) == ("محلل المزود", "Provider analyst")
    # Nobody else's account changes.
    assert database.execute("SELECT COUNT(*) FROM users WHERE name_en = 'Provider analyst'").fetchone()[0] == 2


def _audits(database, workspace):
    return [
        (row["action"], row["resource_id"], row["result"], json.loads(row["details"]))
        for row in database.execute(
            "SELECT action, resource_id, result, details FROM security_audit_logs WHERE resource_type = 'mssp_tenant' AND workspace_id = ? ORDER BY id",
            (workspace,),
        )
    ]


def test_switch_and_return_audits_stay_in_the_teams_they_concern(app, client, mssp_setup, database):
    """Client A never sees anything about client B: a direct switch from A to B is recorded in B and the provider (A only
    sees its linked account leave), a refused switch only in the provider, and returning home in the provider and the
    client left. Before the fix the cached principal of the session just ended made these entries land in client A."""
    client_a, client_b, provider = 1, mssp_setup["other"], mssp_setup["provider"]
    with app.app_context():
        mssp.link(get_db(), provider, client_b)
        get_db().commit()
    grant_a = _grant(client, app, mssp_setup, tenant=client_a).json["id"]
    grant_b = _grant(client, app, mssp_setup, tenant=client_b).json["id"]
    baseline = {workspace: len(_audits(database, workspace)) for workspace in (client_a, client_b, provider)}
    _act_in(client, app, mssp_setup, client_a)
    # Refused while acting in client A: recorded in the provider only.
    assert client.post("/api/mssp/switch", json={"workspace_id": 999}).json["error"]["code"] == "TENANT_NOT_GRANTED"
    # Straight from client A to client B.
    assert client.post("/api/mssp/switch", json={"workspace_id": client_b}).status_code == 200
    assert client.get("/api/mssp/context").json["acting"]["workspace_id"] == client_b
    assert client.post("/api/mssp/return").status_code == 200
    seen = {workspace: _audits(database, workspace)[baseline[workspace] :] for workspace in (client_a, client_b, provider)}
    assert [(action, resource, result) for action, resource, result, _ in seen[client_a]] == [
        ("switch", str(client_a), "success"),
        ("leave", str(client_a), "success"),
    ]
    assert all(details.get("grant_id") != grant_b and str(client_b) not in json.dumps(details) for *_, details in seen[client_a])
    assert [(action, resource, result) for action, resource, result, _ in seen[client_b]] == [
        ("switch", str(client_b), "success"),
        ("return", str(client_b), "success"),
    ]
    assert [details.get("grant_id") for action, *_, details in seen[client_b] if action == "switch"] == [grant_b]
    assert [(action, resource, result) for action, resource, result, _ in seen[provider]] == [
        ("switch", str(client_a), "success"),
        ("switch", "999", "denied"),
        ("switch", str(client_b), "success"),
        ("return", str(client_b), "success"),
    ]
    assert [details.get("grant_id") for action, _, result, details in seen[provider] if action == "switch" and result == "success"] == [grant_a, grant_b]
    # The provider member's own session is back, in their own team.
    assert client.get("/api/mssp/context").json["acting"] is None


def test_a_refused_switch_while_acting_in_a_client_is_not_written_into_that_client(app, client, mssp_setup, database):
    _grant(client, app, mssp_setup)
    _act_in(client, app, mssp_setup, 1)
    before = len(_audits(database, 1))
    assert refusal(client.post("/api/mssp/switch", json={"workspace_id": mssp_setup["other"]})) == (403, "TENANT_NOT_GRANTED")
    assert len(_audits(database, 1)) == before
    denied = _audits(database, mssp_setup["provider"])[-1]
    assert denied[0] == "switch" and denied[2] == "denied" and denied[1] == str(mssp_setup["other"])


def test_a_regrant_with_another_role_updates_the_membership_too(app, client, mssp_setup, database):
    grant_id = _grant(client, app, mssp_setup, role="l2_responder").json["id"]
    assert client.delete(f"/api/mssp/grants/{grant_id}").status_code == 200
    assert _grant(client, app, mssp_setup, role="reviewer").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    account = database.execute("SELECT role FROM users WHERE id = ?", (delegate,)).fetchone()[0]
    membership = database.execute("SELECT role FROM workspace_memberships WHERE workspace_id = 1 AND user_id = ?", (delegate,)).fetchone()[0]
    assert account == membership == "reviewer"


def test_upgrade_heals_a_linked_membership_left_on_an_old_role(app, mssp_setup, client, database):
    _grant(client, app, mssp_setup, role="reviewer")
    delegate = _delegate_id(app, mssp_setup)
    database.execute("UPDATE workspace_memberships SET role = 'l2_responder' WHERE workspace_id = 1 AND user_id = ?", (delegate,))
    with app.app_context():
        mssp.migrate(get_db())
        get_db().commit()
    assert database.execute("SELECT role FROM workspace_memberships WHERE workspace_id = 1 AND user_id = ?", (delegate,)).fetchone()[0] == "reviewer"


def test_a_provider_revoke_reports_open_work_to_the_client_managers(app, client, login_as, user_ids, mssp_setup, autopsy_case, database):
    """The provider cannot hand the client team's work over, so a revoke that leaves a case with the withdrawn account
    says so: in the answer, in both teams' audit entries, and as a notification to the client team's own managers."""
    grant_id = _grant(client, app, mssp_setup).json["id"]
    delegate = _delegate_id(app, mssp_setup)
    database.execute("UPDATE incident_cases SET assignee = ? WHERE id = ?", (delegate, autopsy_case))
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    answer = client.delete(f"/api/mssp/grants/{grant_id}")
    assert answer.status_code == 200 and answer.json["revoked"] is True
    assert answer.json["open_work"]["open_cases"] == 1
    for workspace in (1, mssp_setup["provider"]):
        details = _audits(database, workspace)[-1][3]
        assert details["origin"] == "provider" and details["open_work"]["open_cases"] == 1
    notified = database.execute(
        "SELECT user_id, detail FROM notifications WHERE kind = 'delegate_withdrawn_open_work' AND workspace_id = 1 ORDER BY user_id"
    ).fetchall()
    native = [
        row[0]
        for row in database.execute(
            "SELECT id FROM users WHERE workspace_id = 1 AND is_active = 1 AND role IN ('soc_manager', 'admin') AND delegate_of IS NULL ORDER BY id"
        )
    ]
    assert [row["user_id"] for row in notified] == native and native
    assert json.loads(notified[0]["detail"]) | {} == {**json.loads(notified[0]["detail"]), "member": "MSSP Analyst", "open_cases": "1"}
    # The client's manager sees it in the bell and is sent to the team page to hand the work over.
    login_as("soc_manager")
    items = client.get("/api/notifications").json["items"]
    assert any(item["kind"] == "delegate_withdrawn_open_work" and item["case"] is None and item["detail"]["member"] == "MSSP Analyst" for item in items)


def test_a_provider_revoke_without_open_work_notifies_nobody(app, client, mssp_setup, database):
    grant_id = _grant(client, app, mssp_setup).json["id"]
    answer = client.delete(f"/api/mssp/grants/{grant_id}")
    assert answer.status_code == 200 and not any(answer.json["open_work"].values())
    assert database.execute("SELECT COUNT(*) FROM notifications WHERE kind = 'delegate_withdrawn_open_work'").fetchone()[0] == 0
    assert "open_work" not in _audits(database, 1)[-1][3]


# A linked account lasts only as long as the provider's grant, so it creates or changes nothing
# about the client team's own members that would outlive the grant.


def test_a_linked_manager_changes_no_native_member(app, client, user_ids, mssp_setup, database):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _act_in(client, app, mssp_setup, 1)
    assert client.get("/api/auth/me").json["user"]["is_delegate"] is True
    team = client.get("/api/team").json
    # It still runs the team's work, but the membership is the team's own managers' business.
    assert team["can_manage"] is True and team["can_manage_members"] is False
    attempts = [
        client.post("/api/team/invitations", json={"email": "backdoor@attacker.test", "role": "soc_manager"}),
        client.patch(f"/api/team/members/{user_ids['analyst']}", json={"role": "soc_manager"}),
        client.patch(f"/api/team/members/{user_ids['analyst']}", json={"role": "soc_manager", "current_password": PASSWORD}),
        client.patch(f"/api/team/members/{user_ids['analyst']}", json={"role": "auditor"}),
        client.put("/api/team/roles/l1_analyst", json={"permissions": ["cases.read"]}),
        client.post(f"/api/team/members/{user_ids['analyst']}/deactivate", json={"reason": "Leaving the team", "handoff_to": user_ids["soc_manager"]}),
    ]
    assert [(answer.status_code, answer.json["error"]["code"]) for answer in attempts] == [(403, "DELEGATE_ACCOUNT_MANAGED")] * len(attempts)
    assert database.execute("SELECT COUNT(*) FROM team_invitations").fetchone()[0] == 0
    assert tuple(database.execute("SELECT role, is_active FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()) == ("analyst", 1)
    assert database.execute("SELECT COUNT(*) FROM team_role_permissions WHERE workspace_id = 1 AND role = 'l1_analyst'").fetchone()[0] == 0


def test_a_linked_account_holding_users_manage_changes_no_native_member_on_the_admin_page(app, client, user_ids, mssp_setup, database):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _act_in(client, app, mssp_setup, 1)
    database.execute("UPDATE users SET role = 'admin' WHERE delegate_of = ?", (mssp_setup["analyst"],))
    for body in ({"role": "admin"}, {"role": "auditor"}, {"is_active": False}, {"role": "admin", "current_password": PASSWORD}):
        answer = client.patch(f"/api/admin/users/{user_ids['analyst']}", json=body)
        assert (answer.status_code, answer.json["error"]["code"]) == (403, "DELEGATE_ACCOUNT_MANAGED"), body
    answer = client.delete(f"/api/admin/users/{user_ids['analyst']}/mfa", json={"reason": "Verified recovery request", "current_password": PASSWORD})
    assert (answer.status_code, answer.json["error"]["code"]) == (403, "DELEGATE_ACCOUNT_MANAGED")
    assert tuple(database.execute("SELECT role, is_active FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()) == ("analyst", 1)


def _old_invitation(database, delegate, email="backdoor@attacker.test"):
    """An invitation a linked account issued before linked accounts were refused invitations."""
    token = "issued-before-the-fix-" + "x" * 24
    database.execute(
        "INSERT INTO team_invitations (workspace_id, email, role, token_hash, created_by, expires_at) VALUES (1, ?, 'soc_manager', ?, ?, '2999-01-01T00:00:00Z')",
        (email, hashlib.sha256(token.encode()).hexdigest(), delegate),
    )
    return token


def test_an_invitation_a_linked_account_issued_dies_with_its_grant(app, client, mssp_setup, database):
    grant_id = _grant(client, app, mssp_setup, role="soc_manager").json["id"]
    token = _old_invitation(database, _delegate_id(app, mssp_setup))
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    assert client.delete(f"/api/mssp/grants/{grant_id}").status_code == 200
    client.post("/api/auth/logout")
    registered = client.post(
        "/api/auth/register",
        json={
            "email": "backdoor@attacker.test",
            "name": "Backdoor",
            "password": NEW_PASSWORD,
            "invitation_token": token,
        },
    )
    assert (registered.status_code, registered.json["error"]["code"]) == (422, "INVALID_INVITATION")
    assert database.execute("SELECT COUNT(*) FROM users WHERE email = 'backdoor@attacker.test'").fetchone()[0] == 0
    for workspace in (1, mssp_setup["provider"]):
        detail = database.execute(
            "SELECT details FROM security_audit_logs WHERE action = 'revoke' AND resource_type = 'mssp_tenant' AND workspace_id = ? ORDER BY id DESC LIMIT 1",
            (workspace,),
        ).fetchone()
        assert json.loads(detail[0])["invitations_withdrawn"] == 1


def test_deactivating_the_owner_withdraws_invitations_of_every_linked_account(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    database.execute("UPDATE tenant_grants SET revoked_at = '2026-11-30T00:00:00Z' WHERE delegate_user_id = ?", (delegate,))
    _old_invitation(database, delegate)
    integration = _old_integration(app, database, delegate)
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    answer = client.post(f"/api/team/members/{mssp_setup['analyst']}/deactivate", json={"reason": "Left the provider team"})
    assert answer.status_code == 200
    assert database.execute("SELECT COUNT(*) FROM team_invitations WHERE created_by = ?", (delegate,)).fetchone()[0] == 0
    assert database.execute("SELECT enabled FROM intake_integrations WHERE id = ?", (integration,)).fetchone()[0] == 0
    assert _withdrawals(database, delegate) == {
        workspace: {"invitations_withdrawn": 1, "integrations_disabled": 1} for workspace in (1, mssp_setup["provider"])
    }


def test_upgrade_withdraws_open_invitations_issued_by_linked_accounts(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    _old_invitation(database, delegate)
    used = "already-consumed-before-the-fix-" + "y" * 16
    database.execute(
        "INSERT INTO team_invitations (workspace_id, email, role, token_hash, created_by, expires_at, consumed_at) VALUES (1, 'used@x.test', 'analyst', ?, ?, '2999-01-01T00:00:00Z', '2026-11-01T00:00:00Z')",
        (hashlib.sha256(used.encode()).hexdigest(), delegate),
    )
    database.execute("BEGIN IMMEDIATE")
    mssp.migrate(database)
    database.execute("COMMIT")
    remaining = database.execute("SELECT email FROM team_invitations WHERE created_by = ?", (delegate,)).fetchall()
    assert [row[0] for row in remaining] == ["used@x.test"]
    audit = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'withdraw' AND resource_type = 'team_invitation' AND workspace_id = 1"
    ).fetchone()
    assert json.loads(audit[0]) == {"invitations_withdrawn": 1, "origin": "upgrade"}


# An ingest key or an alert intake integration outlives whoever set it up, so a
# linked account sets up neither; what one set up before that rule ends with its grant (or with the upgrade).

FEED = {"name": "Gateway syslog", "type": "http", "endpoint": "https://siem.corp.example/api/events", "generate_ingest_key": True}


def _old_integration(app, database, delegate, name="Backdoor feed"):
    """An HMAC intake integration a linked account created before linked accounts were refused integrations."""
    with app.app_context():
        secret = encrypt_secret("issued-before-the-fix-" + "z" * 24)
    return database.execute(
        "INSERT INTO intake_integrations (workspace_id, kind, name, auth_mode, hmac_secret_ciphertext, auto_case_rules, created_by, created_at) "
        "VALUES (1, 'generic', ?, 'hmac', ?, '{}', ?, '2026-11-30T00:00:00Z')",
        (name, secret, delegate),
    ).lastrowid


def _withdrawals(database, delegate):
    rows = database.execute(
        "SELECT workspace_id, details FROM security_audit_logs WHERE action = 'withdraw' AND resource_type = 'user' AND resource_id = ?", (str(delegate),)
    ).fetchall()
    return {row[0]: json.loads(row[1]) for row in rows}


def _key_issued_by(database, source_id, actor, action="rotate_key"):
    """An audit entry naming who issued a source's key, as the source routes write it."""
    database.execute(
        "INSERT INTO security_audit_logs (workspace_id, actor_id, action, resource_type, resource_id, result, details, correlation_id, created_at) "
        "VALUES (1, ?, ?, 'source', ?, 'success', '{}', 'test', '2026-11-30T00:00:00Z')",
        (actor, action, str(source_id)),
    )


def test_a_linked_manager_issues_no_ingest_key_and_sets_up_no_intake_integration(app, client, login_as, mssp_setup, autopsy_case, database):
    login_as("soc_manager")
    source = client.post("/api/sources", json=FEED).json
    integration = client.post("/api/intake/integrations", json={"kind": "generic", "name": "Team feed", "auth_mode": "hmac"}).json["item"]
    key_hash = database.execute("SELECT ingest_token_hash FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0]
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _act_in(client, app, mssp_setup, 1)
    attempts = [
        client.post("/api/sources", json={**FEED, "name": "Backdoor syslog"}),
        client.post(f"/api/sources/{source['id']}/rotate-key"),
        client.post(f"/api/cases/{autopsy_case}/siem-connectors", json={"name": "Backdoor connector", "type": "http", "endpoint": FEED["endpoint"]}),
        client.post("/api/intake/integrations", json={"kind": "generic", "name": "Backdoor feed", "auth_mode": "hmac"}),
        client.post("/api/intake/integrations", json={"kind": "generic", "name": "Backdoor token feed", "auth_mode": "token"}),
        client.patch(f"/api/intake/integrations/{integration['id']}", json={"auto_case": {"min_severity": "info"}}),
        client.patch(f"/api/intake/integrations/{integration['id']}", json={"enabled": False}),
    ]
    assert [(answer.status_code, answer.json["error"]["code"]) for answer in attempts] == [(403, "DELEGATE_ACCOUNT_MANAGED")] * len(attempts)
    assert "مفاتيح استقبال" in attempts[0].json["error"]["message"]
    # It is not offered the integration controls either.
    assert client.get("/api/intake/integrations").json["can_manage"] is False
    # A source without a key is ordinary team work and stays open to it.
    plain = client.post("/api/sources", json={"name": "Lab file source", "type": "file"})
    assert plain.status_code == 201 and "ingest_key" not in plain.json
    assert database.execute("SELECT COUNT(*) FROM event_sources WHERE ingest_token_hash IS NOT NULL").fetchone()[0] == 1
    assert database.execute("SELECT ingest_token_hash FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0] == key_hash
    rows = database.execute("SELECT name, enabled, auto_case_rules FROM intake_integrations").fetchall()
    assert [tuple(row) for row in rows] == [("Team feed", 1, "{}")]


def _connector(client, login_as, case_id, name):
    login_as("soc_manager")
    created = client.post(f"/api/cases/{case_id}/siem-connectors", json={"name": name, "type": "http", "endpoint": FEED["endpoint"]})
    assert created.status_code == 201, created.json
    return created.json["id"], created.json["ingest_key"]


def test_revoking_a_grant_retires_the_integrations_and_keys_its_account_set_up(app, client, login_as, user_ids, mssp_setup, autopsy_case, database):
    login_as("soc_manager")
    source = client.post("/api/sources", json={**FEED, "name": "Linked syslog"}).json["id"]
    connector, _key = _connector(client, login_as, autopsy_case, "Linked connector")
    team_own = client.post("/api/sources", json={**FEED, "name": "Team syslog"}).json["id"]
    grant_id = _grant(client, app, mssp_setup, role="soc_manager").json["id"]
    delegate = _delegate_id(app, mssp_setup)
    integration = _old_integration(app, database, delegate)
    # Keys the linked account issued before the rule: one on a log source, one on a case's SIEM connector.
    _key_issued_by(database, source, delegate)
    _key_issued_by(database, connector, delegate, "create_case_connector")
    team_key = database.execute("SELECT ingest_token_hash FROM event_sources WHERE id = ?", (team_own,)).fetchone()[0]
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    assert client.delete(f"/api/mssp/grants/{grant_id}").status_code == 200
    assert database.execute("SELECT enabled FROM intake_integrations WHERE id = ?", (integration,)).fetchone()[0] == 0
    keys = dict(database.execute("SELECT id, ingest_token_hash FROM event_sources").fetchall())
    assert (keys[source], keys[connector], keys[team_own]) == (None, None, team_key)
    for workspace in (1, mssp_setup["provider"]):
        detail = database.execute(
            "SELECT details FROM security_audit_logs WHERE action = 'revoke' AND resource_type = 'mssp_tenant' AND workspace_id = ? ORDER BY id DESC LIMIT 1",
            (workspace,),
        ).fetchone()
        assert (json.loads(detail[0])["integrations_disabled"], json.loads(detail[0])["ingest_keys_withdrawn"]) == (1, 2)
    # The team's own manager who switches it back on takes it over: its rules then open cases as them, and no later
    # withdrawal of the linked account switches it off again.
    login_as("soc_manager")
    answer = client.patch(f"/api/intake/integrations/{integration}", json={"enabled": True})
    assert answer.status_code == 200 and answer.json["enabled"] is True
    assert database.execute("SELECT created_by FROM intake_integrations WHERE id = ?", (integration,)).fetchone()[0] == user_ids["soc_manager"]
    audit = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'intake_integration' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert json.loads(audit[0]) == {"fields": ["enabled"], "creator": user_ids["soc_manager"]}
    with app.app_context():
        assert mssp.retire_delegate_setup(delegate) == {}


def test_withdrawing_a_linked_account_whose_grant_already_ended_still_retires_its_setup(app, client, login_as, mssp_setup, database):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    database.execute("UPDATE tenant_grants SET revoked_at = '2026-11-30T00:00:00Z' WHERE delegate_user_id = ?", (delegate,))
    integration = _old_integration(app, database, delegate)
    _old_invitation(database, delegate)
    login_as("soc_manager")
    answer = client.post(f"/api/team/members/{delegate}/deactivate", json={"reason": "Withdraw provider access"})
    assert answer.status_code == 200
    assert database.execute("SELECT enabled FROM intake_integrations WHERE id = ?", (integration,)).fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM team_invitations WHERE created_by = ?", (delegate,)).fetchone()[0] == 0
    assert _withdrawals(database, delegate) == {
        workspace: {"invitations_withdrawn": 1, "integrations_disabled": 1} for workspace in (1, mssp_setup["provider"])
    }


def test_upgrade_withdraws_the_ingest_keys_and_integrations_linked_accounts_set_up(app, client, login_as, user_ids, mssp_setup, autopsy_case, database):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    delegate = _delegate_id(app, mssp_setup)
    login_as("soc_manager")
    issued_by_link = client.post("/api/sources", json={**FEED, "name": "Linked syslog"}).json["id"]
    reissued_by_team = client.post("/api/sources", json={**FEED, "name": "Reissued syslog"}).json["id"]
    team_own = client.post("/api/sources", json={**FEED, "name": "Team syslog"}).json["id"]
    connector, connector_key = _connector(client, login_as, autopsy_case, "Linked connector")
    # Before the rule, the linked account issued the key in force on the first source and on the case's SIEM connector,
    # and one on the second source that the team's manager has since replaced.
    _key_issued_by(database, issued_by_link, delegate)
    _key_issued_by(database, connector, delegate, "create_case_connector")
    _key_issued_by(database, reissued_by_team, delegate)
    _key_issued_by(database, reissued_by_team, user_ids["soc_manager"])
    integration = _old_integration(app, database, delegate)
    keys = dict(database.execute("SELECT id, ingest_token_hash FROM event_sources").fetchall())
    for _ in range(2):  # the step is safe to repeat
        database.execute("BEGIN IMMEDIATE")
        mssp.retire_linked_account_setup(database)
        database.execute("COMMIT")
    after = dict(database.execute("SELECT id, ingest_token_hash FROM event_sources").fetchall())
    assert (after[issued_by_link], after[connector]) == (None, None)
    assert (after[reissued_by_team], after[team_own]) == (keys[reissued_by_team], keys[team_own])
    assert database.execute("SELECT enabled FROM intake_integrations WHERE id = ?", (integration,)).fetchone()[0] == 0
    assert _withdrawals(database, delegate) == {
        workspace: {"integrations_disabled": 1, "ingest_keys_withdrawn": 2, "origin": "upgrade"} for workspace in (1, mssp_setup["provider"])
    }
    # The withdrawn key no longer opens the connector.
    pushed = client.post(f"/api/sources/{connector}/ingest", headers={"X-SOCify-Source-Key": connector_key}, json={"events": [{"title": "After the upgrade"}]})
    assert refusal(pushed) == (401, "INVALID_SOURCE_KEY")


# A credential event on the person ends the sessions of their linked accounts too, and the person
# sees those sessions in their own list and can end them.

NEW_PASSWORD = "Brand-new-pass-2026-x!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential


def _stolen_linked_session(app, setup):
    """A copy of the person's session, switched into the client team (what a session thief would hold)."""
    attacker = app.test_client()
    _act_in(attacker, app, setup, 1)
    assert attacker.get("/api/auth/me").json["user"]["is_delegate"] is True
    return attacker


def _home(app, user_id, workspace, role):
    browser = app.test_client()
    _sign_in(browser, app, user_id, workspace, role)
    return browser


def _linked_reasons(database, owner):
    rows = database.execute("SELECT s.revoked_reason FROM auth_sessions s JOIN users u ON u.id = s.user_id WHERE u.delegate_of = ?", (owner,))
    return {row[0] for row in rows}


def test_changing_the_home_password_ends_every_linked_session(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup).status_code == 201
    attacker = _stolen_linked_session(app, mssp_setup)
    owner = _home(app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert owner.post("/api/profile/password", json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}).status_code == 200
    assert refusal(attacker.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    assert owner.get("/api/auth/me").status_code == 200
    assert _linked_reasons(database, mssp_setup["analyst"]) == {"password_changed"}


def test_turning_mfa_off_ends_every_linked_session(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup).status_code == 201
    secret = "JBSWY3DPEHPK3PXP"  # noqa: S105  # pragma: allowlist secret - synthetic TOTP seed
    with app.app_context():
        get_db().execute(
            "INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, updated_at) VALUES (?, ?, 1, '2026-11-30T00:00:00Z')",
            (mssp_setup["analyst"], encrypt_secret(secret)),
        )
        get_db().commit()
    attacker = _stolen_linked_session(app, mssp_setup)
    owner = _home(app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert owner.delete("/api/auth/mfa", json={"current_password": PASSWORD, "code": totp_code(secret)}).status_code == 204
    assert refusal(attacker.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    assert _linked_reasons(database, mssp_setup["analyst"]) == {"mfa_disabled"}


def test_an_administrator_mfa_reset_and_a_role_change_end_every_linked_session(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup).status_code == 201
    encoded = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
    admin = database.execute(
        "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
        "VALUES ('admin@mssp.test', ?, 'MSSP Admin', 'admin', 'Provider SOC', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
        (encoded, mssp_setup["provider"]),
    ).lastrowid
    attacker = _stolen_linked_session(app, mssp_setup)
    operator = _home(app, admin, mssp_setup["provider"], "admin")
    path = f"/api/admin/users/{mssp_setup['analyst']}/mfa"
    assert operator.delete(path, json={"reason": "Verified recovery request"}).json["error"]["code"] == "REAUTHENTICATION_REQUIRED"
    assert attacker.get("/api/auth/me").status_code == 200
    assert operator.delete(path, json={"reason": "Verified recovery request", "current_password": PASSWORD}).status_code == 204
    assert refusal(attacker.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    assert _linked_reasons(database, mssp_setup["analyst"]) == {"mfa_reset"}
    attacker = _stolen_linked_session(app, mssp_setup)
    manager = _home(app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    assert manager.patch(f"/api/team/members/{mssp_setup['analyst']}", json={"role": "l1_analyst"}).status_code == 200
    assert refusal(attacker.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    assert _linked_reasons(database, mssp_setup["analyst"]) == {"mfa_reset", "role_changed"}


def test_the_owner_sees_and_ends_a_linked_session(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup).status_code == 201
    attacker = _stolen_linked_session(app, mssp_setup)
    owner = _home(app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    items = owner.get("/api/auth/sessions").json["items"]
    linked = [item for item in items if item["is_linked"] and item["revoked_at"] is None]
    client_name = database.execute("SELECT name FROM workspaces WHERE id = 1").fetchone()[0]
    assert len(linked) == 1 and linked[0]["team_name"] == client_name and linked[0]["is_current"] is False
    assert all(item["team_name"] is None for item in items if not item["is_linked"])
    assert owner.delete(f"/api/auth/sessions/{linked[0]['id']}").status_code == 204
    assert refusal(attacker.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    assert database.execute("SELECT revoked_reason FROM auth_sessions WHERE id = ?", (linked[0]["id"],)).fetchone()[0] == "user_revoked"

    def audits():
        return database.execute(
            "SELECT workspace_id FROM security_audit_logs WHERE action = 'revoke' AND resource_type = 'auth_session' ORDER BY workspace_id"
        ).fetchall()

    assert [row[0] for row in audits()] == sorted([1, mssp_setup["provider"]])
    # Ending it again changes nothing and records nothing more; another person's session is not reachable.
    assert owner.delete(f"/api/auth/sessions/{linked[0]['id']}").status_code == 204
    assert len(audits()) == 2
    issue_session(app, mssp_setup["manager"], mssp_setup["provider"])
    foreign = database.execute("SELECT MAX(id) FROM auth_sessions WHERE user_id = ?", (mssp_setup["manager"],)).fetchone()[0]
    assert owner.delete(f"/api/auth/sessions/{foreign}").json["error"]["code"] == "SESSION_NOT_FOUND"
    # While acting in the client team, the person lists the same sessions, the home ones included.
    acting = _stolen_linked_session(app, mssp_setup)
    ids = {item["id"] for item in acting.get("/api/auth/sessions").json["items"]}
    assert linked[0]["id"] in ids and ids >= {item["id"] for item in items}


def test_a_linked_manager_neither_lists_nor_revokes_the_client_team_tokens(app, client, login_as, mssp_setup, database):
    from socify.api_tokens import revoke_person_tokens

    login_as("soc_manager")
    issued = client.post("/api/tokens", json={"name": "Client SIEM", "scopes": ["cases:read"], "current_password": DEMO_LOGIN_VALUE})
    assert issued.status_code == 201
    token_id = issued.json["item"]["id"]
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    _act_in(client, app, mssp_setup, 1)
    for answer in (client.get("/api/tokens"), client.delete(f"/api/tokens/{token_id}")):
        assert answer.status_code == 403 and answer.json["error"]["code"] == "DELEGATE_ACCOUNT_MANAGED"
    # Ending what the linked account holds ends only its own tokens; the client's native ones stay.
    with app.app_context():
        assert revoke_person_tokens(_delegate_id(app, mssp_setup), "grant_revoked") == 0
        get_db().commit()
    assert database.execute("SELECT revoked_at FROM api_tokens WHERE id = ?", (token_id,)).fetchone()[0] is None


def test_granting_a_client_manager_role_asks_for_the_provider_manager_password(app, client, mssp_setup, database):
    _sign_in(client, app, mssp_setup["manager"], mssp_setup["provider"], "soc_manager")
    body = {"tenant_workspace_id": 1, "user_id": mssp_setup["analyst"], "role": "soc_manager"}
    assert refusal(client.post("/api/mssp/grants", json=body)) == (403, "REAUTHENTICATION_REQUIRED")
    wrong = {**body, "current_password": "Not-the-password-2026"}  # pragma: allowlist secret
    assert refusal(client.post("/api/mssp/grants", json=wrong)) == (403, "REAUTHENTICATION_FAILED")
    assert database.execute("SELECT COUNT(*) FROM tenant_grants").fetchone()[0] == 0
    assert client.post("/api/mssp/grants", json={**body, "current_password": PASSWORD}).status_code == 201  # pragma: allowlist secret


def test_a_linked_auditor_reads_the_client_audit_without_its_api_token_names(app, client, login_as, mssp_setup):
    login_as("soc_manager")
    issued = client.post("/api/tokens", json={"name": "Client SIEM export", "scopes": ["cases:read"], "current_password": DEMO_LOGIN_VALUE})
    assert issued.status_code == 201, issued.json
    own = client.get("/api/audit", query_string={"resource": "api_token"}).json["items"]
    assert any(item["details"].get("name") == "Client SIEM export" for item in own)
    assert _grant(client, app, mssp_setup, role="auditor").status_code == 201
    _act_in(client, app, mssp_setup, 1)
    rows = client.get("/api/audit", query_string={"resource": "api_token"}).json["items"]
    # The token's creation is still in the client's audit, but not its name or scopes.
    assert rows and all(item["details"] == {} for item in rows)
    assert "Client SIEM export" not in json.dumps(client.get("/api/audit").json)
    assert client.get("/api/audit", query_string={"q": "SIEM export"}).json["total"] == 0
