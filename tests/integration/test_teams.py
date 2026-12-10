import hashlib
import json

import pytest

from socify.security import ROLE_PERMISSIONS, totp_code
from tests.conftest import DEMO_LOGIN_VALUE, issue_session

# Free of the words of every name, address and team used below, which a password may not contain.
LOGIN_VALUE = "Granite-Harbor-Safe-2026!"


def account(client, database, email, **options):
    response = client.post("/api/auth/register", json={"email": email, "name": "Team member", "password": LOGIN_VALUE, **options})
    assert response.status_code == 201, response.json
    row = database.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    with client.session_transaction() as session:
        session.clear()
        session["user_id"] = row["id"]
        session["session_id"] = issue_session(client.application, row["id"], row["workspace_id"])
        session["workspace_id"] = row["workspace_id"]
    return dict(row)


def new_team(client, database, email, name):
    """A separate team and its manager, as scripts/bootstrap_team.py creates them, signed in on the client."""
    now = "2026-01-01T00:00:00Z"
    workspace = database.execute("INSERT INTO workspaces (public_id, name, created_at) VALUES (?, ?, ?)", (f"team-{email}", name, now)).lastrowid
    user = database.execute(
        "INSERT INTO users (email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) VALUES (?, '', 'Team manager', 'soc_manager', ?, ?, ?, ?, 1)",
        (email, name, workspace, now, now),
    ).lastrowid
    database.execute("INSERT INTO workspace_memberships (workspace_id, user_id, role, created_at) VALUES (?, ?, 'soc_manager', ?)", (workspace, user, now))
    row = dict(database.execute("SELECT * FROM users WHERE id = ?", (user,)).fetchone())
    switch(client, row)
    return row


def switch(client, user):
    with client.session_transaction() as session:
        session.clear()
        session["user_id"] = user["id"]
        session["session_id"] = issue_session(client.application, user["id"], user["workspace_id"])
        session["workspace_id"] = user["workspace_id"]


def test_team_registration_invitation_and_live_permission_policy(client, database):
    owner = new_team(client, database, "owner@team.test", "Incident Team")
    assert owner["role"] == "soc_manager"
    assert owner["workspace_id"] != 1
    invite = client.post("/api/team/invitations", json={"email": "analyst@team.test", "role": "analyst"})
    assert invite.status_code == 201
    token = invite.json["invitation_token"]
    stored = database.execute("SELECT token_hash FROM team_invitations").fetchone()[0]
    assert stored == hashlib.sha256(token.encode()).hexdigest()
    assert token not in client.get("/api/team").text
    wrong = client.post("/api/auth/register", json={"email": "wrong@team.test", "name": "Wrong member", "password": LOGIN_VALUE, "invitation_token": token})
    assert wrong.status_code == 422
    escalation = {"email": "analyst@team.test", "name": "Team member", "password": LOGIN_VALUE, "invitation_token": token, "role": "admin"}
    assert client.post("/api/auth/register", json=escalation).status_code == 422
    member = account(client, database, "analyst@team.test", invitation_token=token)
    assert member["role"] == "analyst"
    assert member["workspace_id"] == owner["workspace_id"]
    replay = client.post("/api/auth/register", json={"email": "other@team.test", "name": "Other member", "password": LOGIN_VALUE, "invitation_token": token})
    assert replay.status_code == 422
    assert client.post("/api/team/invitations", json={"email": "elevate@team.test", "role": "soc_manager"}).status_code == 403
    switch(client, owner)
    assert client.put("/api/team/roles/analyst", json={"permissions": ["users.manage"]}).status_code == 422
    assert client.put("/api/team/roles/analyst", json={"permissions": sorted(ROLE_PERMISSIONS["analyst"] - {"events.read"})}).status_code == 200
    switch(client, member)
    assert "events.read" not in client.get("/api/auth/me").json["permissions"]
    switch(client, owner)
    assert client.patch(f"/api/team/members/{owner['id']}", json={"role": "analyst"}).status_code == 409
    assert client.patch(f"/api/team/members/{member['id']}", json={"role": "auditor"}).status_code == 200
    switch(client, member)
    assert client.post("/api/incidents", json={"title": "Forbidden mutation"}).status_code == 403


def test_new_teams_cannot_see_or_manage_other_team(client, database):
    first = new_team(client, database, "first@team.test", "First Team")
    case_id = client.post("/api/incidents", json={"title": "First team case"}).json["id"]
    second = new_team(client, database, "second@team.test", "Second Team")
    assert first["workspace_id"] != second["workspace_id"]
    assert client.get(f"/api/incidents/{case_id}").status_code == 404
    assert client.get("/api/incidents").json["total"] == 0
    assert client.patch(f"/api/team/members/{first['id']}", json={"role": "analyst"}).status_code == 404
    assert client.post("/api/incidents", json={"title": "Second team case"}).status_code == 201


def test_expired_invitation_and_malformed_management_payloads(client, database, login_as):
    login_as("soc_manager")
    token = client.post("/api/team/invitations", json={"email": "expired@team.test", "role": "analyst"}).json["invitation_token"]
    database.execute("UPDATE team_invitations SET expires_at = '2000-01-01T00:00:00Z'")
    response = client.post(
        "/api/auth/register", json={"email": "expired@team.test", "name": "Expired invitation", "password": LOGIN_VALUE, "invitation_token": token}
    )
    assert response.status_code == 422
    assert not database.execute("SELECT 1 FROM users WHERE email = 'expired@team.test'").fetchone()
    for method, path, payload in [
        ("post", "/api/team/invitations", {"email": "invalid", "role": "admin"}),
        ("patch", "/api/team/members/99999", {"role": []}),
        ("put", "/api/team/roles/analyst", {"permissions": ["*"]}),
        ("put", "/api/team/roles/soc_manager", {"permissions": []}),
        ("post", "/api/team/assignments", {"job_id": True}),
        ("patch", "/api/team/assignments/99999", {"status": []}),
    ]:
        assert getattr(client, method)(path, json=payload).status_code == 422


@pytest.mark.parametrize("payload", [{"email": "invalid", "role": "analyst"}, {"email": "new@team.test", "role": "owner"}])
def test_a_malformed_invitation_request_has_its_own_code_apart_from_an_unusable_invitation(client, login_as, payload):
    # The registration page reads INVALID_INVITATION as "this invitation cannot be used"; the invite form needs its own.
    login_as("soc_manager")
    refused = client.post("/api/team/invitations", json=payload)
    assert (refused.status_code, refused.json["error"]["code"]) == (422, "INVALID_INVITATION_REQUEST")


# An invitation acts with its issuer's authority: every credential event on the issuer withdraws the invitations they
# have not seen used. Each entry: what happens to the manager who issued it, the status its route answers, and the audit
# entry that records it.
def _password_change(client, login_as, manager):
    login_as("soc_manager")
    return client.post("/api/profile/password", json={"current_password": DEMO_LOGIN_VALUE, "new_password": LOGIN_VALUE})


def _mfa_disable(client, login_as, manager):
    login_as("soc_manager")
    secret = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE}).json["secret"]
    recovery = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)}).json["backup_codes"][0]
    return client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": recovery})


def _mfa_reset(client, login_as, manager):
    login_as("admin")
    return client.delete(f"/api/admin/users/{manager}/mfa", json={"reason": "Verified request after a lost device", "current_password": DEMO_LOGIN_VALUE})


def _team_deactivation(client, login_as, manager):
    login_as("admin")
    return client.post(f"/api/team/members/{manager}/deactivate", json={"reason": "Left the team", "current_password": DEMO_LOGIN_VALUE})


def _admin_deactivation(client, login_as, manager):
    login_as("admin")
    return client.patch(f"/api/admin/users/{manager}", json={"is_active": False, "current_password": DEMO_LOGIN_VALUE})


def _team_role_change(client, login_as, manager):
    login_as("admin")
    return client.patch(f"/api/team/members/{manager}", json={"role": "analyst", "current_password": DEMO_LOGIN_VALUE})


def _admin_role_change(client, login_as, manager):
    login_as("admin")
    return client.patch(f"/api/admin/users/{manager}", json={"role": "analyst", "current_password": DEMO_LOGIN_VALUE})


CREDENTIAL_EVENTS = {
    "password change": (_password_change, 200, ("password_change", "user")),
    "MFA disable": (_mfa_disable, 204, ("disabled", "mfa")),
    "MFA reset": (_mfa_reset, 204, ("admin_reset", "mfa")),
    "team page deactivation": (_team_deactivation, 200, ("deactivate", "user")),
    "admin page deactivation": (_admin_deactivation, 200, ("update", "user")),
    "team page role change": (_team_role_change, 200, ("role_change", "user")),
    "admin page role change": (_admin_role_change, 200, ("update", "user")),
}


def _register(client, email, token):
    return client.post("/api/auth/register", json={"email": email, "name": "Invited member", "password": LOGIN_VALUE, "invitation_token": token})


@pytest.mark.parametrize("event", CREDENTIAL_EVENTS)
def test_an_invitation_ends_with_its_issuers_credentials(client, database, login_as, user_ids, invite, event):
    act, status, (action, resource) = CREDENTIAL_EVENTS[event]
    issued = invite("issued-by-manager@team.test")
    login_as("admin")
    kept = client.post("/api/team/invitations", json={"email": "issued-by-admin@team.test", "role": "analyst"})
    assert kept.status_code == 201, kept.json
    answer = act(client, login_as, user_ids["soc_manager"])
    assert answer.status_code == status, answer.get_json()
    refused = _register(client, "issued-by-manager@team.test", issued)
    assert (refused.status_code, refused.json["error"]["code"]) == (422, "INVALID_INVITATION")
    assert not database.execute("SELECT 1 FROM users WHERE email = 'issued-by-manager@team.test'").fetchone()
    # Another manager who still holds their authority keeps their invitation.
    assert _register(client, "issued-by-admin@team.test", kept.json["invitation_token"]).status_code == 201
    details = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = ? AND resource_type = ? AND resource_id = ? ORDER BY id DESC LIMIT 1",
        (action, resource, str(user_ids["soc_manager"])),
    ).fetchone()
    assert json.loads(details[0])["invitations_withdrawn"] == 1


def test_a_manager_moved_to_administrator_keeps_the_invitations_they_issued(client, database, login_as, user_ids, invite):
    issued = invite("kept-after-promotion@team.test")
    login_as("admin")
    promoted = client.patch(f"/api/admin/users/{user_ids['soc_manager']}", json={"role": "admin", "current_password": DEMO_LOGIN_VALUE})
    assert promoted.status_code == 200, promoted.json
    details = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'user' AND resource_id = ? ORDER BY id DESC LIMIT 1",
        (str(user_ids["soc_manager"]),),
    ).fetchone()
    assert json.loads(details[0]).get("invitations_withdrawn", 0) == 0
    assert _register(client, "kept-after-promotion@team.test", issued).status_code == 201


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE users SET is_active = 0 WHERE id = ?",
        "UPDATE users SET role = 'analyst' WHERE id = ?",
        "UPDATE users SET delegate_of = (SELECT id FROM users WHERE role = 'admin') WHERE id = ?",
        "UPDATE users SET workspace_id = (SELECT MAX(id) FROM workspaces) WHERE id = ?",
    ],
)
def test_an_invitation_opens_only_while_its_issuer_is_an_active_manager_of_the_team(client, database, user_ids, invite, change):
    # Even an invitation still on record (written before invitations were withdrawn with their issuer's authority) is
    # refused once the issuer has no management in the team, with the same answer as any other unusable invitation.
    token = invite("late@team.test")
    database.execute("INSERT INTO workspaces (public_id, name, created_at) VALUES ('other-team', 'Other Team', '2026-01-01T00:00:00Z')")
    database.execute(change, (user_ids["soc_manager"],))
    refused = _register(client, "late@team.test", token)
    assert (refused.status_code, refused.json["error"]["code"]) == (422, "INVALID_INVITATION")
    assert not database.execute("SELECT 1 FROM users WHERE email = 'late@team.test'").fetchone()


def test_the_invitation_audit_names_the_invited_address(client, database, login_as):
    login_as("soc_manager")
    assert client.post("/api/team/invitations", json={"email": "Named@Team.test", "role": "analyst"}).status_code == 201
    details = database.execute("SELECT details FROM security_audit_logs WHERE action = 'invite' ORDER BY id DESC LIMIT 1").fetchone()
    assert json.loads(details[0]) == {"role": "analyst", "email": "named@team.test"}


def test_an_invitation_expires_at_a_stamp_with_six_fraction_digits(client, database, login_as, monkeypatch):
    from datetime import UTC, datetime

    from socify import teams

    # On a whole second the stamp still carries its fraction, so it compares with every other stored stamp as text.
    monkeypatch.setattr(teams, "utc_now", lambda: datetime(2026, 11, 23, 10, 0, 0, tzinfo=UTC))
    login_as("soc_manager")
    issued = client.post("/api/team/invitations", json={"email": "stamped@team.test", "role": "analyst"})
    assert issued.status_code == 201, issued.json
    assert issued.json["expires_at"] == "2026-11-24T10:00:00.000000Z"
    assert database.execute("SELECT expires_at FROM team_invitations WHERE email = 'stamped@team.test'").fetchone()[0] == "2026-11-24T10:00:00.000000Z"


def test_the_server_operator_makes_a_member_the_administrator_of_a_team_without_one(app, client, database):
    from socify.db import transaction
    from socify.teams import grant_team_administrator
    from tests.conftest import create_team

    manager = create_team(app, "lead@new-team.test", "New Lead", "New team", LOGIN_VALUE)
    team = database.execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
    # A team whose first account was made a manager, as earlier releases of scripts.bootstrap_team did.
    database.execute("UPDATE users SET role = 'soc_manager' WHERE id = ?", (manager,))
    database.execute("UPDATE workspace_memberships SET role = 'soc_manager' WHERE user_id = ? AND workspace_id = ?", (manager, team))
    session = issue_session(app, manager, team)
    with app.app_context(), transaction():
        assert grant_team_administrator("  LEAD@new-team.test ") == manager
    assert database.execute("SELECT role FROM users WHERE id = ?", (manager,)).fetchone()[0] == "admin"
    assert database.execute("SELECT role FROM workspace_memberships WHERE user_id = ? AND workspace_id = ?", (manager, team)).fetchone()[0] == "admin"
    # The role takes effect at the next sign-in: every open session of the account ends.
    ended = database.execute("SELECT revoked_reason FROM auth_sessions WHERE session_hash = ?", (hashlib.sha256(session.encode()).hexdigest(),)).fetchone()[0]
    assert ended == "role_changed"
    row = database.execute(
        "SELECT actor_id, workspace_id, details FROM security_audit_logs WHERE action = 'role_change' AND resource_id = ?", (str(manager),)
    ).fetchone()
    assert row["actor_id"] is None and row["workspace_id"] == team
    assert json.loads(row["details"]) == {"from": "soc_manager", "to": "admin", "origin": "local_server_administrator", "sessions_ended": 1}
    # Never a second administrator behind an existing one's back, never an account that does not exist or cannot sign in.
    for email in ("lead@new-team.test", "manager@socify.local", "nobody@new-team.test"):
        with app.app_context(), transaction(), pytest.raises(ValueError):
            grant_team_administrator(email)
    database.execute("UPDATE users SET is_active = 0 WHERE email = 'lead@new-team.test'")
    with app.app_context(), transaction(), pytest.raises(ValueError):
        grant_team_administrator("lead@new-team.test")
    assert database.execute("SELECT role FROM users WHERE email = 'manager@socify.local'").fetchone()[0] == "soc_manager"
