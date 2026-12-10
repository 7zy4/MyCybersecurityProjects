from socify.auth import re_email
from tests.conftest import DEMO_LOGIN_VALUE, refusal


def test_rejected_invitation_form_retains_only_bounded_fields_without_echoing_password(app, client, login_as, database):
    login_as("soc_manager")
    token = client.post("/api/team/invitations", json={"email": "invitee@example.test", "role": "analyst"}).json["invitation_token"]
    with client.session_transaction() as session:
        session.clear()
    payload = {"name": 'Layan"><svg onload=alert(1)>', "email": "other@example.test", "invitation_token": token, "password": DEMO_LOGIN_VALUE}
    rejected = client.post("/register", data=payload)
    assert rejected.status_code == 422 and rejected.headers["Cache-Control"] == "no-store"
    assert f'value="{token}"' in rejected.text and 'value="other@example.test"' in rejected.text
    assert "<svg onload" not in rejected.text and DEMO_LOGIN_VALUE not in rejected.text
    assert token not in rejected.headers.get("Set-Cookie", "")
    assert database.execute("SELECT consumed_at FROM team_invitations WHERE email='invitee@example.test'").fetchone()[0] is None
    accepted = client.post("/register", data={**payload, "name": "Layan", "email": "invitee@example.test"})
    assert accepted.status_code == 302 and accepted.headers["Location"].endswith("/login")


def test_browser_forms_redirect_and_register_without_privilege_escalation(client, database, invite):
    assert client.get("/register").status_code == 200
    invalid = client.post("/register", data={})
    assert invalid.status_code == 403 and 'id="register-form"' in invalid.text
    payload = {"email": "form-user@example.test", "name": "Form User", "password": DEMO_LOGIN_VALUE, "invitation_token": invite("form-user@example.test")}
    # The invitation fixes the role; a form that names one is refused instead of being silently corrected.
    assert client.post("/register", data={**payload, "role": "admin"}).status_code == 422
    assert database.execute("SELECT COUNT(*) FROM users WHERE email = ?", (payload["email"],)).fetchone()[0] == 0
    created = client.post("/register", data=payload)
    assert created.status_code == 302
    assert created.headers["Location"].endswith("/login")
    assert database.execute("SELECT role FROM users WHERE email = ?", (payload["email"],)).fetchone()[0] == "analyst"
    # The invitation is used now, so a second attempt is refused for it before any account is looked up.
    repeated = client.post("/register", json=payload)
    assert (repeated.status_code, repeated.json["error"]["code"]) == (422, "INVALID_INVITATION")
    assert client.post("/login", data={}).headers["Location"].endswith("/login")
    signed_in = client.post("/login", data=payload)
    assert signed_in.status_code == 302
    assert signed_in.headers["Location"].endswith("/cases")
    assert client.get("/login").headers["Location"].endswith("/cases")
    assert client.post("/logout").status_code == 302
    assert refusal(client.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    assert client.post("/login", json=payload).status_code == 200
    assert client.post("/logout", json={}).status_code == 200


def test_registration_disable_and_password_policy(app, client):
    assert not re_email("invalid")
    assert not re_email("a" * 255 + "@example.test")
    assert not re_email("a @example.test")
    account = {"email": "policy@example.test", "name": "Policy User", "password": "short"}
    assert refusal(client.post("/api/auth/register", json={**account, "invitation_token": "x" * 40})) == (422, "WEAK_PASSWORD")
    # Without an invitation nothing else about the request is examined.
    assert refusal(client.post("/api/auth/register", json=account)) == (403, "REGISTRATION_DISABLED")
    assert refusal(client.post("/api/auth/register", json={})) == (403, "REGISTRATION_DISABLED")


def test_registration_checks_the_invitation_before_any_existing_account(client, invite, monkeypatch):
    import bcrypt

    hashed: list[bytes] = []
    hashpw = bcrypt.hashpw
    monkeypatch.setattr(bcrypt, "hashpw", lambda secret, salt: hashed.append(secret) or hashpw(secret, salt))
    probe = {"name": "Probe", "password": DEMO_LOGIN_VALUE}
    # A made-up token of a valid length says nothing about whether an address has an account, and costs no hashing.
    for address in ("analyst@socify.local", "Analyst@SOCify.Local", "nobody@example.test"):
        refused = client.post("/api/auth/register", json={**probe, "email": address, "invitation_token": "z" * 32})
        assert (refused.status_code, refused.json["error"]["code"]) == (422, "INVALID_INVITATION")
    # A real invitation for another address cannot be used to probe one either.
    token = invite("invitee@example.test")
    refused = client.post("/api/auth/register", json={**probe, "email": "analyst@socify.local", "invitation_token": token})
    assert (refused.status_code, refused.json["error"]["code"]) == (422, "INVALID_INVITATION")
    assert hashed == []


def test_session_revocation_is_immediate(client):
    assert client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}).status_code == 200
    identifier = client.get("/api/auth/sessions").json["items"][0]["id"]
    assert client.delete(f"/api/auth/sessions/{identifier}").status_code == 204
    assert refusal(client.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")


def test_invalid_mfa_and_unreadable_enrollment_fail_closed(client, login_as, database, user_ids):
    login_as("analyst")
    assert refusal(client.post("/api/profile/password", json={})) == (422, "INVALID_PASSWORD_CHANGE")
    assert refusal(client.post("/api/auth/mfa/verify", json={"code": "invalid"})) == (404, "MFA_ENROLLMENT_NOT_FOUND")
    assert refusal(client.delete("/api/auth/mfa", json={})) == (403, "REAUTHENTICATION_FAILED")
    assert client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE}).status_code == 200
    assert refusal(client.post("/api/auth/mfa/verify", json={"code": "invalid"})) == (422, "INVALID_MFA_CODE")
    database.execute("UPDATE mfa_enrollments SET secret_ciphertext = 'invalid-ciphertext', enabled = 1 WHERE user_id = ?", (user_ids["analyst"],))
    assert refusal(client.post("/api/auth/mfa/verify", json={"code": "123456"})) == (409, "MFA_ALREADY_ENABLED")
    client.post("/api/auth/logout", json={})
    # A secret the server cannot read is the server's fault, not a wrong code: its own answer, which names the way in.
    unreadable = client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE, "mfa_code": "123456"})
    assert unreadable.status_code == 409 and unreadable.json["error"]["code"] == "MFA_KEY_MISMATCH"


def test_inactive_account_and_missing_session_are_rejected(app, client, login_as, database, user_ids):
    login_as("analyst")
    database.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_ids["analyst"],))
    assert refusal(client.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    # A browser session naming an account without a recorded server-side session (what login_as used to create).
    with client.session_transaction() as state:
        state.clear()
        state.update(user_id=user_ids["admin"], workspace_id=1, user_role="admin")
    app.config["TESTING"] = False
    assert refusal(client.get("/api/auth/me")) == (401, "AUTHENTICATION_REQUIRED")
    app.config["SESSION_COOKIE_SECURE"] = True
    response = client.get("/nonexistent-page")
    # The router's own 404 for a page that does not exist: it has no error code.
    assert response.status_code == 404
    assert response.headers["Strict-Transport-Security"].startswith("max-age=")
