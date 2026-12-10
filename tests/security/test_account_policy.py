"""The account policy holds a signed-in session to the routes that settle it: a password the server operator set is
replaced by its owner, and with SOCIFY_REQUIRE_MFA_FOR_MANAGERS=1 a manager or administrator enrols in MFA, before
anything else is reached. Every registered route is walked, so a route added later cannot slip past the check."""

import json
import logging

import pytest

from socify import log_startup_notices
from socify.account_policy import MFA_ENROLMENT, SESSION_ENDPOINTS, SETTLING_ENDPOINTS, TEMPORARY_CREDENTIAL
from socify.security import totp_code
from tests.conftest import DEMO_LOGIN_VALUE, create_team
from tests.security import test_mssp_isolation as isolation
from tests.security.test_mssp_isolation import PASSWORD, _grant, _sign_in

# The provider and client teams of the isolation tests, shared as the same fixture.
mssp_setup = isolation.mssp_setup

# Free of every demo account's name, address and team, which a password may not contain.
NEW_PASSWORD = "Granite-Harbor-Lantern-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential
REFUSAL_CODES = {TEMPORARY_CREDENTIAL: "PASSWORD_CHANGE_REQUIRED", MFA_ENROLMENT: "MFA_ENROLMENT_REQUIRED"}


def _routes(app):
    """Every route and method of the application, its identifiers filled in, except static files and health checks."""
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static" or rule.endpoint.startswith("platform.health_"):
            continue
        built = rule.build({name: 1 for name in rule.arguments})
        assert built is not None, rule
        for method in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
            yield rule.endpoint, method, built[1]


def _hold(app, database, user_ids, kind):
    """Sign a demo account in under ``kind`` and return its role."""
    if kind == TEMPORARY_CREDENTIAL:
        database.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (user_ids["analyst"],))
        return "analyst"
    app.config.update(REQUIRE_MFA_FOR_MANAGERS=True)
    return "soc_manager"


@pytest.mark.parametrize("kind", [TEMPORARY_CREDENTIAL, MFA_ENROLMENT])
def test_a_held_session_reaches_only_the_routes_that_settle_it(app, client, login_as, database, user_ids, kind):
    login_as(_hold(app, database, user_ids, kind))
    reachable = SESSION_ENDPOINTS | SETTLING_ENDPOINTS[kind]
    walked = 0
    for endpoint, method, path in _routes(app):
        if endpoint in reachable or (endpoint == "ui.dashboard" and path == "/profile"):
            continue
        response = client.open(path, method=method) if method == "GET" else client.open(path, method=method, json={})
        if method == "GET" and not path.startswith("/api/"):
            # A page leads to the profile page, where both conditions are settled.
            assert response.status_code == 302 and response.headers["Location"].endswith("/profile"), (method, path, response.status_code)
        else:
            assert response.status_code == 403, (method, path, response.status_code)
            assert response.json["error"]["code"] == REFUSAL_CODES[kind], (method, path)
            assert response.json["error"]["details"] == {"restriction": kind}, (method, path)
        walked += 1
    assert walked > 200
    # What settles the condition, and the person's own identity and sessions, stay open.
    assert client.get("/profile").status_code == 200
    me = client.get("/api/auth/me")
    assert me.status_code == 200 and me.json["session_restriction"] == kind
    assert client.get("/api/auth/sessions").status_code == 200
    if kind == MFA_ENROLMENT:
        assert client.get("/api/auth/mfa/status").status_code == 200
    else:
        assert client.post("/api/profile/password", json={}).json["error"]["code"] == "INVALID_PASSWORD_CHANGE"
    assert client.post("/api/auth/logout", json={}).status_code == 200


def test_a_temporary_password_is_replaced_by_its_owner_before_any_work(client, database, user_ids):
    database.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (user_ids["analyst"],))
    signed_in = client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE})
    assert signed_in.status_code == 200 and signed_in.json["session_restriction"] == TEMPORARY_CREDENTIAL
    refused = client.get("/api/cases")
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"
    page = client.get("/cases")
    assert page.status_code == 302 and page.headers["Location"].endswith("/profile")
    # Keeping the temporary password is refused: the operator who set it knows it.
    kept = client.post("/api/profile/password", json={"current_password": DEMO_LOGIN_VALUE, "new_password": DEMO_LOGIN_VALUE})
    assert kept.status_code == 422 and kept.json["error"]["code"] == "INVALID_PASSWORD_CHANGE"
    changed = client.post("/api/profile/password", json={"current_password": DEMO_LOGIN_VALUE, "new_password": NEW_PASSWORD})
    assert changed.status_code == 200, changed.json
    assert database.execute("SELECT must_change_password FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == 0
    details = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'password_change' AND resource_type = 'user' AND resource_id = ? ORDER BY id DESC",
        (str(user_ids["analyst"]),),
    ).fetchone()[0]
    assert json.loads(details)["temporary_replaced"] is True
    assert client.get("/api/auth/me").json["session_restriction"] is None
    assert client.get("/api/cases").status_code == 200


def test_with_both_conditions_the_password_comes_first_then_mfa_which_stays_on(app, client, database, user_ids):
    app.config.update(REQUIRE_MFA_FOR_MANAGERS=True)
    database.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (user_ids["soc_manager"],))
    signed_in = client.post("/api/auth/login", json={"email": "manager@socify.local", "password": DEMO_LOGIN_VALUE})
    assert signed_in.status_code == 200 and signed_in.json["session_restriction"] == TEMPORARY_CREDENTIAL
    # Enrolment starts with the password, which must be the person's own by then.
    early = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE})
    assert early.status_code == 403 and early.json["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"
    assert client.post("/api/profile/password", json={"current_password": DEMO_LOGIN_VALUE, "new_password": NEW_PASSWORD}).status_code == 200
    assert client.get("/api/auth/me").json["session_restriction"] == MFA_ENROLMENT
    held = client.get("/api/cases")
    assert held.status_code == 403 and held.json["error"]["code"] == "MFA_ENROLMENT_REQUIRED"
    secret = client.post("/api/auth/mfa/enroll", json={"current_password": NEW_PASSWORD}).json["secret"]
    verified = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)})
    assert verified.status_code == 200, verified.json
    assert client.get("/api/auth/me").json["session_restriction"] is None
    assert client.get("/api/cases").status_code == 200
    # The server requires MFA of managers, so this account cannot turn it off, even with a valid recovery code.
    removed = client.delete("/api/auth/mfa", json={"current_password": NEW_PASSWORD, "code": verified.json["backup_codes"][0]})
    assert removed.status_code == 409 and removed.json["error"]["code"] == "MFA_REQUIRED_FOR_ROLE"
    status = client.get("/api/auth/mfa/status").json
    assert status["enabled"] is True and status["recovery_codes_remaining"] == 10


def test_without_the_setting_a_manager_without_mfa_is_not_held(client, login_as):
    login_as("soc_manager")
    assert client.get("/api/auth/me").json["session_restriction"] is None
    assert client.get("/api/cases").status_code == 200


def test_an_api_token_is_no_session_and_is_not_held(client, login_as, database, user_ids):
    login_as("soc_manager")
    created = client.post(
        "/api/tokens", json={"name": "SIEM audit export", "scopes": ["audit:read"], "expires_in_days": 30, "current_password": DEMO_LOGIN_VALUE}
    )
    assert created.status_code == 201, created.json
    database.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (user_ids["soc_manager"],))
    assert client.get("/api/audit").json["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"
    machine = client.application.test_client()
    assert machine.get("/api/audit", headers={"Authorization": f"Bearer {created.json['token']}"}).status_code == 200


def test_a_held_home_session_cannot_enter_a_client_team(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup).status_code == 201
    database.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (mssp_setup["analyst"],))
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    refused = client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"


def test_a_manager_grant_in_a_client_needs_mfa_on_the_home_account(app, client, mssp_setup, database):
    assert _grant(client, app, mssp_setup, role="soc_manager").status_code == 201
    app.config.update(REQUIRE_MFA_FOR_MANAGERS=True)
    # The person is a responder at home, so the home session is not held; managing the client is what needs MFA.
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.get("/api/auth/me").json["session_restriction"] is None
    refused = client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "MFA_ENROLMENT_REQUIRED"
    assert refused.json["error"]["details"] == {"restriction": MFA_ENROLMENT}
    secret = client.post("/api/auth/mfa/enroll", json={"current_password": PASSWORD}).json["secret"]
    assert client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)}).status_code == 200
    switched = client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert switched.status_code == 200 and switched.json["acting"]["role"] == "soc_manager"
    # The linked account is entered from the home session and has no MFA of its own: it is not held.
    assert client.get("/api/auth/me").json["session_restriction"] is None


def test_the_web_service_warns_about_settings_that_leave_a_gap(app, caplog):
    connectors = {
        "edge-fw": {"kind": "webhook", "actions": ["block_indicator"], "teams": None},
        "lab-fw": {"kind": "webhook", "actions": ["block_indicator"], "teams": frozenset({1})},
    }
    app.config.update(ENV_NAME="production", REQUIRE_MFA_FOR_MANAGERS=False, CONTAINMENT_CONNECTORS=connectors)
    with caplog.at_level(logging.WARNING, logger="socify"):
        log_startup_notices(app)
    messages = [record.getMessage() for record in caplog.records if record.name == "socify"]
    # One team: an unbound connector is offered to it, so only the MFA setting is mentioned.
    assert len(messages) == 1 and messages[0].startswith("SOCIFY_REQUIRE_MFA_FOR_MANAGERS is off")
    caplog.clear()
    create_team(app, "lead@second-team.test", "Second Lead", "Second team", PASSWORD)
    app.config.update(REQUIRE_MFA_FOR_MANAGERS=True)
    with caplog.at_level(logging.WARNING, logger="socify"):
        log_startup_notices(app)
    messages = [record.getMessage() for record in caplog.records if record.name == "socify"]
    assert len(messages) == 1 and messages[0].startswith("SOCIFY_CONTAINMENT_CONNECTORS: edge-fw bound to no team"), messages
    assert "lab-fw" not in messages[0] and "2 active teams" in messages[0]
    caplog.clear()
    app.config.update(ENV_NAME="development", REQUIRE_MFA_FOR_MANAGERS=False, CONTAINMENT_CONNECTORS={"lab-fw": connectors["lab-fw"]})
    with caplog.at_level(logging.WARNING, logger="socify"):
        log_startup_notices(app)
    assert [record for record in caplog.records if record.name == "socify"] == []
