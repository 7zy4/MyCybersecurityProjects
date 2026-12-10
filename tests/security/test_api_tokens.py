"""API tokens: shown once, stored hashed, limited to declared scopes and their team, revocable, and CSRF-safe."""

import hashlib
import json
from datetime import timedelta

import pytest

from socify.timeutils import utc_now
from tests.conftest import DEMO_LOGIN_VALUE, create_team, issue_session


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def make_token(client, login_as):
    def make(scopes, name="SIEM integration", days=90):
        login_as("soc_manager")
        created = client.post("/api/tokens", json={"name": name, "scopes": scopes, "expires_in_days": days, "current_password": DEMO_LOGIN_VALUE})
        assert created.status_code == 201, created.json
        with client.session_transaction() as state:
            state.clear()
        return created.json

    return make


def test_the_token_is_shown_once_and_only_its_hash_is_stored(client, database, make_token):
    created = make_token(["cases:read"])
    token = created["token"]
    assert token.startswith("socify_pat_") and len(token) == len("socify_pat_") + 43
    row = database.execute("SELECT * FROM api_tokens WHERE id = ?", (created["item"]["id"],)).fetchone()
    assert row["token_hash"] == hashlib.sha256(token.encode()).hexdigest() and token not in json.dumps(dict(row))
    assert created["item"]["display_prefix"] == token[:17] and created["item"]["scopes"] == ["cases:read"]
    assert "token" not in json.dumps(created["item"]).replace("display_prefix", "")


def test_only_managers_manage_tokens(client, login_as):
    login_as("analyst")
    assert client.get("/api/tokens").status_code == 403
    assert client.post("/api/tokens", json={"name": "Mine", "scopes": ["cases:read"]}).status_code == 403
    assert client.delete("/api/tokens/1").status_code == 403


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"name": "ab", "scopes": ["cases:read"]}, "INVALID_TOKEN_REQUEST"),
        ({"name": "Valid name", "scopes": []}, "INVALID_TOKEN_REQUEST"),
        ({"name": "Valid name", "scopes": ["cases:admin"]}, "INVALID_TOKEN_REQUEST"),
        ({"name": "Valid name", "scopes": ["cases:read", "cases:read"]}, "INVALID_TOKEN_REQUEST"),
        ({"name": "Valid name", "scopes": ["cases:read"], "expires_in_days": 0}, "INVALID_TOKEN_REQUEST"),
        ({"name": "Valid name", "scopes": ["cases:read"], "expires_in_days": 400}, "INVALID_TOKEN_REQUEST"),
        ({"name": "Valid name", "scopes": ["cases:read"], "role": "admin"}, "UNKNOWN_FIELDS"),
    ],
)
def test_token_requests_are_validated(client, login_as, body, code):
    login_as("soc_manager")
    response = client.post("/api/tokens", json=body)
    assert response.status_code == 422 and response.json["error"]["code"] == code


def _token_rows(database):
    return database.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0]


def test_issuing_a_token_asks_for_the_managers_password_again(client, database, login_as):
    # A token acts with its scopes for up to a year without a session, so a session alone does not issue one.
    login_as("soc_manager")
    body = {"name": "SIEM integration", "scopes": ["intake:write", "cases:read"], "expires_in_days": 365}
    before = _token_rows(database)
    missing = client.post("/api/tokens", json=body)
    assert (missing.status_code, missing.json["error"]["code"]) == (403, "REAUTHENTICATION_REQUIRED")
    assert _token_rows(database) == before
    issued = client.post("/api/tokens", json={**body, "current_password": DEMO_LOGIN_VALUE})
    assert issued.status_code == 201, issued.json
    assert _token_rows(database) == before + 1


def test_a_wrong_password_counts_toward_the_re_check_limit_and_a_missing_one_does_not(app, client, database, login_as):
    app.config["RATE_LIMIT_REAUTH_ATTEMPTS"] = 2
    login_as("soc_manager")
    body = {"name": "SIEM integration", "scopes": ["cases:read"]}
    before = _token_rows(database)
    for _ in range(3):
        missing = client.post("/api/tokens", json=body)
        assert (missing.status_code, missing.json["error"]["code"]) == (403, "REAUTHENTICATION_REQUIRED")
    wrong = client.post("/api/tokens", json={**body, "current_password": "Not-the-managers-password-2026!"})  # pragma: allowlist secret
    assert (wrong.status_code, wrong.json["error"]["code"]) == (403, "REAUTHENTICATION_FAILED")
    assert wrong.json["error"]["message"] == "كلمة المرور الحالية غير صحيحة"
    limited = client.post("/api/tokens", json={**body, "current_password": "Still-not-the-password-2026!"})  # pragma: allowlist secret
    assert (limited.status_code, limited.json["error"]["code"]) == (429, "REAUTH_RATE_LIMITED")
    assert _token_rows(database) == before


def test_the_active_token_limit_still_holds_with_the_right_password(client, database, login_as, user_ids):
    from socify.api_tokens import MAX_ACTIVE_TOKENS

    expires = (utc_now() + timedelta(days=30)).isoformat().replace("+00:00", "Z")
    for number in range(MAX_ACTIVE_TOKENS):
        database.execute(
            "INSERT INTO api_tokens (workspace_id, user_id, name, token_hash, display_prefix, scopes, created_by, created_at, expires_at) "
            "VALUES (1, ?, ?, ?, 'socify_pat_abcdef', '[\"cases:read\"]', ?, '2026-01-01T00:00:00Z', ?)",
            (user_ids["soc_manager"], f"Token {number}", hashlib.sha256(str(number).encode()).hexdigest(), user_ids["soc_manager"], expires),
        )
    before = _token_rows(database)
    login_as("soc_manager")
    refused = client.post("/api/tokens", json={"name": "One too many", "scopes": ["cases:read"], "current_password": DEMO_LOGIN_VALUE})
    assert (refused.status_code, refused.json["error"]["code"]) == (409, "TOKEN_LIMIT_REACHED")
    assert _token_rows(database) == before


def test_a_token_reaches_only_endpoints_declaring_one_of_its_scopes(client, make_token, autopsy_case):
    reader = make_token(["cases:read"])["token"]
    assert client.get("/api/cases", headers=_bearer(reader)).status_code == 200
    assert client.get(f"/api/cases/{autopsy_case}", headers=_bearer(reader)).status_code == 200
    denied = client.get("/api/audit", headers=_bearer(reader))
    assert denied.status_code == 403 and denied.json["error"]["code"] == "TOKEN_SCOPE_DENIED"
    for path in ("/api/team", "/api/auth/me", "/api/tokens"):
        refused = client.get(path, headers=_bearer(reader))
        assert refused.status_code == 403 and refused.json["error"]["code"] == "TOKEN_NOT_ACCEPTED", path
    minted = client.post("/api/tokens", headers=_bearer(reader), json={"name": "Escalation", "scopes": ["audit:read"]})
    assert minted.status_code == 403


def test_bearer_requests_ignore_cookies_and_need_no_csrf_but_cookie_requests_still_do(app, client, database, make_token, login_as):
    writer = make_token(["cases:write"])
    app.config.update(WTF_CSRF_ENABLED=True)
    created = client.post(
        "/api/cases", headers=_bearer(writer["token"]), json={"title": "Raised by integration", "reason": "alert_review", "objective": "Triage the SIEM alert"}
    )
    assert created.status_code == 201, created.json
    audit = database.execute(
        "SELECT actor_id, details FROM security_audit_logs WHERE action = 'create' AND resource_type = 'case' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    manager = database.execute("SELECT id FROM users WHERE role = 'soc_manager'").fetchone()[0]
    assert audit["actor_id"] == manager and json.loads(audit["details"])["api_token_id"] == writer["item"]["id"]
    login_as("analyst")
    refused = client.post("/api/cases", json={"title": "Cookie without token", "reason": "alert_review", "objective": "Must carry CSRF"})
    assert refused.status_code == 400 and refused.json["error"]["code"] == "CSRF_VALIDATION_FAILED"
    last = database.execute("SELECT last_used_at, last_used_ip FROM api_tokens WHERE id = ?", (writer["item"]["id"],)).fetchone()
    assert last["last_used_at"] and last["last_used_ip"] == "127.0.0.1"


def test_revoked_expired_unknown_tokens_and_inactive_owners_are_refused(client, database, make_token, login_as):
    first, second, third = (make_token(["cases:read"], name=f"Token {index}") for index in range(3))
    login_as("soc_manager")
    assert client.delete(f"/api/tokens/{first['item']['id']}").status_code == 204
    assert client.delete(f"/api/tokens/{first['item']['id']}").status_code == 204
    database.execute(
        "UPDATE api_tokens SET expires_at = ? WHERE id = ?", ((utc_now() - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"), second["item"]["id"])
    )
    with client.session_transaction() as state:
        state.clear()
    for token in (first["token"], second["token"], "socify_pat_" + "A" * 43, "socify_pat_short"):
        refused = client.get("/api/cases", headers=_bearer(token))
        assert refused.status_code == 401 and refused.json["error"]["code"] == "TOKEN_INVALID"
        assert refused.headers["WWW-Authenticate"].startswith("Bearer")
    database.execute("UPDATE users SET is_active = 0 WHERE role = 'soc_manager'")
    assert client.get("/api/cases", headers=_bearer(third["token"])).status_code == 401


def test_wrong_tokens_are_rate_limited_per_address(app, client):
    app.config.update(RATE_LIMIT_SOURCE_KEY_ATTEMPTS=3)
    for _ in range(3):
        assert client.get("/api/cases", headers=_bearer("socify_pat_" + "B" * 43)).status_code == 401
    limited = client.get("/api/cases", headers=_bearer("socify_pat_" + "C" * 43))
    assert limited.status_code == 429 and limited.json["error"]["code"] == "TOKEN_RATE_LIMITED"


def test_a_token_stays_inside_its_team(app, client, database, make_token):
    other_manager = create_team(app, "owner@other-team.example.test", "Other Owner", "Other Team", DEMO_LOGIN_VALUE)
    workspace = database.execute("SELECT workspace_id FROM users WHERE id = ?", (other_manager,)).fetchone()[0]
    with client.session_transaction() as state:
        state.update(user_id=other_manager, workspace_id=workspace, user_role="soc_manager", session_id=issue_session(app, other_manager, workspace))
    foreign_case = client.post("/api/cases", json={"title": "Other team case", "reason": "alert_review", "objective": "Not visible elsewhere"}).json["id"]
    foreign = client.post("/api/tokens", json={"name": "Other team token", "scopes": ["cases:read"], "current_password": DEMO_LOGIN_VALUE})
    foreign_token = foreign.json["item"]["id"]
    with client.session_transaction() as state:
        state.clear()
    token = make_token(["cases:read"])["token"]
    assert client.get(f"/api/cases/{foreign_case}", headers=_bearer(token)).status_code == 404
    assert foreign_case not in [item["id"] for item in client.get("/api/cases", headers=_bearer(token)).json["items"]]
    manager = database.execute("SELECT id FROM users WHERE email = 'manager@socify.local'").fetchone()[0]
    with client.session_transaction() as state:
        state.update(user_id=manager, workspace_id=1, user_role="soc_manager", session_id=issue_session(app, manager, 1))
    assert client.delete(f"/api/tokens/{foreign_token}").status_code == 404
    assert foreign_token not in [item["id"] for item in client.get("/api/tokens").json["items"]]


def test_a_managers_token_from_before_the_mfa_rule_is_refused_until_the_account_has_mfa(app, client, database, make_token, user_ids):
    reader = make_token(["cases:read"])["token"]
    assert client.get("/api/cases", headers=_bearer(reader)).status_code == 200
    app.config.update(REQUIRE_MFA_FOR_MANAGERS=True)
    refused = client.get("/api/cases", headers=_bearer(reader))
    assert (refused.status_code, refused.json["error"]["code"]) == (403, "MFA_ENROLMENT_REQUIRED")
    assert refused.json["error"]["details"] == {"restriction": "mfa_enrolment"}
    database.execute(
        "INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at) VALUES (?, 'x', 1, '2026-11-22T00:00:00Z')", (user_ids["soc_manager"],)
    )
    assert client.get("/api/cases", headers=_bearer(reader)).status_code == 200
