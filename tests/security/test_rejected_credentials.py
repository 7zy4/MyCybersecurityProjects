"""What a team learns about refused credentials. A wrong password at a re-check is recorded once, wherever it was asked
for; a wrong ingest key, signature or a revoked API token sent to one of the team's endpoints is recorded once per
endpoint and address in each sign-in window; a sign-out replayed after its session ended records nothing; wrong metrics
tokens are limited and logged; and the request log never writes a path's control characters as they are."""

import hashlib
import hmac
import json
import logging
import re
import secrets
import time

from socify.security import totp_code
from tests.conftest import DEMO_LOGIN_VALUE, refusal


def _audits(database, action, resource=None):
    return database.execute(
        "SELECT resource_type, resource_id, result, workspace_id, details FROM security_audit_logs WHERE action = ? AND (? IS NULL OR resource_type = ?) ORDER BY id",
        (action, resource, resource),
    ).fetchall()


def test_a_wrong_password_at_any_re_check_is_recorded_once_with_the_path(client, login_as, database, user_ids):
    login_as("analyst")
    wrong = client.post("/api/profile/password", json={"current_password": "Not-The-Password-77", "new_password": "Granite-Harbor-Lantern-2026!"})
    assert wrong.status_code == 403 and wrong.json["error"]["code"] == "CURRENT_PASSWORD_INCORRECT"
    enrol = client.post("/api/auth/mfa/enroll", json={"current_password": "Not-The-Password-77"})
    assert refusal(enrol) == (403, "REAUTHENTICATION_FAILED")
    secret = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE}).json["secret"]
    code = "000000" if totp_code(secret) != "000000" else "111111"
    assert refusal(client.post("/api/auth/mfa/verify", json={"code": code})) == (422, "INVALID_MFA_CODE")
    rows = _audits(database, "reauthentication_failed")
    assert [(row["resource_type"], row["resource_id"], row["result"], json.loads(row["details"])["path"]) for row in rows] == [
        ("auth", str(user_ids["analyst"]), "denied", "/api/profile/password"),
        ("auth", str(user_ids["analyst"]), "denied", "/api/auth/mfa/enroll"),
        ("auth", str(user_ids["analyst"]), "denied", "/api/auth/mfa/verify"),
    ]
    # No second record of the same refusal under another action.
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE result = 'denied' AND action IN ('password_change', 'verify')").fetchone()[0] == 0


def test_a_wrong_ingest_key_is_recorded_for_the_team_once_per_window(app, client, login_as, database):
    login_as("soc_manager")
    created = client.post("/api/sources", json={"name": "Edge syslog", "type": "http", "generate_ingest_key": True})
    assert created.status_code == 201, created.json
    source = created.json["id"]
    with client.session_transaction() as state:
        state.clear()
    for _ in range(3):
        refused = client.post(f"/api/sources/{source}/ingest", data=b"{}", headers={"X-SOCify-Source-Key": "wrong-" + secrets.token_urlsafe(16)})
        assert refusal(refused) == (401, "INVALID_SOURCE_KEY")
    rows = _audits(database, "credential_rejected", "source")
    assert [(row["resource_id"], row["result"], row["workspace_id"]) for row in rows] == [(str(source), "denied", 1)]
    # A source number that does not exist belongs to no team: nothing is recorded anywhere.
    assert refusal(client.post("/api/sources/999999/ingest", data=b"{}", headers={"X-SOCify-Source-Key": "wrong"})) == (401, "INVALID_SOURCE_KEY")
    assert len(_audits(database, "credential_rejected")) == 1
    # Once the window has passed, the next wrong key is recorded again.
    database.execute("UPDATE security_audit_logs SET created_at = '2020-01-01T00:00:00.000000Z' WHERE action = 'credential_rejected'")
    assert refusal(client.post(f"/api/sources/{source}/ingest", data=b"{}", headers={"X-SOCify-Source-Key": "wrong-again"})) == (401, "INVALID_SOURCE_KEY")
    assert len(_audits(database, "credential_rejected", "source")) == 2


def test_a_bad_intake_signature_is_recorded_for_the_team_once_per_window(client, login_as, database):
    login_as("soc_manager")
    created = client.post("/api/intake/integrations", json={"kind": "generic", "name": "EDR intake", "auth_mode": "hmac"})
    assert created.status_code == 201, created.json
    with client.session_transaction() as state:
        state.clear()
    body = b'{"alerts": []}'
    for _ in range(2):
        stamp = str(int(time.time()))
        signature = hmac.new(b"not-the-secret", stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        headers = {"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}", "Content-Type": "application/json"}
        assert refusal(client.post(created.json["item"]["endpoint"], data=body, headers=headers)) == (401, "INTAKE_AUTHENTICATION_FAILED")
    rows = _audits(database, "credential_rejected", "intake_integration")
    assert [(row["resource_id"], row["workspace_id"]) for row in rows] == [(str(created.json["item"]["id"]), 1)]


def test_a_revoked_or_expired_api_token_is_recorded_for_its_team(client, login_as, database):
    login_as("soc_manager")
    tokens = []
    for name in ("Old SIEM export", "Expired SIEM export"):
        made = client.post("/api/tokens", json={"name": name, "scopes": ["audit:read"], "expires_in_days": 30, "current_password": DEMO_LOGIN_VALUE})
        assert made.status_code == 201, made.json
        tokens.append(made.json)
    assert client.delete(f"/api/tokens/{tokens[0]['item']['id']}").status_code == 204
    database.execute("UPDATE api_tokens SET expires_at = '2020-01-01T00:00:00.000000Z' WHERE id = ?", (tokens[1]["item"]["id"],))
    machine = client.application.test_client()
    for made in tokens:
        for _ in range(2):
            assert refusal(machine.get("/api/audit", headers={"Authorization": f"Bearer {made['token']}"})) == (401, "TOKEN_INVALID")
    unknown = "socify_pat_" + secrets.token_urlsafe(32)[:43]
    assert refusal(machine.get("/api/audit", headers={"Authorization": f"Bearer {unknown}"})) == (401, "TOKEN_INVALID")
    rows = _audits(database, "credential_rejected", "api_token")
    assert [(row["resource_id"], json.loads(row["details"])) for row in rows] == [
        (str(tokens[0]["item"]["id"]), {"state": "revoked"}),
        (str(tokens[1]["item"]["id"]), {"state": "expired"}),
    ]


def test_a_sign_out_replayed_after_its_session_ended_records_nothing(app, client, login_as, database, user_ids):
    login_as("analyst")
    with client.session_transaction() as state:
        replayed = dict(state)
    assert client.post("/api/auth/logout", json={}).status_code == 200
    # The same cookie sent again: the session has ended, so there is no second sign-out to record.
    with client.session_transaction() as state:
        state.update(replayed)
    assert client.post("/api/auth/logout", json={}).status_code == 200
    logouts = database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'logout' AND actor_id = ?", (user_ids["analyst"],)).fetchone()[0]
    assert logouts == 1


def test_wrong_metrics_tokens_are_limited_per_address_and_logged(app, client, caplog):
    app.config.update(METRICS_TOKEN=secrets.token_urlsafe(32), RATE_LIMIT_SOURCE_KEY_ATTEMPTS=3)
    with caplog.at_level(logging.WARNING, logger="socify"):
        for _ in range(3):
            assert refusal(client.get("/health/metrics", headers={"Authorization": "Bearer wrong"})) == (401, "METRICS_TOKEN_REQUIRED")
    warnings = [record.getMessage() for record in caplog.records if record.name == "socify" and record.levelno == logging.WARNING]
    assert warnings == ["metrics: refused a request without the metrics token from 127.0.0.1"] * 3
    limited = client.get("/health/metrics", headers={"Authorization": f"Bearer {app.config['METRICS_TOKEN']}"})
    assert limited.status_code == 429 and limited.json["error"]["code"] == "METRICS_RATE_LIMITED"


def test_the_request_log_encodes_control_characters_in_the_path(client, caplog):
    with caplog.at_level(logging.INFO):
        client.get("/api/unknown%0Arequest%20method=GET%20path=/forged%09tab")
    lines = [record.getMessage() for record in caplog.records if record.name == "socify" and record.getMessage().startswith("request ")]
    assert len(lines) == 1 and "\n" not in lines[0] and "\t" not in lines[0]
    # The line break and spaces stay encoded, so the path cannot start a forged line or a forged field.
    assert re.match(r"request method=GET path=/api/unknown%0Arequest%20method=GET%20path=/forged%09tab status=404 ", lines[0]), lines[0]


def test_a_key_sent_to_a_paused_or_retired_source_is_still_recorded_with_its_state(client, login_as, database):
    login_as("soc_manager")
    sources = []
    for name in ("Paused syslog", "Retired syslog"):
        created = client.post("/api/sources", json={"name": name, "type": "http", "generate_ingest_key": True})
        assert created.status_code == 201, created.json
        sources.append(created.json)
    assert client.patch(f"/api/sources/{sources[0]['id']}", json={"is_active": False}).status_code == 200
    assert client.post(f"/api/sources/{sources[1]['id']}/retire").status_code == 200
    with client.session_transaction() as state:
        state.clear()
    for source in sources:
        refused = client.post(f"/api/sources/{source['id']}/ingest", data=b"{}", headers={"X-SOCify-Source-Key": source["ingest_key"]})
        assert (refused.status_code, refused.json["error"]["code"]) == (401, "INVALID_SOURCE_KEY")
    rows = _audits(database, "credential_rejected", "source")
    assert [(row["resource_id"], row["workspace_id"], json.loads(row["details"])) for row in rows] == [
        (str(sources[0]["id"]), 1, {"state": "paused"}),
        (str(sources[1]["id"]), 1, {"state": "retired"}),
    ]
    # A team switched off hears nothing.
    database.execute("UPDATE workspaces SET is_active = 0 WHERE id = 1")
    database.execute("UPDATE security_audit_logs SET created_at = '2020-01-01T00:00:00.000000Z' WHERE action = 'credential_rejected'")
    assert refusal(client.post(f"/api/sources/{sources[0]['id']}/ingest", data=b"{}", headers={"X-SOCify-Source-Key": "wrong"})) == (401, "INVALID_SOURCE_KEY")
    assert len(_audits(database, "credential_rejected", "source")) == 2


def test_a_signature_sent_to_a_disabled_or_retired_integration_is_still_recorded_with_its_state(client, login_as, database):
    login_as("soc_manager")
    made = []
    for name in ("Disabled EDR intake", "Retired EDR intake"):
        created = client.post("/api/intake/integrations", json={"kind": "generic", "name": name, "auth_mode": "hmac"})
        assert created.status_code == 201, created.json
        made.append(created.json["item"])
    assert client.patch(f"/api/intake/integrations/{made[0]['id']}", json={"enabled": False}).status_code == 200
    assert client.post(f"/api/intake/integrations/{made[1]['id']}/retire").status_code == 200
    with client.session_transaction() as state:
        state.clear()
    body = b'{"alerts": []}'
    for item in made:
        stamp = str(int(time.time()))
        signature = hmac.new(b"not-the-secret", stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        headers = {"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}", "Content-Type": "application/json"}
        assert refusal(client.post(item["endpoint"], data=body, headers=headers)) == (401, "INTAKE_AUTHENTICATION_FAILED")
    rows = _audits(database, "credential_rejected", "intake_integration")
    assert [(row["resource_id"], row["workspace_id"], json.loads(row["details"])) for row in rows] == [
        (str(made[0]["id"]), 1, {"state": "disabled"}),
        (str(made[1]["id"]), 1, {"state": "retired"}),
    ]
