"""Edge cases at the application's boundaries: what a session records when it ends, searches that take wildcards as
letters, a password re-check counted once, invitations that hand out management, data the current key cannot open,
a delivery attempt that outlived its lease, one account per address, and hosts a production server never trusts."""

import hashlib
import hmac
import json
import sqlite3
import time
from datetime import timedelta

import pytest

from socify.config import build_config
from socify.outbox import claim, connect_outbox, enqueue, finish
from socify.security import totp_code
from socify.timeutils import utc_now
from tests.conftest import DEMO_LOGIN_VALUE

CASE = {"reason": "alert_review", "objective": "Establish impact from retained evidence"}


def _attempts(database) -> int:
    return int(database.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0])


def _wrong_code(secret: str) -> str:
    """A six-digit code that no TOTP step near now accepts, so a wrong-code check never depends on chance."""
    now = int(time.time())
    accepted = {totp_code(secret, now + step * 30) for step in range(-2, 3)}
    return next(code for code in ("000000", "111111", "222222", "333333", "444444", "555555") if code not in accepted)


def test_signing_out_records_why_the_session_ended(client, login_as, database, user_ids):
    login_as("analyst")
    assert client.post("/api/auth/logout").status_code == 200
    reasons = {
        row[0] for row in database.execute("SELECT revoked_reason FROM auth_sessions WHERE user_id = ? AND revoked_at IS NOT NULL", (user_ids["analyst"],))
    }
    assert reasons == {"logout"}


@pytest.mark.parametrize("query", ["%", "_", "\\"])
def test_case_search_reads_wildcards_as_letters(autopsy_case, client, query):
    # The case's reference and title hold none of the three characters, so a wildcard read as one would find it.
    everything = client.get("/api/cases").json
    found = client.get("/api/cases", query_string={"q": query}).json
    assert everything["total"] > 0
    assert found["total"] == 0, found["items"][:3]


def test_a_case_number_past_the_database_range_is_an_unknown_case(client, login_as):
    login_as("analyst")
    answer = client.get("/cases/99999999999999999999999")
    assert answer.status_code == 404


@pytest.mark.parametrize("accent", [0, False, [], {}])
def test_the_report_accent_is_a_colour_or_empty(client, login_as, accent):
    login_as("soc_manager")
    assert client.put("/api/team/branding", json={"accent": accent}).status_code == 422
    assert client.put("/api/team/branding", json={"accent": ""}).status_code == 200


def test_a_manager_invitation_needs_the_managers_password(client, login_as, database):
    login_as("soc_manager")
    body = {"email": "lead@example.test", "role": "soc_manager"}
    refused = client.post("/api/team/invitations", json=body)
    assert refused.status_code == 403 and refused.json["error"]["code"] == "REAUTHENTICATION_REQUIRED"
    before = _attempts(database)
    wrong = client.post("/api/team/invitations", json={**body, "current_password": "not-the-password"})
    assert wrong.status_code == 403 and wrong.json["error"]["code"] == "REAUTHENTICATION_FAILED"
    # One wrong password is one counted attempt, not two.
    assert _attempts(database) == before + 1
    assert client.post("/api/team/invitations", json={**body, "current_password": DEMO_LOGIN_VALUE}).status_code == 201
    assert client.post("/api/team/invitations", json={"email": "analyst-two@example.test", "role": "analyst"}).status_code == 201


def test_a_new_invitation_ends_the_earlier_ones_for_that_address(client, login_as, database):
    login_as("soc_manager")
    for role in ("analyst", "l1_analyst"):
        assert client.post("/api/team/invitations", json={"email": "Repeat@Example.test", "role": role}).status_code == 201
    now = utc_now().isoformat().replace("+00:00", "Z")
    live = database.execute(
        "SELECT role FROM team_invitations WHERE email = 'repeat@example.test' AND consumed_at IS NULL AND expires_at > ?", (now,)
    ).fetchall()
    assert [row[0] for row in live] == ["l1_analyst"]


def test_a_wrong_enrollment_code_is_counted_once(client, login_as, database):
    login_as("analyst")
    enrolled = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE})
    assert enrolled.status_code == 200
    before = _attempts(database)
    answer = client.post("/api/auth/mfa/verify", json={"code": _wrong_code(enrolled.json["secret"])})
    assert answer.status_code == 422 and answer.json["error"]["code"] == "INVALID_MFA_CODE"
    assert _attempts(database) == before + 1


def test_adding_a_watched_value_again_is_audited(client, login_as, database):
    login_as("analyst")
    body = {"indicator_type": "domain", "value": "watched.example", "severity": "medium"}
    # The first request adds the value; the second finds it watched and updates it.
    added = client.post("/api/watchlist", json=body)
    assert (added.status_code, added.json.get("duplicate")) == (201, None), added.json
    again = client.post("/api/watchlist", json={**body, "severity": "critical"})
    assert (again.status_code, again.json["duplicate"]) == (200, True), again.json
    rows = database.execute("SELECT details FROM security_audit_logs WHERE resource_type = 'watchlist' AND action = 'update'").fetchall()
    details = [json.loads(row[0]) for row in rows]
    assert any(item.get("previous_severity") == "medium" and item.get("severity") == "critical" for item in details), details


def _alert(client, login_as):
    login_as("soc_manager")
    created = client.post("/api/intake/integrations", json={"kind": "generic", "name": "Lab SIEM", "auth_mode": "hmac"}).json
    with client.session_transaction() as state:
        state.clear()
    raw = json.dumps({"alerts": [{"id": "key-1", "title": "Beacon from WS-7", "severity": "high", "time": "2026-11-30T10:00:00Z"}]}).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(created["hmac_secret"].encode(), stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
    answer = client.post(
        created["item"]["endpoint"],
        data=raw,
        headers={"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}", "Content-Type": "application/json"},
    )
    assert answer.status_code == 202, answer.json
    return answer.json["items"][0]["id"]


def test_an_alert_the_current_key_cannot_open_is_shown_and_refused_plainly(app, client, login_as):
    alert_id = _alert(client, login_as)
    app.config["CREDENTIAL_KEY"] = "a-different-credential-key"
    login_as("soc_manager")
    view = client.get(f"/api/intake/alerts/{alert_id}")
    assert view.status_code == 200 and view.json["raw_unreadable"] is True
    answer = client.post(f"/api/intake/alerts/{alert_id}/case", json={})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "INTAKE_PAYLOAD_UNREADABLE"


def test_an_attempt_that_outlived_its_lease_does_not_record_over_the_next(app, tmp_path):
    path = str(tmp_path / "outbox" / "outbox.db")
    app.config.update(EGRESS_ENABLED=True, OUTBOX_DATABASE=path)
    connection = connect_outbox(path)
    try:
        with app.app_context():
            message_id = enqueue(1, "webhook", "ops", {"event": "case_assigned", "case": "CASE-1"})
        first = claim(connection, lease_seconds=60)
        past = (utc_now() - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        connection.execute("UPDATE outbox_messages SET lease_expires_at = ? WHERE id = ?", (past, message_id))
        second = claim(connection, lease_seconds=60)
        assert second["id"] == message_id and int(second["attempts"]) == int(first["attempts"]) + 1
        assert finish(connection, first, sent=False, max_attempts=5, error="late") == "superseded"
        assert finish(connection, second, sent=True, max_attempts=5) == "sent"
        assert [row[0] for row in connection.execute("SELECT outcome FROM outbox_results WHERE message_id = ?", (message_id,))] == ["sent"]
    finally:
        connection.close()


def test_one_account_per_address_whatever_the_letter_case(database):
    email = database.execute("SELECT email FROM users WHERE role = 'analyst'").fetchone()[0]
    columns = database.execute("SELECT name, password_hash, role, workspace_id FROM users WHERE role = 'analyst'").fetchone()
    with pytest.raises(sqlite3.IntegrityError):
        database.execute("INSERT INTO users (email, name, password_hash, role, workspace_id) VALUES (?, ?, ?, ?, ?)", (email.upper(), *columns))


@pytest.mark.parametrize(("environment", "trusted"), [("development", True), ("test", False), ("production", False)])
def test_a_codespace_address_is_trusted_for_a_development_trial_only(monkeypatch, environment, trusted):
    # Only what the test sets: hosts, port or transport left in the environment by the shell would change the answer.
    for name in ("SOCIFY_TRUSTED_HOSTS", "SOCIFY_PORT", "SOCIFY_HTTPS", "SOCIFY_CREDENTIAL_KEY_PREVIOUS", "SOCIFY_METRICS_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SOCIFY_ENV", environment)
    monkeypatch.setenv("SOCIFY_SECRET_KEY", "s" * 48)
    monkeypatch.setenv("SOCIFY_CREDENTIAL_KEY", "c" * 48)
    monkeypatch.setenv("SOCIFY_ALLOW_PLAIN_HTTP", "1")
    monkeypatch.setenv("CODESPACE_NAME", "trial-space")
    hosts = build_config().get("TRUSTED_HOSTS") or []
    assert any(str(host).endswith(".app.github.dev") for host in hosts) is trusted


def test_the_bell_counts_unread_notifications_the_same_way_in_the_list_and_the_poll(client, login_as, database, user_ids):
    analyst = user_ids["analyst"]
    stamp = utc_now().isoformat().replace("+00:00", "Z")
    rows = [(1, analyst, "case_assigned", stamp, None)]
    # More read notifications arrive afterwards than one scan reads: the older unread one still counts.
    rows += [(1, analyst, "case_assigned", stamp, stamp) for _ in range(120)]
    database.executemany("INSERT INTO notifications (workspace_id, user_id, kind, created_at, read_at) VALUES (?, ?, ?, ?, ?)", rows)
    login_as("analyst")
    listed = client.get("/api/notifications").json
    polled = client.get("/api/notifications/unread").json
    assert len(listed["items"]) == 30
    assert listed["unread"] == polled["unread"] >= 1


def test_production_keys_are_measured_without_surrounding_spaces(monkeypatch):
    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setenv("SOCIFY_SECRET_KEY", "s" * 20 + " " * 20)
    monkeypatch.setenv("SOCIFY_CREDENTIAL_KEY", "c" * 48)
    with pytest.raises(RuntimeError, match="SOCIFY_SECRET_KEY must be at least"):
        build_config()


def test_an_administrator_resets_no_mfa_of_their_own_from_the_admin_page(client, login_as, user_ids):
    login_as("admin")
    answer = client.delete(f"/api/admin/users/{user_ids['admin']}/mfa", json={"reason": "Lost my authenticator device"})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "SELF_MFA_RESET_DENIED"


def test_the_last_administrator_and_the_last_manager_are_refused_by_their_own_codes(client, login_as, database, user_ids):
    login_as("admin")
    # The team still has its SOC manager, so only the administrator rule refuses this.
    answer = client.patch(f"/api/admin/users/{user_ids['admin']}", json={"role": "auditor"})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "LAST_ADMIN"
    database.execute("UPDATE users SET is_active = 0 WHERE workspace_id = 1 AND role IN ('admin', 'soc_manager') AND id != ?", (user_ids["soc_manager"],))
    login_as("soc_manager")
    answer = client.patch(f"/api/team/members/{user_ids['soc_manager']}", json={"role": "l1_analyst"})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "LAST_MANAGER"


def test_a_switched_off_team_signs_nobody_in_uses_no_code_and_accepts_no_batch(client, login_as, database, user_ids):
    login_as("analyst")
    enrolled = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE}).json
    backup = client.post("/api/auth/mfa/verify", json={"code": totp_code(enrolled["secret"])}).json["backup_codes"]
    login_as("admin")
    source = client.post("/api/sources", json={"name": "Identity gateway", "type": "http", "generate_ingest_key": True}).json
    login_as("analyst")
    database.execute("UPDATE workspaces SET is_active = 0 WHERE id = 1")
    assert client.get("/api/auth/me").status_code == 401
    credentials = {"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}
    # The right password answers as a wrong one: no second step that would confirm the account and its MFA.
    for attempt in (credentials, {**credentials, "mfa_code": backup[0]}):
        answer = client.post("/api/auth/login", json=attempt)
        assert answer.status_code == 401 and answer.json["error"]["code"] == "INVALID_CREDENTIALS"
    unused = database.execute("SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id = ? AND consumed_at IS NULL", (user_ids["analyst"],)).fetchone()[0]
    assert unused == len(backup)
    delivered = client.post(f"/api/sources/{source['id']}/ingest", headers={"X-SOCify-Source-Key": source["ingest_key"]}, json={"events": [{"title": "Late"}]})
    assert delivered.status_code == 401 and delivered.json["error"]["code"] == "INVALID_SOURCE_KEY"


def test_opening_a_case_for_someone_else_needs_cases_assign(client, login_as, database, user_ids):
    login_as("analyst")
    refused = client.post("/api/cases", json={"title": "Phishing triage", **CASE, "assignee": user_ids["soc_manager"]})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PERMISSION_DENIED"
    assert client.post("/api/cases", json={"title": "Phishing triage", **CASE, "assigned_to": user_ids["soc_manager"]}).status_code == 422
    own = client.post("/api/cases", json={"title": "Phishing triage", **CASE, "severity": "critical"})
    assert own.status_code == 201
    # A critical case starts urgent unless the request names a priority.
    row = database.execute("SELECT assignee, priority FROM incident_cases WHERE id = ?", (own.json["id"],)).fetchone()
    assert tuple(row) == (user_ids["analyst"], "urgent")


def test_notifications_hidden_from_the_reader_never_push_visible_ones_off_the_list(client, login_as, database, user_ids):
    login_as("soc_manager")
    hidden = client.post("/api/cases", json={"title": "Manager-only review", **CASE}).json["id"]
    analyst = user_ids["analyst"]
    stamp = utc_now().isoformat().replace("+00:00", "Z")
    rows = [(1, analyst, "case_assigned", stamp, None)]
    # Newer than the visible one and more than one list holds, all about a case the analyst cannot open.
    rows += [(1, analyst, "case_assigned", stamp, hidden) for _ in range(40)]
    database.executemany("INSERT INTO notifications (workspace_id, user_id, kind, created_at, case_id) VALUES (?, ?, ?, ?, ?)", rows)
    login_as("analyst")
    listed = client.get("/api/notifications").json
    assert len(listed["items"]) == 1 and listed["items"][0]["case"] is None and listed["unread"] == 1
