"""Alert intake: authentication (token or HMAC), replay and skew, limits, de-duplication, encryption, isolation and triage."""

import hashlib
import hmac
import json
import time
from pathlib import Path

import pytest

from socify.timeutils import parse_timestamp
from tests.conftest import DEMO_LOGIN_VALUE, create_team, issue_session, refusal

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "intake"


def _fixture(kind):
    return (FIXTURES / f"{kind}.json").read_bytes()


@pytest.fixture
def integration(client, login_as):
    def make(kind="generic", auth_mode="hmac", auto_case=None):
        login_as("soc_manager")
        body = {"kind": kind, "name": f"{kind} intake", "auth_mode": auth_mode}
        if auto_case is not None:
            body["auto_case"] = auto_case
        created = client.post("/api/intake/integrations", json=body)
        assert created.status_code == 201, created.json
        with client.session_transaction() as state:
            state.clear()
        return created.json

    return make


def _signed(secret, body, stamp=None):
    stamp = str(int(time.time()) if stamp is None else stamp)
    signature = hmac.new(secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return {"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}", "Content-Type": "application/json"}


def _post(client, created, body, headers):
    return client.post(created["item"]["endpoint"], data=body, headers=headers)


def test_a_signed_batch_is_accepted_normalised_and_encrypted(client, database, integration):
    created = integration()
    body = _fixture("generic")
    accepted = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert accepted.status_code == 202 and accepted.json["accepted"] == 1 and accepted.json["items"][0]["status"] == "created"
    row = database.execute("SELECT * FROM intake_alerts").fetchone()
    assert row["severity"] == "critical" and row["status"] == "new" and row["external_id"] == "edr-000123"
    assert "Ransomware" not in row["raw_ciphertext"] and len(row["raw_sha256"]) == 64
    secret_row = database.execute("SELECT hmac_secret_ciphertext FROM intake_integrations").fetchone()[0]
    assert created["hmac_secret"] not in secret_row


@pytest.mark.parametrize("change", ["wrong-secret", "old", "future", "missing", "tampered"])
def test_bad_signatures_are_refused(client, integration, change):
    created = integration()
    body = _fixture("generic")
    secret = "x" * 43 if change == "wrong-secret" else created["hmac_secret"]
    # Well outside the five-minute window, so a slow machine cannot bring the stamp back inside it.
    stamp = {"old": int(time.time()) - 400, "future": int(time.time()) + 400}.get(change)
    headers = _signed(secret, body, stamp)
    if change == "missing":
        headers.pop("X-SOCify-Signature")
    sent = body + b" " if change == "tampered" else body
    refused = _post(client, created, sent, headers)
    # A stamp outside the window has its own code; every other fault reads as a failed authentication.
    assert refusal(refused) == (401, "INTAKE_SIGNATURE_EXPIRED" if change in {"old", "future"} else "INTAKE_AUTHENTICATION_FAILED")


def test_a_replayed_signature_is_refused(client, integration):
    created = integration()
    body = _fixture("generic")
    headers = _signed(created["hmac_secret"], body)
    assert _post(client, created, body, headers).status_code == 202
    replayed = _post(client, created, body, headers)
    assert replayed.status_code == 409 and replayed.json["error"]["code"] == "INTAKE_REPLAYED"


def test_size_batch_and_shape_limits(client, integration):
    created = integration()
    big = json.dumps({"alerts": [{"id": "x", "description": "a" * 1024}] * 1100}).encode()
    assert refusal(_post(client, created, big, _signed(created["hmac_secret"], big))) == (413, "INTAKE_TOO_LARGE")
    many = json.dumps({"alerts": [{"id": str(n)} for n in range(101)]}).encode()
    assert refusal(_post(client, created, many, _signed(created["hmac_secret"], many))) == (422, "INVALID_INTAKE_PAYLOAD")
    for broken, status in ((b"{not json", 400), (b'{"alerts": ["text"]}', 422), (b'{"alerts": []}', 422)):
        refused = _post(client, created, broken, _signed(created["hmac_secret"], broken))
        assert (refused.status_code, refused.json["error"]["code"]) == (status, "INVALID_INTAKE_PAYLOAD"), broken


def test_the_same_alert_is_grouped_inside_the_window(app, client, database, integration):
    created = integration()
    body = _fixture("generic")
    for _ in range(3):
        sent = body + b"\n" * _  # a new body each time, so the signature is never a replay
        _post(client, created, sent, _signed(created["hmac_secret"], sent))
    row = database.execute("SELECT COUNT(*) AS rows, MAX(occurrence_count) AS seen FROM intake_alerts").fetchone()
    assert row["rows"] == 1 and row["seen"] == 3
    app.config.update(INTAKE_GROUP_SECONDS=0)
    sent = body + b"\n\n\n"
    _post(client, created, sent, _signed(created["hmac_secret"], sent))
    assert database.execute("SELECT COUNT(*) FROM intake_alerts").fetchone()[0] == 2


def test_tokens_need_the_intake_scope_and_the_right_team(app, client, database, integration, login_as):
    created = integration(auth_mode="token")
    login_as("soc_manager")
    writer = client.post("/api/tokens", json={"name": "Wazuh", "scopes": ["intake:write"], "current_password": DEMO_LOGIN_VALUE}).json["token"]
    reader = client.post("/api/tokens", json={"name": "Reader", "scopes": ["cases:read"], "current_password": DEMO_LOGIN_VALUE}).json["token"]
    with client.session_transaction() as state:
        state.clear()
    body = _fixture("generic")
    assert refusal(client.post(created["item"]["endpoint"], data=body, headers={"Authorization": f"Bearer {reader}"})) == (403, "TOKEN_SCOPE_DENIED")
    accepted = client.post(created["item"]["endpoint"], data=body, headers={"Authorization": f"Bearer {writer}"})
    assert accepted.status_code == 202
    hmac_integration = integration(auth_mode="hmac")
    assert refusal(client.post(hmac_integration["item"]["endpoint"], data=body, headers={"Authorization": f"Bearer {writer}"})) == (
        404,
        "INTEGRATION_NOT_FOUND",
    )
    other = create_team(app, "owner@other-intake.example.test", "Other", "Other Intake Team", DEMO_LOGIN_VALUE)
    workspace = database.execute("SELECT workspace_id FROM users WHERE id = ?", (other,)).fetchone()[0]
    with client.session_transaction() as state:
        state.update(user_id=other, workspace_id=workspace, user_role="soc_manager", session_id=issue_session(app, other, workspace))
    foreign = client.post("/api/tokens", json={"name": "Foreign", "scopes": ["intake:write"], "current_password": DEMO_LOGIN_VALUE}).json["token"]
    with client.session_transaction() as state:
        state.clear()
    assert refusal(client.post(created["item"]["endpoint"], data=body, headers={"Authorization": f"Bearer {foreign}"})) == (404, "INTEGRATION_NOT_FOUND")


def test_wrong_signatures_are_rate_limited(app, client, integration):
    app.config.update(RATE_LIMIT_SOURCE_KEY_ATTEMPTS=3)
    created = integration()
    body = _fixture("generic")
    for _ in range(3):
        assert refusal(_post(client, created, body, _signed("y" * 43, body))) == (401, "INTAKE_AUTHENTICATION_FAILED")
    assert refusal(_post(client, created, body, _signed(created["hmac_secret"], body))) == (429, "INTAKE_RATE_LIMITED")


def test_only_managers_manage_integrations_and_analysts_cannot_read_secrets(client, integration, login_as):
    created = integration()
    login_as("analyst")
    assert refusal(client.post("/api/intake/integrations", json={"kind": "generic", "name": "Mine", "auth_mode": "hmac"})) == (403, "PERMISSION_DENIED")
    listed = client.get("/api/intake/integrations").json
    assert listed["items"][0]["id"] == created["item"]["id"] and "hmac_secret" not in json.dumps(listed) and not listed["can_manage"]


def _receive(client, created, kind):
    body = _fixture(kind)
    response = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert response.status_code == 202, response.json
    return response.json["items"][0]["id"]


def test_creating_a_case_attaches_evidence_entities_and_the_detection_time(client, database, integration, login_as):
    created = integration(kind="elastic")
    alert_id = _receive(client, created, "elastic")
    login_as("auditor")
    assert "raw" not in client.get(f"/api/intake/alerts/{alert_id}").json
    assert refusal(client.post(f"/api/intake/alerts/{alert_id}/case", json={})) == (403, "PERMISSION_DENIED")
    login_as("analyst")
    detail = client.get(f"/api/intake/alerts/{alert_id}").json
    assert detail["raw"]["alerts"] if "alerts" in detail["raw"] else detail["raw"]["kibana.alert.uuid"]
    made = client.post(f"/api/intake/alerts/{alert_id}/case", json={})
    assert made.status_code == 201, made.json
    case_id = made.json["case_id"]
    evidence = database.execute("SELECT * FROM case_evidence WHERE case_id = ?", (case_id,)).fetchone()
    alert = database.execute("SELECT * FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()
    assert evidence["sha256"] == alert["raw_sha256"] and evidence["evidence_type"] == "raw_log" and alert["status"] == "linked" and alert["case_id"] == case_id
    kinds = [row[0] for row in database.execute("SELECT kind FROM autopsy_records WHERE case_id = ?", (case_id,))]
    assert kinds.count("response") == 1 and kinds.count("asset") == 1 and kinds.count("indicator") >= 3
    detection = json.loads(database.execute("SELECT payload FROM autopsy_records WHERE case_id = ? AND kind = 'response'", (case_id,)).fetchone()[0])
    # The alert keeps its time as every stored stamp is written (six fraction digits); the record names the same instant.
    assert alert["first_seen"] == "2026-11-20T08:59:41.000000Z"
    assert detection["phase"] == "detection" and parse_timestamp(detection["performed_at"]) == parse_timestamp(alert["first_seen"])
    assert database.execute("SELECT COUNT(*) FROM autopsy_custody WHERE case_id = ? AND action = 'intake_alert_attached'", (case_id,)).fetchone()[0] == 1
    assert refusal(client.post(f"/api/intake/alerts/{alert_id}/dismiss", json={"reason": "Too late now"})) == (409, "INTAKE_ALERT_CLOSED")


def test_link_and_dismiss(client, database, integration, login_as, autopsy_case):
    created = integration(kind="wazuh")
    first = _receive(client, created, "wazuh")
    login_as("analyst")
    assert refusal(client.post(f"/api/intake/alerts/{first}/link", json={"case_id": 999999})) == (404, "CASE_NOT_FOUND")
    linked = client.post(f"/api/intake/alerts/{first}/link", json={"case_id": autopsy_case})
    assert linked.status_code == 200 and database.execute("SELECT COUNT(*) FROM case_evidence WHERE case_id = ?", (autopsy_case,)).fetchone()[0] >= 1
    created_two = integration(kind="splunk")
    second = _receive(client, created_two, "splunk")
    login_as("analyst")
    assert refusal(client.post(f"/api/intake/alerts/{second}/dismiss", json={"reason": "no"})) == (422, "INVALID_INTAKE_ACTION")
    assert client.post(f"/api/intake/alerts/{second}/dismiss", json={"reason": "Authorised penetration test"}).json["status"] == "dismissed"
    queue = client.get("/api/intake/alerts").json
    assert queue["total"] == 0
    assert {item["status"] for item in client.get("/api/intake/alerts?status=all").json["items"]} == {"linked", "dismissed"}
    assert refusal(client.get("/api/intake/alerts?severity=urgent")) == (422, "INVALID_INTAKE_FILTER")


def test_auto_case_rules_open_a_case_for_severe_alerts(client, database, integration, user_ids):
    created = integration(kind="generic", auto_case={"min_severity": "high", "assignee": user_ids["analyst"]})
    alert_id = _receive(client, created, "generic")
    alert = database.execute("SELECT status, case_id FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()
    assert alert["status"] == "linked" and alert["case_id"]
    case = database.execute("SELECT assignee, severity FROM incident_cases WHERE id = ?", (alert["case_id"],)).fetchone()
    assert case["assignee"] == user_ids["analyst"] and case["severity"] == "critical"
    low = integration(kind="sentinel", auto_case={"min_severity": "high"})
    medium_id = _receive(client, low, "sentinel")
    assert database.execute("SELECT status FROM intake_alerts WHERE id = ?", (medium_id,)).fetchone()[0] == "new"


def test_another_team_sees_none_of_the_queue(app, client, database, integration):
    created = integration()
    alert_id = _receive(client, created, "generic")
    other = create_team(app, "owner@third-team.example.test", "Third", "Third Team", DEMO_LOGIN_VALUE)
    workspace = database.execute("SELECT workspace_id FROM users WHERE id = ?", (other,)).fetchone()[0]
    with client.session_transaction() as state:
        state.update(user_id=other, workspace_id=workspace, user_role="soc_manager", session_id=issue_session(app, other, workspace))
    assert client.get("/api/intake/alerts?status=all").json["total"] == 0
    assert refusal(client.get(f"/api/intake/alerts/{alert_id}")) == (404, "INTAKE_ALERT_NOT_FOUND")
    assert refusal(client.post(f"/api/intake/alerts/{alert_id}/dismiss", json={"reason": "Not ours to dismiss"})) == (404, "INTAKE_ALERT_NOT_FOUND")
    assert client.get("/api/intake/integrations").json["items"] == []


def test_an_integration_switched_off_while_its_rules_are_saved_stays_off(client, database, integration, login_as, monkeypatch):
    from socify import intake

    created = integration()
    integration_id = created["item"]["id"]
    login_as("soc_manager")
    checked = intake._rules

    def switched_off_meanwhile(value, workspace):
        # The integration is switched off (its linked creator lost the grant) after the change was read, before it is written.
        database.execute("UPDATE intake_integrations SET enabled = 0 WHERE id = ?", (integration_id,))
        return checked(value, workspace)

    monkeypatch.setattr(intake, "_rules", switched_off_meanwhile)
    answer = client.patch(f"/api/intake/integrations/{integration_id}", json={"auto_case": {"min_severity": "high"}})
    assert answer.status_code == 200, answer.json
    assert answer.json["enabled"] is False and answer.json["auto_case"] == {"min_severity": "high"}
    assert database.execute("SELECT enabled FROM intake_integrations WHERE id = ?", (integration_id,)).fetchone()[0] == 0


def test_managers_update_integrations_and_bad_settings_are_refused(client, integration, login_as, user_ids):
    created = integration()
    path = f"/api/intake/integrations/{created['item']['id']}"
    login_as("analyst")
    assert refusal(client.patch(path, json={"enabled": False})) == (403, "PERMISSION_DENIED")
    login_as("soc_manager")
    updated = client.patch(path, json={"enabled": False, "auto_case": {"min_severity": "critical", "assignee": user_ids["analyst"]}})
    assert (
        updated.status_code == 200
        and updated.json["enabled"] is False
        and updated.json["auto_case"] == {"min_severity": "critical", "assignee": user_ids["analyst"]}
    )
    for body, code in (
        ({}, "INVALID_INTEGRATION"),
        ({"enabled": "no"}, "INVALID_INTEGRATION"),
        ({"name": "renamed"}, "UNKNOWN_FIELDS"),
        ({"auto_case": {"min_severity": "urgent"}}, "INVALID_INTEGRATION"),
        ({"auto_case": {"assignee": 999999}}, "INVALID_INTEGRATION"),
        ({"auto_case": {"extra": 1}}, "INVALID_INTEGRATION"),
    ):
        assert refusal(client.patch(path, json=body)) == (422, code), body
    assert refusal(client.patch("/api/intake/integrations/999999", json={"enabled": True})) == (404, "INTEGRATION_NOT_FOUND")
    for body, code in (
        ({"kind": "qradar", "name": "Other", "auth_mode": "hmac"}, "INVALID_INTEGRATION"),
        ({"kind": "generic", "name": "ab", "auth_mode": "hmac"}, "INVALID_INTEGRATION"),
        ({"kind": "generic", "name": "Valid", "auth_mode": "basic"}, "INVALID_INTEGRATION"),
        ({"kind": "generic", "name": "Valid", "auth_mode": "hmac", "secret": "x"}, "UNKNOWN_FIELDS"),
    ):
        assert refusal(client.post("/api/intake/integrations", json=body)) == (422, code), body
    with client.session_transaction() as state:
        state.clear()
    body = _fixture("generic")
    assert refusal(_post(client, created, body, _signed(created["hmac_secret"], body))) == (401, "INTAKE_AUTHENTICATION_FAILED")


def test_queue_filters(client, integration, login_as):
    wazuh = integration(kind="wazuh")
    _receive(client, wazuh, "wazuh")
    generic = integration(kind="generic")
    _receive(client, generic, "generic")
    login_as("analyst")
    assert client.get(f"/api/intake/alerts?integration_id={wazuh['item']['id']}").json["total"] == 1
    assert client.get("/api/intake/alerts?severity=critical").json["total"] == 1
    assert client.get("/api/intake/alerts?status=new&since=2000-01-01T00:00:00Z&page=1").json["total"] == 2
    assert client.get("/api/intake/alerts?since=2999-01-01T00:00:00Z").json["total"] == 0
    for query in ("integration_id=x", "since=yesterday", "status=closed"):
        assert refusal(client.get(f"/api/intake/alerts?{query}")) == (422, "INVALID_INTAKE_FILTER"), query
    assert refusal(client.get("/api/intake/alerts/999999")) == (404, "INTAKE_ALERT_NOT_FOUND")


def test_a_repeat_after_dismissal_is_a_new_alert(client, database, integration, login_as):
    created = integration()
    first = _receive(client, created, "generic")
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{first}/dismiss", json={"reason": "Scanner noise this morning"}).status_code == 200
    with client.session_transaction() as state:
        state.clear()
    body = _fixture("generic") + b"\n"
    repeat = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert repeat.json["items"][0]["status"] == "created" and repeat.json["items"][0]["id"] != first
    assert database.execute("SELECT occurrence_count FROM intake_alerts WHERE id = ?", (first,)).fetchone()[0] == 1


def test_an_auto_case_failure_keeps_the_delivery_accepted_and_is_audited(client, database, integration, monkeypatch):
    import socify.intake as intake
    from socify.validation import ValidationError

    created = integration(kind="generic", auto_case={"min_severity": "high"})

    def refuse(*_args, **_kwargs):
        raise ValidationError("refused by the case model")

    monkeypatch.setattr(intake, "create_case_from_alert", refuse)
    body = _fixture("generic")
    accepted = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert accepted.status_code == 202
    assert database.execute("SELECT status FROM intake_alerts").fetchone()[0] == "new"
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'auto_case_failed'").fetchone()[0] == 1


def test_auto_created_cases_name_the_member_the_integration_acts_for(client, database, integration, user_ids):
    created = integration(kind="generic", auto_case={"min_severity": "high"})
    _receive(client, created, "generic")
    row = database.execute("SELECT actor_id, details FROM security_audit_logs WHERE action = 'case_from_intake'").fetchone()
    assert row["actor_id"] == user_ids["soc_manager"]
    assert json.loads(row["details"])["integration_id"] == created["item"]["id"]


def test_claiming_an_alert_shows_who_is_triaging_it(client, database, integration, login_as, user_ids):
    created = integration()
    alert_id = _receive(client, created, "generic")
    login_as("analyst")
    claimed = client.post(f"/api/intake/alerts/{alert_id}/claim", json={})
    assert claimed.status_code == 200 and claimed.json["status"] == "triaging" and claimed.json["claimed_by"] == user_ids["analyst"]
    assert claimed.json["claimed_by_name"]
    assert client.get("/api/intake/alerts?mine=1").json["total"] == 1
    assert refusal(client.get("/api/intake/alerts?mine=2")) == (422, "INVALID_INTAKE_FILTER")
    login_as("instructor")
    assert client.get("/api/intake/alerts?mine=1").json["total"] == 0
    assert client.post(f"/api/intake/alerts/{alert_id}/claim", json={}).json["error"]["code"] == "INTAKE_ALERT_CLAIMED"
    assert refusal(client.post(f"/api/intake/alerts/{alert_id}/release", json={})) == (409, "INTAKE_ALERT_CLAIMED")
    login_as("auditor")
    assert refusal(client.post(f"/api/intake/alerts/{alert_id}/claim", json={})) == (403, "PERMISSION_DENIED")
    login_as("soc_manager")
    taken = client.post(f"/api/intake/alerts/{alert_id}/claim", json={})
    assert taken.status_code == 200 and taken.json["claimed_by"] == user_ids["soc_manager"]
    released = client.post(f"/api/intake/alerts/{alert_id}/release", json={})
    assert released.json["status"] == "new" and released.json["claimed_by"] is None
    audit = [row[0] for row in database.execute("SELECT action FROM security_audit_logs WHERE resource_type = 'intake_alert' ORDER BY id")]
    assert audit[-3:] == ["claim", "claim", "release"]
    assert client.post(f"/api/intake/alerts/{alert_id}/dismiss", json={"reason": "Known scanner range"}).status_code == 200
    assert client.post(f"/api/intake/alerts/{alert_id}/claim", json={}).json["error"]["code"] == "INTAKE_ALERT_CLOSED"


def test_an_alert_closed_meanwhile_makes_no_second_case(client, database, integration, login_as, monkeypatch):
    from socify import intake

    created = integration()
    alert_id = _receive(client, created, "generic")
    login_as("analyst")
    # Both clicks read the alert while it was still open; the second must not commit a case of its own.
    monkeypatch.setattr(intake, "_open", lambda target: (intake._alert(target), None))
    assert client.post(f"/api/intake/alerts/{alert_id}/case", json={}).status_code == 201
    cases = database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0]
    second = client.post(f"/api/intake/alerts/{alert_id}/case", json={})
    assert second.status_code == 409 and second.json["error"]["code"] == "INTAKE_ALERT_CLOSED"
    assert database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0] == cases
    assert refusal(client.post(f"/api/intake/alerts/{alert_id}/dismiss", json={"reason": "Raced with a colleague"})) == (409, "INTAKE_ALERT_CLOSED")


def test_a_database_from_the_first_build_gains_the_claim_columns(tmp_path):
    import sqlite3

    from socify.intake import SCHEMA, migrate

    connection = sqlite3.connect(tmp_path / "old.db")
    connection.executescript(SCHEMA.replace("    claimed_by INTEGER REFERENCES users(id),\n    claimed_at TEXT,\n", ""))
    assert "claimed_by" not in {row[1] for row in connection.execute("PRAGMA table_info(intake_alerts)")}
    migrate(connection)
    migrate(connection)
    assert {"claimed_by", "claimed_at"} <= {row[1] for row in connection.execute("PRAGMA table_info(intake_alerts)")}
    connection.close()


def test_rule_errors_answer_with_a_public_message_only(client, login_as):
    login_as("soc_manager")
    refused = client.post("/api/intake/integrations", json={"kind": "generic", "name": "Lab SIEM", "auth_mode": "hmac", "auto_case": {"script": "x"}})
    assert refusal(refused) == (422, "INVALID_INTEGRATION")
    assert refused.json["error"]["message"] == "قواعد الإنشاء التلقائي تقبل الحد الأدنى للخطورة والمسؤول فقط"


# The public intake endpoint read its signature headers loosely; "²" passed str.isdigit() and
# then crashed int(), a non-ASCII signature crashed hmac.compare_digest, and neither crash was counted as a failure.


def _failures(database):
    return database.execute("SELECT COUNT(*) FROM login_attempts WHERE succeeded = 0").fetchone()[0]


@pytest.mark.parametrize(
    "headers",
    [
        {"X-SOCify-Timestamp": "²", "X-SOCify-Signature": "sha256=" + "0" * 64},
        {"X-SOCify-Timestamp": "1" * 13, "X-SOCify-Signature": "sha256=" + "0" * 64},
        {"X-SOCify-Signature": "sha256=é"},
        {"X-SOCify-Signature": "sha256=00"},
        {"X-SOCify-Signature": "sha256=" + "A" * 64},
        {"X-SOCify-Signature": "sha256=" + "0" * 64 + " "},
    ],
)
def test_malformed_signature_headers_are_refused_and_counted(client, database, integration, headers):
    created = integration()
    body = b'{"alerts": []}'
    sent = {"X-SOCify-Timestamp": str(int(time.time())), "Content-Type": "application/json", **headers}
    before = _failures(database)
    answer = client.post(created["item"]["endpoint"], data=body, headers=sent)
    assert (answer.status_code, answer.json["error"]["code"]) == (401, "INTAKE_AUTHENTICATION_FAILED")
    assert _failures(database) == before + 1


def test_malformed_headers_reach_the_attempt_limit(app, client, integration):
    app.config.update(RATE_LIMIT_SOURCE_KEY_ATTEMPTS=3)
    created = integration()
    body = _fixture("generic")
    for _ in range(3):
        assert refusal(_post(client, created, body, {"X-SOCify-Timestamp": "²", "X-SOCify-Signature": "sha256=é", "Content-Type": "application/json"})) == (
            401,
            "INTAKE_AUTHENTICATION_FAILED",
        )
    assert refusal(_post(client, created, body, _signed(created["hmac_secret"], body))) == (429, "INTAKE_RATE_LIMITED")


def test_a_secret_the_key_cannot_open_answers_a_stable_refusal(client, database, integration, caplog):
    created = integration()
    unreadable = "not-a-fernet-token"  # pragma: allowlist secret - not a real credential
    database.execute("UPDATE intake_integrations SET hmac_secret_ciphertext = ? WHERE id = ?", (unreadable, created["item"]["id"]))
    body = _fixture("generic")
    before = _failures(database)
    answer = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert (answer.status_code, answer.json["error"]["code"]) == (503, "INTAKE_SECRET_UNAVAILABLE")
    # A server-side key fault is not the sender's guess: it never uses up the integration's attempts.
    assert _failures(database) == before
    assert any("cannot be decrypted" in record.getMessage() for record in caplog.records)


def test_a_key_fault_never_locks_the_integration_out(app, client, database, integration):
    app.config.update(RATE_LIMIT_SOURCE_KEY_ATTEMPTS=2)
    created = integration()
    stored = database.execute("SELECT hmac_secret_ciphertext FROM intake_integrations WHERE id = ?", (created["item"]["id"],)).fetchone()[0]
    unreadable = "not-a-fernet-token"  # pragma: allowlist secret - not a real credential
    database.execute("UPDATE intake_integrations SET hmac_secret_ciphertext = ? WHERE id = ?", (unreadable, created["item"]["id"]))
    body = _fixture("generic")
    for _ in range(3):
        assert _post(client, created, body, _signed(created["hmac_secret"], body)).status_code == 503
    database.execute("UPDATE intake_integrations SET hmac_secret_ciphertext = ? WHERE id = ?", (stored, created["item"]["id"]))
    assert _post(client, created, body, _signed(created["hmac_secret"], body)).status_code == 202


# A signature is recorded as seen in the same write that stores its batch.


def test_a_signed_batch_refused_as_invalid_leaves_its_signature_unused(client, database, integration):
    created = integration()
    broken = b'{"alerts": []}'
    headers = _signed(created["hmac_secret"], broken)
    for _ in range(2):
        assert refusal(_post(client, created, broken, headers)) == (422, "INVALID_INTAKE_PAYLOAD")
    assert database.execute("SELECT COUNT(*) FROM intake_replay").fetchone()[0] == 0


def test_a_batch_whose_storing_fails_can_be_sent_again(client, database, integration, monkeypatch):
    from socify import intake

    created = integration()
    body = _fixture("generic")
    headers = _signed(created["hmac_secret"], body)

    def failing(*_args, **_kwargs):
        raise RuntimeError("storing failed")

    monkeypatch.setattr(intake, "_store", failing)
    try:
        answer = _post(client, created, body, headers)
    except RuntimeError:
        pass
    else:
        assert answer.status_code == 500
    monkeypatch.undo()
    assert database.execute("SELECT COUNT(*) FROM intake_replay").fetchone()[0] == 0
    assert _post(client, created, body, headers).status_code == 202
    replayed = _post(client, created, body, headers)
    assert (replayed.status_code, replayed.json["error"]["code"]) == (409, "INTAKE_REPLAYED")


def test_copies_of_one_signed_batch_arriving_together_store_it_once(app, client, database, integration):
    import threading

    created = integration()
    body = _fixture("generic")
    headers = _signed(created["hmac_secret"], body)
    start, answers = threading.Barrier(4), []

    def send():
        sender = app.test_client()
        start.wait()
        answer = _post(sender, created, body, headers)
        answers.append((answer.status_code, (answer.json or {}).get("error", {}).get("code")))

    threads = [threading.Thread(target=send) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert sorted(answers) == [(202, None)] + [(409, "INTAKE_REPLAYED")] * 3
    assert database.execute("SELECT COUNT(*) FROM intake_alerts").fetchone()[0] == 1


def test_a_deactivated_team_receives_no_signed_alerts(client, database, integration):
    created = integration()
    body = _fixture("generic")
    database.execute("UPDATE workspaces SET is_active = 0 WHERE id = (SELECT workspace_id FROM intake_integrations WHERE id = ?)", (created["item"]["id"],))
    refused = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert (refused.status_code, refused.json["error"]["code"]) == (401, "INTAKE_AUTHENTICATION_FAILED")
    assert database.execute("SELECT COUNT(*) FROM intake_alerts").fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM intake_replay").fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 0


def test_a_team_deactivated_while_a_batch_is_checked_stores_nothing(client, database, integration, monkeypatch):
    from socify import intake

    created = integration()
    body = _fixture("generic")
    checked = intake._signature_refusal

    def deactivate_after_the_check(row, raw):
        refusal = checked(row, raw)
        database.execute("UPDATE workspaces SET is_active = 0 WHERE id = ?", (row["workspace_id"],))
        return refusal

    monkeypatch.setattr(intake, "_signature_refusal", deactivate_after_the_check)
    refused = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert (refused.status_code, refused.json["error"]["code"]) == (401, "INTAKE_AUTHENTICATION_FAILED")
    assert database.execute("SELECT COUNT(*) FROM intake_alerts").fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM intake_replay").fetchone()[0] == 0


def test_queue_filters_read_ascii_digits_only(client, login_as):
    login_as("analyst")
    assert client.get("/api/intake/alerts?integration_id=²").json["error"]["code"] == "INVALID_INTAKE_FILTER"
    assert client.get("/api/intake/alerts?page=²").json["page"] == 1


def test_a_signing_secret_is_rotated_and_the_old_one_stops_at_once(client, login_as, database, integration):
    created = integration()
    body = _fixture("generic")
    login_as("soc_manager")
    rotated = client.post(f"/api/intake/integrations/{created['item']['id']}/rotate-secret")
    assert rotated.status_code == 200 and rotated.json["hmac_secret"] != created["hmac_secret"]
    assert rotated.json["item"]["id"] == created["item"]["id"]
    with client.session_transaction() as state:
        state.clear()
    assert refusal(_post(client, created, body, _signed(created["hmac_secret"], body))) == (401, "INTAKE_AUTHENTICATION_FAILED")
    assert _post(client, created, body, _signed(rotated.json["hmac_secret"], body)).status_code == 202
    assert (
        database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'rotate_secret' AND resource_type = 'intake_integration'").fetchone()[0] == 1
    )
    # A token integration has no signing secret: its API token is revoked and issued again instead.
    token_mode = integration(auth_mode="token")
    login_as("soc_manager")
    refused = client.post(f"/api/intake/integrations/{token_mode['item']['id']}/rotate-secret")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "INTEGRATION_NOT_SIGNED"
    login_as("analyst")
    assert refusal(client.post(f"/api/intake/integrations/{created['item']['id']}/rotate-secret")) == (403, "PERMISSION_DENIED")


def test_a_retired_integration_keeps_its_alerts_and_can_never_receive_or_be_switched_on(client, login_as, database, integration):
    created = integration()
    body = _fixture("generic")
    assert _post(client, created, body, _signed(created["hmac_secret"], body)).status_code == 202
    login_as("soc_manager")
    retired = client.post(f"/api/intake/integrations/{created['item']['id']}/retire")
    assert retired.status_code == 200 and retired.json["retired_at"] and retired.json["enabled"] is False
    assert database.execute("SELECT hmac_secret_ciphertext FROM intake_integrations WHERE id = ?", (created["item"]["id"],)).fetchone()[0] is None
    details = database.execute("SELECT details FROM security_audit_logs WHERE action = 'retire' AND resource_type = 'intake_integration'").fetchone()[0]
    assert json.loads(details) == {"signing_key_erased": True}
    assert client.get("/api/intake/alerts").json["total"] == 1
    for path, payload in (
        (f"/api/intake/integrations/{created['item']['id']}", {"enabled": True}),
        (f"/api/intake/integrations/{created['item']['id']}/rotate-secret", None),
        (f"/api/intake/integrations/{created['item']['id']}/retire", None),
    ):
        answer = client.patch(path, json=payload) if payload else client.post(path)
        assert answer.status_code == 409 and answer.json["error"]["code"] == "INTEGRATION_RETIRED", path
    with client.session_transaction() as state:
        state.clear()
    later = _fixture("generic").replace(b"edr-000123", b"edr-000124")
    assert refusal(_post(client, created, later, _signed(created["hmac_secret"], later))) == (401, "INTAKE_AUTHENTICATION_FAILED")


def _strict_json(text):
    def refuse(token):
        raise ValueError(token)

    return json.loads(text, parse_constant=refuse)


def test_a_batch_with_text_that_cannot_be_encoded_keeps_every_alert(client, database, integration, login_as):
    created = integration()
    # Written as a sender writes JSON: a string cut in the middle of an emoji leaves an escaped half of a surrogate pair.
    body = (
        b'{"alerts": ['
        b'{"id": "cut-1", "title": "Login from \\ud83d", "severity": "high", "entities": {"users": ["svc\\udc00"]}},'
        b'{"id": "plain-2", "title": "Plain alert", "severity": "low"},'
        b'{"id": "key-3", "title": "Odd key", "severity": "low", "extra": {"k\\ud800": "v"}}'
        b"]}"
    )
    accepted = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert accepted.status_code == 202, accepted.json
    assert [item["status"] for item in accepted.json["items"]] == ["created", "created", "created"]
    rows = {row["external_id"]: row for row in database.execute("SELECT * FROM intake_alerts")}
    assert rows["cut-1"]["title"] == "Login from \ufffd"
    assert json.loads(rows["cut-1"]["normalized"])["entities"]["users"] == ["svc\ufffd"]
    # The original keeps the escapes as sent; an ordinary alert's original and digest are written as before.
    escaped = json.dumps(json.loads(body)["alerts"][0], ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    assert rows["cut-1"]["raw_sha256"] == hashlib.sha256(escaped.encode()).hexdigest()
    plain = json.dumps(json.loads(body)["alerts"][1], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    assert rows["plain-2"]["raw_sha256"] == hashlib.sha256(plain.encode()).hexdigest()
    audit = json.loads(
        database.execute("SELECT details FROM security_audit_logs WHERE action = 'ingest' AND resource_type = 'intake_integration'").fetchone()[0]
    )
    assert audit["created"] == 3 and audit["characters_replaced"] == 3
    login_as("analyst")
    detail = client.get(f"/api/intake/alerts/{rows['cut-1']['id']}")
    assert detail.status_code == 200 and _strict_json(detail.get_data(as_text=True))["raw"]["title"] == "Login from \ud83d"


@pytest.mark.parametrize("token", [b"NaN", b"Infinity", b"-Infinity"])
def test_a_batch_with_a_number_json_does_not_have_is_refused_whole(client, database, integration, token):
    created = integration()
    body = b'{"alerts": [{"id": "n-1", "title": "Score", "severity": "high", "score": ' + token + b"}]}"
    refused = _post(client, created, body, _signed(created["hmac_secret"], body))
    assert refused.status_code == 400 and refused.json["error"]["code"] == "INVALID_INTAKE_PAYLOAD"
    assert database.execute("SELECT COUNT(*) FROM intake_alerts").fetchone()[0] == 0


def test_an_alert_stored_with_nan_by_an_earlier_version_still_opens(client, database, integration, login_as):
    from socify.security import encrypt_secret

    created = integration()
    alert_id = _receive(client, created, "generic")
    with client.application.app_context():
        database.execute("UPDATE intake_alerts SET raw_ciphertext = ? WHERE id = ?", (encrypt_secret('{"id":"x","score":NaN}'), alert_id))
    database.commit()
    login_as("analyst")
    detail = client.get(f"/api/intake/alerts/{alert_id}")
    assert detail.status_code == 200 and _strict_json(detail.get_data(as_text=True))["raw"] == {"id": "x", "score": "NaN"}
