import json
import sqlite3

import pytest

from socify.schema import ensure_schema
from tests.conftest import create_team, issue_session


def test_builtin_brand_refresh_preserves_rule_identity_and_history(database):
    from socify.builtin_rules import BUILTIN_RULES, seed_builtin_rules

    name = BUILTIN_RULES[0]["name"]
    before = dict(database.execute("SELECT * FROM rules WHERE workspace_id = 1 AND name = ?", (name,)).fetchone())
    history = [dict(row) for row in database.execute("SELECT * FROM rule_versions WHERE rule_id = ?", (before["id"],))]
    legacy_name = name.replace("[SOCify]", "[SOCify legacy]", 1)
    database.execute("UPDATE rules SET name = ? WHERE id = ?", (legacy_name, before["id"]))
    assert seed_builtin_rules(database) == 0
    assert dict(database.execute("SELECT * FROM rules WHERE id = ?", (before["id"],)).fetchone()) == before
    assert [dict(row) for row in database.execute("SELECT * FROM rule_versions WHERE rule_id = ?", (before["id"],))] == history
    assert seed_builtin_rules(database) == 0


def test_builtin_rules_auto_seeded_into_every_workspace(app, client, database, login_as):
    app.config.update(REQUIRE_CASE_APPROVAL=False, REQUIRE_INVESTIGATION_SELECTION=False)
    new_ws = database.execute(
        "INSERT INTO workspaces(public_id, name, created_at) VALUES ('fresh-soc-ws', 'Fresh SOC Workspace', '2026-11-01T00:00:00Z')"
    ).lastrowid
    ensure_schema(database)

    for ws_id in (1, new_ws):
        count = database.execute(
            "SELECT COUNT(*) FROM rules WHERE workspace_id = ? AND is_active = 1 AND name LIKE '[SOCify]%'",
            (ws_id,),
        ).fetchone()[0]
        assert count >= 16, f"Expected >=16 built-in rules in workspace {ws_id}, got {count}"

    login_as("analyst")
    resp = client.get("/api/autopsy/detection/builtin-rules")
    assert resp.status_code == 200, resp.json
    assert resp.json["total"] >= 16


def test_windows_xml_cef_and_json_logs_trigger_builtin_alerts_on_import(app, client, login_as):
    app.config.update(REQUIRE_CASE_APPROVAL=False, REQUIRE_INVESTIGATION_SELECTION=False)
    login_as("analyst")
    case_id = client.post("/api/cases", json={"title": "Multi-format SIEM triage"}).json["id"]

    # 1. Windows Security XML (EventID 4688 encoded PowerShell + EventID 1102 audit log cleared)
    win_xml = """<Events>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Channel>Security</Channel>
          <EventID>4688</EventID>
          <TimeCreated SystemTime="2026-11-01T02:00:00Z"/>
          <Computer>FIN-WS01</Computer>
        </System>
        <EventData>
          <Data Name="SubjectUserName">jdoe</Data>
          <Data Name="ParentProcessName">C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE</Data>
          <Data Name="NewProcessName">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
          <Data Name="CommandLine">powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA</Data>
        </EventData>
      </Event>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Channel>Security</Channel>
          <EventID>1102</EventID>
          <TimeCreated SystemTime="2026-11-01T02:01:00Z"/>
          <Computer>FIN-WS01</Computer>
        </System>
        <EventData>
          <Data Name="SubjectUserName">jdoe</Data>
        </EventData>
      </Event>
    </Events>"""
    r_xml = client.post(f"/api/cases/{case_id}/imports", json={"filename": "security.xml", "content": win_xml})
    assert r_xml.status_code == 201, r_xml.json
    assert r_xml.json["accepted"] == 2

    # 2. ArcSight CEF log with SQL injection payload
    cef_log = (
        "CEF:0|Imperva|SecureSphere|14.0|SQLI-01|SQL Injection Attempt|9|"
        "src=203.0.113.88 dst=10.10.20.15 suser=guest dvchost=waf01.corp "
        "msg=GET /products?id=1' UNION SELECT username,password FROM users--\n"
    )
    r_cef = client.post(f"/api/cases/{case_id}/imports", json={"filename": "waf.cef", "content": cef_log})
    assert r_cef.status_code == 201, r_cef.json
    assert r_cef.json["format"] == "cef"
    assert r_cef.json["accepted"] == 1

    alerts_resp = client.get(f"/api/cases/{case_id}/alerts")
    assert alerts_resp.status_code == 200, alerts_resp.json
    reasons = " | ".join(item["reason"] for item in alerts_resp.json["items"])
    assert "PowerShell" in reasons
    assert "Office Application Spawning Shell" in reasons
    assert "Audit Log Cleared" in reasons
    assert "SQL Injection" in reasons


def test_direct_siem_webhook_push_and_allowlisted_pull(app, client, login_as, monkeypatch):
    app.config.update(
        REQUIRE_CASE_APPROVAL=False,
        REQUIRE_INVESTIGATION_SELECTION=False,
    )
    login_as("analyst")
    case_id = client.post("/api/cases", json={"title": "Live SIEM connector case"}).json["id"]
    # The analyst may add evidence but not set up a source: it issues an ingest key and may pull from outside.
    body = {"name": "Splunk HEC Stream", "type": "http", "endpoint": "https://siem.corp.example/api/events"}
    assert client.post(f"/api/cases/{case_id}/siem-connectors", json=body).status_code == 403

    # The manager creates a case-scoped SIEM connector and gets a one-time ingest key
    login_as("soc_manager")
    created = client.post(f"/api/cases/{case_id}/siem-connectors", json=body)
    assert created.status_code == 201, created.json
    source_id = created.json["id"]
    ingest_key = created.json["ingest_key"]
    assert ingest_key and len(ingest_key) >= 32

    # Subsequent listing never leaks ingest_key or ingest_key_hash
    listed = client.get(f"/api/cases/{case_id}/siem-connectors")
    assert listed.status_code == 200
    assert "ingest_key" not in listed.json["items"][0]
    assert "ingest_key_hash" not in listed.json["items"][0]
    assert ingest_key not in json.dumps(listed.json)
    assert listed.json["items"][0]["ingest_key_configured"] is True

    # Machine-to-machine webhook push works even with CSRF enabled, and fails closed on bad key
    app.config["WTF_CSRF_ENABLED"] = True
    try:
        bad = client.post(
            f"/api/sources/{source_id}/ingest",
            headers={"X-SOCify-Source-Key": "wrong-token"},
            json={"events": [{"title": "Should be rejected"}]},
        )
        assert bad.status_code == 401

        pushed = client.post(
            f"/api/sources/{source_id}/ingest",
            headers={"Authorization": f"Splunk {ingest_key}"},
            json={
                "events": [
                    {
                        "title": "LSASS memory dump attempt",
                        "hostname": "DC-01",
                        "process_name": "rundll32.exe",
                        "description": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\lsass.dmp full",
                        "source_ip": "10.0.5.99",
                    }
                ]
            },
        )
        assert pushed.status_code == 201, pushed.json
        assert pushed.json["accepted"] == 1
        assert pushed.json["alerts_triggered"] >= 1
    finally:
        app.config["WTF_CSRF_ENABLED"] = False

    logs = client.get(f"/api/cases/{case_id}/logs")
    assert logs.json["total"] == 1

    # Direct pull enforces SOCIFY_SOURCE_ALLOWLIST (blocks SSRF when unset, succeeds when allowlisted)
    monkeypatch.delenv("SOCIFY_SOURCE_ALLOWLIST", raising=False)
    login_as("analyst")
    assert client.post(f"/api/cases/{case_id}/siem-connectors/{source_id}/pull", json={}).status_code == 403
    login_as("soc_manager")
    blocked_pull = client.post(f"/api/cases/{case_id}/siem-connectors/{source_id}/pull", json={})
    assert blocked_pull.status_code == 422

    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", "siem.corp.example")
    monkeypatch.setattr("socify.sources.safe_external_endpoint", lambda url, allow: (True, "ok"))
    monkeypatch.setattr(
        "socify.sources._fetch_remote_events_bytes",
        lambda url, headers: (
            b'{"title":"Ransomware shadow deletion","process_name":"vssadmin.exe","description":"vssadmin delete shadows /all /quiet"}\n',
            "application/x-ndjson",
        ),
    )
    pulled = client.post(f"/api/cases/{case_id}/siem-connectors/{source_id}/pull", json={})
    assert pulled.status_code == 200, pulled.json
    assert pulled.json["accepted"] == 1
    assert pulled.json["alerts_triggered"] >= 1
    assert client.get(f"/api/cases/{case_id}/logs").json["total"] == 2


def _team_source(client, body=None):
    created = client.post(
        "/api/sources", json=body or {"name": "EDR stream", "type": "http", "endpoint": "https://siem.corp.example/api/events", "generate_ingest_key": True}
    )
    assert created.status_code == 201, created.json
    return created.json


def _push(client, source, data, content_type="application/json"):
    return client.post(f"/api/sources/{source['id']}/ingest", headers={"X-SOCify-Source-Key": source["ingest_key"]}, data=data, content_type=content_type)


def test_two_teams_push_the_same_event_id_and_a_team_resending_the_same_event_gets_a_duplicate(app, client, login_as, database):
    login_as("soc_manager")
    ours = _team_source(client)
    second_source = _team_source(client, {"name": "Second EDR", "type": "http", "endpoint": "https://siem.corp.example/api/more", "generate_ingest_key": True})
    manager = create_team(app, "lead@other-soc.test", "Other Lead", "Other SOC", "A-long-unique-pass-2026!")  # pragma: allowlist secret
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    try:
        other = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
    finally:
        connection.close()
    with client.session_transaction() as state:
        state.clear()
        state.update(user_id=manager, workspace_id=other, user_role="soc_manager", session_id=issue_session(app, manager, other))
    theirs = _team_source(client)

    def event(title):
        return json.dumps({"events": [{"event_id": "4625", "title": title, "hostname": "WS-12"}]})

    for source, title in ((ours, "Logon failure"), (theirs, "Logon failure at another team")):
        answer = _push(client, source, event(title))
        assert (answer.status_code, answer.json["accepted"], answer.json["rejected"]) == (201, 1, 0), answer.json
    # The same team sending the same event again in a later batch: reported as a duplicate, not an error, with no new row.
    again = _push(client, ours, event("Logon failure"))
    assert (again.status_code, again.json["accepted"], again.json["skipped"], again.json["rejected"]) == (201, 0, 1, 0)
    # A different event that reuses the vendor's event code is its own event, from this source or another of the team.
    for source, title in ((ours, "Logon failure on another host"), (second_source, "Logon failure")):
        answer = _push(client, source, event(title))
        assert (answer.json["accepted"], answer.json["skipped"]) == (1, 0), answer.json
    rows = database.execute("SELECT workspace_id, event_id, title FROM security_events WHERE external_id = '4625' ORDER BY id").fetchall()
    assert [(row["workspace_id"], row["title"]) for row in rows] == [
        (1, "Logon failure"),
        (other, "Logon failure at another team"),
        (1, "Logon failure on another host"),
        (1, "Logon failure"),
    ]
    assert all(row["event_id"].startswith("EVT-") for row in rows)


def _record_counter(monkeypatch):
    """Count the records the push takes from the parser."""
    from socify import sources

    taken = []
    parse = sources.parse_records

    def counted(*args, **kwargs):
        name, records = parse(*args, **kwargs)

        def each():
            for record in records:
                taken.append(record)
                yield record

        return name, each()

    monkeypatch.setattr(sources, "parse_records", counted)
    monkeypatch.setattr(sources, "MAX_INGEST_BATCH_RECORDS", 3)
    return taken


def _records(count):
    return [{"title": f"Gateway record {index}", "hostname": "GW-1"} for index in range(count)]


# Every shape the push accepts: NDJSON, an events list, JSON lines sent as JSON, and a JSON array read by detection.
BATCH_SHAPES = {
    "ndjson": (lambda records: "\n".join(json.dumps(record) for record in records), "application/x-ndjson"),
    "events": (lambda records: json.dumps({"events": records}), "application/json"),
    "json-lines": (lambda records: "\n".join(json.dumps(record) for record in records), "application/json"),
    "detected": (lambda records: json.dumps(records), "text/plain"),
}


@pytest.mark.parametrize("shape", sorted(BATCH_SHAPES))
def test_a_push_over_the_batch_limit_is_refused_after_one_record_past_it(client, login_as, database, monkeypatch, shape):
    login_as("soc_manager")
    source = _team_source(client)
    taken = _record_counter(monkeypatch)
    build, content_type = BATCH_SHAPES[shape]
    before = database.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    refused = _push(client, source, build(_records(50)), content_type)
    assert (refused.status_code, refused.json["error"]["code"]) == (422, "SIEM_INGEST_FAILED")
    assert refused.json["error"]["message"] == "الدفعة تحوي سجلات أكثر مما تقبله الدفعة الواحدة؛ قسّمها إلى دفعات أصغر"
    assert len(taken) == 4
    assert database.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == before
    # A batch at the limit itself is accepted whole.
    taken.clear()
    accepted = _push(client, source, build(_records(3)), content_type)
    assert (accepted.status_code, accepted.json["accepted"], len(taken)) == (201, 3, 3)


def test_a_pushed_text_log_rejects_a_bad_line_and_keeps_the_rest_as_a_file_import_does(client, login_as, database):
    login_as("soc_manager")
    source = _team_source(client)
    # Linux auth log lines: the push detects the format from the first line.
    lines = [f"Jan {day:2d} 10:00:00 gw-{day} sshd[1]: Accepted publickey for analyst from 198.51.100.{day} port 22 ssh2" for day in range(1, 4)]
    answer = _push(client, source, "\n".join([lines[0], "not an auth log line", *lines[1:]]), "text/plain")
    assert (answer.status_code, answer.json["accepted"], answer.json["rejected"]) == (201, 3, 1), answer.json
    # A payload that is in no known format from its first line is refused whole, as before.
    refused = _push(client, source, "free text\nmore free text", "text/plain")
    assert refused.status_code == 422 and refused.json["error"]["code"] == "SIEM_INGEST_FAILED"
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE hostname LIKE 'gw-%'").fetchone()[0] == 3


def test_a_numeric_event_id_is_stored_and_evaluated_and_the_same_record_sent_again_is_skipped(client, login_as, database):
    login_as("soc_manager")
    source = _team_source(client)
    body = json.dumps({"events": [{"event_id": 4625, "title": "Logon failure", "hostname": "WS-31"}]})
    first = _push(client, source, body)
    assert (first.status_code, first.json["accepted"], first.json["rejected"]) == (201, 1, 0), first.json
    stored = database.execute("SELECT external_id, idempotency_key FROM security_events WHERE title = 'Logon failure' AND hostname = 'WS-31'").fetchone()
    assert stored["external_id"] == "4625" and stored["idempotency_key"].startswith("event:4625:")
    again = _push(client, source, body)
    assert (again.json["accepted"], again.json["skipped"], again.json["rejected"]) == (0, 1, 0)
    # A true/false value is no event ID: that record alone is rejected.
    odd = _push(client, source, json.dumps({"events": [{"event_id": True, "title": "Odd"}, {"title": "Plain", "hostname": "WS-32"}]}))
    assert (odd.json["accepted"], odd.json["rejected"]) == (1, 1)


def test_two_sources_with_the_same_name_each_store_the_same_record(client, login_as, database):
    login_as("soc_manager")
    body = {"name": "Branch EDR", "type": "http", "endpoint": "https://siem.corp.example/api/branch", "generate_ingest_key": True}
    first, second = _team_source(client, body), _team_source(client, body)
    record = json.dumps({"events": [{"event_id": "7045", "title": "Service installed", "hostname": "BR-1"}]})
    for source in (first, second):
        answer = _push(client, source, record)
        assert (answer.json["accepted"], answer.json["skipped"]) == (1, 0), answer.json
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE external_id = '7045'").fetchone()[0] == 2


def test_a_batch_of_broken_xml_is_refused_in_a_sentence_pushed_or_pulled(client, login_as, monkeypatch):
    login_as("soc_manager")
    source = _team_source(client)
    broken = b"<Events><Event><System><EventID>4625</EventID></System>"
    pushed = _push(client, source, broken, content_type="application/xml")
    assert pushed.status_code == 422 and pushed.json["error"]["code"] == "SIEM_INGEST_FAILED", pushed.json
    assert pushed.json["error"]["message"] == "مستند XML غير صالح"
    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", "siem.corp.example")
    monkeypatch.setattr("socify.sources.safe_external_endpoint", lambda url, allow: (True, "ok"))
    monkeypatch.setattr("socify.sources._fetch_remote_events_bytes", lambda url, headers: (broken, "application/xml"))
    pulled = client.post(f"/api/sources/{source['id']}/pull", json={})
    assert pulled.status_code == 422 and pulled.json["error"]["code"] == "SIEM_PULL_FAILED", pulled.json
    assert pulled.json["error"]["message"] == "مستند XML غير صالح"


def test_a_pushed_record_its_own_checks_refuse_is_one_rejected_record_not_a_refused_batch(client, login_as):
    login_as("soc_manager")
    source = _team_source(client)
    deep: object = {"value": 1}
    for _ in range(14):
        deep = {"next": deep}
    answer = _push(client, source, json.dumps({"events": [{"title": "First"}, deep, {"title": "Third"}]}))
    assert answer.status_code == 201, answer.json
    assert (answer.json["accepted"], answer.json["rejected"]) == (2, 1), answer.json


def test_a_pull_credential_is_trimmed_and_one_no_header_can_carry_is_refused_where_it_is_saved(app, client, login_as, database):
    from socify.security import decrypt_secret

    login_as("soc_manager")
    # A token read from a file ends with a line break: it is stored without it.
    created = client.post(
        "/api/sources",
        json={"name": "Token from a file", "type": "http", "endpoint": "https://siem.corp.example/api/events", "credential": "  siem-read-token\n"},
    )
    assert created.status_code == 201 and created.json["credentials_stored"] is True, created.json
    with app.app_context():
        stored = database.execute("SELECT credential_ciphertext FROM event_sources WHERE id = ?", (created.json["id"],)).fetchone()[0]
        assert decrypt_secret(stored) == "siem-read-token"
    sentence = "بيانات الاعتماد تحوي محرفًا لا يُرسل في ترويسة HTTP؛ أعد لصقها بلا مسافات خفية أو محارف تحكم"
    for credential in ("siem\nread-token", "siem\x00token", "siem​token", "siem\x7ftoken", "رمز-الوصول"):
        refused = client.post(
            "/api/sources", json={"name": "Unsendable token", "type": "http", "endpoint": "https://siem.corp.example/api/events", "credential": credential}
        )
        assert refused.status_code == 422 and refused.json["error"] == {**refused.json["error"], "code": "INVALID_SOURCE_CREDENTIAL", "message": sentence}, (
            credential
        )
        changed = client.patch(f"/api/sources/{created.json['id']}", json={"credential": credential})
        assert changed.status_code == 422 and changed.json["error"]["code"] == "INVALID_SOURCE_CREDENTIAL", credential
    # Printable Latin-1 is what a header carries: a scheme and its token, or a token with Latin-1 letters.
    assert client.patch(f"/api/sources/{created.json['id']}", json={"credential": "Basic dXNlcjpwYXNz"}).status_code == 200
    assert client.patch(f"/api/sources/{created.json['id']}", json={"credential": "jeton-é"}).status_code == 200
    blank = client.post("/api/sources", json={"name": "Blank token", "type": "http", "endpoint": "https://siem.corp.example/api/events", "credential": " \n "})
    assert blank.status_code == 422 and blank.json["error"]["code"] == "INVALID_SOURCE_CREDENTIAL"
