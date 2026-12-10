"""Air-gapped threat-intelligence feeds: a team uploads a STIX 2.1 bundle or a MISP event export with outbound delivery
off, the import is validated, stored as an immutable version for that team only, audited, and once active its
indicators match case indicators, imported logs and AI triage evidence; another team never sees or matches them."""

import json
import sqlite3
from pathlib import Path

from tests.conftest import create_team, issue_session
from tests.integration.test_ai_triage import _deliver, _work

PATH = "/api/autopsy/intelligence"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # pragma: allowlist secret - hash of empty input
STIX = {
    "type": "bundle",
    "id": "bundle--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
    "objects": [
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--d81f86b9-975b-4c0b-875e-810c5ad45a4f",
            "pattern": "[ipv4-addr:value = '198.51.100.8']",
            "pattern_type": "stix",
            "valid_from": "2026-01-01T00:00:00Z",
            "confidence": 85,
            "description": "VPN brute-force source",
        },
        {"type": "domain-name", "spec_version": "2.1", "id": "domain-name--3c10e93f-798e-5a26-a0c1-08156efab7f5", "value": "invoice-update.example"},
        {"type": "file", "spec_version": "2.1", "id": "file--1", "hashes": {"SHA-256": EMPTY_SHA256}},
    ],
}
MISP = {
    "Event": {
        "uuid": "5f1b2c4e-9c3a-4d8e-8a7b-2e5b9d1c0a11",
        "info": "Phishing campaign",
        "Attribute": [
            {"type": "ip-dst", "value": "203.0.113.77", "to_ids": True, "comment": "C2"},
            {"type": "url", "value": "https://evil.example/login", "to_ids": True},
            {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e", "to_ids": False},  # pragma: allowlist secret - hash of empty input
        ],
    }
}


def _body(name, version, format_name, content):
    return {
        "name": name,
        "version": version,
        "source": "Uploaded file",
        "license": "TLP:CLEAR",
        "expires_at": "2030-01-01T00:00:00Z",
        "format": format_name,
        "content": content,
    }


def test_stix_and_misp_feeds_import_offline_are_audited_and_match_once_active(app, client, login_as, database):
    assert not app.config.get("EGRESS_ENABLED")
    login_as("soc_manager")
    stix = client.post(PATH, json=_body("Partner feed", STIX["id"], "stix21", STIX))
    assert stix.status_code == 201 and stix.json["entries"] == 3 and stix.json["state"] == "inactive"
    misp = client.post(PATH, json=_body("MISP export", MISP["Event"]["uuid"], "misp", MISP))
    assert misp.status_code == 201 and misp.json["entries"] == 3
    audit = database.execute("SELECT details FROM security_audit_logs WHERE action = 'import' AND resource_type = 'local_intelligence' ORDER BY id").fetchall()
    assert [json.loads(row[0])["format"] for row in audit] == ["stix21", "misp"]
    # Not active yet: nothing matches.
    alert_id = _deliver(client, login_as)
    app.config.update(AI_PROVIDER="offline")
    login_as("analyst")
    client.post(f"/api/intake/alerts/{alert_id}/ai-triage")
    _work(app)
    run = client.get(f"/api/intake/alerts/{alert_id}/ai-triage").json["run"]
    assert not any(entry["label"].startswith("local intelligence") for entry in run["citations"].values())
    login_as("soc_manager")
    for created in (stix, misp):
        assert client.post(f"{PATH}/{created.json['id']}/activate").status_code == 200
    listed = {item["name"]: item for item in client.get(PATH).json["items"]}
    assert listed["Partner feed"]["active"] and listed["MISP export"]["active"]
    # Active: the alert's source address matches the STIX indicator in a new triage run.
    login_as("analyst")
    database.execute("UPDATE ai_triage_runs SET decision = 'dismissed', decided_at = '2026-11-28T00:00:00Z'")
    second = _deliver(
        client,
        login_as,
        body={
            "alerts": [{"id": "ai-2", "title": "Brute force again", "severity": "high", "time": "2026-11-21T07:00:00Z", "entities": {"ips": ["198.51.100.8"]}}]
        },
    )
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{second}/ai-triage").status_code == 202
    _work(app)
    run = client.get(f"/api/intake/alerts/{second}/ai-triage").json["run"]
    intel = [entry for entry in run["citations"].values() if entry["label"].startswith("local intelligence")]
    assert intel and "198.51.100.8 is suspicious in Partner feed" in intel[0]["text"]


def test_a_feed_stays_inside_its_team_and_bad_content_is_refused(app, client, login_as, database):
    login_as("soc_manager")
    assert client.post(PATH, json=_body("Partner feed", "1", "stix21", STIX)).status_code == 201
    other = create_team(app, "lead@other-team.test", "Other Lead", "Other team", "A-long-unique-pass-2026!")  # pragma: allowlist secret
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    team = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (other,)).fetchone()[0]
    connection.close()
    with client.session_transaction() as browser:
        browser.clear()
        browser.update({"user_id": other, "workspace_id": team, "user_role": "soc_manager", "session_id": issue_session(app, other)})
    assert client.get(PATH).json["items"] == []
    with app.test_request_context():
        from socify.autopsy_intel import lookup_local

        assert lookup_local(team, "ip", "198.51.100.8")["status"] == "not_configured"
    # A pattern the importer cannot represent exactly is refused, never silently dropped; so is an unsupported MISP type.
    broken = {**STIX, "objects": [{**STIX["objects"][0], "pattern": "[ipv4-addr:value = '198.51.100.8' OR domain-name:value = 'x.example']"}]}
    answer = client.post(PATH, json=_body("Broken", "1", "stix21", broken))
    assert answer.status_code == 422 and answer.json["error"]["code"] == "INVALID_LOCAL_INTELLIGENCE"
    unsupported = {"Event": {"Attribute": [{"type": "regkey", "value": "HKLM\\\\Run", "to_ids": True}]}}
    assert client.post(PATH, json=_body("MISP", "1", "misp", unsupported)).status_code == 422
    # Analysts read feeds but cannot add them.
    login_as("analyst")
    assert client.post(PATH, json=_body("Analyst feed", "1", "misp", MISP)).status_code == 403


def test_a_matched_local_feed_is_named_in_the_case_enrichment_and_drawn_by_the_panel(app, client, login_as, autopsy_case):
    """The enrichment API names the matched feed in ``local.sources``; the panel reads that field (it once read an
    absent ``feeds`` field, so a STIX or MISP match never showed which feed it came from)."""
    login_as("soc_manager")
    for name, version, format_name, content in (("Partner feed", STIX["id"], "stix21", STIX), ("MISP export", MISP["Event"]["uuid"], "misp", MISP)):
        created = client.post(PATH, json=_body(name, version, format_name, content))
        assert created.status_code == 201
        assert client.post(f"{PATH}/{created.json['id']}/activate").status_code == 200
    login_as("analyst")
    for value in ("198.51.100.8", "203.0.113.77"):
        answer = client.post(
            f"/api/cases/{autopsy_case}/records/indicator",
            json={"value": value, "type": "ip", "classification": "observable", "confidence": 80, "source": "Mail gateway"},
        )
        assert answer.status_code == 201, answer.json
    items = {item["value"]: item for item in client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"]}
    assert items["198.51.100.8"]["local"]["status"] == "matched" and items["198.51.100.8"]["local"]["sources"] == ["Partner feed"]
    assert items["203.0.113.77"]["local"]["sources"] == ["MISP export"]
    script = (Path(__file__).resolve().parents[2] / "static" / "enrichment.js").read_text(encoding="utf-8")
    assert "entry.sources" in script and "entry.feeds" not in script
