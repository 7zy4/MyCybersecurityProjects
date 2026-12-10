"""The SOCify playbook pack: installed as team templates, bilingual, linked to containment, recommended by match rules."""

import hashlib
import hmac
import json
import time

import pytest

from socify import playbook_pack
from socify.containment.connectors import ACTIONS
from socify.db import get_db

PHASES = {"triage", "analysis", "containment", "eradication", "recovery", "review"}


def test_the_pack_is_eight_complete_bilingual_playbooks():
    assert [item["key"] for item in playbook_pack.PLAYBOOKS] == [
        "ransomware",
        "phishing_bec",
        "account_compromise",
        "token_theft",
        "malware",
        "data_exfiltration",
        "web_exploitation",
        "lateral_movement",
    ]
    for playbook in playbook_pack.PLAYBOOKS:
        assert all(playbook["name"]) and all(playbook["summary"]) and playbook["escalate"] and playbook["match"]["techniques"]
        assert all(playbook_pack.TECHNIQUE.fullmatch(item) for item in playbook["match"]["techniques"])
        phases = {step["phase"] for step in playbook["steps"]}
        assert {"triage", "containment", "eradication", "recovery", "review"} <= phases <= PHASES, playbook["key"]
        for step in playbook["steps"]:
            assert step["title"] and step["title_en"] and step["description"] and step["description_en"], step
            assert step["evidence"] and all(item["ar"] and item["en"] for item in step["evidence"]), step["title_en"]
            assert step["containment"] is None or step["containment"] in ACTIONS
        assert any(step["containment"] for step in playbook["steps"]), playbook["key"]


def test_a_manager_installs_the_pack_published_and_a_changed_pack_arrives_as_a_draft(client, login_as, database):
    login_as("analyst")
    assert client.post("/api/autopsy/procedures/seed").status_code == 403
    login_as("soc_manager")
    library = client.get("/api/autopsy/procedures").json
    assert library["pack"] == {"version": playbook_pack.PACK_VERSION, "installed": False}
    assert client.post("/api/autopsy/procedures/seed").json == {"added": 8, "updated": 0, "pack_version": playbook_pack.PACK_VERSION}
    library = client.get("/api/autopsy/procedures").json
    assert library["pack"]["installed"] is True
    phishing = next(item for item in library["items"] if item["pack_key"] == "phishing_bec")
    assert phishing["state"] == "published" and phishing["name_en"] == "Phishing and business email compromise"
    assert phishing["details"]["escalate"][0]["en"] and "T1566" in phishing["details"]["match"]["techniques"]
    assert phishing["steps"][0]["evidence"][0]["ar"] and any(step["containment"] == "block_indicator" for step in phishing["steps"])
    # A team that edited nothing gets nothing new; a pack template that differs comes back as a draft of the next version.
    assert client.post("/api/autopsy/procedures/seed").json["updated"] == 0
    database.execute("UPDATE autopsy_templates SET steps = ? WHERE id = ?", (json.dumps([{"title": "local edit"}]), phishing["id"]))
    database.commit()
    assert client.post("/api/autopsy/procedures/seed").json == {"added": 0, "updated": 1, "pack_version": playbook_pack.PACK_VERSION}
    versions = [
        (row[0], row[1]) for row in database.execute("SELECT version, state FROM autopsy_templates WHERE name = ? ORDER BY version", (phishing["name"],))
    ]
    assert versions == [(1, "published"), (2, "draft")]
    audit = database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'install' AND resource_type = 'playbook_pack'").fetchone()[0]
    assert audit == 3


def test_an_applied_pack_playbook_keeps_its_english_name_and_escalation_criteria(client, login_as, autopsy_case):
    login_as("soc_manager")
    client.post("/api/autopsy/procedures/seed")
    template = next(item for item in client.get("/api/autopsy/procedures").json["items"] if item["pack_key"] == "ransomware")
    login_as("analyst")
    applied = client.post(f"/api/cases/{autopsy_case}/procedures", json={"template_id": template["id"]})
    assert applied.status_code == 201
    payload = applied.json["payload"]
    assert payload["template_name_en"] == "Ransomware and mass encryption" and len(payload["escalate"]) == 4
    assert payload["steps"][1]["containment"] == "isolate_host" and payload["steps"][1]["title_en"] == "Isolate the affected hosts"


@pytest.mark.parametrize(
    "body",
    [
        {"name": "x", "steps": [{"title": "t", "containment": "format_disk"}]},
        {"name": "x", "steps": [{"title": "t", "evidence": [{"ar": "a"}] * 11}]},
        {"name": "x", "steps": [{"title": "t", "evidence": [{"ar": ""}]}]},
        {"name": "x", "steps": [{"title": "t"}], "details": {"match": {"techniques": ["DROP TABLE"]}}},
        {"name": "x", "steps": [{"title": "t"}], "details": {"match": {"keywords": ["x"]}}},
        {"name": "x", "steps": [{"title": "t"}], "details": {"run": "shell"}},
        {"name": "x", "steps": [{"title": "t"}], "owner": 1},
    ],
)
def test_template_fields_from_the_pack_are_validated_for_custom_templates(client, login_as, body):
    login_as("soc_manager")
    assert client.post("/api/autopsy/procedures", json=body).status_code == 422


def test_a_custom_template_can_carry_english_text_and_match_rules(client, login_as):
    login_as("soc_manager")
    created = client.post(
        "/api/autopsy/procedures",
        json={
            "name": "فحص الطابعات",
            "name_en": "Printer check",
            "steps": [{"title": "افحص", "title_en": "Check", "evidence": [{"ar": "صورة", "en": "Photo"}], "containment": "isolate_host"}],
            "details": {
                "summary": {"ar": "ملخص", "en": "Summary"},
                "escalate": [{"ar": "دائمًا", "en": "Always"}],
                "match": {"techniques": ["T1200"], "keywords": ["printer"]},
            },
        },
    )
    assert created.status_code == 201, created.json
    item = next(entry for entry in client.get("/api/autopsy/procedures").json["items"] if entry["id"] == created.json["id"])
    assert item["name_en"] == "Printer check" and item["details"]["match"]["keywords"] == ["printer"] and item["pack_key"] is None


def test_a_case_is_matched_by_techniques_and_words_and_applied_playbooks_drop_out(client, login_as, autopsy_case, database):
    login_as("soc_manager")
    client.post("/api/autopsy/procedures/seed")
    database.execute("UPDATE incident_cases SET title = ?, mitre_ids = ? WHERE id = ?", ("التصيُّد عبر فاتورة مزيفة", json.dumps(["T1566.002"]), autopsy_case))
    database.commit()
    items = client.get(f"/api/cases/{autopsy_case}/procedures/recommendations").json["items"]
    assert items[0]["name_en"] == "Phishing and business email compromise"
    reasons = {(reason["kind"], reason["value"]) for reason in items[0]["reasons"]}
    assert ("technique", "T1566.002") in reasons and ("keyword", "تصيد") in reasons and ("keyword", "فاتورة") in reasons
    client.post(f"/api/cases/{autopsy_case}/procedures", json={"template_id": items[0]["template_id"]})
    after = client.get(f"/api/cases/{autopsy_case}/procedures/recommendations").json["items"]
    assert all(item["template_id"] != items[0]["template_id"] for item in after)
    login_as("instructor")
    assert client.get(f"/api/cases/{autopsy_case}/procedures/recommendations").status_code == 404


def test_only_published_templates_are_recommended(client, login_as, autopsy_case, database):
    login_as("soc_manager")
    client.post("/api/autopsy/procedures/seed")
    database.execute("UPDATE autopsy_templates SET state = 'draft' WHERE pack_key = 'ransomware'")
    database.execute("UPDATE incident_cases SET title = ?, mitre_ids = ? WHERE id = ?", ("Ransomware note on FS-02", json.dumps(["T1486"]), autopsy_case))
    database.commit()
    assert all(
        item["name_en"] != "Ransomware and mass encryption" for item in client.get(f"/api/cases/{autopsy_case}/procedures/recommendations").json["items"]
    )


def test_an_incoming_alert_shows_the_playbooks_that_fit_it(client, login_as):
    login_as("soc_manager")
    client.post("/api/autopsy/procedures/seed")
    created = client.post("/api/intake/integrations", json={"kind": "generic", "name": "Lab SIEM", "auth_mode": "hmac"}).json
    with client.session_transaction() as state:
        state.clear()
    raw = json.dumps(
        {"alerts": [{"id": "pb-1", "title": "Password spray against VPN", "severity": "high", "time": "2026-11-20T07:00:00Z", "mitre": ["T1110.003"]}]}
    ).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(created["hmac_secret"].encode(), stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
    delivered = client.post(
        created["item"]["endpoint"],
        data=raw,
        headers={"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}", "Content-Type": "application/json"},
    )
    alert_id = delivered.json["items"][0]["id"]
    login_as("soc_manager")
    playbooks = client.get(f"/api/intake/alerts/{alert_id}").json["playbooks"]
    assert playbooks[0]["name_en"] == "Compromised account and password spray"
    assert {"kind": "technique", "value": "T1110.003"} in playbooks[0]["reasons"]


def test_keyword_matching_ignores_case_diacritics_and_letter_forms():
    points, reasons = playbook_pack.score({"keywords": ["تصيد", "Ransomware"], "techniques": []}, ["رسالة التصيُّد", "RANSOMWARE note"], set())
    assert points == 2 and {reason["value"] for reason in reasons} == {"تصيد", "Ransomware"}
    assert playbook_pack.score({"keywords": ["mega"], "techniques": []}, ["omegastar"], set())[0] == 0
    assert playbook_pack.score({"keywords": [], "techniques": ["T1021"]}, [], {"T1021.001"})[0] == 3


def test_a_new_team_starts_with_the_pack_published(app):
    from tests.conftest import create_team

    user = create_team(app, "lead@pack.test", "Lead", "Pack team", "A-long-unique-pass-2026!")
    with app.app_context():
        workspace = get_db().execute("SELECT workspace_id FROM users WHERE id = ?", (user,)).fetchone()[0]
        states = [row[0] for row in get_db().execute("SELECT state FROM autopsy_templates WHERE workspace_id = ?", (workspace,))]
        assert states == ["published"] * 8 and playbook_pack.installed(get_db(), workspace)


def test_a_team_with_the_earlier_pack_is_offered_the_one_whose_phishing_playbook_names_impersonation(client, login_as, database):
    login_as("soc_manager")
    assert client.post("/api/autopsy/procedures/seed").status_code == 200
    phishing = next(item for item in client.get("/api/autopsy/procedures").json["items"] if item["pack_key"] == "phishing_bec")
    assert phishing["details"]["match"]["techniques"] == ["T1566", "T1534", "T1114.003", "T1684.001"]
    # What the earlier pack installed: the retired Impersonation technique, under the earlier pack version.
    details = {**phishing["details"], "match": {**phishing["details"]["match"], "techniques": ["T1566", "T1534", "T1114.003", "T1656"]}}
    database.execute("UPDATE autopsy_templates SET details = ? WHERE id = ?", (json.dumps(details), phishing["id"]))
    database.execute("UPDATE playbook_pack_installs SET pack_version = '2026.11'")
    database.commit()
    assert client.get("/api/autopsy/procedures").json["pack"] == {"version": playbook_pack.PACK_VERSION, "installed": False}
    assert client.post("/api/autopsy/procedures/seed").json == {"added": 0, "updated": 1, "pack_version": playbook_pack.PACK_VERSION}
    latest = database.execute("SELECT details FROM autopsy_templates WHERE name = ? ORDER BY version DESC LIMIT 1", (phishing["name"],)).fetchone()[0]
    assert "T1684.001" in json.loads(latest)["match"]["techniques"]
