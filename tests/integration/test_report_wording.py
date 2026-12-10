"""The investigation report a person reads (HTML, the PDF's page, DOCX, Markdown) names every field in words, prints
flags as words and members by name, leaves machine detail to the JSON copy, and carries one title, one notice and the
digest in every format; Markdown shows the team's text as written."""

import hashlib
import io
import json
import re

import pytest
from docx import Document

from socify.autopsy_report_render import (
    ENUM_LABELS,
    ENUM_LABELS_EN,
    FIELD_ENUM_LABELS,
    INTERNAL_FIELDS,
    LABELS,
    LABELS_EN,
    MEMBER_FIELDS,
    READER_LEFT_OUT,
    lines,
    list_cell,
    markdown_cell,
    markdown_text,
    prepare,
    printed_fields,
    render_docx,
    render_files,
    render_html,
    render_markdown,
    sections,
)
from socify.autopsy_reports import build_snapshot
from socify.cases import _case_row
from socify.report_language import english


def _record(client, base, kind, body, evidence_id):
    # Each record cites the case's evidence: a supported or confirmed conclusion needs it.
    answer = client.post(f"{base}/records/{kind}", json={**body, "evidence_id": evidence_id})
    assert answer.status_code == 201, (kind, answer.json)
    return answer.json


@pytest.fixture
def full_case(app, client, login_as, autopsy_case, database, user_ids):
    """A case holding every kind of material the report prints: logs and evidence, records of each kind, a playbook with
    an approved step, a collection request, a completed task, a technique, a shared note, an alert with its review and
    matched logs, and its history."""
    base = f"/api/cases/{autopsy_case}"
    login_as("soc_manager")
    template = client.post("/api/autopsy/procedures", json={"name": "Local containment", "steps": [{"title": "Record containment", "approval_required": True}]})
    assert template.status_code == 201, template.json
    assert client.post(f"/api/autopsy/procedures/{template.json['id']}/publish").status_code == 200
    login_as("analyst")
    events = [
        {
            "title": "Suspicious logon",
            "event_time": "2026-11-20T10:00:00Z",
            "severity": "high",
            "source_ip": "203.0.113.7",
            "destination_ip": "10.0.0.5",
            "hostname": "FIN-WS-07",
            "username": "j.doe",
        }
    ]
    imported = client.post(base + "/imports", json={"filename": "logon.json", "content": json.dumps(events)})
    assert imported.status_code == 201, imported.json
    event_id = database.execute("SELECT event_id FROM case_events WHERE case_id = ? ORDER BY event_id LIMIT 1", (autopsy_case,)).fetchone()[0]
    evidence_id = client.get(base).json["evidence"][0]["id"]
    asset = _record(
        client, base, "asset", {"name": "FIN-WS-07", "type": "workstation", "role": "affected", "importance": "high", "assessment": "confirmed"}, evidence_id
    )
    _record(client, base, "indicator", {"type": "ip", "value": "203.0.113.7", "classification": "ioc", "source": "Mail gateway", "confidence": 80}, evidence_id)
    _record(
        client,
        base,
        "timeline",
        {"title": "First logon", "event_time": "2026-11-20T10:00:00Z", "category": "observed", "source": "Security log", "tags": ["phishing"]},
        evidence_id,
    )
    _record(client, base, "hypothesis", {"title": "Stolen password", "statement": "The account password was phished", "assessment": "supported"}, evidence_id)
    _record(
        client,
        base,
        "response",
        {
            "title": "Disable account",
            "phase": "containment",
            "status": "succeeded",
            "details": "Account disabled",
            "performed_by": user_ids["analyst"],
            "performed_at": "2026-11-20T11:00:00Z",
        },
        evidence_id,
    )
    cause = _record(client, base, "root_cause", {"category": "phishing", "conclusion": "Password entered on a lookalike page"}, evidence_id)
    _record(
        client,
        base,
        "corrective",
        {"title": "Train finance staff", "owner_id": user_ids["analyst"], "due_at": "2027-01-20T10:00:00Z", "status": "open", "root_cause_id": cause["id"]},
        evidence_id,
    )
    _record(
        client,
        base,
        "foothold",
        {"title": "First host", "asset_id": asset["id"], "first_observed_at": "2026-11-20T10:00:00Z", "confidence": 70, "limitations": "One host only"},
        evidence_id,
    )
    _record(
        client,
        base,
        "escalation",
        {"to_user": user_ids["soc_manager"], "from_level": "l1", "to_level": "l2", "reason": "Confirmed access", "priority": "high", "status": "raised"},
        evidence_id,
    )
    _record(client, base, "war_room", {"title": "Decision", "body": "Contain the host", "visibility": "team", "decision": "Isolate"}, evidence_id)
    assert client.post(f"/api/incidents/{autopsy_case}/notes", json={"body": "Shared finding", "visibility": "team"}).status_code == 201
    assert client.post(base + "/attack", json={"technique_id": "T1078", "reason": "A valid account was used", "assessment": "suggested"}).status_code == 201
    task = client.get(base).json["tasks"][0]
    assert client.patch(f"/api/incidents/{autopsy_case}/tasks/{task['id']}", json={"status": "completed"}).status_code == 200
    version = client.get(base).json["version"]
    collection = {"version": version, "recipe_id": "windows_auth", "collector_id": user_ids["analyst"], "reason": "Collect the security log"}
    requested = client.post(base + "/collections", json=collection)
    assert requested.status_code == 201, requested.json
    # Approved, then documented with one of the recipe's sources missing.
    collected = f"{base}/collections/{requested.json['id']}"
    login_as("soc_manager")
    approval = {"version": 1, "case_version": client.get(base).json["version"], "reason": "Approved retained Windows scope"}
    assert client.post(collected + "/approve", json=approval).status_code == 200
    login_as("analyst")
    documented = {
        "version": 2,
        "case_version": client.get(base).json["version"],
        "evidence_id": evidence_id,
        "tool": "Retained export/2",
        "collected_at": "2026-11-20T12:00:00Z",
        "source": "Internal retained export",
        "artifacts": ["security_evtx"],
    }
    assert client.post(collected + "/document", json=documented).status_code == 200
    applied = client.post(base + "/procedures", json={"template_id": template.json["id"]})
    assert applied.status_code == 201, applied.json
    step = f"{base}/procedures/{applied.json['id']}/steps/1"
    done = {"version": 1, "status": "completed", "evidence_id": evidence_id, "notes": "Host isolated"}
    assert client.patch(step, json=done).status_code == 200
    login_as("soc_manager")
    assert client.patch(step, json={**done, "version": 2}).status_code == 200
    policy = {"version": client.get(base).json["version"], "minutes": 60, "calendar": {"mode": "24x7"}, "reason": "Service window"}
    assert client.post(base + "/sla", json=policy).status_code == 201
    rule = database.execute("SELECT id, version FROM rules ORDER BY id LIMIT 1").fetchone()
    cursor = database.execute(
        "INSERT INTO alerts (alert_id, workspace_id, rule_id, rule_version, reason, evidence, severity, confidence, detected_at, status, dedup_key, trace) "
        "VALUES ('ALT-REPORT-1', 1, ?, ?, 'Logon from a new country', ?, 'high', 0.9, '2026-11-20T10:01:00Z', 'untriaged', 'report-wording', '{}')",
        (rule["id"], rule["version"], json.dumps({"event_ids": [event_id], "watchlist_id": 7})),
    )
    database.execute(
        "INSERT INTO case_alerts (case_id, alert_id, attached_by, attached_at) VALUES (?, ?, ?, '2026-11-20T10:02:00Z')",
        (autopsy_case, cursor.lastrowid, user_ids["analyst"]),
    )
    review = {"verdict": "malicious", "attack_outcome": "blocked", "reason": "Confirmed by the user"}
    database.execute(
        "INSERT INTO autopsy_alert_reviews (alert_id, case_id, payload, changed_by, changed_at) VALUES (?, ?, ?, ?, '2026-11-20T10:03:00Z')",
        (cursor.lastrowid, autopsy_case, json.dumps(review), user_ids["analyst"]),
    )
    database.execute(
        "UPDATE autopsy_case_context SET legal_hold = 1, attack_outcome = 'blocked', alert_verdict = 'malicious' WHERE case_id = ?", (autopsy_case,)
    )
    database.execute("UPDATE incident_cases SET status = 'open' WHERE id = ?", (autopsy_case,))
    return autopsy_case


def _snapshot(app, client, case_id, language):
    with app.test_request_context():
        from flask import session

        with client.session_transaction() as saved:
            session.update(dict(saved))
        return build_snapshot(_case_row(case_id), 4, "full", "investigation", language)


def _printed_keys(value, found, path=""):
    """Every field the reader's formats label, with where it sits: the same walk lines() makes."""
    if isinstance(value, dict):
        for key, item in printed_fields(value):
            found.setdefault(key, path)
            _printed_keys(item, found, f"{path}.{key}")
    elif isinstance(value, list):
        for item in value:
            _printed_keys(item, found, path)
    return found


def _docx_text(payload) -> str:
    document = Document(io.BytesIO(render_docx(payload)))
    return "\n".join([*(p.text for p in document.paragraphs), *(cell.text for table in document.tables for row in table.rows for cell in row.cells)])


@pytest.mark.parametrize("language", ["ar", "en"])
def test_every_field_of_a_full_report_has_a_label_and_no_storage_name_reaches_the_reader(app, client, full_case, language):
    payload = _snapshot(app, client, full_case, language)
    labels = LABELS_EN if language == "en" else LABELS
    found = {}
    for _title, value in sections(payload):
        _printed_keys(value, found)
    unlabelled = {key: where for key, where in found.items() if key not in labels}
    assert not unlabelled, f"fields the reader's formats print without a label: {unlabelled}"
    # The matched logs of the alert and the member names are in the snapshot; the machine fields are not printed.
    assert payload["alerts"][0]["matching_events"] and "evidence" not in payload["alerts"][0]
    assert not READER_LEFT_OUT & set(found)
    page = render_html(payload)
    markdown = render_markdown(payload)
    docx = _docx_text(payload)
    for name, text in (("HTML", page), ("Markdown", markdown), ("DOCX", docx)):
        # A snake_case storage name followed by a colon is a field printed under its stored name.
        assert not re.findall(r"\b[a-z]+(?:_[a-z0-9]+)+:", re.sub(r"<[^>]+>", " ", text)), name
        assert "True" not in text and "False" not in text, name


@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_documented_collection_reads_as_its_card_on_the_case_screen(app, client, full_case, user_ids, database, language):
    """The sources asked for, gathered and missing each under their own label, the tool, the decision's reason, the
    member who documented it by name, and the state in words."""
    payload = _snapshot(app, client, full_case, language)
    labels = LABELS_EN if language == "en" else LABELS
    text = "\n".join(line for _title, blocks in prepare(payload)["sections"] for _record, content, _compact in blocks for _depth, line in content)
    joiner = english("، ") if language == "en" else "، "

    def sources(key, *names):
        return f"{labels[key]}: " + joiner.join(list_cell(key, name, language) for name in names)

    # The member who documented it, by the name the snapshot recorded in the report's language.
    documented = payload["workflow"]["collections"][0]["payload"]
    assert documented["documented_by"] == user_ids["analyst"] and documented["documented_by_name"]
    if language == "ar":
        assert documented["documented_by_name"] == database.execute("SELECT name FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0]
    assert labels["artifacts"] == ("Requested sources" if language == "en" else "المصادر المطلوبة")
    assert sources("artifacts", "security_evtx", "sysmon_evtx", "collection_manifest") in text
    assert sources("collected_artifacts", "security_evtx") in text
    assert sources("missing_artifacts", "collection_manifest", "sysmon_evtx") in text
    assert f"{labels['state']}: " + ("Collection partially documented" if language == "en" else "وُثق الجمع جزئيًا") in text
    assert f"{labels['tool']}: Retained export/2" in text
    assert f"{labels['approval_reason']}: Approved retained Windows scope" in text
    assert f"{labels['documented_by']}: {documented['documented_by_name']}" in text
    assert f"{labels['tags']}: phishing" in text
    assert "documented_with_gaps" not in text and "security_evtx" not in text


def test_flags_print_as_words(app, client, full_case):
    payload = _snapshot(app, client, full_case, "ar")
    text = "\n".join(line for _title, blocks in prepare(payload)["sections"] for _record, content, _compact in blocks for _depth, line in content)
    assert f"{LABELS['integrity_valid']}: متسقة" in text
    assert f"{LABELS['legal_hold']}: نعم" in text
    assert f"{LABELS['required']}: نعم" in text or f"{LABELS['required']}: لا" in text
    assert f"{LABELS['approval_required']}: نعم" in text
    broken = {**payload, "custody": {**payload["custody"], "integrity_valid": False}}
    assert f"{LABELS['integrity_valid']}: غير متسقة" in "\n".join(text for _depth, text in lines(broken["custody"]))
    assert list(lines({"dry_run": 1}))[0][1].endswith("محاكاة") and list(lines({"dry_run": 0}, language="en"))[0][1] == f"{LABELS_EN['dry_run']}: Live"
    assert list(lines({"future_time": False}, language="en"))[0][1].endswith(": No")


def test_members_are_named_and_an_unknown_account_reads_as_a_member_number(app, client, full_case, user_ids, database):
    payload = _snapshot(app, client, full_case, "ar")
    analyst = database.execute("SELECT name FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0]
    task = payload["tasks"][0]
    assert task["assignee"] == user_ids["analyst"] and task["assignee_name"] == analyst
    text = "\n".join(line for _title, blocks in prepare(payload)["sections"] for _record, content, _compact in blocks for _depth, line in content)
    assert f"{LABELS['assignee']}: {analyst}" in text
    # A stored revision prepared before names were recorded, or naming a removed account, reads as a member number.
    assert list(lines({"actor_id": 99}))[0][1] == f"{LABELS['actor_id']}: عضو رقم 99"
    assert list(lines({"actor_id": 99}, language="en"))[0][1] == f"{LABELS_EN['actor_id']}: Member 99"
    assert all(f"{key}_name" not in dict(printed_fields({key: 1, f"{key}_name": "A"})) for key in MEMBER_FIELDS)


def test_the_screen_words_for_case_status_verdict_and_outcome_are_the_report_words(app, client, full_case):
    payload = _snapshot(app, client, full_case, "ar")
    text = "\n".join(line for _title, blocks in prepare(payload)["sections"] for _record, content, _compact in blocks for _depth, line in content)
    assert f"{LABELS['status_at_preparation']}: فرز أولي" in text and f"{LABELS['case_status']}: فرز أولي" in text
    assert f"{LABELS['alert_verdict']}: خبيث مؤكد" in text and f"{LABELS['attack_outcome']}: فاشل أو محجوب" in text
    # An open corrective action keeps its own word.
    assert f"{LABELS['status']}: مفتوحة" in text
    english_text = "\n".join(
        line
        for _title, blocks in prepare(_snapshot(app, client, full_case, "en"))["sections"]
        for _record, content, _compact in blocks
        for _depth, line in content
    )
    assert f"{LABELS_EN['status_at_preparation']}: Initial triage" in english_text and f"{LABELS_EN['alert_verdict']}: Confirmed malicious" in english_text


def test_the_report_and_the_case_screen_word_each_shared_value_alike():
    from pathlib import Path

    screen = (Path(__file__).resolve().parents[2] / "static" / "autopsy.js").read_text(encoding="utf-8")
    words = dict(re.findall(r'(\w+): SOCifyLocale\.text\("([^"]+)"\)', "\n".join(screen.splitlines()[8:10])))
    # The case status words come from the first line of the screen's map, the verdict and outcome words from the second.
    report = {**ENUM_LABELS, **FIELD_ENUM_LABELS["case_status"]}
    for key in ("open", "malicious", "benign", "blocked"):
        assert report[key] == words[key], key
    assert ENUM_LABELS_EN["malicious"] == english(ENUM_LABELS["malicious"]) == "Confirmed malicious"


def test_one_title_and_notice_and_the_digest_in_every_format(app, client, full_case):
    for language, title, notice, digest_note in (
        (
            "ar",
            "تقرير التحقيق",
            "نسخة ثابتة من بيانات القضية عند إعدادها. اعتماد هذه النسخة محفوظ منفصلًا في سجل المنصة.",
            "البصمة أدناه تخص JSON المعياري، لا بايتات هذا الملف.",
        ),
        (
            "en",
            "Investigation report",
            "A fixed copy of the case at preparation time. Approval of this copy is recorded separately in SOCify.",
            "The digest below covers the canonical JSON, not the bytes of this file.",
        ),
    ):
        payload = _snapshot(app, client, full_case, language)
        files = render_files(payload)
        digest = hashlib.sha256(files["json"]).hexdigest()
        page, markdown, docx = files["html"].decode(), files["md"].decode(), _docx_text(payload)
        for name, text in (("HTML", page), ("Markdown", markdown), ("DOCX", docx)):
            assert title in text and notice in text and digest_note in text and digest in text, (language, name)
            assert "تقرير فرز وتحقيق سريع" not in text and "Security incident triage" not in text and "Investigation report |" not in text, (language, name)
        # The revision is on every cover, the Markdown one included.
        assert ("Revision 4" if language == "en" else "الإصدار 4") in markdown
        assert files["pdf"].startswith(b"%PDF-")


def test_markdown_shows_the_case_title_and_a_regulatory_cell_as_written(app, client, full_case):
    hostile = "[Click here](https://attacker.example) *urgent* _now_ ~~old~~ <b>x</b>"
    escaped = markdown_text(hostile)
    for marker in ("[", "]", "*", "_", "~"):
        assert all(escaped[index - 1] == "\\" for index, char in enumerate(escaped) if char == marker), marker
    assert "<b>" not in escaped
    # A line that would open a heading, a list, a quote or an underline is escaped at its start.
    for start in ("# heading", "- item", "+ item", "1. item", "2) item", "> quote", "= setext"):
        assert markdown_text(start) != start, start
    cell = markdown_cell("a | b\n# c")
    assert r"\|" in cell and r"<br>\#" in cell
    payload = _snapshot(app, client, full_case, "en")
    payload["case"] = {**payload["case"], "title": hostile, "title_en": hostile}
    investigation = render_markdown(payload)
    regulatory = render_markdown(
        {**payload, "template": "executive_brief", "compliance": {"regulators": [], "controls": [], "deadlines": [], "gates": {}, "figures": {}}}
    )
    for markdown in (investigation, regulatory):
        # Inside a code fence the text is literal already; outside one it must be escaped.
        outside = re.sub(r"(`{3,})text\n.*?\n\1\n", "", markdown, flags=re.S)
        assert "[Click here](https://attacker.example)" not in outside and r"\[Click here\]" in outside


def test_internal_fields_stay_out_of_the_reader_lines():
    assert not INTERNAL_FIELDS & {key for key, _ in printed_fields(dict.fromkeys(INTERNAL_FIELDS, 1))}


def test_the_quick_report_page_words_an_open_case_as_the_case_screen_does(client, login_as, full_case):
    from socify.quick_reports import QUICK_REPORT_QUESTIONS

    login_as("analyst")
    answers = {question["id"]: question["options"][0]["value"] for question in QUICK_REPORT_QUESTIONS}
    assert client.put(f"/api/cases/{full_case}/quick-report", json={"answers": answers}).status_code == 200
    page = client.get(f"/cases/{full_case}/quick-report/print")
    assert page.status_code == 200
    status_line = re.search(r"الخطورة والحالة</strong>(.*?)</div>", page.text, re.S)
    assert status_line and "فرز أولي" in status_line.group(1) and "مفتوحة" not in status_line.group(1)
    assert "خبيث مؤكد" in page.text and "فاشل أو محجوب" in page.text
