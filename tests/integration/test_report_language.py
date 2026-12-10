"""An English investigation report is English throughout (cover, revision, notice, section titles, field labels, worded
values, metrics, limitations, quick-report answers, task titles) in HTML, the PDF's page, DOCX and Markdown; regulatory
reports word every case status. Evidence and user text are never translated."""

import io
import json
import re
from pathlib import Path

import pytest
from docx import Document

from socify import regulatory_reports
from socify.autopsy_report_render import ENUM_LABELS, ENUM_LABELS_EN, LABELS, LABELS_EN, _render_html, prepare, render_docx, render_html, render_markdown
from socify.autopsy_reports import STATES, build_snapshot
from socify.cases import _case_row
from socify.report_language import ENGLISH

ARABIC = re.compile(r"[؀-ۿݐ-ݿࢠ-ࣿﭐ-﷿ﹰ-ﻼ]")
ROOT = Path(__file__).resolve().parents[2]


def test_the_report_vocabulary_is_complete_english_and_matches_the_interface():
    catalog = json.JSONDecoder().raw_decode((ROOT / "static" / "localization.js").read_text(encoding="utf-8").split("const english = ", 1)[1])[0]
    assert not [value for value in ENGLISH.values() if ARABIC.search(value)]
    # The same Arabic reads the same in the report and on the screens.
    assert {key: (value, catalog[key]) for key, value in ENGLISH.items() if key in catalog and catalog[key] != value} == {}
    assert not [label for label in LABELS_EN.values() if ARABIC.search(label)]
    assert not [label for label in ENUM_LABELS_EN.values() if ARABIC.search(label)]
    assert set(LABELS_EN) == set(LABELS) and set(ENUM_LABELS_EN) >= set(ENUM_LABELS)


@pytest.fixture
def english_snapshot(app, client, login_as, autopsy_case, database):
    login_as("analyst")
    base = f"/api/cases/{autopsy_case}"
    database.execute(
        "UPDATE incident_cases SET title = 'Phishing against finance', title_en = 'Phishing against finance', status = 'awaiting_review' WHERE id = ?",
        (autopsy_case,),
    )
    assert client.post(base + "/records/asset", json={"name": "FIN-WS-07", "type": "workstation", "role": "affected", "importance": "high"}).status_code == 201
    indicator = {"type": "ip", "value": "203.0.113.7", "classification": "observable", "source": "Mail gateway"}
    assert client.post(base + "/records/indicator", json=indicator).status_code == 201
    guide = client.get(base + "/quick-report").json
    answers = {question["id"]: question["options"][1]["value"] for question in guide["questions"]}
    assert client.put(base + "/quick-report", json={"answers": answers}).status_code == 200
    login_as("soc_manager")
    with app.test_request_context():
        from flask import session

        with client.session_transaction() as saved:
            session.update(dict(saved))
        payload = build_snapshot(_case_row(autopsy_case), 3, "full", "investigation", "en")
    # A metrics diagnostic as the snapshot records it, so its English wording is exercised too.
    payload["metrics"]["issues"] = ["detection: future timestamp"]
    return payload


def _english_only(text, where):
    # Every piece of Arabic text, between tags or line breaks, so one run lists all of them.
    pieces = sorted({piece.strip() for piece in re.split(r"<[^>]+>|\n", text) if ARABIC.search(piece)})
    assert not pieces, f"Arabic in the English {where}:\n" + "\n".join(pieces)


def test_an_english_investigation_report_has_no_arabic_chrome_in_any_format(english_snapshot):
    payload = english_snapshot
    page = render_html(payload)
    _english_only(page, "HTML")
    assert 'lang="en" dir="ltr"' in page and "Revision 3" in page and "Investigation report" in page
    assert "Awaiting review" in page and "awaiting_review" not in page
    # The PDF is drawn from this page (print fonts), so its text is the same.
    _english_only(_render_html(payload, prepare(payload), True), "PDF page")
    markdown = render_markdown(payload)
    _english_only(markdown, "Markdown")
    assert "Investigation report" in markdown
    document = Document(io.BytesIO(render_docx(payload)))
    text = "\n".join(
        [*(paragraph.text for paragraph in document.paragraphs), *(cell.text for table in document.tables for row in table.rows for cell in row.cells)]
    )
    _english_only(text, "DOCX")
    assert "Investigation report" in text and "Revision 3" in text
    titles = [title for title, _ in prepare(payload)["sections"]]
    assert LABELS_EN["limitations"] in titles and LABELS_EN["metrics"] in titles
    assert any(title.startswith("1. ") for title in titles), titles


def test_the_arabic_report_is_unchanged_in_its_own_language(english_snapshot):
    payload = {**english_snapshot, "language": "ar"}
    page = render_html(payload)
    assert 'lang="ar" dir="rtl"' in page and "تقرير التحقيق" in page and "الإصدار 3" in page
    assert LABELS["limitations"] in page and "بانتظار المراجعة" in page


def test_user_text_is_never_translated(english_snapshot):
    # A case titled with a word the report also uses as a label keeps its own title.
    payload = {**english_snapshot, "case": {**english_snapshot["case"], "title": "مفتوحة", "title_en": None}}
    page = render_html(payload)
    assert "مفتوحة" in page


def test_every_case_status_has_words_in_regulatory_reports():
    assert set(STATES) <= set(regulatory_reports.CASE_STATUS)


def test_the_regulatory_reports_word_a_case_state_and_an_attack_outcome_as_the_case_screen_does():
    from socify.autopsy_report_render import FIELD_ENUM_LABELS

    catalog = json.JSONDecoder().raw_decode((ROOT / "static" / "localization.js").read_text(encoding="utf-8").split("const english = ", 1)[1])[0]
    screen = (ROOT / "static" / "autopsy.js").read_text(encoding="utf-8").splitlines()
    states, others = (dict(re.findall(r'(\w+): SOCifyLocale\.text\("([^"]+)"\)', screen[index])) for index in (8, 9))
    on_screen = {**states, "false_positive": others["false_positive"]}
    # Every state the screen names, in its words in both languages; the legacy "resolved" as the investigation report has it.
    assert {state: words for state, words in regulatory_reports.CASE_STATUS.items() if state in on_screen} == {
        state: (word, catalog[word]) for state, word in on_screen.items()
    }
    assert set(regulatory_reports.CASE_STATUS) - set(on_screen) == {"resolved"}
    assert {state: words[0] for state, words in regulatory_reports.CASE_STATUS.items()} == FIELD_ENUM_LABELS["case_status"]
    assert regulatory_reports.CASE_STATUS["resolved"] == (ENUM_LABELS["resolved"], ENUM_LABELS_EN["resolved"])
    assert {key: words for key, words in regulatory_reports.OUTCOME.items()} == {key: (others[key], catalog[others[key]]) for key in regulatory_reports.OUTCOME}


def test_the_manager_decision_and_the_quick_report_status_read_in_words_as_their_screen_says_them(english_snapshot):
    from socify.autopsy_report_render import scalar_text

    screen = (ROOT / "static" / "autopsy_reports.js").read_text(encoding="utf-8")
    for language in ("ar", "en"):
        for key, value, arabic in (
            ("manager_decision", "approved", "معتمد"),
            ("manager_decision", "needs_followup", "يتطلب متابعة"),
            ("manager_decision", "closed", "مغلقة"),
            ("quick_report_status", "escalated", "أُحيل للمراجعة"),
            ("quick_report_status", "acknowledged", "تمت المراجعة"),
            ("quick_report_status", "draft", "مسودة"),
        ):
            assert arabic in screen, arabic
            assert scalar_text({}, key, value, language) == (arabic if language == "ar" else ENGLISH[arabic]), (key, value, language)
    payload = {
        **english_snapshot,
        "language": "ar",
        "investigation_assessment": {
            "status": "escalated",
            "updated_at": "2026-11-01T10:00:00Z",
            "prepared_by": None,
            "resolved_questions": [],
            "executive_note": "",
            "manager_decision": "needs_followup",
            "manager_comment": "Check the second host",
            "acknowledged_by": None,
            "acknowledged_at": "2026-11-01T11:00:00Z",
        },
    }
    for language in ("ar", "en"):
        text = render_markdown({**payload, "language": language})
        assert ("أُحيل للمراجعة" if language == "ar" else "Submitted for review") in text, language
        assert ("يتطلب متابعة" if language == "ar" else "Follow-up required") in text, language
        assert "needs_followup" not in text, language


@pytest.mark.parametrize("template", ["executive_brief", "nca_notification", "sama_formal"])
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_awaiting_review_case_reads_in_words_in_every_regulatory_report(english_snapshot, template, language):
    payload = {
        **english_snapshot,
        "template": template,
        "language": language,
        "compliance": {"regulators": ["nca", "sama"], "controls": [], "deadlines": [], "gates": {}, "figures": {}},
    }
    word = regulatory_reports.CASE_STATUS["awaiting_review"][0 if language == "ar" else 1]
    document = Document(io.BytesIO(render_docx(payload)))
    docx_text = "\n".join(cell.text for table in document.tables for row in table.rows for cell in row.cells)
    for name, text in (("HTML", render_html(payload)), ("Markdown", render_markdown(payload)), ("DOCX", docx_text)):
        assert "awaiting_review" not in text, name
        # The SAMA formal report does not print the case status; the brief and the NCA notification do, in words.
        if template != "sama_formal":
            assert word in text, name
