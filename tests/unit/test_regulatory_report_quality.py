"""Regulatory reports read as finished documents: every enumerated value in words in the report's language (no raw
internal key such as ``isolate_host``, ``pending_approval`` or ``sha256`` in an Arabic report), bordered tables
instead of nested lines, no contents list or forced page breaks, and the snapshot hash in a verification box."""

import html as html_module
import io
import re
import zipfile

import pytest

from socify import regulatory_reports as reports
from socify.autopsy_report_render import render_docx, render_html, render_markdown

# Free text in the fixture is Arabic, as an Arabic team writes it; the Latin values are addresses, hashes and names.
USER_WORDS: set[str] = set()
# Raw keys that would never be ordinary lowercase words in an English report.
TECHNICAL_KEYS = {"ip", "url", "sha256", "sha1", "md5", "cve", "ioc", "nca", "sama", "observable", "hostname"}


def _payload(template: str, language: str) -> dict:
    assets = [
        {"payload": {"name": f"HOST-{index:02d}", "type": kind, "role": role, "importance": importance, "owner": "تقنية المالية"}}
        for index, (kind, role, importance) in enumerate(
            zip(
                list(reports.ASSET_TYPE),
                [*reports.ROLE] * 4,
                [*reports.IMPORTANCE] * 4,
                strict=False,
            )
        )
    ]
    indicators = [
        {"payload": {"value": value, "type": kind, "classification": classification, "confidence": 80, "source": "بوابة البريد"}}
        for kind, value, classification in [
            ("ip", "203.0.113.7", "ioc"),
            ("domain", "invoice-update.example", "ioc"),
            ("url", "https://evil.example/login", "observable"),
            ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "ioc"),  # pragma: allowlist secret - hash of empty input
            ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "observable"),  # pragma: allowlist secret - hash of empty input
            ("md5", "d41d8cd98f00b204e9800998ecf8427e", "observable"),  # pragma: allowlist secret - hash of empty input
            ("email", "billing@invoice-update.example", "ioc"),
            ("cve", "CVE-2024-3400", "observable"),
            ("hostname", "FIN-WS-07", "observable"),
            ("file_path", "C:\\Users\\Public\\payload.bin", "ioc"),
        ]
    ]
    containment = [
        {
            "action": action,
            "target_type": "host",
            "target_value": "FIN-WS-07",
            "state": state,
            "dry_run": index % 2 == 0,
            "executed_at": "2026-11-27T12:17:00Z",
            "rolled_back_at": None,
        }
        for index, (action, state) in enumerate(zip([*reports.CONTAINMENT] * 3, reports.STATUS, strict=False))
    ]
    responses = [
        {"payload": {"title": f"خطوة استجابة {index}", "phase": phase, "status": status, "performed_at": "2026-11-27T13:00:00Z"}}
        for index, (phase, status) in enumerate(zip(reports.PHASE, ["planned", "in_progress", "succeeded", "failed", "not_applicable"] * 2, strict=False))
    ]
    corrective = [
        {"payload": {"title": f"إجراء تصحيحي {index}", "status": status, "due_at": "2026-12-01T09:00:00Z"}}
        for index, status in enumerate(("open", "in_progress", "completed", "validated"))
    ]
    causes = [{"payload": {"category": category, "conclusion": "تدعمه الأدلة", "confidence": 70}} for category in reports.CAUSE]
    deadlines = [
        {
            "regulator": regulator,
            "step": step,
            "status": status,
            "due_at": "2026-11-27T18:17:00Z",
            "done_at": "2026-11-27T17:47:00Z" if status.startswith("met") else None,
        }
        for regulator in ("nca", "sama")
        for step, status in zip(reports.STEPS, list(reports.DEADLINE_STATUS)[(0 if regulator == "nca" else 3) :], strict=False)
    ]
    gates = {key: {"value": value, "occurred_at": "2026-11-27T18:07:00Z"} for key, value in [
        ("nca_initial_notification", None), ("nca_haseen_reference", "HSN-2026-00412"), ("nca_ioc_sharing", "shared"),
        ("sama_it_risk_notified", None), ("sama_media_no_objection", "granted"),
    ]}  # fmt: skip
    return {
        "schema": "socify-report/1",
        "revision": 3,
        "template": template,
        "language": language,
        "case": {
            "reference": "CASE-2026-000001",
            "title": "رسالة الفاتورة المشبوهة - INV-042",
            "title_en": "Suspicious invoice message - INV-042",
            "severity": "high",
            "status": "investigating",
            "closed_at": None,
        },
        "context": {"classification": "confidential", "attack_outcome": "partial", "objective": "تحديد نطاق انكشاف صندوق البريد"},
        "metrics": {"milestones": {"first_evidenced_activity": "2026-11-27T07:00:00Z", "detection": "2026-11-27T08:00:00Z"}},
        "records": {
            "asset": assets,
            "indicator": indicators,
            "response": responses,
            "corrective": corrective,
            "root_cause": causes,
            "foothold": [{"payload": {"title": "رابط تصيد", "first_observed_at": "2026-11-27T07:00:00Z"}}],
        },
        "containment": containment,
        "compliance": {
            "regulators": ["nca", "sama"],
            "controls": [
                {
                    "catalog": "nca-ecc-2-2024",
                    "id": "2-13-3-3",
                    "code": "ECC-2:2024",
                    "authority": "NCA",
                    "text": {"ar": "تبليغ الهيئة", "en": "Reporting to the NCA."},
                }
            ],
            "clock_started_at": "2026-11-27T08:00:00Z",
            "figures": {"customers_impacted": 12, "estimated_cost": 18500, "corrective_cost": 4200.5, "currency": "SAR", "impact": "انكشاف صندوق بريد واحد"},
            "gates": gates,
            "deadlines": deadlines,
        },
        "investigation_assessment": {"executive_note": "احتُويت الحادثة خلال ساعة"},
    }


def _visible(document: str) -> str:
    document = re.sub(r"<style>.*?</style>", " ", document, flags=re.S)
    document = re.sub(r"<head>.*?</head>", " ", document, flags=re.S)
    return html_module.unescape(re.sub(r"<[^>]+>", " ", document))


def _docx_text(content: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        xml = archive.read("word/document.xml").decode()
    return " ".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", xml))


def _enum_keys() -> set[str]:
    tables = [
        reports.SEVERITY, reports.STATUS, reports.CONTAINMENT, reports.GATE_TITLES, reports.CHOICES, reports.STEPS, reports.DEADLINE_STATUS,
        reports.CASE_STATUS, reports.CLASSIFICATION, reports.OUTCOME, reports.ROLE, reports.IMPORTANCE, reports.INDICATOR_CLASS,
        reports.INDICATOR_TYPE, reports.ASSET_TYPE, reports.PHASE, reports.CAUSE,
    ]  # fmt: skip
    return {key for table in tables for key in table} | {"nca", "sama"}


def _standalone_lowercase(text: str) -> set[str]:
    """Lowercase ASCII words that stand alone (not part of an address, hash, path, link or reference)."""
    words = {match.group(0) for match in re.finditer(r"(?<![\w.@/:\\-])[a-z][a-z0-9_]*(?![\w.@/:\\-])", text)}
    return {word for word in words if not re.fullmatch(r"[0-9a-f]{32,}", word)}  # hashes are values, not words


@pytest.mark.parametrize("template", ["executive_brief", "nca_notification", "sama_formal"])
@pytest.mark.parametrize("language", ["ar", "en"])
def test_regulatory_outputs_show_no_raw_internal_keys(template, language):
    payload = _payload(template, language)
    outputs = {"html": _visible(render_html(payload)), "md": render_markdown(payload), "docx": _docx_text(render_docx(payload))}
    keys = _enum_keys()
    for name, text in outputs.items():
        words = _standalone_lowercase(text)
        if language == "ar":
            # An Arabic report carries no lowercase Latin word of its own: every one would be a leaked key.
            assert words <= USER_WORDS, (name, sorted(words - USER_WORDS))
        else:
            leaked = {word for word in words & keys if "_" in word} | (words & TECHNICAL_KEYS)
            assert not leaked, (name, sorted(leaked))
        assert not re.search(r"\b[a-z]+(?:_[a-z0-9]+)+\b", re.sub(r"[\w.\-]*\.(?:example|bin)\b", " ", text)), name


@pytest.mark.parametrize("template", ["executive_brief", "nca_notification", "sama_formal"])
def test_regulatory_html_is_tables_without_outline_or_forced_breaks(template):
    payload = _payload(template, "ar")
    document = render_html(payload)
    assert '<nav class="report-outline"' not in document
    assert document.count('<table class="report-table') >= 3
    # The regulatory stylesheet comes after the shared one and lets sections flow onto the same page.
    assert document.rindex(".report-section{break-before:auto}") > document.index(".report-section { break-before: page;")
    assert '<section class="report-verification">' in document and re.search(r"<code>SHA-256: [0-9a-f]{64}</code>", document)
    # A 64-character hash sits in the wide value column of the IoC table, left to right.
    if template == "nca_notification":
        # The value column stays the widest; Confidence has room for its Arabic and English heading on one line.
        assert '<col style="width:40%">' in document and '<col style="width:14%">' in document
        assert '<bdi dir="ltr">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</bdi>' in document
    # Recorded times never break before their zone.
    assert 'class="report-time">2026-11-27 18:17 UTC</bdi>' in document or template == "sama_formal"


def test_indicator_types_and_markdown_tables_are_translated():
    payload = _payload("nca_notification", "ar")
    markdown = render_markdown(payload)
    for label in ("عنوان IP", "بصمة SHA-256", "بصمة MD5", "بريد إلكتروني", "ثغرة CVE", "مسار ملف"):
        assert label in markdown
    assert "| القيمة | النوع | التصنيف | الثقة | المصدر |" in markdown
    english = render_markdown(_payload("nca_notification", "en"))
    assert "A fixed copy of the case at preparation time. Approval of this copy is recorded separately in SOCify." in english and "نسخة ثابتة" not in english
    assert "IP address" in english and "SHA-256 hash" in english


def test_docx_regulatory_tables_have_header_rows_and_fitted_widths():
    content = render_docx(_payload("nca_notification", "en"))
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        xml = archive.read("word/document.xml").decode()
    assert xml.count("<w:tblHeader/>") >= 5
    assert 'w:val="TableGrid"' in xml
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in xml  # pragma: allowlist secret - hash of empty input


W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _cell_paragraphs(content: bytes, text: str):
    from defusedxml import ElementTree as ET

    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        root = ET.fromstring(archive.read("word/document.xml"))
    return [paragraph for cell in root.iter(f"{W}tc") for paragraph in cell.iter(f"{W}p") if "".join(t.text or "" for t in paragraph.iter(f"{W}t")) == text]


def test_localized_fallbacks_in_left_to_right_columns_keep_their_arabic_direction():
    payload = _payload("executive_brief", "ar")
    payload["containment"][0]["executed_at"] = None  # the Time column is a left-to-right column
    payload["records"]["corrective"][0]["payload"]["due_at"] = None  # so is the Due column
    document = render_html(payload)
    assert '<bdi dir="ltr">غير مسجل</bdi>' not in document
    assert document.count('<bdi dir="auto">غير مسجل</bdi>') >= 2
    # A real left-to-right value in the same columns stays a left-to-right isolate.
    assert 'class="report-time">2026-11-27 12:17 UTC</bdi>' in document
    content = render_docx(payload)
    missing = _cell_paragraphs(content, "غير مسجل")
    assert len(missing) >= 2
    for paragraph in missing:
        assert paragraph.find(f"{W}pPr/{W}bidi").get(f"{W}val") == "1"
        for run in paragraph.iter(f"{W}r"):
            properties = run.find(f"{W}rPr")
            assert properties.find(f"{W}rFonts").get(f"{W}cs") == "IBM Plex Sans Arabic"
            assert properties.find(f"{W}cs") is not None and properties.find(f"{W}cs").get(f"{W}val") is None
            assert properties.find(f"{W}rtl").get(f"{W}val") is None
            # Word sizes Arabic runs by w:szCs: it matches w:sz, so the fallback is not drawn at the body size.
            assert properties.find(f"{W}sz").get(f"{W}val") == properties.find(f"{W}szCs").get(f"{W}val") == "20"
    for paragraph in _cell_paragraphs(content, "2026-11-27 12:17 UTC"):
        assert paragraph.find(f"{W}pPr/{W}bidi").get(f"{W}val") == "0"


def test_left_to_right_detection_requires_latin_text_without_arabic():
    from socify.autopsy_report_render import ltr_value

    for value in ("203.0.113.7", "CASE-2026-000001", "2026-11-27 12:17 UTC", "Not recorded", "e3b0c442"):
        assert ltr_value(value), value
    for value in ("غير مسجل", "لا توجد عناصر مسجلة", "—", "", "خادم web-01", "٢٠٢٦"):
        assert not ltr_value(value), value


def test_arabic_letter_ranges_are_written_as_code_points():
    """The Arabic-letter class is built from code points (no raw Arabic or invisible characters in the source) and
    covers the Arabic blocks and presentation forms, not the zero-width no-break space that ends that block."""
    from pathlib import Path

    from socify.autopsy_report_render import ARABIC_LETTER

    line = next(line for line in Path("socify/autopsy_report_render.py").read_text(encoding="utf-8").splitlines() if line.startswith("ARABIC_LETTER"))
    assert line.isascii(), line
    for code in (0x0627, 0x06CC, 0x0750, 0x08A0, 0xFB56, 0xFDF2, 0xFE8D, 0xFEFC):
        assert ARABIC_LETTER.search(chr(code)), hex(code)
    for value in (chr(0xFEFF), "A", "7", " ", chr(0x200F)):
        assert not ARABIC_LETTER.search(value), value.encode("unicode_escape")


def _detections(document: list[dict]) -> list:
    """Every detection time a regulatory document prints: the summary and timeline rows and the SAMA field (d)."""
    labels = {"Detected", "Detection", "وقت الاكتشاف", "الاكتشاف"}
    field_d = set(reports.SAMA_FIELDS["d"])
    found = []
    for section in document:
        for block in section["blocks"]:
            found += [row[1] for row in block.get("rows", []) if row and row[0] in labels]
            if section["title"] in field_d and block.get("kind") == "text":
                found.append(block["text"])
    return found


@pytest.mark.parametrize("template", ["executive_brief", "nca_notification", "sama_formal"])
@pytest.mark.parametrize("language", ["ar", "en"])
@pytest.mark.parametrize(
    ("clock", "basis", "milestone", "expected"),
    [
        # No clock start recorded: the evidenced detection milestone, never the case creation time.
        (None, "case_created", "2026-11-27T08:00:00Z", "2026-11-27 08:00 UTC"),
        (None, "case_created", None, None),
        # A recorded clock start is printed as it is.
        ("2026-11-27T07:45:00Z", "recorded", "2026-11-27T08:00:00Z", "2026-11-27 07:45 UTC"),
        ("2026-11-27T07:45:00Z", "recorded", None, "2026-11-27 07:45 UTC"),
        # A snapshot stored before the basis was kept: a clock equal to the creation time was filled in, not recorded.
        ("2026-11-27T09:30:00Z", "", "2026-11-27T08:00:00Z", "2026-11-27 08:00 UTC"),
        ("2026-11-27T09:30:00Z", "", None, None),
        ("2026-11-27T07:45:00Z", "", None, "2026-11-27 07:45 UTC"),
    ],
)
def test_reports_print_detection_from_the_recorded_clock_then_the_milestone_never_the_creation_time(template, language, clock, basis, milestone, expected):
    payload = _payload(template, language)
    payload["case"]["created_at"] = "2026-11-27T09:30:00Z"
    payload["compliance"]["clock_started_at"] = clock
    if basis:
        payload["compliance"]["clock_basis"] = basis
    payload["metrics"]["milestones"]["detection"] = milestone
    printed = _detections(reports.document(payload))
    assert len(printed) == (2 if template == "nca_notification" else 1)
    missing = "غير مسجل" if language == "ar" else "Not recorded"
    assert printed == [expected or missing] * len(printed)
    assert "2026-11-27 09:30 UTC" not in render_markdown(payload)


def test_the_markdown_copy_shows_backticks_as_written():
    # A PowerShell line keeps its escape character, as it does in the HTML, PDF and Word copies.
    command = 'Write-Host "a``nb"'
    investigation = {
        "language": "en",
        "case": {"title": "رسالة `مريبة`", "title_en": r"Odd `mail` \` case", "reference": "CASE-2026-000001"},
        "revision": 1,
        "summary": {"counts": {"evidence": 1}, "classification": "internal", "status_at_preparation": "investigating"},
        "evidence": [{"id": 1, "title": "Script", "details": command + "\n```\nnot the end", "status": "verified"}],
    }
    markdown = render_markdown(investigation)
    assert "u0060" not in markdown
    # Markdown's own escapes: a backslash before each backtick, and the written backslash doubled so it stays one.
    assert r"Odd \`mail\` \\\` case" in markdown
    # The evidence sits unchanged inside a fence longer than any run of backticks in it, so its own ``` cannot close it.
    assert command in markdown and "\n````text\n" in markdown and "\n```\nnot the end" in markdown
    regulatory = _payload("nca_notification", "en")
    regulatory["records"]["indicator"][0]["payload"]["source"] = "gateway `mx1`"
    cells = render_markdown(regulatory)
    assert r"gateway \`mx1\`" in cells and "u0060" not in cells


def test_a_regulatory_report_has_one_layout_that_every_format_reads():
    # The document model is the only layout; a second flattened one used to lose rows that shared a first cell.
    from socify import autopsy_report_render

    assert not hasattr(reports, "sections") and not hasattr(autopsy_report_render, "regulatory_sections")
