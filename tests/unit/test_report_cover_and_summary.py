"""The investigation report's cover and executive summary.

The cover's reference and revision are separately isolated parts of one meta line, never one raw "a | b" string.
The executive summary is a bordered two-column table (label beside value, a group heading across both columns)
in the HTML and PDF page and in the DOCX copy.
A Latin run inside a heading (a case reference such as INV-042 in an Arabic title) is isolated and drawn by the
text face, whose Latin letters are complete, not by the Arabic display face."""

import io
import re
from pathlib import Path

import pytest
from docx import Document

from socify.autopsy_report_render import render_docx, render_html

ROOT = Path(__file__).parents[2]


def _payload(language: str) -> dict:
    return {
        "language": language,
        "case": {"title": "رسالة الفاتورة المشبوهة - INV-042", "title_en": "Suspicious invoice message - INV-042", "reference": "CASE-2026-000001"},
        "revision": 18,
        "summary": {
            "counts": {"normalized_logs": 31, "evidence": 13, "alerts": 5, "historical_normalized_logs": 31},
            "classification": "confidential",
            "attack_outcome": "unknown",
            "alert_verdict": "undetermined",
            "status_at_preparation": "investigating",
        },
    }


@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_cover_meta_line_isolates_reference_and_revision(language):
    page = render_html(_payload(language))
    assert "</bdi> | " not in page
    revision = "Revision 18" if language == "en" else "الإصدار 18"
    assert f'<p class="report-meta"><bdi dir="ltr">CASE-2026-000001</bdi><span class="report-meta-separator"> | </span><bdi>{revision}</bdi></p>' in page


@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_executive_summary_is_a_bordered_two_column_table(language):
    page = render_html(_payload(language))
    section = re.search(r'<section id="report-section-1" class="report-section"><h2>.*?</h2>(.*?)</section>', page, re.S)
    assert section is not None
    table = section.group(1)
    assert table.startswith('<table class="report-summary"><colgroup>') and "report-line" not in table
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S)
    # Four figures, the evidence group's heading and its four counts.
    assert len(rows) == 9
    group = [row for row in rows if 'colspan="2"' in row]
    assert len(group) == 1
    figures = [row for row in rows if '<th scope="row"' in row]
    assert len(figures) == 8 and all("<td>" in row for row in figures)
    assert ".report-summary{width:100%" in page and "border:0.75pt solid var(--line)" in page and "break-inside:avoid" in page


def test_the_docx_summary_table_has_borders_and_the_same_rows():
    document = Document(io.BytesIO(render_docx(_payload("ar"))))
    styled = [table for table in document.tables if table.style is not None and table.style.name == "Table Grid"]
    # The summary and, last, the verification box with the digest.
    assert len(styled) == 2 and "SHA-256: " in styled[-1].rows[0].cells[0].text
    cells = [cell.text for row in styled[0].rows for cell in row.cells]
    assert "قرار التنبيه" in cells and "5" in cells


def test_a_latin_run_in_a_heading_uses_the_text_face():
    page = render_html(_payload("ar"))
    assert re.search(r'<h1><bdi dir="auto">.*<bdi dir="ltr">INV-042</bdi></bdi></h1>', page)
    css = (ROOT / "static" / "report.css").read_text(encoding="utf-8")
    assert 'h1 bdi[dir="ltr"], h2 bdi[dir="ltr"], h3 bdi[dir="ltr"] { font-family: "IBM Plex Sans Arabic", sans-serif; }' in css


def test_the_performance_chart_axis_names_each_half():
    """U1: the mirrored axis once showed max / 0 / max with no names, which read as "1, 0, 1"."""
    script = (ROOT / "static" / "soc-insights.js").read_text(encoding="utf-8")
    assert '[axisEnd(t("أنشئت", "Opened"), n(max)), node("span", {text:"0"}), axisEnd(t("أغلقت", "Closed"), n(max))]' in script
    assert '[n(max), "0", n(max)]' not in script
