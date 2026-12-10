import re

from tests.integration.test_telemetry_workflow import upload
from tests.unit.test_snort import snort


def test_printed_report_reads_times_in_utc_and_skips_empty_review_reasons(autopsy_case, client, database):
    base = f"/api/cases/{autopsy_case}"
    upload(client, autopsy_case, [snort()])
    stored = database.execute("SELECT detected_at FROM alerts WHERE owner_case_id=? ORDER BY id LIMIT 1", (autopsy_case,)).fetchone()[0]
    guide = client.get(base + "/quick-report").json
    assert client.put(base + "/quick-report", json={"answers": {q["id"]: q["options"][0]["value"] for q in guide["questions"]}}).status_code == 200

    printed = client.get(f"/cases/{autopsy_case}/quick-report/print").text

    assert '<th>وقت الرصد <bdi dir="ltr">(UTC)</bdi></th>' in printed
    assert stored not in printed, "the stored ISO timestamp is printed as is"
    assert re.search(rf'<bdi class="mono" dir="ltr">{stored[:10]} {stored[11:19]}</bdi>', printed)
    assert '<p dir="auto">—</p>' not in printed and '<p dir="auto"></p>' not in printed


def test_unreadable_stored_times_print_unchanged(app):
    from socify.quick_reports import _utc_time

    with app.app_context():
        assert _utc_time("2026-11-19T03:01:39.616326Z") == "2026-11-19 03:01:39"
        assert _utc_time("2026-11-19T06:01:39+03:00") == "2026-11-19 03:01:39"
        assert _utc_time(None) == "—"
        assert _utc_time("") == "—"
        assert _utc_time("not a time") == "not a time"


def test_a_case_without_alerts_or_shared_notes_prints_a_line_under_each_heading(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    guide = client.get(base + "/quick-report").json
    assert client.put(base + "/quick-report", json={"answers": {q["id"]: q["options"][0]["value"] for q in guide["questions"]}}).status_code == 200
    answer = client.get(f"/cases/{autopsy_case}/quick-report/print")
    assert answer.status_code == 200, answer.status_code
    printed = answer.text

    assessments = printed.split("التقييم والملاحظات", 1)[1].split("ملاحظات الأدلة المشتركة", 1)[0]
    assert "<p data-ui-copy>لا توجد تقييمات للتنبيهات حتى لحظة التقرير.</p>" in assessments
    notes = printed.split("ملاحظات الأدلة المشتركة", 1)[1].split("فحص الملفات والبريد", 1)[0]
    assert "<p data-ui-copy>لا توجد ملاحظات أدلة مشتركة حتى لحظة التقرير.</p>" in notes


def test_the_printed_sheet_keeps_its_colors_and_keeps_boxes_and_headings_whole():
    from pathlib import Path

    css = (Path(__file__).resolve().parents[2] / "static" / "quick-report-print.css").read_text(encoding="utf-8")
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    printing = re.search(r"@media print \{(.*)\n\}", css, re.S)[1]
    # Without it a browser's default print drops every fill: the severity tags print as bare words, the critical one
    # as white ink.
    body = re.search(r"^\s*body \{([^}]*)\}", printing, re.M)[1]
    assert "print-color-adjust: exact" in body and "-webkit-print-color-adjust: exact" in body
    whole = re.search(r"^\s*([^{}]*)\{ break-inside: avoid; \}", printing, re.M)[1]
    assert {"tr", ".note-box", ".report-narrative"} <= {part.strip() for part in whole.split(",")}
    kept = re.search(r"^\s*([^{}]*)\{ break-after: avoid; \}", printing, re.M)[1]
    assert {".section-title", ".report-sheet > h3", ".report-narrative > h3"} <= {part.strip() for part in kept.split(",")}
