import copy
import html
import io
import zipfile
from pathlib import Path
from uuid import UUID

from defusedxml import ElementTree as ET
from docx import Document

from socify.autopsy_report_render import render_docx
from socify.report_docx import run_xml, xml_text

NS = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main", "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"}


def test_recipient_can_read_bilingual_report_with_fonts_embedded_and_evidence_unchanged():
    payload = {
        "case": {"title": "تحقيق / Investigation", "reference": "CASE-READABLE"},
        "revision": 4,
        "records": {"timeline": [{"id": 7, "version": 2, "payload": {"title": "Reviewed login", "event_time": "2026-11-02T09:00:00Z"}}]},
    }
    original = copy.deepcopy(payload)
    content = render_docx(payload)
    document = Document(io.BytesIO(content))
    text = "".join(document.element.xpath(".//w:t/text()"))
    assert "تحقيق / Investigation" in text and "2026-11-02T09:00:00Z" in text
    assert "Reviewed login" in text
    assert any([cell.text for cell in row.cells] == ["المعرف", "7"] for table in document.tables for row in table.rows)
    assert any([cell.text for cell in row.cells] == ["وقت الحدث", "2026-11-02T09:00:00Z"] for table in document.tables for row in table.rows)
    assert "الإصدار:" not in text and payload == original
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        table = ET.fromstring(archive.read("word/fontTable.xml"))
        relations = ET.fromstring(archive.read("word/_rels/fontTable.xml.rels"))
        destinations = {r.attrib["Id"]: r.attrib["Target"] for r in relations}
        embedded = [item for font in table for item in font if item.tag.endswith(("embedRegular", "embedBold"))]
        assert len(embedded) == 4
        for entry in embedded:
            target = destinations[entry.attrib[f"{{{NS['r']}}}id"]]
            obfuscated = bytearray(archive.read("word/" + target))
            mask = UUID(entry.attrib[f"{{{NS['w']}}}fontKey"]).bytes[::-1]
            for index in range(32):
                obfuscated[index] ^= mask[index % 16]
            filename = Path(target).stem + ".ttf"
            assert bytes(obfuscated) == (Path(__file__).resolve().parents[2] / "static/fonts/report" / filename).read_bytes()
        styles = ET.fromstring(archive.read("word/styles.xml"))
        for name in ("Normal", "Title", "Heading1", "Heading2"):
            style = styles.find(f"w:style[@w:styleId='{name}']", NS)
            assert style.find("w:pPr/w:pBdr", NS) is None
            fonts = style.find("w:rPr/w:rFonts", NS)
            assert not any(key.lower().endswith("theme") for key in fonts.attrib)
            assert fonts.attrib[f"{{{NS['w']}}}cs"] == ("IBM Plex Sans Arabic" if name == "Normal" else "Kufam")
            assert style.find("w:rPr/w:sz", NS).attrib == style.find("w:rPr/w:szCs", NS).attrib
        assert not any(b'TargetMode="External"' in archive.read(name) for name in archive.namelist() if name.endswith(".rels"))


def test_docx_preserves_latin_fragments_in_rtl_paragraphs_and_keeps_digest_identity_in_same_row():
    url = "https://evidence.example.test/path/"
    payload = {
        "case": {"title": "تحقيق - Investigation", "reference": "CASE-DIRECTION"},
        "revision": 1,
        "records": {"root_cause": [{"payload": {"title": "تحليل / Analysis", "conclusion": "المصدر: " + url}}]},
        "evidence": [
            {"title": "Short evidence", "id": 2, "details": "ملاحظة قصيرة", "sha256": "a" * 64},
            {"title": "Long evidence", "id": 9, "details": "ملاحظة طويلة " * 150, "sha256": "b" * 64},
        ],
    }
    original = copy.deepcopy(payload)
    document = Document(io.BytesIO(render_docx(payload)))
    heading = next(paragraph for paragraph in document.paragraphs if paragraph.style.name == "Heading 1" and "Investigation" in paragraph.text)
    latin_run = next(run for run in heading.runs if run.text == "Investigation")
    assert latin_run.font.rtl is False and latin_run.font.name == "IBM Plex Sans Arabic"
    url_run = next(
        run
        for table in document.tables
        for row in table.rows
        for cell in row.cells
        for paragraph in cell.paragraphs
        for run in paragraph.runs
        if run.text == url
    )
    assert url_run.font.rtl is False
    # The last table is the verification box; the evidence section's table comes before it.
    evidence_table = document.tables[-2]
    short_rows = list(evidence_table.rows)[:4]
    assert all(row.cells[0].paragraphs[0].paragraph_format.keep_with_next for row in short_rows[:-1])
    assert short_rows[-1].cells[0].paragraphs[0].paragraph_format.keep_with_next is False
    digest_row = next(row for row in evidence_table.rows if row.cells[-1].text == "b" * 64)
    assert "Long evidence" in digest_row.cells[0].text
    assert digest_row._tr.xpath("./w:trPr/w:cantSplit")
    long_notes = next(row for row in evidence_table.rows if row.cells[-1].text == payload["evidence"][1]["details"])
    assert long_notes.cells[0].paragraphs[0].paragraph_format.keep_with_next is False
    assert not long_notes._tr.xpath("./w:trPr/w:cantSplit")
    assert payload == original


def test_xml_unsafe_characters_are_shown_as_escapes_and_valid_text_is_kept():
    """XML 1.0 cannot carry most C0 controls or U+FFFE/U+FFFF, so they appear as \\uXXXX instead of breaking the
    document; tab, carriage return, line feed, Arabic and Latin text pass through as they are."""
    assert xml_text("\x00\x08\x0b\x0c\x0e\x1f\ufffe\uffff") == "\\u0000\\u0008\\u000b\\u000c\\u000e\\u001f\\ufffe\\uffff"
    assert xml_text("\t\r\nتحقيق Investigation é <&>") == "\t\r\nتحقيق Investigation é &lt;&amp;&gt;"
    escaped = {code for code in range(0x10000) if xml_text(chr(code)) != html.escape(chr(code), quote=False)}
    assert escaped == {*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0xFFFE, 0xFFFF}
    run = run_xml("سجل\x00 log\x1f\tنهاية")
    paragraph = ET.fromstring(f'<w:p xmlns:w="{NS["w"]}">{run}</w:p>')
    assert "".join(node.text or "" for node in paragraph.iter(f"{{{NS['w']}}}t")) == "سجل\\u0000 log\\u001fنهاية"
    assert len(list(paragraph.iter(f"{{{NS['w']}}}tab"))) == 1


def test_a_report_run_takes_xml_control_characters_and_windows_line_ends():
    from socify.report_docx import add_report_run

    run = add_report_run(Document().add_paragraph(), "line one\r\nline two\x01\x0bend")
    # One break for one line end, and the characters XML 1.0 cannot hold written as visible escapes.
    assert run.text == "line one\nline two\\u0001\\u000bend"
