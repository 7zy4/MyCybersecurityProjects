"""The DOCX cover and brand lines take the report's direction: the team name, cover heading, header and footer of an
Arabic report are right-to-left paragraphs whose runs carry the complex-script font and flag (Word otherwise lays out
and draws them as Latin); an English report's are left-to-right."""

import io

import pytest
from docx import Document
from docx.oxml.ns import qn

from socify.autopsy_report_render import render_docx

BRAND = {"display_name": "مركز عمليات الرياض", "header": "سري - للاستخدام الداخلي", "footer": "إدارة الأمن السيبراني"}


def _payload(language):
    return {
        "revision": 2,
        "language": language,
        "brand": BRAND,
        "case": {"title": "تسريب بيانات العملاء", "title_en": "Customer data leak", "reference": "CASE-DOCX-1"},
        "records": {},
    }


def _bidi(paragraph):
    element = paragraph._p.pPr.find(qn("w:bidi")) if paragraph._p.pPr is not None else None
    return None if element is None else element.get(qn("w:val"))


def _find(document, text):
    for paragraph in [*document.paragraphs, *document.sections[0].footer.paragraphs]:
        if paragraph.text == text:
            return paragraph
    raise AssertionError(f"no paragraph reads {text!r}")


@pytest.mark.parametrize("language", ["ar", "en"])
def test_cover_and_brand_lines_follow_the_report_direction(language):
    document = Document(io.BytesIO(render_docx(_payload(language))))
    expected = "1" if language == "ar" else "0"
    lines = [BRAND["display_name"], BRAND["header"], BRAND["footer"], "تقرير التحقيق" if language == "ar" else "Investigation report"]
    for text in lines:
        paragraph = _find(document, text)
        assert _bidi(paragraph) == expected, text
        for run in paragraph.runs:
            fonts = run._r.rPr.find(qn("w:rFonts"))
            assert fonts is not None and fonts.get(qn("w:cs")), text
            if any("؀" <= character <= "ۿ" for character in run.text):
                assert run._r.rPr.find(qn("w:rtl")) is not None and run._r.rPr.find(qn("w:cs")) is not None, text
    revision = "الإصدار 2" if language == "ar" else "Revision 2"
    assert _bidi(_find(document, revision)) == expected
    # The case title in the report's language, the creator's other name under it.
    titles = [paragraph.text for paragraph in document.paragraphs if paragraph.text in {"تسريب بيانات العملاء", "Customer data leak"}]
    assert titles == (["تسريب بيانات العملاء", "Customer data leak"] if language == "ar" else ["Customer data leak", "تسريب بيانات العملاء"])
