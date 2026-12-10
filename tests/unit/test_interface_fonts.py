"""Kufam draws the Arabic of headings and the whole SOCify wordmark; every other Latin letter is IBM Plex Sans Arabic."""

import json
import re
from pathlib import Path

STATIC = Path("static")
FACE = re.compile(r"@font-face\s*\{([^}]*)\}")


def _faces() -> dict[str, list[str]]:
    faces: dict[str, list[str]] = {}
    for body in FACE.findall((STATIC / "fonts.css").read_text(encoding="utf-8")):
        family = re.search(r'font-family:\s*"([^"]+)"', body)[1]
        faces.setdefault(family, []).append(body)
    return faces


def _ranges(body: str) -> list[tuple[int, int]]:
    declared = re.search(r"unicode-range:\s*([^;]+)", body)
    assert declared, body
    spans = []
    for item in declared[1].split(","):
        start, _, end = item.strip().removeprefix("U+").partition("-")
        spans.append((int(start, 16), int(end or start, 16)))
    return spans


def test_headings_draw_only_arabic_with_kufam_and_fall_back_to_the_text_face_for_latin():
    faces = _faces()
    (heading,) = faces["Kufam Arabic"]
    (wordmark,) = faces["Kufam"]
    source = re.compile(r'src:\s*url\("([^"]+)"\)')
    # One file for both faces, linked with its content fingerprint (?v=...): one download, cached for a year.
    assert source.search(heading)[1] == source.search(wordmark)[1]
    assert source.search(heading)[1].split("?v=")[0] == "fonts/Kufam.woff2"
    # The wordmark's face covers every script of the file; the heading face covers the Arabic script only.
    assert "unicode-range" not in wordmark
    spans = _ranges(heading)
    covered = {code for start, end in spans for code in range(start, end + 1)}
    for letter in "ابتثجحخدذرزسشصضطظعغفقكلمنهوي":
        assert ord(letter) in covered, letter
    assert 0x0660 in covered and 0xFEFB in covered  # Arabic-Indic digits and presentation forms
    latin = set(range(0x0000, 0x0250)) | set(range(0x1E00, 0x2000)) | set(range(0x2010, 0x2070))
    assert not covered & latin, sorted(covered & latin)[:10]
    tokens = json.loads((STATIC / "design-tokens.json").read_text(encoding="utf-8"))["css"]
    assert tokens["font-heading"].split(",")[:2] == ['"Kufam Arabic"', '"IBM Plex Sans Arabic"']
    assert tokens["font-brand"].split(",")[:2] == ['"Kufam"', '"IBM Plex Sans Arabic"']


def test_the_wordmark_alone_uses_the_whole_kufam_face_and_is_never_machine_translated():
    interface = (STATIC / "socify.css").read_text(encoding="utf-8")
    assert re.search(r"^h1, h2, h3, h4 \{[^}]*font-family: var\(--font-heading\)", interface, re.M)
    assert re.search(r"^\.brand-wordmark \{[^}]*font-family: var\(--font-brand\)", interface, re.M)
    printed = (STATIC / "quick-report-print.css").read_text(encoding="utf-8")
    for selector in (r"\.toolbar-brand strong", r"\.brand-kicker", r"\.report-footer > span:first-child"):
        assert re.search(selector + r" \{[^}]*var\(--font-brand\)", printed), selector
    template = Path("templates/quick_report_print.html").read_text(encoding="utf-8")
    wordmarks = re.findall(r"<(?:span|strong)([^>]*)>SOCify</(?:span|strong)>", template)
    assert len(wordmarks) == 3
    for attributes in wordmarks:
        assert 'translate="no"' in attributes and 'lang="en"' in attributes and 'dir="ltr"' in attributes, attributes
    for page in Path("templates").glob("*.html"):
        text = page.read_text(encoding="utf-8")
        brands = re.findall(r'<(?:a|span) (class="brand[ "][^>]*)>\{\{ brand_mark\(\) \}\}<span class="brand-wordmark" lang="en" dir="ltr">SOCify</span>', text)
        assert len(brands) == text.count('class="brand-wordmark"'), page.name
        assert all('translate="no"' in attributes for attributes in brands), (page.name, brands)
