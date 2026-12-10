"""The published documents link only to files that exist and to headings that exist, the Arabic and English READMEs
stay in step, and the Arabic guides keep GitHub's right-to-left layout: left-to-right code, list items, paragraphs and
headings that start in Arabic, and isolated code that starts with punctuation."""

import re
import subprocess  # nosec B404  # git ls-files with fixed arguments
import unicodedata
from functools import cache
from pathlib import Path
from urllib.parse import unquote

import pytest

pytestmark = pytest.mark.documentation
ROOT = Path(__file__).resolve().parents[2]
ARABIC = re.compile("[\u0600-\u06ff]")
MARKDOWN_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_LINK = re.compile(r"""(?:href|src)="([^"]+)\"""")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")


@cache
def _tracked() -> frozenset[str]:
    """The repository's files: git's list in a checkout; in the test container, which receives the working tree without
    the repository, the list tools/test_snapshot.py writes beside it."""
    manifest = ROOT / ".socify-snapshot-files"
    if not (ROOT / ".git").exists() and manifest.is_file():
        return frozenset(manifest.read_text(encoding="utf-8").splitlines())
    output = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout  # noqa: S607 # nosec B603 B607
    return frozenset(output.splitlines())


def _documents() -> list[Path]:
    names = sorted(name for name in _tracked() if name.endswith(".md"))
    return [ROOT / name for name in names if (ROOT / name).exists()]


def _prose(path: Path) -> list[str]:
    """The lines outside fenced code blocks."""
    lines, fenced = [], False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            lines.append(line)
    return lines


def slug(heading: str) -> str:
    """GitHub's heading anchor: lower case, letters, marks, numbers, spaces, hyphens and underscores only."""
    text = re.sub(r"<[^>]+>", "", heading).strip().lower()
    text = "".join(character for character in text if character in " -_" or unicodedata.category(character)[0] in "LMN")
    return text.replace(" ", "-")


@cache
def _anchors(path: Path) -> frozenset[str]:
    seen: dict[str, int] = {}
    anchors = set()
    for line in _prose(path):
        match = HEADING.match(line)
        if not match:
            continue
        base = slug(match.group(2))
        anchors.add(base if base not in seen else f"{base}-{seen[base]}")
        seen[base] = seen.get(base, 0) + 1
    return frozenset(anchors)


def _links(path: Path) -> list[str]:
    targets = []
    for line in _prose(path):
        line = re.sub(r"(?<!`)`[^`]+`(?!`)", "", line)
        targets += MARKDOWN_LINK.findall(line) + HTML_LINK.findall(line)
    return [target for target in targets if not re.match(r"[a-z][a-z0-9+.-]*:", target)]


@pytest.mark.parametrize("path", _documents(), ids=lambda path: path.relative_to(ROOT).as_posix())
def test_relative_links_reach_tracked_files_and_existing_headings(path):
    broken = []
    for target in _links(path):
        location, _, fragment = target.partition("#")
        destination = (path.parent / unquote(location)).resolve() if location else path
        relative = destination.relative_to(ROOT).as_posix() if destination.is_relative_to(ROOT) else None
        exists = relative in _tracked() or any(name.startswith(f"{relative}/") for name in _tracked())
        missing_anchor = bool(fragment) and destination.suffix == ".md" and unquote(fragment).lower() not in _anchors(destination)
        if not exists or missing_anchor:
            broken.append(target)
    assert broken == []


def test_the_arabic_and_english_readmes_carry_the_same_badges_screenshots_and_test_counts():
    arabic, english = ((ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "README.en.md"))
    for pattern in (r'src="(https://img\.shields\.io/[^"]+)"', r'src="(docs/images/[^"]+)"'):
        assert re.findall(pattern, arabic) == re.findall(pattern, english)
    sentences = (re.search(r"في المشروع .*", arabic), re.search(r"The project has .*", english))
    counts = [re.findall(r"\d{1,3}(?:,\d{3})+|\d+", sentence.group(0)) for sentence in sentences if sentence]
    assert counts[0] == counts[1] and len(counts[0]) == 6
    total, browser, without_browser, unit, integration, security = (int(count.replace(",", "")) for count in counts[0])
    assert total == browser + without_browser and without_browser == unit + integration + security
    assert 'href="README.en.md"' in arabic and 'href="README.md"' in english
    # The same audience, preserved qualities and fit, point for point, and each README's tagline in its own language.
    assert len(re.findall(r"^- \*\*", arabic, re.MULTILINE)) == len(re.findall(r"^- \*\*", english, re.MULTILINE))
    taglines = [re.search(r'<p align="center"[^>]*><em>(.*?)</em></p>', text).group(1) for text in (arabic, english)]
    assert ARABIC.search(taglines[0]) and not ARABIC.search(taglines[1])


def _arabic(path: Path) -> bool:
    """A guide written in Arabic: its first heading is Arabic (README.md lays out its own header)."""
    heading = next((line for line in _prose(path) if HEADING.match(line)), "")
    return path.name != "README.md" and bool(ARABIC.search(heading))


@pytest.mark.parametrize("path", [path for path in _documents() if _arabic(path)], ids=lambda path: path.relative_to(ROOT).as_posix())
def test_arabic_documents_are_right_to_left_with_left_to_right_code(path):
    text = path.read_text(encoding="utf-8")
    assert text.startswith('<div dir="rtl">\n') and text.rstrip().endswith("</div>")
    lines = text.splitlines()
    fenced = False
    for index, line in enumerate(lines):
        if line.startswith("```"):
            if not fenced:
                previous = [item for item in lines[:index] if item.strip()][-1]
                assert previous == '<div dir="ltr">', f"line {index + 1}"
            fenced = not fenced


LIST_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?(.*)$")
LEFT_TO_RIGHT = re.compile(r'<(span|code|bdi)\b[^>]*\bdir="ltr"[^>]*>.*?</\1>')
CODE_SPAN = re.compile(r"(?<!`)`([^`]+)`(?!`)")
MIRRORED = {"<": ">", "[": "]", "(": ")", "{": "}"}


def _right_to_left_documents() -> list[Path]:
    """README.md and every document inside GitHub's right-to-left wrapper."""
    return [path for path in _documents() if path == ROOT / "README.md" or path.read_text(encoding="utf-8").startswith('<div dir="rtl">')]


def _first_letter(text: str) -> str:
    """The first letter a reader meets: tags and link targets are not shown, code and link text are."""
    text = re.sub(r"\]\([^)]*\)", "]", re.sub(r"<[^>]+>", "", text))
    return next((character for character in text if character.isalpha()), "")


@pytest.mark.parametrize("path", _right_to_left_documents(), ids=lambda path: path.relative_to(ROOT).as_posix())
def test_list_items_in_arabic_documents_start_with_an_arabic_word(path):
    """GitHub gives every list item dir="auto", so an item whose first letter is Latin (a command, a variable, a product
    name) is laid out left to right inside the Arabic page and its punctuation lands on the wrong side."""
    latin = []
    for line in _prose(path):
        match = LIST_ITEM.match(line)
        first = _first_letter(match.group(1)) if match else ""
        if first and not ARABIC.match(first):
            latin.append(line.strip()[:80])
    assert latin == []


INLINE_TAGS = {"a", "b", "bdi", "code", "em", "i", "kbd", "span", "strong"}
LINK_DEFINITION = re.compile(r"\[[^\]]+\]:\s")


def _paragraphs_and_headings(path: Path) -> list[str]:
    """The text of each heading, and the first line of each paragraph (in a quote too), that sits in a right-to-left
    block: not inside an element marked dir="ltr", and not a list, a table, an HTML block or a link definition."""
    found, directions, blank = [], [], True
    for line in _prose(path):
        stripped = line.strip()
        if re.fullmatch(r"<div\b[^>]*>", stripped):
            direction = re.search(r'\bdir="(\w+)"', stripped)
            directions.append(direction.group(1) if direction else None)
            blank = True
            continue
        if stripped == "</div>":
            if directions:
                directions.pop()
            blank = True
            continue
        text = re.sub(r"^(?:>\s*)+", "", stripped)
        starts, blank = blank, not text
        if not text or next((value for value in reversed(directions) if value), None) != "rtl":
            continue
        heading = HEADING.match(text)
        if heading:
            blank = True
            # Keep a Changelog's release headings ("[Unreleased]", "[1.0.0] - date") stay as tools read them.
            if not heading.group(2).startswith("["):
                found.append(heading.group(2))
            continue
        tag = re.match(r"</?(\w+)", text)
        if starts and not (text.startswith("|") or LIST_ITEM.match(text) or LINK_DEFINITION.match(text) or (tag and tag.group(1).lower() not in INLINE_TAGS)):
            found.append(text)
    return found


@pytest.mark.parametrize("path", _right_to_left_documents(), ids=lambda path: path.relative_to(ROOT).as_posix())
def test_paragraphs_and_headings_in_arabic_documents_start_with_an_arabic_word(path):
    """GitHub gives paragraphs and headings dir="auto" too, so one whose first letter is Latin ("Splunk: ...", a heading
    that opens with a product name) is laid out left to right inside the Arabic page, aligned to the wrong side."""
    latin = [text[:80] for text in _paragraphs_and_headings(path) if (first := _first_letter(text)) and not ARABIC.match(first)]
    assert latin == []


def _holds_its_place(code: str) -> bool:
    """Whether plain inline code keeps both ends where they are in right-to-left text: it starts and ends with a letter,
    a digit or an underscore (or starts with $), or is wrapped in a bracket pair, or ends with a closing bracket whose
    opener is inside it ("exited (0)"): such a pair takes the direction of its left-to-right content."""
    wrapped = MIRRORED.get(code[0]) == code[-1]
    first = code[0].isalnum() or code[0] in "_$" or wrapped
    closes_inside = any(code[-1] == close and opener in code[:-1] for opener, close in MIRRORED.items() if opener != "<")
    last = code[-1].isalnum() or code[-1] == "_" or wrapped or closes_inside
    return first and last


@pytest.mark.parametrize("path", _right_to_left_documents(), ids=lambda path: path.relative_to(ROOT).as_posix())
def test_code_that_starts_or_ends_with_punctuation_is_isolated_left_to_right_in_arabic_documents(path):
    """In right-to-left text the leading dot, slash, hyphen or quote of plain inline code moves to its far end (a dotfile
    reads "env."), and a trailing colon, equals sign or angle bracket moves to its start ("outbox:" reads ":outbox"), so
    that code is written <code dir="ltr">…</code> or sits inside an element with dir="ltr". Brackets that open and close
    the code mirror back by themselves; angle brackets are no such pair inside text, so "<id>" at the end drifts."""
    drifting = []
    for line in _prose(path):
        for match in CODE_SPAN.finditer(LEFT_TO_RIGHT.sub("", line)):
            if not _holds_its_place(match.group(1)):
                drifting.append(match.group(1))
    assert drifting == []


def test_the_isolation_rule_reads_both_ends_of_the_code():
    held = ["SOCIFY_PORT", "socify/roles.py", "<time>", "[Unreleased]", "exited (0)", "f(x)", "$HOME", "_private"]
    drifting = [".env", "outbox:", "deprecated=", "PATCH /api/incidents/<id>", "socify/compliance_data/", "--once", "value >", "x)"]
    assert [code for code in held if not _holds_its_place(code)] == []
    assert [code for code in drifting if _holds_its_place(code)] == []


def test_no_document_points_at_a_root_fixtures_folder():
    assert not (ROOT / "fixtures").exists()
    for path in _documents():
        assert not re.search(r"(?<![\w/])fixtures/(import|windows)", path.read_text(encoding="utf-8")), path


# The documents name what the product shows in the words the interface and the reports use: one name for the chain of
# custody, for the false_positive state and verdict, and for the admin role (the server administrator is someone else),
# and the labels the screens actually carry. Each retired wording maps to the wording that replaced it.
RETIRED_WORDING = {
    "عهدة": "سلسلة الحيازة",
    "إنذار كاذب": "إيجابي كاذب",
    "مسؤول النظام": "مسؤول الفريق",
    "مسؤول نظام": "مسؤول الفريق",
    "المديرين والمسؤولين": "المديرين ومسؤولي الفرق",
    "managers and administrators": "managers and team administrators",
    "قضايا تنتظر الاستلام": "قضايا متاحة لاستلام الملكية",
    "«الساعات الموفرة»": "ساعات موفرة تقديرًا",
    "«تمت مراجعتها»": "تمت المراجعة",
    "«قيد الانتظار»": "لم تبدأ",
    "«متأخرة»": "تجاوز المهلة",
    "«متجاوزة»": "تجاوزت موعد القضية",
    "«بانتظار أدلة»": "غير محدد بانتظار أدلة إضافية",
    # «الاستعادة» is the restore of a backup or a case bundle; the MFA codes are recovery codes.
    "رموز استعادة": "رموز الاسترداد",
    "رموز الاستعادة": "رموز الاسترداد",
}


@pytest.mark.parametrize("path", _documents(), ids=lambda path: path.relative_to(ROOT).as_posix())
def test_documents_use_the_names_the_product_shows(path):
    text = path.read_text(encoding="utf-8")
    assert [retired for retired in RETIRED_WORDING if retired in text] == []


def test_the_names_the_documents_use_are_the_ones_the_product_shows():
    sources = [ROOT / "static", ROOT / "templates", ROOT / "socify"]
    shown = "\n".join(file.read_text(encoding="utf-8") for folder in sources for file in sorted(folder.rglob("*")) if file.suffix in {".js", ".html", ".py"})
    assert [name for name in RETIRED_WORDING.values() if name not in shown] == []


# Set by the code for its own processes, or shared between its own launchers; an operator never sets them.
INTERNAL_VARIABLES = {
    "SOCIFY_ANALYSIS_CONTAINER_NAME",  # the demo launcher and scripts/start_analysis.sh agree on the container's name
    "SOCIFY_ANALYSIS_OPERATION",  # the autopsy worker hands the operation to the sandboxed analysis process
    "SOCIFY_ANALYSIS_OUTPUT",  # and the folder it writes to
    "SOCIFY_ISOLATED_ANALYSIS_CONTAINER",  # set by the analysis image and the Compose files
}
ENVIRONMENT_READ = re.compile(r"""(?:environ\.get\(|environ\[|getenv\(|environ\.pop\(|environ\.setdefault\()\s*["'](SOCIFY_[A-Z0-9_]+)["']""")
# A shell script reads a setting as $NAME or ${NAME...}; a PowerShell script as $env:NAME.
SHELL_READ = re.compile(r"\$(?:\{|env:)?(SOCIFY_[A-Z0-9_]+)")


def test_every_variable_the_code_reads_from_the_environment_is_documented():
    """An operator finds a SOCIFY_* setting in the guides, the READMEs or .env.example; one the code or a shell script
    reads and no document names can only be found by reading the code."""
    shipped = [ROOT / name for name in sorted(_tracked()) if not name.startswith("tests/") and (ROOT / name).exists()]
    read = {variable for source in shipped if source.suffix == ".py" for variable in ENVIRONMENT_READ.findall(source.read_text(encoding="utf-8"))}
    read |= {variable for source in shipped if source.suffix in {".sh", ".ps1"} for variable in SHELL_READ.findall(source.read_text(encoding="utf-8"))}
    documented = "\n".join(path.read_text(encoding="utf-8") for path in [*_documents(), ROOT / ".env.example"])
    assert sorted(name for name in read - INTERNAL_VARIABLES if not re.search(rf"\b{name}\b", documented)) == []
