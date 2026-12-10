"""Every English catalogue entry has a reader: a script, a server-rendered template, a server module or its data (the
shipped catalogues and packs, the migrations), a script that writes records the interface shows (the demo, a new team),
the ingress configuration, or a record an earlier version stored. An entry left behind when its text was reworded or
went away (a server message given more words, a panel retitled) fails here, so the catalogue does not keep copy nobody
shows; an entry a stored record still needs cannot be removed unnoticed."""

import ast
import json
import re
from pathlib import Path

from tests.unit.test_interface_translation_catalog import _template_key

ROOT = Path(__file__).resolve().parents[2]
# "word|context" is the word read in one context (SOCifyLocale.text(word, context)); its reader names the word.
CONTEXT = re.compile(r"\|[a-z_]+$")

# Procedure and step titles the first release wrote into cases. A case keeps its own copy of a procedure added to it, and
# the interface shows a stored title through the catalogue (SOCifyLocale.text(step.title)). The current server no longer
# writes these, but a database restored from that release, or upgraded from it, still holds them, so their entries stay
# although no code names them. Only text an earlier release stored in a record belongs here, never copy the code shows.
STORED_BY_EARLIER_VERSION = frozenset(
    {
        "التحقق من النتيجة وتوثيق التقرير",
        "التحقيق في التصيد",
        "التحقيق في تسرب بيانات مشتبه به",
        "التحقيق في هجوم تطبيق ويب",
        "توثيق قرار الاحتواء ونتيجته أو سبب عدم انطباقه",
        "حفظ الأصل والتحقق من البصمة",
        "ربط المؤشرات وتحديد نطاق الأثر",
        "فحص اتصال شبكي مشبوه",
        "فحص نشاط مالوير",
        "مراجعة حساب مخترق",
    }
)
ARABIC = re.compile(r"[؀-ۿ]")


def _catalogue() -> dict[str, str]:
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    return json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]


def _what_the_code_says() -> str:
    """All the text an entry can be read from, as one string to search: every file as written, the keys the scripts'
    template literals build ({0}, {1}, ... for each ${...}), and the server's strings as Python reads them (a message
    written in pieces over several lines is one string)."""
    files = [
        *sorted((ROOT / "static").glob("*.js")),
        *sorted((ROOT / "templates").rglob("*.html")),
        *sorted((ROOT / "socify").rglob("*.py")),
        *sorted((ROOT / "socify").rglob("*.json")),
        *sorted((ROOT / "scripts").glob("*.py")),
        ROOT / "deploy" / "nginx.conf",
    ]
    parts = []
    for path in files:
        if path.name == "localization.js":
            continue
        source = path.read_text(encoding="utf-8")
        parts.append(source)
        if path.suffix == ".js":
            parts += [_template_key(match.group(1)) for match in re.finditer(r"`((?:[^`\\]|\\.)*)`", source)]
        elif path.suffix == ".py":
            parts += [node.value for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    return "\n".join(parts)


def _unread() -> set[str]:
    said = _what_the_code_says()
    return {key for key in _catalogue() if CONTEXT.sub("", key) not in said}


def test_every_catalogue_entry_is_read_somewhere():
    unread = sorted(_unread() - STORED_BY_EARLIER_VERSION)
    assert unread == [], "Entries nothing reads any more; remove them from static/localization.js:\n" + "\n".join(unread)


def test_the_titles_an_earlier_version_stored_keep_their_entries():
    # Without its entry, an old case's procedure title stays Arabic in the English interface.
    missing = sorted(STORED_BY_EARLIER_VERSION - _catalogue().keys())
    assert missing == [], "Entries a stored record still needs; keep them in static/localization.js:\n" + "\n".join(missing)


def test_every_entry_is_well_formed():
    """A key is looked up exactly as the interface holds its text, so a space at one end of a key and not of its value is a
    line split or pasted in the wrong place, and an English value holding Arabic is half of one; neither can be read."""
    malformed = [
        f"{key!r}: {value!r}"
        for key, value in _catalogue().items()
        if not key.strip() or key[:1].isspace() != value[:1].isspace() or key[-1:].isspace() != value[-1:].isspace() or ARABIC.search(value)
    ]
    assert malformed == [], "\n".join(malformed)
