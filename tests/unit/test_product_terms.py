"""Three product terms have one name on every screen, in every server message and in every report: the chain of
custody, the case state false_positive and the administrator role. A reader who meets one of them in a message, a
report or a guide then finds the same words on the screen."""

import ast
import json
import re
from pathlib import Path

from socify.autopsy_report_render import ENUM_LABELS
from socify.regulatory_reports import CASE_STATUS

ROOT = Path(__file__).resolve().parents[2]
# The other names each term had.
RETIRED = {
    "العهدة": "the chain of custody is «سلسلة الحيازة»",
    "مسؤول النظام": "the administrator role is «مسؤول الفريق»",
    "مسؤول نظام": "the administrator role is «مسؤول الفريق»",
    "المديرين والمسؤولين": "the administrator role is «مسؤول الفريق» («مسؤولي الفرق» for several teams)",
    "إعادة تعيين من المسؤول": "the administrator role is «مسؤول الفريق»",
    "عند التواصل مع المسؤول": "the server's operator is «مسؤول الخادم»",
    "مشغل الخادم": "the server's operator is «مسؤول الخادم»",
    "مشغّل الخادم": "the server's operator is «مسؤول الخادم»",
}
RETIRED_ENGLISH = {
    "custody chain": "Chain of custody",
    "system administrator": "team administrator, or server administrator for the operator",
    "server operator": "server administrator",
}
# The false_positive state's earlier name, as a label, a sentence or a plural gives it.
EARLIER_FALSE_POSITIVE = re.compile(r"إنذار(?:ات)?\s+(?:ال)?كاذب")
REPORT_LANGUAGE = str(Path("socify") / "report_language.py")


def _texts() -> list[tuple[str, str]]:
    """(where, text) for every string the interface, the server and the operator's scripts can show: each script and
    template as written, and each Python string constant (comments are not shown to anyone)."""
    found = []
    for path in [*sorted((ROOT / "static").glob("*.js")), *sorted((ROOT / "templates").rglob("*.html"))]:
        found.append((str(path.relative_to(ROOT)), path.read_text(encoding="utf-8")))
    for path in [*sorted((ROOT / "socify").rglob("*.py")), *sorted((ROOT / "scripts").glob("*.py"))]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found += [
            (f"{path.relative_to(ROOT)}:{node.lineno}", node.value) for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
    return found


def _english() -> list[str]:
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    catalogue = json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]
    from socify.report_language import ENGLISH

    return [*catalogue.values(), *ENGLISH.values()]


def _kept_for_stored_reports() -> set[str]:
    """Report English keys that keep the false_positive state's earlier name only so reports stored by earlier versions
    still read in English: each sits beside its current wording, which has the same English."""
    from socify.report_language import ENGLISH

    return {key for key, english in ENGLISH.items() if (current := key.replace("إنذار كاذب", "إيجابي كاذب")) != key and ENGLISH.get(current) == english}


def test_no_term_keeps_a_second_name():
    texts = _texts()
    kept = _kept_for_stored_reports()
    found = [f"{where}: {word} ({reason})" for where, text in texts for word, reason in RETIRED.items() if word in text]
    found += [
        f"{where}: {match[0]} (the false_positive state is «إيجابي كاذب»)"
        for where, text in texts
        if (match := EARLIER_FALSE_POSITIVE.search(text)) and not (where.startswith(f"{REPORT_LANGUAGE}:") and text in kept)
    ]
    found += [f"English: {text!r} ({better})" for text in _english() for word, better in RETIRED_ENGLISH.items() if word in text.lower()]
    # The operator's commands are read in English, in what they print and in their own descriptions.
    found += [
        f"{where}: {word} ({better})"
        for where, text in texts
        if where.startswith("scripts")
        for word, better in RETIRED_ENGLISH.items()
        if word in " ".join(text.lower().split())
    ]
    assert found == [], "\n".join(found)


def test_the_false_positive_state_reads_alike_on_the_case_page_the_ai_panel_and_both_reports():
    screen = (ROOT / "static" / "autopsy.js").read_text(encoding="utf-8")
    triage = (ROOT / "static" / "ai-triage.js").read_text(encoding="utf-8")
    assert 'false_positive: SOCifyLocale.text("إيجابي كاذب")' in screen
    assert 'false_positive: () => t("إيجابي كاذب")' in triage
    assert ENUM_LABELS["false_positive"] == "إيجابي كاذب"
    assert CASE_STATUS["false_positive"] == ("إيجابي كاذب", "False positive")


def test_the_quick_report_answer_names_the_false_positive_state_as_the_case_page_does():
    from socify.quick_reports import QUICK_REPORT_QUESTIONS
    from socify.report_language import ENGLISH

    labels = {option["value"]: option["label"] for question in QUICK_REPORT_QUESTIONS for option in question["options"]}
    assert labels["false_positive"] == "إيجابي كاذب / ضجيج قاعدة (False positive)"
    assert [label for label in labels.values() if EARLIER_FALSE_POSITIVE.search(label)] == []
    # A quick report saved under the earlier answer still reads in English.
    assert ENGLISH[labels["false_positive"]] == ENGLISH["إنذار كاذب / ضجيج قاعدة (False Positive)"] == "False positive"


def test_the_administrator_role_is_named_beside_its_title_and_in_its_refusal():
    screen = (ROOT / "static" / "autopsy.js").read_text(encoding="utf-8")
    assert re.search(r'socifyRoleShortNames = \{ admin: "مسؤول الفريق" \}', screen)
    auth = (ROOT / "socify" / "auth.py").read_text(encoding="utf-8")
    assert auth.count('error_response("LAST_ADMIN", "لا يمكن إزالة آخر مسؤول للفريق", 409)') == 2
