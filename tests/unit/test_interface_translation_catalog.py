import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_printable_evidence_labels_have_english_translations():
    from socify.autopsy_report_render import ENUM_LABELS, LABELS

    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    catalog = json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]
    labels = set(LABELS.values()) | set(ENUM_LABELS.values())
    missing = [label for label in labels if not label.isascii() and label not in catalog]
    assert not missing, missing


def test_all_authored_operational_labels_have_english_translations():
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    catalog = json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]
    missing = []
    # Every script: most define ``t`` as a one-argument alias of SOCifyLocale.text (two-argument helpers never match).
    for path in sorted(path for path in (ROOT / "static").glob("*.js") if path.name != "localization.js"):
        for match in re.finditer(r'(?:SOCifyLocale\.text|\bt)\(("(?:\\.|[^"\\])*")\)', path.read_text(encoding="utf-8")):
            original = json.loads(match.group(1))
            if original not in catalog:
                missing.append(f"{path.name}: {original}")
            else:
                assert not re.search(r"[\u0600-\u06ff]", catalog[original]), original
    assert not missing, "Missing English labels:\n" + "\n".join(missing)


def _template_key(body: str) -> str:
    """The catalog key SOCifyLocale.template builds from a template literal: each ${...} becomes {0}, {1}, ..."""
    out, index, count = [], 0, 0
    while index < len(body):
        if body.startswith("${", index):
            depth, index = 1, index + 2
            while depth and index < len(body):
                depth += body[index] == "{"
                depth -= body[index] == "}"
                index += 1
            out.append(f"{{{count}}}")
            count += 1
        else:
            out.append(body[index])
            index += 1
    return "".join(out)


def test_every_arabic_interface_string_in_every_script_has_an_english_entry():
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    catalog = json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]
    missing = []
    for path in sorted((ROOT / "static").glob("*.js")):
        if path.name == "localization.js":
            continue
        source = path.read_text(encoding="utf-8")
        strings = [json.loads(match.group(1)) for match in re.finditer(r'SOCifyLocale\.text\(("(?:\\.|[^"\\])*")\)', source)]
        strings += [_template_key(match.group(1)) for match in re.finditer(r"template`((?:[^`\\]|\\.)*)`", source)]
        missing += [f"{path.name}: {value}" for value in strings if re.search(r"[\u0600-\u06ff]", value) and value not in catalog]
    assert not missing, "Missing English labels:\n" + "\n".join(sorted(set(missing)))


def test_configurable_team_permissions_have_human_labels(app):
    from socify.security import effective_permissions
    from socify.teams import allowed_roles

    script = (ROOT / "static" / "autopsy_team.js").read_text(encoding="utf-8")
    labels = json.JSONDecoder().raw_decode(script.split("const teamPermissionLabels = ", 1)[1])[0]
    catalog = json.JSONDecoder().raw_decode((ROOT / "static" / "localization.js").read_text(encoding="utf-8").split("const english = ", 1)[1])[0]
    with app.app_context():
        available = set().union(*(effective_permissions({"role": role}) for role in allowed_roles() - {"soc_manager", "admin"}))
    assert available <= labels.keys(), available - labels.keys()
    missing = [label for label in labels.values() if label not in catalog]
    assert not missing, missing


def _english_catalog() -> dict[str, str]:
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    return json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]


def test_words_read_in_a_context_have_their_own_english_entry():
    """One Arabic word can carry two meanings ("ملغى" is a revoked token and a cancelled containment request): the call
    names its context and the catalogue holds "word|context", so the English reading never falls back to the other one."""
    catalog = _english_catalog()
    found, missing = [], []
    for path in sorted(path for path in (ROOT / "static").glob("*.js") if path.name != "localization.js"):
        for match in re.finditer(r'SOCifyLocale\.text\(("(?:\\.|[^"\\])*"),\s*"([a-z_]+)"\)', path.read_text(encoding="utf-8")):
            key = f"{json.loads(match.group(1))}|{match.group(2)}"
            found.append(key)
            if key not in catalog or re.search(r"[\u0600-\u06ff]", catalog[key]):
                missing.append(f"{path.name}: {key}")
    assert found and not missing, missing
    for word, english in {"ملغى|containment": "Canceled", "ملغاة|session": "Revoked", "موقوف|connector": "Off", "موقوف|integration": "Off"}.items():
        assert catalog[word] == english
    # The shared readings stay as they were for their own screens.
    assert catalog["ملغى"] == "Revoked" and catalog["موقوف"] == "Suspended" and catalog["إيقاف"] == "Pause"


def test_every_count_form_has_an_english_entry_and_matches_the_number():
    """countText picks the Arabic form for the number (one, two, three to ten, more) and reads it through the catalogue:
    each form is a key, the "one" form is singular in English, and every other form keeps the number."""
    catalog = _english_catalog()
    tables = []
    for path in sorted(path for path in (ROOT / "static").glob("*.js") if path.name != "localization.js"):
        source = path.read_text(encoding="utf-8")
        tables += [(path.name, match.group(1)) for match in re.finditer(r"countText\([^,;{}]+,\s*(\{(?:[^{}]|\{\d\})*\})", source)]
        tables += [(path.name, match.group(1)) for match in re.finditer(r"_FORMS = (\{(?:[^{}]|\{\d\})*\})", source)]
    assert len(tables) >= 8, tables
    for name, literal in tables:
        forms = dict(re.findall(r'(one|two|few|many|other): "([^"]+)"', literal))
        assert "other" in forms, (name, literal)
        for form, arabic in forms.items():
            assert arabic in catalog, (name, arabic)
            english = catalog[arabic]
            if form == "one":
                assert re.search(r"\b1\b", english), (name, arabic, english)
            elif "{0}" in arabic:
                assert "{0}" in english, (name, arabic, english)


def test_text_the_server_sends_for_the_interface_has_an_english_entry():
    """The timeline's display limits are written by the server and read through the catalogue in the interface."""
    source = (ROOT / "socify" / "autopsy_investigation.py").read_text(encoding="utf-8")
    sentence = re.search(r'"limits": "([^"]+)"', source).group(1)
    assert sentence in _english_catalog()
    assert "المطبعّة" not in source and "API" not in sentence


def _error_catalog() -> dict[str, str]:
    """The English sentence for each server code: a script object whose keys are bare codes."""
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    block = script.split("const errors = {", 1)[1].split("\n  };", 1)[0]
    return {code: json.loads(text) for code, text in re.findall(r'^\s+([A-Z0-9_]+): ("(?:\\.|[^"\\])*"),?$', block, re.M)}


def test_a_refused_email_file_is_described_without_a_size_two_paths_disagree_on():
    """The code covers the 2 MiB quarantined-sample path and the 5 MiB one-click upload, so its sentence names no size."""
    sentence = _error_catalog()["INVALID_EMAIL_FILE"]
    assert "EML" in sentence and not re.search(r"\d\s*MiB", sentence)


def test_the_quick_report_decision_reads_the_same_on_screen_and_in_print():
    from socify.autopsy_report_render import MANAGER_DECISION_LABELS

    screen = (ROOT / "static" / "autopsy_reports.js").read_text(encoding="utf-8")
    labels = dict(re.findall(r'(approved|needs_followup|closed): "([^"]+)"', re.search(r"function autopsyQuickReportLabel[^}]+\}", screen).group(0)))
    assert {key: labels[key] for key in MANAGER_DECISION_LABELS} == MANAGER_DECISION_LABELS
    catalog = _english_catalog()
    assert catalog["مغلقة"] == "Closed" and catalog["اعتماد وإغلاق القضية"] == "Approve and close the case"
    # The manager's options carry no bracketed English beside the Arabic.
    assert not re.search(r'SOCifyLocale\.text\("[^"]*\([A-Za-z][^"]*\)"\)', screen)


def test_a_containment_action_that_ran_reads_executed_in_reports_and_on_screen():
    from socify.regulatory_reports import STATUS

    assert STATUS["succeeded"] == ("نُفذ", "Executed")
    catalog = _english_catalog()
    assert catalog["نُفذ"] == "Executed" and catalog["ممنوع"] == "Denied"


def test_the_activity_chart_names_its_pins_legend_and_touch_tools_in_both_languages():
    """The chart's pins carry no words on the plot: the legend, the line under it and the touch buttons say them, each in
    both languages; the counts of markers drawn without a label and the hints about bars alone are gone with the labels,
    and so are the names the code gave them."""
    catalog = _english_catalog()
    chart = (ROOT / "static" / "autopsy_investigation.js").read_text(encoding="utf-8")
    for arabic, english in {
        "محطات على المخطط": "Markers on the chart",
        "محطات أخرى على المخطط": "Other markers on the chart",
        "{0} معها": "{0} with it",
        "المحطة السابقة": "Previous marker",
        "المحطة التالية": "Next marker",
        "عرض في قائمة المحطات": "Show in markers list",
        "والبقية في قائمة محطات القضية": "The rest are in the case markers list",
        "مرّر المؤشر على عمود أو محطة أو ركّز عليه لعرض تفاصيله": "Hover or focus a bar or a marker to see its details",
        "المس عمودًا أو محطة لعرض تفاصيله": "Touch a bar or a marker to see its details",
    }.items():
        assert catalog.get(arabic) == english, arabic
        # The count of markers attached to the detection fills its template: ${count} معها.
        assert f'"{arabic}"' in chart or (arabic == "{0} معها" and "} معها`" in chart), arabic
    for removed in (
        "مرّر المؤشر على عمود أو ركّز عليه لعرض فترته وعدده",
        "المس عمودًا لعرض فترته وعدده",
        "محطة واحدة مرسومة بلا تسمية",
        "محطتان مرسومتان بلا تسمية",
        "{0} محطات مرسومة بلا تسمية",
        "{0} محطة مرسومة بلا تسمية",
    ):
        assert removed not in catalog, removed
        assert removed not in chart, removed
    assert "UNLABELLED_FORMS" not in chart
    for name in ("labelOf", "labelsHint", "labelsHintId", "ACTIVITY_TITLE_MEMBERS"):
        assert not re.search(rf"\b{name}\b", chart), name


def test_every_collection_artifact_has_one_name_on_screen_and_in_the_report():
    """A collection recipe's sources are named alike in the documenting dialog, the collected and missing tables and the
    investigation report, in both languages; a recipe source with no name would show its storage identifier."""
    from socify.autopsy_report_render import ARTIFACT_LABELS
    from socify.autopsy_workflow import RECIPES
    from socify.report_language import ENGLISH

    recipes = {artifact for recipe in RECIPES.values() for artifact in recipe["artifacts"]}
    screen = (ROOT / "static" / "autopsy_operations.js").read_text(encoding="utf-8")
    block = re.search(r"const autopsyArtifactLabels = [^;]+;", screen).group(0)
    labels = dict(re.findall(r'(\w+): SOCifyLocale\.text\("([^"]+)"\)', block))
    assert set(labels) == recipes == set(ARTIFACT_LABELS)
    assert labels == ARTIFACT_LABELS
    catalog = _english_catalog()
    assert {name: catalog[name] for name in labels.values()} == {name: ENGLISH[name] for name in labels.values()}
    assert catalog["تسجيل حزم الشبكة (PCAP أو PCAPNG)"] == "Packet capture (PCAP or PCAPNG)"


def test_the_quick_report_questions_read_in_sentence_case_and_keep_their_number_in_english():
    """The English half of each question and answer is in sentence case, acronyms kept; the report reads a label saved
    before that change (Title Case English) in the same new words, and the screen keeps a question's number."""
    from socify.quick_reports import QUICK_REPORT_QUESTIONS
    from socify.report_language import ENGLISH

    kept = {"BEC", "C2", "SIEM", "IOC", "IOCs", "VPN", "API", "DFIR", "URLs"}
    bilingual = re.compile(r"(.*) \(([^()]+)\)")
    current = {}
    for question in QUICK_REPORT_QUESTIONS:
        for label in [question["label"], *(option["label"] for option in question["options"])]:
            arabic, english = bilingual.fullmatch(label).groups()
            # An urgency level keeps its code before the dash ("P1 - Immediate executive action").
            _first, *rest = [word for word in re.split(r"[\s/-]+", re.sub(r"^P\d - ", "", english)) if word]
            assert "&" not in english and not [word for word in rest if word[0].isupper() and word not in kept], label
            number = re.match(r"\d+\. ", arabic)
            assert ENGLISH[label] == (number.group(0) if number else "") + english, label
            current[arabic] = ENGLISH[label]
    earlier = {key: value for key, value in ENGLISH.items() if (match := bilingual.fullmatch(key)) and match.group(1) in current}
    assert len(earlier) > len(current)
    assert {key: value for key, value in earlier.items() if value != current[bilingual.fullmatch(key).group(1)]} == {}
    assert ENGLISH["1. تصنيف الحادثة (Incident Classification)"] == "1. Incident classification"
    screen = (ROOT / "static" / "autopsy_reports.js").read_text(encoding="utf-8")
    helper = re.search(r"function autopsyQuickChoiceLabel[\s\S]+?\n\}", screen).group(0)
    assert "${number}${parts[2]}" in helper


def test_a_record_button_and_dialog_name_one_record_of_its_kind():
    """Each record kind's add button and its add and edit dialogs say one sentence of their own, never a verb joined to
    the panel's plural title; a sentence that already meant something else is read in the context "record"."""
    catalog = _english_catalog()
    screen = (ROOT / "static" / "autopsy.js").read_text(encoding="utf-8")
    block = re.search(r"const autopsyRecordWords = \{[\s\S]+?\n\};", screen).group(0)
    words = {
        kind: [arabic + (f"|{context}" if context else "") for arabic, context in re.findall(r'SOCifyLocale\.text\("([^"]+)"(?:, "(\w+)")?\)', line)]
        for kind, line in re.findall(r"\n  (\w+): \(\) => (\[.+\]),", block)
    }
    english = {kind: [catalog[key] for key in keys] for kind, keys in words.items()}
    assert english == {
        "asset": ["Add asset", "Edit asset"],
        "indicator": ["Add indicator", "Edit indicator"],
        "timeline": ["Add timeline event", "Edit timeline event"],
        "war_room": ["Add note", "Edit note"],
        "hypothesis": ["Add hypothesis", "Edit hypothesis"],
        "root_cause": ["Add root cause", "Edit root cause"],
        "response": ["Add response action", "Edit response action"],
        "corrective": ["Add corrective action", "Edit corrective action"],
        "foothold": ["Record the earliest evidenced compromise", "Edit the earliest evidenced compromise"],
        "escalation": ["Add escalation", "Edit escalation"],
    }
    assert catalog["إضافة ملاحظة"] == "Note added"
    assert "إضافة {0}" not in catalog and "template`إضافة ${" not in screen


def test_the_import_playbook_and_notification_words_read_as_decided():
    """The original file is "Original" (not the asset of a case), a step's approval is a noun beside its other facts, and
    hiding an alert's notification for a time has one name on the field, the row and in English."""
    catalog = _english_catalog()
    assert catalog["الأصل|file"] == "Original"
    assert catalog["الأصل"] == "Asset"
    for script in ("autopsy_data.js", "autopsy_procedures.js"):
        text = (ROOT / "static" / script).read_text(encoding="utf-8")
        assert 'SOCifyLocale.text("الأصل", "file")' in text and 'SOCifyLocale.text("الأصل")' not in text, script
    assert catalog["اعتماد المدير"] == "Manager approval"
    assert catalog["إخفاء الإشعار حتى"] == "Suppress notification until"
    assert catalog["إشعار مخفي مؤقتًا"] == "Notification temporarily suppressed"
    scripts = "".join(path.read_text(encoding="utf-8") for path in sorted((ROOT / "static").glob("*.js")))
    assert "مكبوت" not in scripts
    # The event dossier names the labelled hashes a Sysmon record carries.
    insights = (ROOT / "static" / "soc-insights.js").read_text(encoding="utf-8")
    assert 'hashes:t("بصمات الملف", "File hashes")' in insights


# British forms and their American spelling (the English the product shows is American). Stored values and identifiers
# keep their spelling (the state "cancelled", MFA_ENROLMENT_REQUIRED): a word joined to another by _ - / or . is one.
BRITISH = {
    "colour": "color",
    "colours": "colors",
    "coloured": "colored",
    "catalogue": "catalog",
    "catalogues": "catalogs",
    "catalogued": "cataloged",
    "authorise": "authorize",
    "authorised": "authorized",
    "authorising": "authorizing",
    "authorisation": "authorization",
    "unauthorised": "unauthorized",
    "normalise": "normalize",
    "normalised": "normalized",
    "normalising": "normalizing",
    "normalisation": "normalization",
    "summarise": "summarize",
    "summarised": "summarized",
    "summarising": "summarizing",
    "analyse": "analyze",
    "analysed": "analyzed",
    "analysing": "analyzing",
    "organisation": "organization",
    "organisations": "organizations",
    "organise": "organize",
    "organised": "organized",
    "enrolment": "enrollment",
    "enrolments": "enrollments",
    "licence": "license",
    "licences": "licenses",
    "behaviour": "behavior",
    "behaviours": "behaviors",
    "centre": "center",
    "centres": "centers",
    "centred": "centered",
    "cancelled": "canceled",
    "cancelling": "canceling",
    "neighbour": "neighbor",
    "neighbours": "neighbors",
    "neighbouring": "neighboring",
    "defence": "defense",
    "labelled": "labeled",
    "labelling": "labeling",
}


def _british_words(text: str) -> list[str]:
    """Each British form in the text with its American spelling; a quoted word (a stored value in SQL) is left alone."""
    words = re.findall(r"(?<![A-Za-z0-9_/.'\"])[A-Za-z]+(?![A-Za-z0-9_/'\"]|\.[A-Za-z])", text.replace("-", " "))
    return [f"{word} ({BRITISH[word.lower()]})" for word in words if word.lower() in BRITISH]


def test_the_english_is_spelled_the_american_way():
    from socify.report_language import ENGLISH

    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    errors = script.split("const errors = {", 1)[1].split("\n  };", 1)[0]
    texts = {
        **{f"interface: {key}": value for key, value in _english_catalog().items()},
        **{f"server code: {value[:40]}": json.loads(value) for value in re.findall(r'"(?:\\.|[^"\\])*"', errors)},
        **{f"report: {key}": value for key, value in ENGLISH.items()},
    }
    found = {where: words for where, text in texts.items() if (words := _british_words(text))}
    assert found == {}, found
    # The check reads a hyphenated word and leaves identifiers and quoted stored values alone.
    assert _british_words("Import processing re-authorised") == ["authorised (authorized)"]
    assert _british_words("MFA_ENROLMENT_REQUIRED and catalogue.json, state = 'cancelled'") == []


@pytest.mark.documentation
def test_the_english_the_server_writes_and_publishes_is_spelled_the_american_way():
    """Beyond the two catalogues: the English the server writes itself (an AI finding, a regulatory label, a playbook
    step), the descriptions published in docs/api/openapi.yaml, and what the scripts print. Docstrings are not shown,
    nor is a migration step's description (and a shipped step is never edited). A stored value or a name in the code
    is one lowercase word ("cancelled"); a word the reader sees has a space or starts with a capital ("Canceled")."""
    import ast

    from socify.migrations import MIGRATIONS

    unshown = {description for _number, description, _step in MIGRATIONS}
    found = []
    for path in [*sorted((ROOT / "socify").rglob("*.py")), *sorted((ROOT / "scripts").glob("*.py")), *sorted((ROOT / "tools").glob("*.py"))]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body and isinstance(node.body[0], ast.Expr)
        }
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and (" " in node.value or node.value[:1].isupper())
                and id(node) not in docstrings
                and node.value not in unshown
            ):
                found += [f"{path.relative_to(ROOT)}:{node.lineno}: {word}" for word in _british_words(node.value)]
    published = (ROOT / "docs" / "api" / "openapi.yaml").read_text(encoding="utf-8").splitlines()
    found += [f"docs/api/openapi.yaml:{number}: {word}" for number, line in enumerate(published, 1) for word in _british_words(line)]
    assert found == [], found


# Inline code in a document is a name (a stored state, a key), not a word the reader is meant to spell.
DOCUMENT_CODE = re.compile(r"`[^`]*`|<code\b[^>]*>.*?</code>")


@pytest.mark.documentation
def test_the_english_documents_are_spelled_the_american_way():
    """The English README, the security policy, the notices, the contribution guide, the issue and pull request
    templates and the English inside the Arabic guides use the product's spelling: the interface's English is American."""
    documents = [
        *sorted(ROOT.glob("*.md")),
        *sorted((ROOT / "docs").rglob("*.md")),
        *sorted((ROOT / ".github").rglob("*.md")),
        *sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml")),
    ]
    found = [
        f"{path.relative_to(ROOT).as_posix()}:{number}: {word}"
        for path in documents
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        for word in _british_words(DOCUMENT_CODE.sub(" ", line))
    ]
    assert found == [], found
    assert _british_words(DOCUMENT_CODE.sub(" ", "The state `cancelled` is labelled")) == ["labelled (labeled)"]


def test_the_compliance_step_time_says_what_an_empty_field_records():
    """Left empty, the step is recorded at the time it is saved: the label says so in both languages."""
    screen = (ROOT / "static" / "compliance.js").read_text(encoding="utf-8")
    assert 'field(t("الوقت (اتركه فارغًا لاستخدام الوقت الحالي)"), occurredTime.control)' in screen
    assert "اتركه فارغًا للآن" not in screen
    assert _english_catalog()["الوقت (اتركه فارغًا لاستخدام الوقت الحالي)"] == "Time (leave empty to use the current time)"


def test_the_containment_card_names_its_target_and_device_as_its_action_does():
    catalog = _english_catalog()
    screen = (ROOT / "static" / "containment.js").read_text(encoding="utf-8")
    assert catalog["الهدف|containment"] == "Target" and catalog["الجهاز|containment"] == "Device"
    # The shared readings stay as other screens use them.
    assert catalog["الهدف"] == "Objective" and catalog["الجهاز"] == "Host"
    assert screen.count('SOCifyLocale.text("الهدف", "containment")') == 2 and 't("الهدف")' not in screen
    assert 'SOCifyLocale.text("الجهاز", "containment")' in screen and 't("الجهاز")' not in screen
    assert catalog["أطلق الجهاز من العزل بعد التحقق من إزالة التهديد."] == "Release the device from isolation once eradication is verified."
    # A simulation is one sentence per operation, never words glued in English word order.
    assert "لم يُرسل شيء؛ كان سيُطلب" not in catalog and "التراجع عن" not in catalog
    for key in (
        "لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب: {0} للهدف {1}",
        "لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب: {0} للهدف {1} في الجهاز {2}",
        "لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب التراجع عن: {0} للهدف {1}",
        "لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب التراجع عن: {0} للهدف {1} في الجهاز {2}",
    ):
        assert f'"{key}"' in screen and re.findall(r"\{\d\}", catalog[key]) == re.findall(r"\{\d\}", key), key
    assert "كان سيُطلب" not in screen and 't("التراجع عن")' not in screen


def test_the_english_reads_as_one_voice():
    """One pair of verbs for when something was first and last seen, sentence case, one ellipsis character, a natural
    sentence for the idle warning, and a capital at the start of each fact of the catalog line."""
    catalog = _english_catalog()
    assert (catalog["أول ظهور"], catalog["آخر ظهور"]) == ("First seen", "Last seen")
    insights = (ROOT / "static" / "soc-insights.js").read_text(encoding="utf-8")
    assert 't("أول ظهور", "First seen")' in insights and 't("آخر ظهور", "Last seen")' in insights
    assert (catalog["رفع يدوي"], catalog["مزامنة"]) == ("Manual upload", "Sync")
    assert catalog["ستنتهي جلستك بعد دقيقتين لعدم النشاط"] == "Your session will end in two minutes because of inactivity"
    for arabic, english in {
        "إدارة القضايا": "Case management",
        "عرض الأصل": "View asset",
        "جرد أصول القضية": "Case asset inventory",
        "نتيجة الإثراء": "Enrichment result",
        "لا مؤشرات مرصودة في السجلات": "No observables in the logs",
        "رسائل أقدم": "Older messages",
        "عرض المزيد": "Show more",
        "صندوق التقارير المصعّدة لمدير الأمن السيبراني": "Cybersecurity Manager escalated reports inbox",
    }.items():
        assert catalog[arabic] == english, arabic
    assert [value for value in catalog.values() if "..." in value] == []


def test_a_size_keeps_a_space_before_its_unit():
    """«5 MiB», as every hint writes it, in every message the interface and the server show."""
    # A number glued to its unit; a name such as DLT_EN10MB is not a size.
    glued = re.compile(r"(?<![A-Za-z0-9_])\d+(?:[KMGT]i?B)\b")
    found = [f"{key} -> {value}" for key, value in _english_catalog().items() if glued.search(key) or glued.search(value)]
    for path in [*sorted((ROOT / "static").glob("*.js")), *sorted((ROOT / "templates").rglob("*.html")), *sorted((ROOT / "socify").rglob("*.py"))]:
        found += [f"{path.relative_to(ROOT)}: {match[0]}" for match in glued.finditer(path.read_text(encoding="utf-8"))]
    assert found == [], found
