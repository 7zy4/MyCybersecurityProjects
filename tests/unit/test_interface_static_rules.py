"""Interface rules read from the source: tokens, styles, templates and scripts. Each rule names what a person would
otherwise meet: a field border too faint to find, a workflow state painted as a severity, Arabic text too small to read,
a control too small for a finger, a page that waits on a catalogue it does not use, a confirmation shown as an error.
Behaviour a browser journey or the geometry gate can show is checked there, not by the exact text of the source."""

import ast
import hashlib
import json
import re
from pathlib import Path

from socify import watchlist

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "static"
TEMPLATES = ROOT / "templates"
CSS = (STATIC / "socify.css").read_text(encoding="utf-8")
TOKENS = json.loads((STATIC / "design-tokens.json").read_text(encoding="utf-8"))
CATALOG = json.JSONDecoder().raw_decode((STATIC / "localization.js").read_text(encoding="utf-8").split("const english = ", 1)[1])[0]


def _script(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def _rule(selector: str) -> str:
    """The declarations of the first rule that starts with exactly this selector."""
    match = re.search(r"(?m)^\s*" + re.escape(selector) + r"\s*\{([^}]*)\}", CSS)
    assert match, selector
    return match.group(1)


def _luminance(colour: str) -> float:
    value = colour.lstrip("#")
    channels = [int(value[index : index + 2], 16) / 255 for index in (0, 2, 4)]
    linear = [channel / 12.92 if channel <= 0.03928 else ((channel + 0.055) / 1.055) ** 2.4 for channel in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(first: str, second: str) -> float:
    light, dark = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def test_secure_context_only_crypto_is_used_through_the_helpers_alone():
    # crypto.randomUUID and crypto.subtle exist only on HTTPS and localhost; a plain-HTTP team network must keep working.
    for path in sorted(STATIC.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        calls = re.findall(r"crypto\.(?:randomUUID|subtle)", source)
        if path.name != "app.js":
            assert not calls, path.name
    app = _script("app.js")
    for name in ("function uniqueId(", "function randomKey(", "async function contentDigest(", "crypto.getRandomValues("):
        assert name in app, name
    # In app.js only the two helpers touch them, each with a fallback every context has.
    code = "\n".join(line for line in app.splitlines() if not line.strip().startswith("//"))
    code = re.sub(r"function randomKey\(\) \{.*?\n\}\n", "", code, flags=re.S)
    code = re.sub(r"async function contentDigest\(text\) \{.*?\n\}\n", "", code, flags=re.S)
    assert not re.search(r"crypto\.(?:randomUUID|subtle)", code)


def test_field_borders_reach_three_to_one_on_every_surface_in_both_themes():
    colours = TOKENS["colors"]
    for theme in (0, 1):
        for surface in ("bg", "sidebar-bg", "panel", "panel-2", "panel-3"):
            ratio = _contrast(colours["field-border"][theme], colours[surface][theme])
            assert ratio >= 3, (theme, surface, round(ratio, 2))
    assert "border: 1px solid var(--field-border)" in _rule("input, select, textarea")
    assert "border-color: var(--field-border)" in _rule(".investigation-context select")
    assert "var(--field-border)" in _rule("input::file-selector-button")
    assert "--field-border:" in (STATIC / "tokens.css").read_text(encoding="utf-8")


def test_the_report_sheet_and_the_logo_preview_sit_on_paper_in_both_themes():
    """A report preview and an uploaded logo show what is printed: a white sheet with its own rules and shadow, never the
    dark theme's lines or a dark backdrop behind a logo drawn for white paper."""
    colours = TOKENS["colors"]
    for token in ("paper", "paper-text", "paper-muted", "paper-line", "shadow-paper"):
        light, dark = colours[token]
        assert light == dark, token
    sheet = _rule(".report-sheet")
    assert "background: var(--paper)" in sheet and "box-shadow: var(--shadow-paper)" in sheet
    for selector in (".report-header", ".report-footer"):
        assert "var(--paper-line)" in _rule(selector), selector
        assert "var(--line" not in _rule(selector), selector
    assert "background: var(--paper)" in _rule(".branding-logo")


def test_workflow_states_use_status_tones_never_severity_fills():
    tones = {"tone-progress", "tone-attention", "tone-danger", "tone-positive"}
    for name, table in (("containment.js", "stateTone"), ("ai-triage.js", "verdictTone")):
        source = _script(name)
        body = re.search(table + r" = \{(.*?)\};", source, re.S).group(1)
        values = set(re.findall(r':\s*"([^"]+)"', body))
        assert values and values <= tones, (name, values)
        assert "badge-severity ${tone" not in source and "badge badge-severity ${stateTone" not in source, name
    for tone in tones:
        declarations = _rule(f".badge.{tone}")
        assert "sev-" not in declarations and "severity" not in declarations, tone


def test_fields_that_cannot_change_look_it():
    assert "opacity: 0.6" in _rule(":is(input, select, textarea):disabled") and "not-allowed" in _rule(":is(input, select, textarea):disabled")
    assert re.search(r":is\(input, textarea\):read-only[^{]*\{[^}]*background: var\(--panel-2\)", CSS)


def test_a_case_reference_is_one_unbroken_unit():
    assert "white-space: nowrap" in _rule(".case-reference")


def test_text_is_never_below_twelve_pixels_or_thirteen_in_arabic():
    assert TOKENS["css"]["text-meta"] == "12px"
    assert re.search(r'html\[lang="ar"\] \{ --text-meta: 13px; \}', CSS)
    sizes = [int(size) for size in re.findall(r"font-size:\s*(\d+)px", CSS)] + [int(size) for size in re.findall(r"font:\s*\d+\s+(\d+)px", CSS)]
    assert min(sizes) >= 12, sorted(sizes)[:5]
    # Only Latin-only text (codes, references, digits) is set at a fixed 12px; everything else follows the token.
    fixed = {line.split("{", 1)[0].strip() for line in CSS.splitlines() if re.search(r"font-size:\s*12px", line)}
    allowed = {
        ".role-code",
        ".notification-count",
        ".ai-citation",
        ".intake-raw pre",
        ".case-reference",
        '.monitoring-table td > bdi[dir="ltr"]',
        ".sigma-preview",
        ".compliance-regulator",
    }
    assert fixed <= allowed, fixed - allowed


def test_every_control_with_a_smaller_size_reaches_44px_under_a_finger():
    block = re.search(r"@media \(pointer: coarse\) \{(.*?)\n\}", CSS, re.S).group(1)
    for selector in (
        ".investigation-context select",
        ".account-popover .button",
        ".account-appearance .language-toggle",
        ".auth-tabs a",
        ".auth-card .button.full",
        ".theme-switch button",
        ".global-message-close",
        ".row-expand",
        ".channel-tab",
        ".case-tabs .button",
        ".analysis-tools .button",
        "button.alert-name",
    ):
        assert selector in block, selector
    # A square icon button is as wide as it is tall under a finger, not only taller.
    assert re.search(r"[^{}]*\.icon-button[^{}]*\{ min-width: 44px; \}", block)


def test_headings_weigh_600_and_the_current_page_carries_an_accent_bar():
    assert "font-weight: 600" in _rule("h1, h2, h3, h4")
    assert "font-weight: 600" in _rule(".workspace-head :is(h1, h2)") and "font-weight: 600" in _rule(".panel-head h2")
    accent = _rule('.sidebar nav a.active::before, .sidebar nav a[aria-current="page"]::before')
    assert "inline-size: 2px" in accent and "var(--primary-fill)" in accent and "inset-inline-start: 0" in accent


def test_every_date_and_time_field_is_typed_in_utc_with_the_zone_beside_it():
    for path in sorted(STATIC.glob("*.js")):
        if path.name == "localization.js":
            continue
        source = path.read_text(encoding="utf-8")
        assert "getTimezoneOffset" not in source, path.name
        assert "وقت المتصفح" not in source, path.name
        fields = source.count('type: "datetime-local"')
        assert fields == (1 if path.name == "app.js" else 0), path.name


def test_the_language_loader_is_small_and_the_catalogue_loads_only_for_english():
    loader = _script("interface-language.js")
    assert len(loader.encode("utf-8")) < 8 * 1024
    assert "SOCifyLocale" not in _script("localization.js")
    for page in ("app.html", "login.html", "register.html", "unavailable.html", "quick_report_print.html"):
        template = (TEMPLATES / page).read_text(encoding="utf-8")
        assert "filename='interface-language.js'" in template and "data-english-catalog=" in template, page
        # The catalogue is never a script of its own: the loader writes it, for English only (a browser journey checks).
        assert not re.search(r"<script src=\"\{\{ url_for\('static', filename='localization\.js'\)", template), page
    # Marked copy waits for it on every page that has some, so an English page never flashes Arabic.
    for stylesheet in ("socify.css", "quick-report-print.css"):
        assert 'html[lang="en"]:not(.ui-ready) [data-ui-copy] { visibility: hidden; }' in (STATIC / stylesheet).read_text(encoding="utf-8"), stylesheet


def test_the_heading_font_is_preloaded_and_every_font_link_is_fingerprinted(app):
    fonts = (STATIC / "fonts.css").read_text(encoding="utf-8")
    links = re.findall(r'url\("(fonts/[^"]+)"\)', fonts)
    assert links
    with app.test_request_context():
        from flask import url_for

        for link in links:
            name, _, version = link.partition("?v=")
            assert version == hashlib.sha256((STATIC / name).read_bytes()).hexdigest()[:16], link
            # The stylesheet asks for the very URL the page preloads, so the preload is used and the file cached.
            assert url_for("static", filename=name) == f"/static/{link}"
    for page in ("app.html", "login.html", "register.html"):
        template = (TEMPLATES / page).read_text(encoding="utf-8")
        assert '<link rel="preload" href="{{ url_for(\'static\', filename=\'fonts/Kufam.woff2\') }}" as="font" type="font/woff2" crossorigin>' in template, page


def test_server_rendered_sign_in_copy_has_an_english_reading():
    tree = ast.parse((ROOT / "socify" / "errors.py").read_text(encoding="utf-8"))
    handler = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "csrf_failure")
    reasons = [
        node.value
        for node in ast.walk(handler)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search(r"[؀-ۿ]", node.value) and "رمز الحماية مفقود" not in node.value
    ]
    assert len(reasons) >= 12
    missing = [reason for reason in reasons if reason not in CATALOG]
    assert not missing, missing
    for template in ("login.html", "register.html"):
        page = (TEMPLATES / template).read_text(encoding="utf-8")
        assert "<span data-ui-copy>{{ csrf_error }}</span> <span data-ui-copy>الرمز يُنشأ تلقائيًا ولا تحتاج إلى إدخاله.</span>" in page
    assert "الرمز يُنشأ تلقائيًا ولا تحتاج إلى إدخاله." in CATALOG
    auth = (ROOT / "socify" / "auth.py").read_text(encoding="utf-8")
    for message in re.findall(r'flash\("([^"]+)"', auth):
        assert message in CATALOG, message


def test_the_form_token_notice_is_rendered_in_translatable_parts(app, client):
    app.config["WTF_CSRF_ENABLED"] = True
    page = client.post("/login", data={"email": "analyst@socify.local", "password": "not-the-password"})  # pragma: allowlist secret
    assert page.status_code == 400
    notice = re.search(r'<div class="notice" role="alert" data-csrf-error="TOKEN_MISSING">(.*?)<p>', page.text, re.S).group(1)
    parts = re.findall(r"<span data-ui-copy>([^<]+)</span>", notice)
    assert len(parts) == 2 and all(part in CATALOG for part in parts), parts
    assert not re.sub(r"<span data-ui-copy>[^<]+</span>", "", notice).strip()


def test_the_navigation_is_a_named_landmark_and_group_labels_never_repeat_a_link():
    shell = (TEMPLATES / "app.html").read_text(encoding="utf-8")
    assert '<nav id="primary-nav" aria-label="تنقل المنصة" data-ui-attributes>' in shell
    groups = re.findall(r'<span class="nav-group-label"[^>]*>([^<]+)</span>', shell)
    links = re.findall(r"\}\}([^<{]+)</a>", shell)
    assert groups and not set(groups) & {link.strip() for link in links}, set(groups) & set(links)
    for label in ("الشريط الجانبي", "موارد الفريق", "إغلاق الرسالة"):
        assert label in CATALOG, label


def test_the_page_wide_message_keeps_two_live_regions_and_a_close_button_in_the_page():
    shell = (TEMPLATES / "app.html").read_text(encoding="utf-8")
    message = shell.split('<div id="global-message" class="global-message">', 1)[1].split("</div>", 1)[0]
    assert '<p id="global-status" class="global-message-text" role="status" aria-live="polite"></p>' in message
    # The error region is assertive from the start and an alert while it holds an error.
    assert '<p id="global-alert" class="global-message-text" aria-live="assertive" aria-atomic="true"></p>' in message
    assert 'class="icon-button global-message-close" aria-label="إغلاق الرسالة"' in message
    assert '<p id="result-status" class="sr-only" aria-live="polite" aria-atomic="true"></p>' in shell


def test_every_page_wide_message_names_its_kind():
    # A confirmation without its kind would read as an error: a red alert that stays until closed. Every call names it.
    calls = 0
    for path in sorted(STATIC.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        for match in re.finditer(r"(?<![\w.])showMessage\(", source):
            if source[: match.start()].rstrip().endswith("function"):
                continue
            depth, index = 1, match.end()
            while depth and index < len(source):
                depth += source[index] in "([{"
                depth -= source[index] in ")]}"
                index += 1
            arguments = source[match.end() : index - 1]
            calls += 1
            assert re.search(r',\s*"(?:success|error)"\s*(?:,\s*\{[^}]*\})?\s*$', arguments), f"{path.name}: showMessage({arguments[:90]})"
    assert calls >= 20


def test_watchlist_notes_the_interface_adds_are_stored_as_codes():
    # What the interface stores when a person watches a value from a case view: a code, never English words.
    source = _script("autopsy_analysis.js")
    for english in ("Retained email address", "Retained email URL", "Case observable", "`Attachment "):
        assert english not in source, english
    shown = _script("soc-workbench.js").split("const noteCodes = {", 1)[1].split("};", 1)[0]
    assert set(re.findall(r"^\s*(\w+):", shown, re.M)) == set(watchlist.NOTE_CODES) == set(watchlist.NOTE_WORDS)
    assert all(words in CATALOG for words in watchlist.NOTE_WORDS.values())
    assert watchlist.note_text("retained_email_address") == "Retained email address"
    assert watchlist.note_text("email_attachment:invoice.eml") == "Attachment invoice.eml"
    assert watchlist.note_text("Typed by an analyst") == "Typed by an analyst"
    # Notes stored before the codes read as the codes they became.
    assert watchlist.note_code("Retained email URL") == "retained_email_url"
    assert watchlist.note_code("Attachment invoice.eml") == "email_attachment:invoice.eml"
    assert watchlist.note_code("Typed by an analyst") == "Typed by an analyst"


def test_a_watchlist_alert_says_what_it_matched_for_the_reader_to_read_in_their_language():
    trace = '{"policy":"watchlist_match","indicator_type":"ip","indicator_value":"203.0.113.10","matched_event_ids":[7],"note":"Case observable"}'
    assert watchlist.match_view(trace) == {"indicator_type": "ip", "indicator_value": "203.0.113.10", "note": "case_observable", "event_id": 7}
    # An alert raised before the note was traced has none; any other alert has no match at all.
    assert (
        watchlist.match_view('{"policy":"watchlist_match","indicator_type":"domain","indicator_value":"evil.example","matched_event_ids":[3]}')["note"] is None
    )
    assert watchlist.match_view('{"policy":"threshold"}') is None and watchlist.match_view("not json") is None and watchlist.match_view(None) is None
    assert set(watchlist.INDICATOR_WORDS) == watchlist.INDICATOR_TYPES and all(words in CATALOG for words in watchlist.INDICATOR_WORDS.values())
    assert watchlist.ATTACHMENT_WORDS in CATALOG and "تطابق مع قائمة المراقبة" in CATALOG


def test_table_frames_become_keyboard_stops_only_while_they_scroll():
    # No table frame is a keyboard stop from the start; whether one is a stop while it scrolls, and named, is the
    # geometry gate's check on every screen.
    assert 'node("div", { class: "table-wrap", tabindex' not in _script("app.js")
    for name in ("soc-workbench.js", "intake.js"):
        assert 'role:"region",tabindex:0' not in _script(name).replace(" ", "")


def test_asking_for_the_code_without_javascript_is_a_next_step_not_an_error(app, client, user_ids):
    from socify.security import encrypt_secret, generate_totp_secret
    from socify.timeutils import iso_now
    from tests.conftest import DEMO_LOGIN_VALUE

    with app.app_context():
        from socify.db import get_db

        get_db().execute(
            "INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, verified_at, updated_at) VALUES (?, ?, 1, ?, ?)",
            (user_ids["analyst"], encrypt_secret(generate_totp_secret()), iso_now(), iso_now()),
        )
        get_db().commit()
    page = client.post("/login", data={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}, follow_redirects=True)
    notice = re.search(r'<div class="notice ([a-z]+)" role="([a-z]+)" data-ui-copy>أدخل رمز المصادقة', page.text)
    assert notice and notice.groups() == ("info", "status"), page.text[:400]
    # A wrong code is still an error.
    page = client.post("/login", data={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE, "mfa_code": "000000"}, follow_redirects=True)
    assert re.search(r'<div class="notice error" role="alert" data-ui-copy>رمز المصادقة غير صحيح', page.text)


def test_the_catalogue_carries_no_entry_for_copy_the_interface_no_longer_shows():
    for retired in ("وقت المتصفح", " | وقت المتصفح", "بداية الفترة | وقت المتصفح", "نهاية الفترة | وقت المتصفح", "فتح القضية النشطة"):
        assert retired not in CATALOG, retired


def test_every_section_the_navigation_opens_has_its_own_tab_title():
    """setHeading falls back to the dashboard's title: a section without an entry would name its tab "Security operations"."""
    source = _script("app.js")
    block = source.split("const titles = {", 1)[1].split("\n};", 1)[0]
    titled = set(re.findall(r'^\s*"?([a-z-]+)"?: \[', block, re.M))
    linked = set(re.findall(r'data-section="([a-z-]+)"', (TEMPLATES / "app.html").read_text(encoding="utf-8")))
    opened = {name for path in STATIC.glob("*.js") for name in re.findall(r'\bbegin\("([a-z-]+)"\)', path.read_text(encoding="utf-8"))}
    assert linked and opened and not (linked | opened) - titled, (linked | opened) - titled


def test_every_page_carries_the_product_icon_and_every_screen_its_bar_colour():
    """Without the icon link a browser asks for /favicon.ico, which the server answers with the unavailable page."""
    for path in TEMPLATES.glob("*.html"):
        template = path.read_text(encoding="utf-8")
        if "<html" not in template:
            continue
        assert 'rel="icon"' in template and "filename='brand-mark.svg'" in template, path.name
        # The printed report is paper: it has no browser bar to colour.
        if path.name != "quick_report_print.html":
            assert '<meta name="theme-color" content="#141415">' in template, path.name


def test_every_failure_a_triage_run_records_reads_as_words():
    """A run's error code comes from the provider or from the queue itself; each has a sentence in the panel, never the code."""
    recorded = set(re.findall(r'ProviderError\("([A-Z_]+)"', (ROOT / "socify" / "ai_provider.py").read_text(encoding="utf-8")))
    queue = (ROOT / "socify" / "ai_triage.py").read_text(encoding="utf-8")
    recorded |= set(re.findall(r"error_code = '([A-Z_]+)'", queue)) | set(re.findall(r'"failed", "([A-Z_]+)"', queue))
    block = _script("ai-triage.js").split("const errorLabels = {", 1)[1].split("\n  };", 1)[0]
    worded = set(re.findall(r"^\s+([A-Z_]+): \(\) => t\(\"([^\"]+)\"\)", block, re.M))
    assert {"AI_RUN_ATTEMPTS_EXHAUSTED", "AI_PACK_UNREADABLE", "AI_ENDPOINT_UNREACHABLE"} <= recorded
    assert recorded <= {code for code, _ in worded}, recorded - {code for code, _ in worded}
    assert all(sentence in CATALOG for _, sentence in worded)


def test_every_class_the_activity_chart_writes_has_a_rule_and_every_rule_a_class():
    """A class the chart sets with no rule behind it reads as a styling hook that does nothing, and a rule no element
    carries any more is a look left from an older design; the two lists match (ids aside)."""
    script = re.sub(r'uniqueId\("activity-[a-z-]+"\)', "", _script("autopsy_investigation.js"))
    written = set(re.findall(r"\bactivity-[a-z0-9-]+", script))
    styled = set(re.findall(r"\.(activity-[a-z0-9-]+)", CSS))
    assert written == styled, (written - styled, styled - written)
