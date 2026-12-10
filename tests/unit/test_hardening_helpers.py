"""Small shared helpers that guard against input arriving in an unexpected shape: LIKE patterns, redaction, Prometheus
labels, NAT64 addresses, watched indicators, report runs, catalogue links, provider answers and the translation
catalogue."""

import ipaddress
import json
import re
from pathlib import Path

import pytest

from scripts import run_egress_worker as egress
from socify.autopsy_capsules import _restored_event, _restored_filename
from socify.compliance import _https, _text_pair
from socify.db import contains
from socify.enrichment import providers
from socify.outbound import policy_address
from socify.platform import label_value
from socify.report_docx import is_arabic, run_xml
from socify.security import redact, sensitive_key
from socify.validation import ValidationError
from socify.watchlist import HOST_LETTERS, LOCAL_LETTERS, _mentions

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("text", "pattern"),
    [("50%", r"%50\%%"), ("a_b", r"%a\_b%"), ("C:\\temp", r"%C:\\temp%"), ("plain", "%plain%")],
)
def test_contains_turns_wildcards_into_letters_to_find(text, pattern):
    assert contains(text) == pattern


@pytest.mark.parametrize(
    "key",
    ["password", "current_password", "client_secret", "X-API-Key", "accessToken", "smtp_password", "backup_codes", "private_key", "Cookie", "csrf_token"],
)
def test_keys_that_name_a_secret_are_redacted_however_they_are_spelt(key):
    assert sensitive_key(key)
    assert redact({key: "value", "nested": [{key: "value"}]}) == {key: "[REDACTED]", "nested": [{key: "[REDACTED]"}]}


@pytest.mark.parametrize("key", ["token_id", "api_token_id", "password_changed_at", "exposed_secret_count", "credential_configured", "reason", "scopes", "key"])
def test_keys_about_a_secret_stay_readable(key):
    assert not sensitive_key(key)


def test_prometheus_label_values_escape_backslash_quote_and_line_feed():
    assert label_value('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    assert label_value("import-worker") == "import-worker"


@pytest.mark.parametrize(
    ("address", "judged"),
    [("64:ff9b::7f00:1", "127.0.0.1"), ("64:ff9b::a9fe:a9fe", "169.254.169.254"), ("::ffff:10.0.0.1", "10.0.0.1"), ("fe80::1%eth0", "fe80::1")],
)
def test_translated_and_mapped_addresses_are_judged_as_the_address_they_reach(address, judged):
    assert policy_address(address) == ipaddress.ip_address(judged)
    assert not policy_address(address).is_global


def test_watched_domains_and_addresses_match_whole_indicators_only():
    assert _mentions("dns query for mail.evil.com", "evil.com", HOST_LETTERS)
    assert _mentions("sent to x@evil.com.", "evil.com", HOST_LETTERS)
    assert not _mentions("visited notevil.com", "evil.com", HOST_LETTERS)
    assert not _mentions("visited evil.com.example", "evil.com", HOST_LETTERS)
    assert _mentions("from a@b.example to c", "a@b.example", LOCAL_LETTERS)
    assert not _mentions("from aa@b.example to c", "a@b.example", LOCAL_LETTERS)


def test_a_windows_line_ending_is_one_break_in_a_report_run():
    run = run_xml("first\r\nsecond\nthird")
    assert run.count("<w:br/>") == 2 and "first" in run and "third" in run


@pytest.mark.parametrize("text", ["\u0750\u0751", "\u08a0", "\ufb50", "\ufe70\ufe71"])
def test_arabic_supplement_and_presentation_forms_read_as_arabic(text):
    assert is_arabic(text)


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pass@example.com/",  # pragma: allowlist secret - a link that carries sign-in details, refused
        "https://example.com/a b",
        "https://example.com/\u202ereversed",
        "https://example.com:99999/",
        "https:///no-host",
        "http://example.com/",
        "https://example.com/\x07",
    ],
)
def test_catalogue_links_refuse_hidden_or_misleading_targets(url):
    assert not _https(url)


def test_catalogue_links_accept_a_plain_public_link():
    assert _https("https://www.nca.gov.sa/en/regulatory-documents/controls-list/ecc/")


def test_catalogue_text_refuses_direction_and_control_characters():
    assert _text_pair({"ar": "نص", "en": "Text"}, 50) == {"ar": "نص", "en": "Text"}
    for bad in ("Text\u202e", "Text\x00"):
        with pytest.raises(ValidationError):
            _text_pair({"ar": "نص", "en": bad}, 50)


def test_failed_deliveries_are_recorded_with_fixed_text():
    assert egress.delivery_error(OSError("connect to 10.0.0.5:25 failed: secret-host")) == "OSError"
    assert egress.delivery_error(egress.RetryLater("destination answered 503")) == "RetryLater: destination answered 503"
    assert egress.delivery_error(ValidationError("رسالة")) == "ValidationError: رسالة"


@pytest.mark.parametrize("host", [" Hooks.Example.COM ", "hooks.example.com.", "HOOKS.EXAMPLE.COM"])
def test_egress_compares_hosts_as_the_allowlist_writes_them(host, monkeypatch):
    seen = []

    def resolve(name, port, **_):
        seen.append(name)
        return [(egress.socket.AF_INET, egress.socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(egress.socket, "getaddrinfo", resolve)
    assert egress.vetted_address(host, 443, frozenset({"hooks.example.com"}))[0] == "93.184.216.34"
    assert seen == ["hooks.example.com"]


class Answer:
    def __init__(self, body):
        self.body = body

    def __call__(self, method, url, headers, body):
        return 200, self.body


@pytest.mark.parametrize("body", [[], "text", None, {"data": []}, {"data": {"attributes": "x"}}, {"data": {"attributes": {"last_analysis_stats": [1]}}}])
def test_provider_answers_of_the_wrong_shape_are_read_as_empty(body):
    found = providers.lookup("virustotal", "k", Answer(body), "domain", "example.com")
    assert found["state"] == "found" and set(found["summary"].values()) == {None}
    assert providers.lookup("abuseipdb", "k", Answer(body), "ip", "8.8.8.8")["summary"]["total_reports"] is None


def test_threatfox_skips_entries_that_are_not_objects():
    digest = "a" * 64
    body = {"query_status": "ok", "data": ["text", 3, {"ioc": digest, "malware_printable": "Agent", "confidence_level": 75}]}
    found = providers.lookup("threatfox", "k", Answer(body), "sha256", digest)
    assert found["summary"]["matches"] == 1 and found["summary"]["confidence"] == 75


def test_the_english_catalogue_has_one_translation_per_phrase():
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    duplicates = []

    def pairs(items):
        seen = set()
        for key, _value in items:
            if key in seen:
                duplicates.append(key)
            seen.add(key)
        return dict(items)

    json.JSONDecoder(object_pairs_hook=pairs).raw_decode(script.split("const english = ", 1)[1])
    assert not duplicates, duplicates


def test_chart_series_colours_are_distinct_in_both_themes():
    colours = json.loads((ROOT / "static" / "design-tokens.json").read_text(encoding="utf-8"))["colors"]
    for theme in (0, 1):
        series = [colours[f"chart-{index}"][theme].lower() for index in range(1, 6)]
        assert len(set(series)) == len(series), series


def test_every_custom_property_a_script_sets_is_read_by_a_stylesheet():
    styles = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "static").glob("*.css"))
    unread = [
        f"{path.name}: {name}"
        for path in sorted((ROOT / "static").glob("*.js"))
        for name in re.findall(r'setProperty\("(--[a-z0-9-]+)"', path.read_text(encoding="utf-8"))
        if f"var({name}" not in styles
    ]
    assert not unread, unread


def test_a_restored_import_keeps_only_a_plain_file_name():
    assert _restored_filename("../../etc/passwd") == "passwd"
    assert _restored_filename("C:\\cases\\logs\u202e.json") == "logs.json"
    assert _restored_filename(None) == "capsule-import"


ARCHIVED_EVENT = {
    "source": "Sysmon",
    "category": "process",
    "title": "Encoded PowerShell",
    "severity": "high",
    "event_time": "2026-11-30T10:00:00Z",
    "raw_data": "{}",
}


def test_a_restored_event_is_checked_as_new_input_would_be():
    restored, replaced = _restored_event({**ARCHIVED_EVENT, "http_status": 99999, "tags": "not json", "status": "deleted", "raw_hash": "forged"})
    assert restored["http_status"] is None and restored["tags"] == "[]" and restored["status"] == "open" and replaced == 0
    assert restored["raw_hash"] == "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"  # pragma: allowlist secret - SHA-256 of "{}"


@pytest.mark.parametrize(
    "change",
    [
        {"severity": "catastrophic"},
        {"title": ""},
        {"title": "x" * 300},
        {"raw_data": 5},
        {"event_time": "yesterday"},
        {"source": 7},
        # Lists ingestion would never store: the case graph binds each technique identifier as one value.
        {"mitre_ids": json.dumps([{"id": "T1059"}])},
        {"mitre_ids": json.dumps([["T1059"]])},
        {"mitre_ids": json.dumps([f"T{number}" for number in range(1000, 1021)])},
        {"tags": json.dumps([3])},
        {"tags": json.dumps(["x" * 81])},
        {"tags": json.dumps(["tag"] * 51)},
        {"normalized_fields": json.dumps({"field": "x" * (1024 * 1024)})},
    ],
)
def test_a_restored_event_that_new_input_would_refuse_is_refused(change):
    with pytest.raises(ValidationError):
        _restored_event({**ARCHIVED_EVENT, **change})


def test_restored_event_text_keeps_line_breaks_and_replaces_other_control_characters():
    restored, replaced = _restored_event(
        {**ARCHIVED_EVENT, "description": "first line\r\nsecond\tline\x00 \x1b[31mred", "source": "Sys\x07mon", "tags": json.dumps(["kept"])}
    )
    assert restored["description"] == "first line\r\nsecond\tline� �[31mred"
    assert restored["source"] == "Sys�mon"
    assert restored["tags"] == '["kept"]'
    assert replaced == 3


def test_password_fields_read_left_to_right_on_every_page():
    for path in sorted((ROOT / "templates").glob("*.html")):
        for field in re.findall(r"<input[^>]*type=\"password\"[^>]*>", path.read_text(encoding="utf-8")):
            assert 'dir="ltr"' in field, f"{path.name}: {field}"
    # Fields the scripts create (re-checks, profile, connectors) take the same direction from the shared stylesheet.
    assert re.search(r'input\[type="password"\]\s*\{[^}]*direction:\s*ltr', (ROOT / "static" / "socify.css").read_text(encoding="utf-8"))
