import json
import socket
from datetime import UTC, datetime

import pytest

from socify.detection import RuleValidationError, _condition_matches, _leaf_matches, validate_dsl
from socify.ingestion import _decode, _depth, _detect_format, _priority_severity, parse_records
from socify.security import password_error, redact, safe_external_endpoint, totp_code, verify_totp
from socify.timeutils import iso_timestamp, parse_timestamp


@pytest.mark.parametrize(
    ("operator", "actual", "expected", "matched"),
    [
        ("equals", "FAILED_LOGIN", "failed_login", True),
        ("not_equals", "success", "failed", True),
        ("contains", "Synthetic PowerShell", "powershell", True),
        ("not_contains", "safe process", "malware", True),
        ("starts_with", "powershell.exe", "power", True),
        ("ends_with", "invoice.docm", ".docm", True),
        ("in", "high", ["high", "critical"], True),
        ("gt", 91, 90, True),
        ("gte", "0.8", 0.8, True),
        ("lt", 1, 2, True),
        ("lte", 2, 2, True),
        ("cidr", "198.51.100.20", "198.51.100.0/24", True),
        ("exists", "value", True, True),
        ("boolean", True, True, True),
    ],
)
def test_detection_leaf_operators(operator: str, actual: object, expected: object, matched: bool) -> None:
    result, trace = _leaf_matches({"field": "source", "operator": operator, "value": expected}, {"source": actual})
    assert result is matched
    assert trace["actual"] == actual
    assert trace["matched"] is matched


def test_detection_nested_logic_and_normalized_field_lookup() -> None:
    event = {"severity": "high", "normalized_fields": json.dumps({"anomaly_score": 0.91})}
    condition = {
        "logic": "and",
        "conditions": [
            {"field": "severity", "operator": "equals", "value": "high"},
            {"logic": "not", "conditions": [{"field": "anomaly_score", "operator": "lt", "value": 0.8}]},
        ],
    }
    matched, trace = _condition_matches(condition, event)
    assert matched is True
    assert len(trace["children"]) == 2


def test_rule_validation_normalizes_dsl() -> None:
    dsl = validate_dsl(
        {
            "logic": "and",
            "conditions": [{"field": "event_type", "operator": "equals", "value": "failed_login"}],
            "window": {"seconds": 600, "threshold": 5, "group_by": ["source_ip"], "mode": "count"},
            "mitre_ids": ["T1110"],
        }
    )
    assert dsl["condition"]["logic"] == "and"
    assert "logic" not in dsl


@pytest.mark.parametrize(
    "dsl",
    [
        {"condition": {"field": "unsupported", "operator": "equals", "value": "x"}},
        {"condition": {"field": "source_ip", "operator": "cidr", "value": "not-a-network"}},
        {"condition": {"field": "event_type", "operator": "sql", "value": "x"}},
        {"condition": {"logic": "not", "conditions": []}},
        {"condition": {"field": "event_type", "operator": "equals", "value": "x"}, "window": {"seconds": 0, "threshold": 0}},
    ],
)
def test_rule_validation_rejects_unsafe_or_invalid_dsl(dsl: dict[str, object]) -> None:
    with pytest.raises(RuleValidationError):
        validate_dsl(dsl)


def test_timestamp_normalization_requires_timezone() -> None:
    assert iso_timestamp("2026-10-19T10:00:00+03:00") == "2026-10-19T07:00:00Z"
    assert parse_timestamp(0) == datetime(1970, 1, 1, tzinfo=UTC)
    with pytest.raises(ValueError):
        parse_timestamp("2026-10-19T10:00:00")


def test_totp_validation_and_password_policy() -> None:
    totp_seed = "JBSWY3DPEHPK3PXP"
    code = totp_code(totp_seed, 1700000000)
    assert verify_totp(totp_seed, code, 1700000000)
    assert not verify_totp(totp_seed, "000000", 1700000000)
    assert password_error("short")
    assert password_error("password1234")
    assert password_error("Long-Unique-Sample-Password-2026") is None


def test_redaction_recurses_without_mutating_shape() -> None:
    value = {"credential": "private", "nested": [{"token": "secret", "label": "safe"}]}
    assert redact(value) == {"credential": "[REDACTED]", "nested": [{"token": "[REDACTED]", "label": "safe"}]}


def test_safe_external_endpoint_enforces_https_allowlist_and_public_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))])
    assert safe_external_endpoint("https://sandbox.example/path", {"sandbox.example"}) == (True, "ok")
    assert safe_external_endpoint("http://sandbox.example", {"sandbox.example"})[0] is False
    assert safe_external_endpoint("https://other.example", {"sandbox.example"})[0] is False
    assert safe_external_endpoint("https://user:password@sandbox.example", {"sandbox.example"})[0] is False
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))])
    assert safe_external_endpoint("https://sandbox.example", {"sandbox.example"})[0] is False
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
        ],
    )
    assert safe_external_endpoint("https://sandbox.example", {"sandbox.example"})[0] is False


def test_import_detection_and_parser_boundaries(app) -> None:
    with app.app_context():
        assert _detect_format("events.csv", b"source,event_type\nlab,test") == "csv"
        assert _detect_format("events.jsonl", b'{"event_type":"test"}\n') == "jsonl"
        assert _detect_format("events.xml", b"<Event />") == "sysmon_xml"
        assert _priority_severity(2) == "critical"
        assert _priority_severity(5) == "low"
        assert _depth({"a": [{"b": 1}]}) == 3
        format_name, records = parse_records("events.json", b'[{"event_type":"test","source":"fixture"}]', "auto", "fixture")
        parsed = list(records)
    assert format_name == "json"
    assert parsed[0]["event_type"] == "test"
    assert parsed[0]["provenance"]["format"] == "structured"


def test_xml_entity_declaration_is_rejected(app) -> None:
    content = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Event>&xxe;</Event>'
    with app.app_context(), pytest.raises(ValueError, match="الكيانات غير مسموحة"):
        _, records = parse_records("event.xml", content, "sysmon_xml", "fixture")
        list(records)


@pytest.mark.parametrize(
    ("filename", "content", "selected_format", "expected_format", "expected_type"),
    [
        ("events.csv", b"source,event_type,title\nfixture,test,CSV event\n", "csv", "csv", "test"),
        ("events.jsonl", b'\n{"event_type":"json_line","source":"fixture"}\n', "jsonl", "jsonl", "json_line"),
        ("events.json", b'{"event_type":"json_object","source":"fixture"}', "json", "json", "json_object"),
        ("events.log", b"<34>1 2026-10-19T10:00:00Z host app 1 ID47 - message", "syslog", "syslog", "syslog"),
        ("legacy.log", b"<34>Oct 19 10:00:00 host sshd[1]: Accepted publickey for analyst from 198.51.100.2", "syslog", "syslog", "syslog"),
        ("access.log", b'198.51.100.2 - analyst [19/Oct/2026:10:00:00 +0000] "GET /portal HTTP/1.1" 200 12', "web", "web", "web_request"),
        ("auth.log", b"Oct 19 10:00:00 host sshd[1]: Failed password for analyst from 198.51.100.2", "linux_auth", "linux_auth", "failed_login"),
        (
            "event.xml",
            b'<Event><System><EventID>1</EventID><Computer>host</Computer><TimeCreated SystemTime="2026-10-19T10:00:00Z"/></System><EventData><Data Name="Image">cmd.exe</Data></EventData></Event>',
            "sysmon_xml",
            "sysmon_xml",
            "sysmon_1",
        ),
    ],
)
def test_supported_import_parsers(app, filename: str, content: bytes, selected_format: str, expected_format: str, expected_type: str) -> None:
    with app.app_context():
        format_name, records = parse_records(filename, content, selected_format, "fixture")
        parsed = list(records)
    assert format_name == expected_format
    assert parsed[0]["event_type"] == expected_type


def test_import_parser_negative_boundaries(app) -> None:
    with pytest.raises(ValueError, match="محتوى ثنائيًا"):
        _decode(b"bad\x00text")
    with pytest.raises(ValueError, match="UTF-8"):
        _decode(b"\xff\xfe")
    with pytest.raises(ValueError, match="1 MiB"):
        _decode(b"x" * 1048577)
    with app.app_context():
        for filename, content, selected_format in (
            ("bad.csv", b"", "csv"),
            ("bad.json", b"[1]", "json"),
            ("bad.log", b"not syslog", "syslog"),
            ("bad.access", b"not a web log", "web"),
            ("bad.auth", b"not an auth log", "linux_auth"),
            ("bad.data", b"content", "unsupported"),
        ):
            with pytest.raises((ValueError, json.JSONDecodeError, StopIteration)):
                _, records = parse_records(filename, content, selected_format, "fixture")
                list(records)
        # A line or a record that fails its own checks is one rejected row, with the reason that applies, and the
        # records after it are still read: a JSON Lines line that holds no object, a record nested too deeply.
        _, records = parse_records("bad.jsonl", b'[]\n{"title": "after"}', "jsonl", "fixture")
        first, second = list(records)
        assert first == {"__parse_error": "كل سطر في JSON Lines يجب أن يحوي كائنًا", "provenance": {"file_sha256": first["provenance"]["file_sha256"], "row": 1}}
        assert second["title"] == "after"
        nested: object = {"value": 1}
        for _ in range(14):
            nested = {"next": nested}
        _, records = parse_records("deep.json", json.dumps([nested, {"title": "after"}]).encode(), "json", "fixture")
        first, second = list(records)
        assert first["__parse_error"] == "تداخل JSON في السجل يتجاوز 12 مستوى" and first["provenance"]["row"] == 1
        assert second["title"] == "after" and second["provenance"]["row"] == 2


def test_server_stamps_always_carry_six_fraction_digits_so_they_sort_as_text(monkeypatch):
    from socify import timeutils

    whole = datetime(2026, 11, 23, 10, 0, 0, tzinfo=UTC)
    later = datetime(2026, 11, 23, 10, 0, 0, 500000, tzinfo=UTC)
    assert timeutils.iso_stamp(whole) == "2026-11-23T10:00:00.000000Z"
    monkeypatch.setattr(timeutils, "utc_now", lambda: whole)
    assert timeutils.iso_now() == "2026-11-23T10:00:00.000000Z"
    # One width: the earlier moment sorts first as text, as SQLite compares the stored stamps.
    assert sorted([timeutils.iso_stamp(later), timeutils.iso_now()]) == [timeutils.iso_now(), timeutils.iso_stamp(later)]


def test_a_yearless_log_line_read_early_in_january_keeps_last_december(app, monkeypatch):
    from socify import ingestion

    monkeypatch.setattr(ingestion, "utc_now", lambda: datetime(2026, 1, 2, 8, 0, tzinfo=UTC))
    lines = "\n".join(
        [
            "<34>Dec 31 23:00:00 host sshd[1]: Failed password for analyst from 198.51.100.7 port 22 ssh2",
            "<34>Jan  2 07:00:00 host sshd[1]: Failed password for analyst from 198.51.100.7 port 22 ssh2",
        ]
    ).encode()
    options = {"mapping": {}, "source_timezone": "UTC"}
    with app.app_context():
        _, records = parse_records("auth.log", lines, "syslog", "edge", options)
        assert [record["event_time"] for record in records] == ["2025-12-31T23:00:00Z", "2026-01-02T07:00:00Z"]
        # A year the importer declared is taken as it is.
        _, declared = parse_records("auth.log", lines, "syslog", "edge", {**options, "source_year": 2024})
        assert [record["event_time"] for record in declared] == ["2024-12-31T23:00:00Z", "2024-01-02T07:00:00Z"]


def test_a_syslog_priority_is_a_log_line_and_only_event_xml_is_read_as_xml():
    assert _detect_format("stream.log", b"<34>Oct 11 22:14:15 host sshd[1]: Failed password for root\n") == "syslog"
    assert _detect_format("stream.log", b"<165>1 2026-11-23T10:00:00Z host app 1 ID47 - message\n") == "syslog"
    assert _detect_format("stream.log", b"<134>Dec  4 10:00:00 fw CEF:0|Vendor|Product|1.0|100|Blocked|5|src=198.51.100.7\n") == "cef"
    assert _detect_format("stream.log", b'<?xml version="1.0"?><Events></Events>') == "sysmon_xml"
    assert _detect_format("stream.log", b"<Events><Event /></Events>") == "sysmon_xml"


def test_xml_with_a_comment_before_its_root_or_another_root_or_named_xml_is_read_as_xml():
    assert _detect_format("events.xml", b"<!-- exported from the collector -->\n<Events><Event /></Events>") == "sysmon_xml"
    assert _detect_format("stream.log", b"<!-- exported -->\n<Events />") == "sysmon_xml"
    assert _detect_format("events.xml", b"<Records><Record /></Records>") == "sysmon_xml"
    assert _detect_format("events.xml", b"\n\n  <Events/>") == "sysmon_xml"
    # A priority is still a log line, whatever the file is named.
    assert _detect_format("events.xml", b"<34>Oct 11 22:14:15 host sshd[1]: Failed password for root\n") == "syslog"


def test_29_february_without_a_year_is_read_in_the_last_year_that_has_it(app, monkeypatch):
    from socify import ingestion
    from socify.validation import ValidationError

    line = b"<34>Feb 29 10:00:00 host sshd[1]: Failed password for analyst from 198.51.100.7 port 22 ssh2"
    options = {"mapping": {}, "source_timezone": "UTC"}
    monkeypatch.setattr(ingestion, "utc_now", lambda: datetime(2029, 1, 2, 8, 0, tzinfo=UTC))
    with app.app_context():
        [record] = list(parse_records("auth.log", line, "syslog", "edge", options)[1])
        assert record["event_time"] == "2028-02-29T10:00:00Z"
        # The record says which year was taken: last year's, not this year's.
        assert record["raw_payload"]["timestamp_assumption"] == "previous_year_utc"
    assert ingestion._yearless_time("Oct", "19", "10:00:00", None) == ("2028-10-19T10:00:00Z", "previous_year_utc")
    assert ingestion._yearless_time("Jan", "1", "10:00:00", None) == ("2029-01-01T10:00:00Z", "current_year_utc")
    assert ingestion._yearless_time("Feb", "29", "10:00:00", 2024) == ("2024-02-29T10:00:00Z", "declared_year_utc")
    # Refused only when no year tried has the day (never accepted for the leap year it was first read in): the declared
    # year, or this year and the last when none is declared.
    with pytest.raises(ValidationError, match="^تاريخ السطر 29 فبراير، والسنة المعلنة للمصدر ليست كبيسة$"):
        ingestion._yearless_time("Feb", "29", "10:00:00", 2023)
    monkeypatch.setattr(ingestion, "utc_now", lambda: datetime(2027, 3, 1, 8, 0, tzinfo=UTC))
    with pytest.raises(ValidationError, match="^تاريخ السطر 29 فبراير، ولا يقع في هذا العام حتى الآن ولا في العام الماضي؛ حدد سنة المصدر$"):
        ingestion._yearless_time("Feb", "29", "10:00:00", None)


def test_a_year_read_from_last_year_or_declared_is_still_read_in_the_declared_zone(app, monkeypatch):
    from socify import ingestion

    monkeypatch.setattr(ingestion, "utc_now", lambda: datetime(2026, 1, 2, 8, 0, tzinfo=UTC))
    line = b"<34>Dec 31 23:00:00 host sshd[1]: Failed password for analyst from 198.51.100.7 port 22 ssh2"
    with app.app_context():
        for extra, expected in (({}, "2025-12-31T20:00:00"), ({"source_year": 2024}, "2024-12-31T20:00:00")):
            [record] = list(parse_records("auth.log", line, "syslog", "edge", {"mapping": {}, "source_timezone": "Asia/Riyadh", **extra})[1])
            assert str(record["event_time"]).startswith(expected), (extra, record["event_time"])


def test_a_csv_row_is_placed_on_the_line_it_starts_on_and_keeps_its_key(app):
    content = b'title,description\nFirst,plain\n\nSecond,"spans\ntwo lines"\nThird,after\n'
    with app.app_context():
        records = list(parse_records("rows.csv", content, "csv", "fixture")[1])
    # Line 3 is blank and the second record's quoted value runs onto line 5.
    assert [record["provenance"]["row"] for record in records] == [2, 4, 6]
    # The key keeps the record's place among the records, so a file imported before keeps its keys.
    assert [record["idempotency_key"].rsplit(":", 1)[1] for record in records] == ["2", "3", "4"]


def test_due_dates_and_session_cut_offs_are_stamped_with_six_fraction_digits(app, monkeypatch):
    from socify import security
    from socify.autopsy_workflow import _project_due

    whole_hour = datetime(2026, 11, 23, 10, 0, 0, tzinfo=UTC)
    assert _project_due(whole_hour, 3600, {"mode": "24x7", "timezone": "UTC"}) == "2026-11-23T11:00:00.000000Z"
    assert _project_due(whole_hour, 0, {"mode": "24x7", "timezone": "UTC"}) == "2026-11-23T10:00:00.000000Z"
    # A session seen exactly a minute ago, stored with its six digits, is not touched again; compared with a cut-off
    # written without them it sorted before it and was written on every request of that second.
    monkeypatch.setattr(security, "utc_now", lambda: datetime(2026, 11, 23, 10, 1, 0, tzinfo=UTC))

    def no_write():
        raise AssertionError("the session was written again")

    monkeypatch.setattr(security, "get_db", no_write)
    security._touch_session({"id": 1, "last_seen_at": "2026-11-23T10:00:00.000000Z"}, "2026-11-23T10:01:00.000000Z")
