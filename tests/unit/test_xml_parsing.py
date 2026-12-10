"""Every uploaded XML document is parsed one strict way: no document type, no entity, no external
reference. The row estimate once parsed with defusedxml's defaults, which allow a document type."""

import ast
from pathlib import Path

import pytest

from socify.ingestion import _estimated_rows, parse_untrusted_xml
from socify.validation import ValidationError

ROOT = Path(__file__).parents[2]
EVENT = b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID></System></Event>'


@pytest.mark.parametrize(
    "document",
    [
        b"<!DOCTYPE Event [<!ELEMENT Event ANY>]>" + EVENT,
        b'<!DOCTYPE Event SYSTEM "http://example.test/event.dtd">' + EVENT,
        b'<?xml version="1.0"?><!doctype Event [<!ENTITY x "y">]><Event>&x;</Event>',
    ],
)
def test_document_types_and_entities_are_refused_everywhere(document):
    with pytest.raises(ValidationError):
        parse_untrusted_xml(document)
    with pytest.raises(ValidationError):
        _estimated_rows("sysmon_xml", document)


def test_plain_events_are_read_and_counted():
    assert parse_untrusted_xml(EVENT).tag.endswith("Event")
    assert _estimated_rows("sysmon_xml", b"<Events>" + EVENT * 3 + b"</Events>") == 3


def test_no_other_module_parses_xml_on_its_own():
    calls = []
    for path in sorted((ROOT / "socify").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) in {"fromstring", "parse", "iterparse", "XMLParser"}:
                owner = getattr(node.func.value, "id", "") if isinstance(node.func, ast.Attribute) else ""
                if owner in {"ElementTree", "ET", "etree", "minidom"}:
                    calls.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert calls == ["socify/ingestion.py:" + str(_line_of_helper())]


def _line_of_helper() -> int:
    source = (ROOT / "socify" / "ingestion.py").read_text(encoding="utf-8").splitlines()
    start = next(index for index, line in enumerate(source) if line.startswith("def parse_untrusted_xml("))
    return next(index + 1 for index in range(start, len(source)) if "ElementTree.fromstring(" in source[index])


def test_a_document_that_is_not_well_formed_is_refused_in_a_sentence_with_the_line_it_stopped_at():
    with pytest.raises(ValidationError) as refused:
        parse_untrusted_xml(b"<Events>\n<Event><System>\n</Events>")
    assert refused.value.public_message == "مستند XML غير صالح" and refused.value.row == 3


def test_a_windows_event_the_parser_refuses_is_one_rejected_record_and_the_next_is_read(monkeypatch):
    from socify import windows_logon
    from socify.ingestion import _sysmon_xml_records

    def refuse(event_id, data, hostname):
        raise ValidationError("حقل في سجل المستشعر غير صالح أو أطول من المسموح")

    monkeypatch.setattr(windows_logon, "logon_context", refuse)
    document = (
        b"<Events>"
        b"<Event><System><EventID>4624</EventID><Channel>Security</Channel><Computer>dc-01</Computer></System><EventData/></Event>"
        b'<Event><System><EventID>1</EventID><Computer>ws-01</Computer></System><EventData><Data Name="Image">cmd.exe</Data></EventData></Event>'
        b"</Events>"
    )
    refused, read = list(_sysmon_xml_records(document, "lab", "digest"))
    assert refused["__parse_error"] == "حقل في سجل المستشعر غير صالح أو أطول من المسموح" and refused["provenance"]["row"] == 1
    assert read["event_type"] == "sysmon_1" and read["provenance"]["row"] == 2
