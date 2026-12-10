import binascii
import csv
import hashlib
import io
import json
import re
import sqlite3
import struct
import tempfile
import uuid
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from defusedxml import ElementTree
from flask import current_app, jsonify, request

from .api_contract import identifier, integer, text, upload
from .audit import record_audit
from .autopsy_pipeline import activate_import, job_visible
from .db import get_db, inserted_id, transaction
from .events import ingest_event
from .file_names import evidence_filename
from .operational import case_visible
from .schema import public_id
from .security import (
    actor_id,
    current_user,
    decrypt_bytes,
    encrypt_bytes,
    error_response,
    has_permission,
    require_permission,
    workspace_id,
)
from .telemetry import sha256_from_hashes
from .timeutils import iso_now, iso_stamp, utc_now
from .validation import ValidationError, ascii_integer, public_error_message, replace_unpaired_surrogates

IMPORT_CHUNK_SIZE = 100
# The longest line a text import may hold (_decode and the readers check it); a CSV value may be as long as that line.
MAX_LINE_BYTES = 1048576
# The CSV reader refuses a value over 128 KiB by default, which would end the reading of a file every other check
# accepts. The limit is the process's, not a reader's, so it is set once, when the importer is loaded.
csv.field_size_limit(MAX_LINE_BYTES)

SYSLOG_5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+(?P<timestamp>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<proc>\S+)\s+(?P<msgid>\S+)\s+(?:-|\[[^]]*\])\s*+(?P<message>.*)$"
)
SYSLOG_3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<app>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
WEB_LOG = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>[^"\s]+)"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?$'
)
AUTH_LOG = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<service>[\w-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)


def _depth(value: object, level: int = 0) -> int:
    if level > 20:
        return level
    if isinstance(value, dict):
        return max([level] + [_depth(item, level + 1) for item in value.values()])
    if isinstance(value, list):
        return max([level] + [_depth(item, level + 1) for item in value])
    return level


SYSLOG_PRIORITY = re.compile(rb"<[0-9]{1,3}>")


def _detect_format(filename: str, content: bytes) -> str:
    if content[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}:
        return "pcapng" if content[:4] == b"\x0a\x0d\x0d\x0a" else "pcap"
    suffix = Path(filename).suffix.lower()
    sample = content[:4096].lstrip()
    if sample.startswith(b"\xef\xbb\xbf"):
        sample = sample[3:].lstrip()
    if sample.startswith(b"ElfFile\x00"):
        return "evtx"
    if sample.startswith(b"#separator"):
        return "zeek_tsv"
    # A syslog line starts with its priority in angle brackets ("<34>", RFC 3164 and 5424), as CEF over syslog does:
    # that is a log line, not XML. Anything else that opens with a tag is XML (a declaration, a comment before the root,
    # an Event(s) element or another root), as is a file named .xml.
    if SYSLOG_PRIORITY.match(sample):
        return "cef" if b"CEF:" in sample.split(b"\n", 1)[0] else "syslog"
    if suffix == ".xml" or sample.startswith(b"<"):
        return "sysmon_xml"
    if suffix in {".jsonl", ".ndjson"} and sample.startswith(b"{"):
        return "jsonl"
    if sample.startswith(b"{"):
        try:
            json.loads(content)
        except (ValueError, RecursionError):
            # The first line that holds anything: a file may open with a blank line, which JSON Lines skips.
            first = next((line for line in content.splitlines() if line.strip()), b"")
            try:
                if isinstance(json.loads(first), dict):
                    return "jsonl"
            except ValueError:
                pass
    if suffix == ".json" or sample.startswith((b"[", b"{")):
        return "json"
    text = sample.decode("utf-8", errors="ignore")
    first_line = text.splitlines()[0] if text.splitlines() else ""
    if suffix == ".cef" or "CEF:0|" in first_line or "CEF:1|" in first_line:
        return "cef"
    if WEB_LOG.match(first_line):
        return "web"
    if AUTH_LOG.match(first_line) and "sshd" in text:
        return "linux_auth"
    if suffix == ".csv" and any(value in first_line for value in (",", ";", "\t", "|")):
        return "csv"
    return "syslog"


def _decode(content: bytes) -> str:
    if b"\x00" in content[:4096]:
        raise ValidationError("الملف يحوي محتوى ثنائيًا لا تقبله الصيغة النصية المختارة")
    if any(len(line) > 1048576 for line in content.splitlines()):
        raise ValidationError("في الملف سطر يتجاوز 1 MiB")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError("يجب أن يكون ترميز الملف UTF-8") from exc


def reserved_source(value: object) -> bool:
    """Whether ``value`` names the detector's own events (rules_engine, in any letter case), which detection, the graph and
    the watchlist scan leave out: a log row or an import label may not claim it."""
    return isinstance(value, str) and value.strip().lower() == "rules_engine"


def _own_source(value: object, label: str) -> str:
    """The device or product a row names as its source, kept as the event's source; the import's label when the row names
    none, names one longer than a stored source may be (the full value stays in the row's raw data), or claims the
    detector's reserved name."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > 100 or reserved_source(value):
        return label
    return value


def _record_from_mapping(record: dict[str, Any], row_number: int, source_name: str, content_hash: str) -> dict[str, Any]:
    if _depth(record) > 12:
        raise ValidationError("تداخل JSON في السجل يتجاوز 12 مستوى")
    from .telemetry import profile

    raw = dict(record)
    telemetry = profile(record)
    record = {**record, **telemetry}
    event_time = record.get("event_time", record.get("timestamp", record.get("time", iso_now())))
    event_type = record.get("event_type", record.get("category", "imported_event"))
    title = record.get("title", str(event_type).replace("_", " ").title())
    # The record's own reference, by any of its usual names (an event ID is never the stored public ID: socify.events).
    reference = record.get("external_id", record.get("id", record.get("event_id")))
    return {
        **record,
        "source": _own_source(record.get("source"), source_name),
        "source_type": str(record.get("source_type") or "import"),
        "severity": str(record.get("severity") or "medium").lower(),
        "category": str(record.get("category") or event_type),
        "event_type": str(event_type),
        "title": str(title),
        "description": str(record.get("description") or ""),
        "event_time": event_time,
        "raw_payload": raw,
        "external_id": str(reference) if reference is not None else f"row-{row_number}",
        "idempotency_key": f"import:{content_hash}:{row_number}",
        "parser_version": telemetry.get("parser_version", "socify-import-2"),
        "provenance": {"file_sha256": content_hash, "row": row_number, "format": "structured"},
    }


def _parse_error_record(error: ValueError, content_hash: str, row: int) -> dict[str, Any]:
    """A record its parser refused, yielded in its place so the next one is read: one bad record never ends the import.
    It is stored as a rejected row at its line (or its item, where there are no lines) with the parser's own sentence."""
    return {
        "__parse_error": public_error_message(error, "صياغة السجل غير صالحة"),
        "provenance": {"file_sha256": content_hash, "row": _error_row(error) or row},
    }


def _structured_records(record, row_number, source_name, content_hash):
    """The records one JSON object holds (an osquery result holds one per row). A record that fails its own checks (too
    deeply nested, refused by a sensor's profile, an osquery result that is not valid) is yielded as a parse error at its
    row, and the records after it are still read."""
    from .telemetry import osquery_rows

    try:
        if _depth(record) > 12:
            raise ValidationError("تداخل JSON في السجل يتجاوز 12 مستوى")
        rows = osquery_rows(record)
    except ValueError as exc:
        yield _parse_error_record(exc, content_hash, row_number)
        return
    if rows is None:
        try:
            parsed = _record_from_mapping(record, row_number, source_name, content_hash)
        except ValueError as exc:
            parsed = _parse_error_record(exc, content_hash, row_number)
        yield parsed
        return
    for index, (row, pointer) in enumerate(rows):
        try:
            parsed = _record_from_mapping(row, row_number, source_name, content_hash)
        except ValueError as exc:
            refused = _parse_error_record(exc, content_hash, row_number)
            refused["provenance"]["row_pointer"] = pointer
            yield refused
            continue
        parsed["idempotency_key"] += f":{index}"
        parsed["provenance"]["row_pointer"] = pointer
        yield parsed


def _zeek_number(convert: Callable[[str], Any], value: str, line_number: int) -> Any:
    try:
        return convert(value)
    except ValueError as exc:
        raise ValidationError("قيمة رقمية في Zeek غير صالحة", row=line_number) from exc


def _zeek_records(text, source_name, content_hash):
    separator = "\t"
    fields: list[str] = []
    types: list[str] = []
    unset, empty = "-", "(empty)"

    def unescape(value):
        return re.sub(r"\\x([0-9a-fA-F]{2})", lambda match: chr(int(match[1], 16)), value)

    for line_number, line in enumerate(text.splitlines(), 1):
        if line.startswith("#separator "):
            separator = unescape(line.partition(" ")[2])
            if len(separator) != 1 or separator in "\r\n\x00":
                raise ValidationError("فاصل Zeek المعلن في الملف غير صالح")
            continue
        if line.startswith("#"):
            name, _, value = line.partition(separator)
            if name == "#fields":
                fields = value.split(separator)
                types = []
                if len(fields) > 200 or len(set(fields)) != len(fields):
                    raise ValidationError("ترويسة حقول Zeek غير صالحة: تتجاوز 200 حقل أو تكرر حقلًا")
            elif name == "#types":
                types = value.split(separator)
            elif name == "#unset_field":
                unset = value
            elif name == "#empty_field":
                empty = value
            continue
        if not line.strip():
            continue
        values = line.split(separator)
        # A row that does not match the header is a fault of the file's structure: the reading ends there. A value the
        # row holds that its type refuses (or a record a sensor's profile refuses) rejects that row alone.
        if not fields or len(fields) != len(types) or len(values) != len(fields):
            raise ValidationError("سطر Zeek لا يطابق ترويستي الحقول والأنواع", row=line_number)
        record: dict[str, Any] = {}
        try:
            for key, kind, value in zip(fields, types, values, strict=True):
                if value == unset:
                    record[key] = None
                elif value == empty:
                    record[key] = ""
                elif kind in {"time", "interval", "double"}:
                    record[key] = _zeek_number(float, value, line_number)
                elif kind in {"count", "int", "port"}:
                    record[key] = _zeek_number(int, value, line_number)
                elif kind == "bool":
                    if value not in {"T", "F"}:
                        raise ValidationError("قيمة منطقية في Zeek غير صالحة؛ المقبول T أو F", row=line_number)
                    record[key] = value == "T"
                else:
                    record[key] = unescape(value)
            parsed = _record_from_mapping(record, line_number, source_name, content_hash)
        except ValueError as exc:
            yield _parse_error_record(exc, content_hash, line_number)
            continue
        parsed["provenance"]["format"] = "zeek_tsv"
        yield parsed


def _csv_records(text: str, source_name: str, content_hash: str, delimiter: str = ",") -> Iterator[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    if (
        not reader.fieldnames
        or len(reader.fieldnames) > 200
        or len(set(reader.fieldnames)) != len(reader.fieldnames)
        or any(not field.strip() for field in reader.fieldnames)
    ):
        raise ValidationError("يلزم أن يبدأ ملف CSV بسطر عناوين من 200 عمود على الأكثر، بلا اسم فارغ أو مكرر")
    # Where the values of a row longer than its header are kept: a name no column of this file uses.
    extra_key = "extra_values"
    while extra_key in reader.fieldnames:
        extra_key = f"_{extra_key}"
    for ordinal, record in enumerate(reader, 2):
        # The record's key keeps its place among the records (an import of the same file stores nothing twice, as it
        # always did); its provenance names the line it starts on, where a rejected row is reported. The reader counts
        # every line it read (blank ones it skips, and each line of a quoted value that spans several), so the record
        # ends on reader.line_num and starts as many lines earlier as its values hold line breaks.
        breaks = sum(str(value).count("\n") for value in _csv_values(record))
        # The reader keeps the values past the header's last column under the key None, which no event can be stored or
        # serialised with. Empty ones (a delimiter closing every line, common in exports) are dropped; any others are kept
        # under a named key, so the row is stored with everything it held.
        extra = record.pop(None, None)
        values: dict[str, Any] = dict(record)
        if extra and any(str(item).strip() for item in extra):
            values[extra_key] = list(extra)
        try:
            parsed = _record_from_mapping(values, ordinal, source_name, content_hash)
        except ValueError as exc:
            # A row whose values its checks refuse is rejected alone; a fault of the file's structure (csv.Error, raised
            # by the reader) still ends the reading.
            yield _parse_error_record(exc, content_hash, reader.line_num - breaks)
            continue
        parsed["provenance"]["row"] = reader.line_num - breaks
        yield parsed


def _csv_values(record: dict[str | None, Any]) -> Iterator[Any]:
    """Every value of a CSV row, the extra fields of a row longer than its header included (kept as a list)."""
    for value in record.values():
        if isinstance(value, list):
            yield from value
        elif value is not None:
            yield value


def _json_records(text: str, source_name: str, content_hash: str, json_lines: bool) -> Iterator[dict[str, Any]]:
    if json_lines:
        # Each line is one record: a line that is not JSON, not an object, or whose record fails its own checks is one
        # rejected row with the reason that applies, and the next line is read.
        for row_number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            if len(line.encode()) > 1048576:
                raise ValidationError("في الملف سطر يتجاوز 1 MiB", row=row_number)
            try:
                value = json.loads(line)
            except (ValueError, RecursionError):
                yield {"__parse_error": "سطر JSON غير صالح", "provenance": {"file_sha256": content_hash, "row": row_number}}
                continue
            if not isinstance(value, dict):
                yield {"__parse_error": "كل سطر في JSON Lines يجب أن يحوي كائنًا", "provenance": {"file_sha256": content_hash, "row": row_number}}
                continue
            yield from _structured_records(value, row_number, source_name, content_hash)
        return
    try:
        value = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValidationError("مستند JSON غير صالح") from exc
    records = value if isinstance(value, list) else [value]
    if not all(isinstance(item, dict) for item in records):
        raise ValidationError("يجب أن يحوي ملف JSON كائنًا أو مصفوفة كائنات")
    for row_number, record in enumerate(records, 1):
        yield from _structured_records(record, row_number, source_name, content_hash)


def _priority_severity(priority: int) -> str:
    numeric = priority % 8
    if numeric <= 2:
        return "critical"
    if numeric == 3:
        return "high"
    if numeric == 4:
        return "medium"
    return "low"


class LineFormatError(ValidationError):
    """A line of a text log that is not in the file's format at all, as opposed to a line in the format whose values are
    wrong (an impossible date, say)."""


def _error_row(error: BaseException) -> int | None:
    """The line (or record) of the file a refusal names beside its message (socify.validation.ValidationError.row)."""
    row = error.row if isinstance(error, ValidationError) else None
    return row if type(row) is int and row > 0 else None


def _text_lines(text: str, content_hash: str, parse_line) -> Iterator[dict[str, Any]]:
    """The records of a line-based text log, one per non-blank line. A line that cannot be read is yielded as a parse
    error with its row number (the same shape a JSON-lines row takes) and the next line is read: one bad line never ends
    the import. Only a first line that is not in the format at all fails the whole file, as a file in another format
    always has: the format is detected from that same first line, and a wrong format is one error, not a rejected row
    for every line."""
    matched = False
    for row_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = parse_line(line, row_number)
        except LineFormatError as exc:
            if not matched:
                raise
            yield {"__parse_error": exc.public_message, "provenance": {"file_sha256": content_hash, "row": row_number}}
            continue
        except ValueError as exc:
            matched = True
            yield {
                "__parse_error": public_error_message(exc, "تعذرت قراءة السطر"),
                "provenance": {"file_sha256": content_hash, "row": row_number},
            }
            continue
        matched = True
        yield record


# A year with 29 February, to read a timestamp that carries no year before the real one is applied.
LEAP_YEAR = 2000
# Where a yearless timestamp's year came from, recorded with its record as timestamp_assumption: this year, the year
# before, or the year the importer declared. Each is read again as a time in the declared zone (_mapped_records).
YEARLESS_ASSUMPTIONS = ("current_year_utc", "previous_year_utc", "declared_year_utc")


def _yearless_time(month: str, day: str, clock: str, year: int | None) -> tuple[str, str]:
    """A timestamp written without its year (RFC 3164 syslog, Linux auth logs), and where its year came from
    (YEARLESS_ASSUMPTIONS). It is read against a leap year first, so 29 February parses whatever year it is today.

    A declared ``year`` is taken as it is, and a day it does not have is refused. Without one it takes this year, unless
    that puts it more than a day in the future or this year has no such day; then the year before: a log read on
    2 January still holds the lines of 31 December, which belong to last year, not to the coming December, and its
    29 February lines belong to last year's when this year has none. A day of margin covers a source clock ahead of UTC.
    A day no year tried has is refused; only 29 February can be one, since every other day is in every year."""
    moment = datetime.strptime(f"{LEAP_YEAR} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    now = utc_now()
    candidates = [(year, "declared_year_utc")] if year is not None else [(now.year, "current_year_utc"), (now.year - 1, "previous_year_utc")]
    for candidate, assumption in candidates:
        try:
            placed = moment.replace(year=candidate)
        except ValueError:
            continue
        if assumption == "current_year_utc" and placed.replace(tzinfo=UTC) > now + timedelta(days=1):
            continue
        return placed.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z"), assumption
    if year is not None:
        raise ValidationError("تاريخ السطر 29 فبراير، والسنة المعلنة للمصدر ليست كبيسة")
    raise ValidationError("تاريخ السطر 29 فبراير، ولا يقع في هذا العام حتى الآن ولا في العام الماضي؛ حدد سنة المصدر")


def _syslog_records(text: str, source_name: str, content_hash: str, year: int | None) -> Iterator[dict[str, Any]]:
    return _text_lines(text, content_hash, lambda line, row_number: _syslog_line(line, row_number, source_name, content_hash, year))


def _syslog_line(line: str, row_number: int, source_name: str, content_hash: str, year: int | None) -> dict[str, Any]:
    match = SYSLOG_5424.match(line)
    if match:
        values = match.groupdict()
        return _record_from_mapping(
            {
                "source": source_name,
                "source_type": "syslog",
                "event_time": values["timestamp"],
                "hostname": values["host"],
                "process_name": values["app"],
                "severity": _priority_severity(int(values["pri"])),
                "event_type": "syslog",
                "title": f"{values['app']} syslog event",
                "description": values["message"],
                "raw_message": line,
            },
            row_number,
            source_name,
            content_hash,
        )
    legacy = SYSLOG_3164.match(line)
    if not legacy:
        raise LineFormatError("السطر ليس سجل syslog بصيغة RFC 3164 أو RFC 5424", row=row_number)
    values = legacy.groupdict()
    event_time, assumption = _yearless_time(values["month"], values["day"], values["time"], year)
    return _record_from_mapping(
        {
            "source": source_name,
            "source_type": "syslog",
            "event_time": event_time,
            "hostname": values["host"],
            "process_name": values["app"],
            "severity": _priority_severity(int(values["pri"])),
            "event_type": "syslog",
            "title": f"{values['app']} syslog event",
            "description": values["message"],
            "raw_message": line,
            "timestamp_assumption": assumption,
        },
        row_number,
        source_name,
        content_hash,
    )


def _web_records(text: str, source_name: str, content_hash: str) -> Iterator[dict[str, Any]]:
    return _text_lines(text, content_hash, lambda line, row_number: _web_line(line, row_number, source_name, content_hash))


def _web_line(line: str, row_number: int, source_name: str, content_hash: str) -> dict[str, Any]:
    match = WEB_LOG.match(line)
    if not match:
        raise LineFormatError("السطر ليس سجل وصول Apache أو Nginx بالصيغة المجمّعة", row=row_number)
    values = match.groupdict()
    event_time = datetime.strptime(values["time"], "%d/%b/%Y:%H:%M:%S %z").isoformat()
    status = int(values["status"])
    severity = "high" if status >= 500 else "medium" if status >= 400 else "low"
    return _record_from_mapping(
        {
            "source": source_name,
            "source_type": "web",
            "event_time": event_time,
            "source_ip": values["ip"],
            "username": None if values["user"] == "-" else values["user"],
            "http_status": status,
            "action": values["method"],
            "event_type": "web_request",
            "category": "web",
            "severity": severity,
            "title": f"{values['method']} {values['path']}",
            "description": line,
            "path": values["path"],
            "user_agent": values.get("agent"),
        },
        row_number,
        source_name,
        content_hash,
    )


def _auth_records(text: str, source_name: str, content_hash: str, year: int | None) -> Iterator[dict[str, Any]]:
    return _text_lines(text, content_hash, lambda line, row_number: _auth_line(line, row_number, source_name, content_hash, year))


def _auth_line(line: str, row_number: int, source_name: str, content_hash: str, year: int | None) -> dict[str, Any]:
    match = AUTH_LOG.match(line)
    if not match:
        raise LineFormatError("السطر ليس سجل مصادقة Linux مدعومًا", row=row_number)
    values = match.groupdict()
    message = values["message"]
    failed = "failed password" in message.casefold() or "authentication failure" in message.casefold()
    ip_match = re.search(r"\b(?:from\s+|rhost=)([0-9a-fA-F:.]+)", message)
    user_match = re.search(r"(?:for invalid user|for|user=)(?:\s*)?([\w.@-]+)", message)
    event_time, assumption = _yearless_time(values["month"], values["day"], values["time"], year)
    return _record_from_mapping(
        {
            "source": source_name,
            "source_type": "linux_auth",
            "event_time": event_time,
            "hostname": values["host"],
            "process_name": values["service"],
            "source_ip": ip_match.group(1) if ip_match else None,
            "username": user_match.group(1) if user_match else None,
            "action": "login",
            "outcome": "failed" if failed else "success",
            "event_type": "failed_login" if failed else "authentication",
            "category": "authentication",
            "severity": "medium" if failed else "low",
            "title": "Failed Linux login" if failed else "Linux authentication",
            "description": message,
            "timestamp_assumption": assumption,
        },
        row_number,
        source_name,
        content_hash,
    )


def _cef_extension(text: str) -> dict[str, str]:
    """Scan disjoint words for keys, then slice each value exactly once."""
    result: dict[str, str] = {}
    previous: tuple[str, int] | None = None
    for match in re.finditer(r"\S+", text):
        key, separator, _ = match.group().partition("=")
        if not separator or not key or not ("a" <= key[0] <= "z" or "A" <= key[0] <= "Z"):
            continue
        if any(not ("a" <= char <= "z" or "A" <= char <= "Z" or "0" <= char <= "9" or char in "_.-") for char in key):
            continue
        if previous is not None:
            result[previous[0]] = text[previous[1] : match.start()].replace("\\=", "=").strip()
        previous = key, match.start() + len(key) + 1
    if previous is not None:
        result[previous[0]] = text[previous[1] :].replace("\\=", "=").strip()
    return result


def _cef_records(text: str, source_name: str, content_hash: str) -> Iterator[dict[str, Any]]:
    return _text_lines(text, content_hash, lambda line, row_number: _cef_line(line.strip(), row_number, source_name, content_hash))


def _cef_line(line: str, row_number: int, source_name: str, content_hash: str) -> dict[str, Any]:
    cef_idx = line.find("CEF:")
    if cef_idx < 0:
        raise LineFormatError("السطر ليس سجل CEF صالحًا", row=row_number)
    cef_body = line[cef_idx:]
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    ext_start = len(cef_body)
    for idx, ch in enumerate(cef_body):
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "|" and len(parts) < 7:
            parts.append("".join(buf))
            buf = []
            if len(parts) == 7:
                ext_start = idx + 1
                break
        else:
            buf.append(ch)
    if len(parts) < 7:
        raise LineFormatError("ترويسة CEF في السطر ناقصة", row=row_number)
    _, vendor, product, _version, sig_id, name, sev_raw = parts
    ext_str = cef_body[ext_start:].strip()
    ext = _cef_extension(ext_str)
    try:
        sev_num = int(sev_raw)
        severity = "critical" if sev_num >= 9 else "high" if sev_num >= 7 else "medium" if sev_num >= 4 else "low"
    except ValueError:
        sev_lower = sev_raw.strip().lower()
        severity = sev_lower if sev_lower in {"critical", "high", "medium", "low"} else "medium"
    src_ip = ext.get("src") or ext.get("c6a2")
    dst_ip = ext.get("dst") or ext.get("c6a3")
    user = ext.get("suser") or ext.get("duser")
    host = ext.get("dvchost") or ext.get("shost") or ext.get("dhost")
    proc = ext.get("sproc") or ext.get("dproc") or ext.get("fname")
    msg_parts = list(dict.fromkeys(p for p in (ext.get("msg"), ext.get("request"), ext.get("cs1")) if p))
    msg = " | ".join(msg_parts) if msg_parts else f"{vendor} {product}: {name}"
    return _record_from_mapping(
        {
            "source": source_name,
            "source_type": "cef",
            "event_time": ext.get("rt") or iso_now(),
            "hostname": host,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "username": user,
            "process_name": proc,
            "action": ext.get("act"),
            "outcome": ext.get("outcome"),
            "severity": severity,
            "category": ext.get("cat") or "security",
            "event_type": f"cef_{re.sub(r'[^A-Za-z0-9_.-]+', '_', sig_id)[:60]}",
            "title": name or f"CEF {sig_id}",
            "description": msg,
            "raw_payload": {"vendor": vendor, "product": product, "signature_id": sig_id, **ext},
        },
        row_number,
        source_name,
        content_hash,
    )


def parse_untrusted_xml(content: bytes):
    """Every uploaded XML document is parsed here, one way: no document type, no entity, no external reference."""
    upper = content[:8192].upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValidationError("تعريفات نوع المستند والكيانات غير مسموحة في XML")
    try:
        return ElementTree.fromstring(content, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except ElementTree.ParseError as exc:
        # Not a ValueError: refused here in a sentence a person can read, wherever the document came from (a file, a
        # pushed batch, a pulled one), and with the line the parser stopped at.
        line = exc.position[0] if isinstance(getattr(exc, "position", None), tuple) else None
        raise ValidationError("مستند XML غير صالح", row=line if type(line) is int and line > 0 else None) from exc


def _sysmon_xml_records(content: bytes, source_name: str, content_hash: str, first_row: int = 1) -> Iterator[dict[str, Any]]:
    """The events of a Windows event XML document, one record per Event element, numbered from first_row (an EVTX file
    passes each record's own number, so its provenance, reference and key follow the record, not the document)."""
    root = parse_untrusted_xml(content)
    events = [root] if root.tag.endswith("Event") else [item for item in root.iter() if item.tag.endswith("Event")]
    windows_map: dict[str, tuple[str, str, str, str | None, str | None]] = {
        "4625": ("failed_login", "authentication", "high", "login", "failed"),
        "4624": ("authentication", "authentication", "low", "login", "success"),
        "4688": ("windows_4688", "windows", "medium", "process_create", None),
        "1102": ("windows_1102", "windows", "critical", "audit_clear", "success"),
        "4720": ("windows_4720", "windows", "medium", "user_create", "success"),
        "4728": ("windows_4728", "windows", "high", "group_add", "success"),
        "4732": ("windows_4732", "windows", "high", "group_add", "success"),
        "4756": ("windows_4756", "windows", "high", "group_add", "success"),
        "4698": ("windows_4698", "windows", "high", "task_create", "success"),
        "7045": ("windows_7045", "windows", "high", "service_install", "success"),
    }
    for row_number, event in enumerate(events, first_row):
        system: dict[str, str] = {}
        event_data: dict[str, str] = {}
        for item in event.iter():
            local = item.tag.rsplit("}", 1)[-1]
            if local in {"EventID", "Computer", "TimeCreated", "Channel"}:
                system[local] = item.attrib.get("SystemTime", item.text or "")
            if local == "Data":
                event_data[item.attrib.get("Name", f"field_{len(event_data)}")] = item.text or ""
        event_id = (system.get("EventID") or "unknown").strip()
        channel = (system.get("Channel") or "").strip().lower()
        is_win_sec = ("security" in channel or "system" in channel) and "sysmon" not in channel
        cmd_line = event_data.get("CommandLine") or event_data.get("TaskContent") or ""
        proc_name = event_data.get("Image") or event_data.get("NewProcessName") or event_data.get("ServiceFileName")
        parent_proc = event_data.get("ParentImage") or event_data.get("ParentProcessName")
        raw_ip = event_data.get("SourceIp") or event_data.get("IpAddress") or event_data.get("ClientAddress")
        src_ip = None if raw_ip in (None, "", "-") else raw_ip
        raw_user = event_data.get("User") or event_data.get("TargetUserName") or event_data.get("SubjectUserName")
        username = None if raw_user in (None, "", "-") else raw_user
        if is_win_sec and event_id in windows_map:
            ev_type, ev_cat, ev_sev, ev_act, ev_out = windows_map[event_id]
            src_type = "windows"
            ev_title = f"Windows Event {event_id}"
        else:
            ev_type = f"sysmon_{event_id}" if not is_win_sec else f"windows_{event_id}"
            ev_cat = "windows"
            ev_sev = "medium"
            ev_act = None
            ev_out = None
            src_type = "windows" if is_win_sec else "sysmon"
            ev_title = f"Windows Event {event_id}" if is_win_sec else f"Sysmon Event {event_id}"
        desc_parts = [p for p in (event_data.get("RuleName"), cmd_line, event_data.get("ServiceName"), event_data.get("TaskName")) if p]
        record = {
            "source": source_name,
            "source_type": src_type,
            "event_time": system.get("TimeCreated") or None,
            "hostname": system.get("Computer"),
            "event_type": ev_type,
            "category": ev_cat,
            "severity": ev_sev,
            "title": ev_title,
            "description": " | ".join(desc_parts) if desc_parts else "Imported Windows/Sysmon event",
            "process_name": proc_name,
            "parent_process": parent_proc,
            "command_line": cmd_line or None,
            "source_ip": src_ip,
            "destination_ip": event_data.get("DestinationIp"),
            "username": username,
            # Sysmon writes every hash it computed as one labelled value ("SHA256=...,IMPHASH=..."): the event's file hash is
            # the SHA-256 it names, and the labelled value is kept whole as the rule field hashes.
            "file_hash": sha256_from_hashes(event_data.get("Hashes")),
            "action": ev_act,
            "outcome": ev_out,
            "raw_payload": event_data,
        }
        logon_fields: dict[str, Any] = {}
        try:
            if channel == "security" and event_id in {"4624", "4625"}:
                from .windows_logon import logon_context

                context = logon_context(event_id, event_data, system.get("Computer"))
                logon_fields = context.pop("normalized_fields")
                record.update(context)
            parsed = _record_from_mapping(record, row_number, source_name, content_hash)
        except ValueError as exc:
            yield _parse_error_record(exc, content_hash, row_number)
            continue
        hashes = event_data.get("Hashes")
        if isinstance(hashes, str) and hashes.strip():
            logon_fields["hashes"] = hashes.strip()
        if logon_fields:
            parsed["normalized_fields"] = logon_fields
        yield parsed


def _evtx_records(content: bytes, source_name: str, content_hash: str) -> Iterator[dict[str, Any]]:
    try:
        from Evtx.BinaryParser import BinaryParserException
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise ValueError("EVTX parser is not installed") from exc
    with tempfile.TemporaryDirectory() as tmp_dir:
        evtx_path = Path(tmp_dir) / "import.evtx"
        evtx_path.write_bytes(content)
        try:
            with Evtx(str(evtx_path)) as log:
                for row_number, record in enumerate(log.records(), 1):
                    xml = record.xml().encode()
                    # Each record is its own document holding one event: numbered by its place in the file, so every
                    # record has its own provenance row, reference and key (a case keeps one event per row).
                    yield from list(_sysmon_xml_records(xml, source_name, content_hash, first_row=row_number))
        except ValidationError:
            raise
        except (BinaryParserException, struct.error, KeyError, IndexError, OSError, ValueError) as exc:
            # The library reads the file lazily and reports a damaged or cut file (shorter than its header, a broken
            # chunk or record) with its own exceptions, none of them a ValueError. The records read before the damage are
            # kept; the rest is reported as one parse error.
            raise ValidationError("ملف EVTX تالف أو ناقص") from exc


def parse_records(
    filename: str, content: bytes, selected_format: str | None, source_name: str, options: dict[str, Any] | None = None
) -> tuple[str, Iterable[dict[str, Any]]]:
    if len(content) > int(current_app.config["MAX_CONTENT_LENGTH"]):
        raise ValidationError("الملف يتجاوز حد الرفع المضبوط")
    content_hash = hashlib.sha256(content).hexdigest()
    options = options or {}
    format_name = selected_format or "auto"
    if format_name == "auto":
        format_name = _detect_format(filename, content)
    if format_name in {"pcap", "pcapng"}:
        from .packet_ingestion import packet_records

        return format_name, _mapped_records(packet_records(content, source_name, int(current_app.config["MAX_IMPORT_ROWS"]) + 1), options, source_name)
    if format_name == "evtx":
        return format_name, _mapped_records(_evtx_records(content, source_name, content_hash), options, source_name)
    if format_name in {"sysmon_xml", "xml"}:
        return "sysmon_xml", _mapped_records(_sysmon_xml_records(content, source_name, content_hash), options, source_name)
    encoding = options.get("encoding", "utf-8-sig")
    if encoding != "utf-8-sig":
        try:
            text = content.decode(encoding)
        except UnicodeError as exc:
            raise ValidationError("ترميز الملف لا يطابق الترميز المختار") from exc
        if "\x00" in text or any(len(line.encode()) > 1048576 for line in text.splitlines()):
            raise ValidationError("الملف يحوي محتوى ثنائيًا أو سطرًا يتجاوز 1 MiB")
    else:
        text = _decode(content)
    if format_name == "csv":
        records = _csv_records(text, source_name, content_hash, options.get("delimiter", ","))
        return format_name, _mapped_records(records, options, source_name)
    if format_name == "zeek_tsv":
        return format_name, _mapped_records(_zeek_records(text, source_name, content_hash), options, source_name)
    if format_name in {"jsonl", "ndjson"}:
        return "jsonl", _mapped_records(_json_records(text, source_name, content_hash, True), options, source_name)
    if format_name == "json":
        return format_name, _mapped_records(_json_records(text, source_name, content_hash, False), options, source_name)
    # A timestamp written without its year takes the year the importer declared, else the latest year that does not put
    # it in the future (_yearless_time).
    year = int(options["source_year"]) if options.get("source_year") is not None else None
    if format_name == "syslog":
        return format_name, _mapped_records(_syslog_records(text, source_name, content_hash, year), options, source_name)
    if format_name == "cef":
        return format_name, _mapped_records(_cef_records(text, source_name, content_hash), options, source_name)
    if format_name == "web":
        return format_name, _mapped_records(_web_records(text, source_name, content_hash), options, source_name)
    if format_name == "linux_auth":
        return format_name, _mapped_records(_auth_records(text, source_name, content_hash, year), options, source_name)
    raise ValidationError("الصيغة المختارة غير مدعومة")


def _readable_record(record: dict[str, Any]) -> dict[str, Any]:
    """A parsed record with every unpaired surrogate (a JSON escape for half of a pair, as a field cut in the middle of an
    emoji leaves it) replaced with U+FFFD, and the count kept in its provenance as ``characters_replaced``. No text
    column, hash or page can encode such a character, and refusing the record (or, for a pushed batch, the whole
    batch a collector then sends again) for it would lose every log line behind it. The count is of the characters as
    sent: those of the raw payload when the record keeps one, not again those of the fields read from it."""
    readable, replaced = replace_unpaired_surrogates(record)
    if replaced:
        sent = replace_unpaired_surrogates(record.get("raw_payload"))[1]
        provenance = readable.get("provenance")
        readable["provenance"] = {**(provenance if isinstance(provenance, dict) else {}), "characters_replaced": sent or replaced}
    return readable


def characters_replaced(records: Iterable[dict[str, Any]]) -> int:
    """How many unpaired surrogates were replaced in ``records`` (``_readable_record``)."""
    return sum(int(provenance.get("characters_replaced") or 0) for record in records if isinstance(provenance := record.get("provenance"), dict))


def _mapped_records(records: Iterable[dict[str, Any]], options: dict[str, Any], source: str) -> Iterator[dict[str, Any]]:
    """Every parser's records pass through here before anything is stored or previewed."""
    for parsed in records:
        record = _readable_record(parsed)
        if not options or record.get("__parse_error"):
            yield record
            continue
        raw_value = record.get("raw_payload")
        raw: dict[str, Any] = raw_value if isinstance(raw_value, dict) else {}
        known_time = (
            any(key in raw and raw[key] not in (None, "") for key in ("event_time", "timestamp", "time")) or record.get("source_type") == "packet_capture"
        )
        if record.get("parser_version") == "socify-telemetry-1":
            known_time = any(raw.get(key) is not None for key in ("ts", "unixTime", "timestamp"))
        if record.get("parser_version") == "socify-snort-1":
            known_time = record["normalized_fields"]["event_time_known"]
        assumed_year = raw.get("timestamp_assumption") in YEARLESS_ASSUMPTIONS
        if assumed_year:
            # The parser already gave the timestamp a year (socify.ingestion._yearless_time); it is read here as local
            # time in the declared zone.
            local = datetime.fromisoformat(str(record["event_time"]).replace("Z", "+00:00")).replace(tzinfo=None)
            record["event_time"] = local.isoformat()
            known_time = "source_year" in options
        for source_field, destination in options.get("mapping", {}).items():
            if source_field in raw:
                record[destination] = raw[source_field]
                if destination == "event_time":
                    known_time = True
        try:
            value = record.get("event_time")
            if isinstance(value, bool):
                raise ValidationError("لا تصلح القيمة true أو false وقتًا للحدث")
            if isinstance(value, str):
                moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if moment.tzinfo is None:
                    zone = _resolve_timezone(options.get("source_timezone", "UTC"))
                    if moment.replace(tzinfo=zone, fold=0).utcoffset() != moment.replace(tzinfo=zone, fold=1).utcoffset():
                        raise ValidationError("الوقت المحلي ملتبس أو غير موجود في المنطقة الزمنية؛ اذكر فرق توقيته عن UTC")
                    moment = moment.replace(tzinfo=zone)
                record["event_time"] = moment.astimezone(UTC).isoformat().replace("+00:00", "Z")
            # The row keeps the source it names (the parser fell back to the label where it names none); the label the
            # batch was imported under is kept beside it.
            normalized_value = record.get("normalized_fields")
            normalized: dict[str, Any] = normalized_value if isinstance(normalized_value, dict) else {}
            record["normalized_fields"] = {**normalized, "event_time_known": known_time}
            record["provenance"] = {
                **record.get("provenance", {}),
                "import_label": source,
                "pipeline_options": options,
                "event_time_basis": "source_year_and_zone_declared"
                if assumed_year and known_time
                else "source_year_assumed_not_verified"
                if assumed_year
                else "source"
                if known_time
                else "ingestion_fallback_not_observed_time",
            }
        except (ValueError, TypeError, ZoneInfoNotFoundError):
            # The rejected row keeps its line in the file and what it held, so the analyst is told where it is and sees
            # the value that could not be read.
            record = {"__parse_error": "وقت المصدر غير صالح أو ملتبس أو غير موجود", "provenance": record.get("provenance"), "raw_payload": raw}
        yield record


def _resolve_timezone(name: str):
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        if name.upper() in ("UTC", "ETC/UTC", "Z"):
            return UTC
        raise


def _estimated_rows(format_name: str, content: bytes, options: dict[str, Any] | None = None) -> int:
    if options and options.get("encoding", "utf-8-sig") != "utf-8-sig":
        return 0
    if format_name == "json":
        try:
            value = json.loads(_decode(content))
        except (ValueError, RecursionError):
            return 1
        return len(value) if isinstance(value, list) else 1
    if format_name == "sysmon_xml":
        root = parse_untrusted_xml(content)
        return 1 if root.tag.rsplit("}", 1)[-1] == "Event" else sum(1 for item in root.iter() if item.tag.rsplit("}", 1)[-1] == "Event")
    if format_name in {"evtx", "pcap", "pcapng"}:
        return 0
    lines = sum(1 for line in _decode(content).splitlines() if line.strip())
    return max(lines - 1, 0) if format_name == "csv" else lines


def _job_view(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    if "autopsy_options" in item:
        item["autopsy_options"] = json.loads(item["autopsy_options"])
    available = bool(item.pop("evidence_ciphertext", None))
    item["raw_evidence"] = {
        "available": available,
        "sha256": item["content_hash"],
        "size": item["raw_size"],
    }
    return item


def _job_access(job_id: int, write: bool = False) -> sqlite3.Row | None:
    row = get_db().execute("SELECT * FROM ingestion_jobs WHERE id = ? AND workspace_id = ?", (job_id, workspace_id())).fetchone()
    if not row:
        return None
    if row["case_id"] is not None and not case_visible(row["case_id"], current_user() or {}):
        return None
    if row["case_id"] is not None and not job_visible(job_id):
        return None
    if write and row["created_by"] != actor_id() and not has_permission(current_user(), "sources.manage"):
        return None
    return row


def _job_content(row: sqlite3.Row) -> bytes:
    ciphertext = row["evidence_ciphertext"]
    if not ciphertext:
        raise ValidationError("الأصل الخام للاستيراد غير متاح")
    try:
        content = decrypt_bytes(str(ciphertext))
    except (ValueError, binascii.Error) as exc:
        raise ValidationError("تعذر فك تشفير الأصل الخام للاستيراد") from exc
    if len(content) != int(row["raw_size"]) or not hashlib.sha256(content).hexdigest() == row["content_hash"]:
        raise ValidationError("لم يجتز الأصل الخام للاستيراد التحقق من سلامته")
    return content


class ImportClaimLost(RuntimeError):
    """The processor no longer holds the import: its lease expired and another processor took the job over, or the job
    was resumed or re-queued meanwhile. Nothing this processor still had to write is written."""


# A job no new upload of the same file into the same case repeats: it is waiting, running or finished. A cancelled or
# failed job (or one being cancelled) is not, so the same file can be imported into that case again.
LIVE_OR_FINISHED_IMPORT_STATES = ("queued", "processing", "interrupted", "completed", "completed_with_errors")
SQL_LIVE_OR_FINISHED_IMPORT_STATES = "('queued', 'processing', 'interrupted', 'completed', 'completed_with_errors')"


def _finish_cancellation(job_id: int, worker_id: str) -> None:
    """Record as cancelled a cancellation asked for while ``worker_id`` was processing the job."""
    now = iso_now()
    get_db().execute(
        "UPDATE ingestion_jobs SET status = 'cancelled', worker_id = NULL, lease_expires_at = NULL, updated_at = ?, completed_at = ? "
        "WHERE id = ? AND status = 'cancel_requested' AND worker_id = ?",
        (now, now, job_id, worker_id),
    )


def _hold_claim(job_id: int, worker_id: str, lease_seconds: int) -> bool:
    """Inside a write transaction: renew this processor's lease and answer True; answer False after recording a
    cancellation asked for meanwhile; raise ImportClaimLost when the job is no longer this processor's."""
    state = get_db().execute("SELECT status, worker_id FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    if state is None:
        raise RuntimeError("import job disappeared during processing")
    if state["worker_id"] == worker_id and state["status"] == "cancel_requested":
        _finish_cancellation(job_id, worker_id)
        return False
    if state["worker_id"] != worker_id or state["status"] != "processing":
        raise ImportClaimLost("import worker lease was lost")
    get_db().execute("UPDATE ingestion_jobs SET lease_expires_at = ? WHERE id = ?", (iso_stamp(utc_now() + timedelta(seconds=lease_seconds)), job_id))
    return True


def _claim_inline(job_id: int, lease_seconds: int) -> str | None:
    """Claim a queued job for processing inside the web request, or None when a worker took it or it was cancelled.

    The request holds a claim of its own, renewed with every batch exactly as a worker's, so an import worker running
    beside the app (development, demo and Codespaces start one) never sweeps a run that is still going as abandoned."""
    worker_id = f"inline-{uuid.uuid4().hex}"
    now = iso_now()
    claimed = get_db().execute(
        """UPDATE ingestion_jobs SET status = 'processing', worker_id = ?, lease_expires_at = ?, started_at = COALESCE(started_at, ?),
        last_error = NULL, updated_at = ? WHERE id = ? AND status IN ('queued', 'interrupted')""",
        (worker_id, iso_stamp(utc_now() + timedelta(seconds=lease_seconds)), now, now, job_id),
    )
    return worker_id if claimed.rowcount == 1 else None


def _mark_job_failed(job_id: int, message: str, worker_id: str) -> None:
    """Record the job as failed when ``worker_id`` still holds it; a cancellation asked for meanwhile is recorded instead."""
    now = iso_now()
    failed = get_db().execute(
        "UPDATE ingestion_jobs SET status = 'failed', worker_id = NULL, lease_expires_at = NULL, last_error = ?, updated_at = ? "
        "WHERE id = ? AND status = 'processing' AND worker_id = ?",
        (message[:500], now, job_id, worker_id),
    )
    if failed.rowcount != 1:
        _finish_cancellation(job_id, worker_id)
        return
    get_db().execute(
        "INSERT INTO ingestion_errors (job_id, row_number, error_code, message, sample, created_at) VALUES (?, NULL, 'JOB_FAILURE', ?, NULL, ?)",
        (job_id, message[:500], now),
    )


RECORD_ERRORS = (ValueError, json.JSONDecodeError, csv.Error, ElementTree.ParseError)


@dataclass
class _Counts:
    accepted: int
    rejected: int
    skipped: int


def _job_row(job_id: int, moment: str) -> sqlite3.Row:
    row = get_db().execute("SELECT * FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    if row is None:
        raise RuntimeError(f"import job disappeared {moment}")
    return row


def _skip_to_checkpoint(iterator: Iterator[dict[str, Any]], checkpoint: int) -> bool:
    """Advance past rows a previous attempt already committed; True when the records end before the checkpoint."""
    for _ in range(checkpoint):
        try:
            next(iterator)
        except StopIteration:
            return True
        except RECORD_ERRORS:
            return True
    return False


def _next_batch(
    iterator: Iterator[dict[str, Any]], checkpoint: int, maximum_rows: int
) -> tuple[list[tuple[int, dict[str, Any] | None, Exception | None]], bool]:
    """Up to IMPORT_CHUNK_SIZE numbered rows, each a record or the error that ended parsing; True when the records end."""
    batch: list[tuple[int, dict[str, Any] | None, Exception | None]] = []
    while len(batch) < IMPORT_CHUNK_SIZE and checkpoint + len(batch) < maximum_rows:
        row_number = checkpoint + len(batch) + 1
        try:
            batch.append((row_number, next(iterator), None))
        except StopIteration:
            return batch, True
        except RECORD_ERRORS as exc:
            batch.append((row_number, None, exc))
            return batch, True
    return batch, False


def _store_record(job: sqlite3.Row, registered_source: sqlite3.Row | None, row_number: int, record: dict[str, Any], counts: _Counts) -> None:
    """Store one parsed row inside the batch transaction; a row that fails is rolled back alone and recorded as rejected."""
    get_db().execute("SAVEPOINT import_row")
    try:
        if record.get("__parse_error"):
            # The parser's own message names what was wrong with the line; it is written for the analyst already.
            raise ValidationError(str(record["__parse_error"]))
        if registered_source:
            # A registered source is an identity the team set up: its events carry its name, whatever a row says.
            record["source"] = str(registered_source["name"])
            if record.get("source_type") in (None, "import", "synthetic"):
                record["source_type"] = registered_source["type"]
        transport_key = None
        # Where a record's own event ID is unique: the registered source the file came through, or one marker for files without one.
        key_scope: dict[str, object] = {"source_id": int(registered_source["id"])} if registered_source else {"import": "file"}
        if job["case_id"] is not None:
            record["idempotency_key"] = f"pipeline:{hashlib.sha256(job['autopsy_options'].encode()).hexdigest()}:{record.get('idempotency_key', row_number)}"
        else:
            # The parser's key is the row's place in this file; the stored key is chosen in ingest_event, by the same
            # rule as a source push, within the registered source the file came through (or one marker for files
            # without one), so the same event pushed and imported through one source is stored once.
            transport_key = record.pop("idempotency_key", None)
        event_id, alerts, was_duplicate = ingest_event(
            get_db(),
            record,
            int(job["created_by"]),
            int(job["workspace_id"]),
            job["case_id"],
            job["id"] if job["case_id"] is not None else None,
            bool(job["active_version"]),
            import_row=row_number,
            transport_key=transport_key,
            key_scope=key_scope,
        )
        if job["case_id"] is not None:
            _attach_import_result(job, event_id, alerts)
        else:
            # A team import is attached to a case later by its job (socify.cases.attach_import), whatever key each row got.
            # A row that repeats an event already stored (pushed through the same source, or in an earlier file) links
            # that event: the file holds it, so attaching the file attaches it too.
            get_db().execute("INSERT OR IGNORE INTO ingestion_job_events(job_id, event_id) VALUES (?, ?)", (job["id"], event_id))
        get_db().execute("RELEASE SAVEPOINT import_row")
        if was_duplicate:
            counts.skipped += 1
        else:
            counts.accepted += 1
    except (ValueError, TypeError, OverflowError, sqlite3.Error) as exc:
        # TypeError too: a value of a kind the row's fields cannot hold rejects that row, never the batch and the job.
        get_db().execute("ROLLBACK TO SAVEPOINT import_row")
        get_db().execute("RELEASE SAVEPOINT import_row")
        counts.rejected += 1
        # A rejected row is reported at its line in the file, whether it could not be parsed or failed validation: blank
        # lines are never yielded and a CSV header is no record, so the count of records read so far would point above
        # it. The parsers record the line as the row's provenance (a JSON array's item number, where there are no lines).
        provenance = record.get("provenance")
        line = provenance.get("row") if isinstance(provenance, dict) else None
        get_db().execute(
            "INSERT INTO ingestion_errors (job_id, row_number, error_code, message, sample, created_at) VALUES (?, ?, 'VALIDATION_ERROR', ?, ?, ?)",
            (
                job["id"],
                line if type(line) is int else row_number,
                public_error_message(exc, "لم يجتز السجل التحقق"),
                json.dumps(record, ensure_ascii=True, default=str)[:1000],
                iso_now(),
            ),
        )


def _finish_job(job: sqlite3.Row, counts: _Counts, checkpoint: int, worker_id: str, lease_seconds: int, past_limit: int | None = None) -> sqlite3.Row:
    """Record the final counts, update the source and, for a case import, activate the batch and log custody.

    All of it in one transaction under the processor's claim: a processor that lost the job meanwhile writes none of
    it, so the source count, the completion record and the activation are never written twice."""
    job_id = int(job["id"])
    completed = iso_now()
    with transaction():
        if not _hold_claim(job_id, worker_id, lease_seconds):
            return _job_row(job_id, "after cancellation")
        if past_limit is not None:
            # The file holds more rows than the limit: the first row past it is recorded at its line, and the job ends with
            # errors.
            counts.rejected += 1
            get_db().execute(
                "INSERT INTO ingestion_errors (job_id, row_number, error_code, message, sample, created_at) VALUES (?, ?, 'ROW_LIMIT', ?, NULL, ?)",
                (job_id, past_limit, "يتجاوز الملف أقصى عدد من السجلات يقبله الاستيراد", completed),
            )
        status = "completed" if counts.rejected == 0 else "completed_with_errors"
        get_db().execute(
            """UPDATE ingestion_jobs SET status = ?, accepted = ?, rejected = ?, skipped = ?, total = ?, checkpoint = ?, progress = 1,
            worker_id = NULL, lease_expires_at = NULL, last_error = NULL, updated_at = ?, completed_at = ? WHERE id = ?""",
            (status, counts.accepted, counts.rejected, counts.skipped, checkpoint, checkpoint, completed, completed, job_id),
        )
        if job["source_id"]:
            error_rate = counts.rejected / checkpoint if checkpoint else 0
            get_db().execute(
                "UPDATE event_sources SET rows_ingested = rows_ingested + ?, error_rate = ?, last_sync = ?, status = ?, updated_at = ? WHERE id = ?",
                (counts.accepted, error_rate, completed, "connected" if counts.accepted or counts.skipped else "failed", completed, job["source_id"]),
            )
        record_audit(
            get_db(),
            "complete",
            "import",
            job_id,
            details={"accepted": counts.accepted, "rejected": counts.rejected, "skipped": counts.skipped, "format": job["format"]},
            actor=int(job["created_by"]),
            workspace=int(job["workspace_id"]),
        )
        if job["case_id"] is not None:
            from .autopsy_domain import custody

            finished = _job_row(job_id, "after completion")
            latest = (
                get_db()
                .execute(
                    "SELECT MAX(id) FROM ingestion_jobs WHERE case_id = ? AND content_hash = ? AND source_id IS ? AND source_name=? AND status IN ('completed','completed_with_errors') AND (accepted > 0 OR EXISTS (SELECT 1 FROM autopsy_event_occurrences o WHERE o.job_id=ingestion_jobs.id))",
                    (job["case_id"], job["content_hash"], job["source_id"], job["source_name"]),
                )
                .fetchone()[0]
            )
            if latest == job_id and (counts.accepted or counts.skipped):
                activate_import(finished, actor=job["executor_id"] or job["created_by"])
                from .windows_logon import reconcile_logons

                for event_id, alerts in reconcile_logons(get_db(), finished):
                    _attach_import_result(finished, event_id, alerts)
            custody(
                job["case_id"],
                "import_completed",
                {"job_id": job_id, "accepted": counts.accepted, "rejected": counts.rejected, "sha256": job["content_hash"]},
                actor=job["created_by"],
            )
    return _job_row(job_id, "after completion")


def _process_job(job_id: int, worker_id: str | None = None, lease_seconds: int = 60, should_stop: Callable[[], bool] | None = None) -> sqlite3.Row:
    """Parse a stored upload and store its rows in committed chunks, resuming after the last committed checkpoint.

    Without ``worker_id`` the job runs inside the request (inline execution) under a claim of its own; it is processed
    only when still queued or interrupted, and otherwise returned as it stands. When ``should_stop`` answers true (the
    worker was asked to stop) after a chunk is committed, the job is handed back as interrupted, its lease released, and
    the next worker resumes it from that checkpoint at once."""
    if worker_id is None:
        worker_id = _claim_inline(job_id, lease_seconds)
        if worker_id is None:
            return _job_row(job_id, "when another processor holds it")
    job = get_db().execute("SELECT * FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
    if job is None:
        raise RuntimeError("import job disappeared during processing")
    if job["status"] != "processing" or job["worker_id"] != worker_id:
        raise ImportClaimLost("import job is not leased by this worker")
    try:
        registered_source = _import_source(job["source_id"], job["case_id"], job["workspace_id"], actor=job["executor_id"] or job["created_by"])
        if job["source_id"] is not None and registered_source is None:
            raise ValidationError("مصدر الاستيراد غير متاح في هذه القضية")
        content = _job_content(job)
        _, records = parse_records(job["filename"], content, job["format"], job["source_name"], json.loads(job["autopsy_options"]))
    except RECORD_ERRORS as exc:
        with transaction():
            _mark_job_failed(job_id, public_error_message(exc, "تعذرت قراءة الاستيراد؛ تحقق من صيغته وترميزه"), worker_id)
        return _job_row(job_id, "after failure")
    counts = _Counts(int(job["accepted"]), int(job["rejected"]), int(job["skipped"]))
    checkpoint = int(job["checkpoint"])
    maximum_rows = int(current_app.config["MAX_IMPORT_ROWS"])
    iterator = iter(records)
    exhausted = _skip_to_checkpoint(iterator, checkpoint)
    while checkpoint < maximum_rows and not exhausted:
        batch, exhausted = _next_batch(iterator, checkpoint, maximum_rows)
        if not batch:
            break
        with transaction():
            # The claim first: a job cancelled, resumed or taken over meanwhile is not this processor's to write to.
            if not _hold_claim(job_id, worker_id, lease_seconds):
                return _job_row(job_id, "after cancellation")
            if job["case_id"] is not None and not _import_case_authorized(job):
                _mark_job_failed(job_id, "أُغلقت القضية أو أُرشفت، أو لم يعد منشئ الاستيراد مخولًا", worker_id)
                return _job_row(job_id, "after authorization failure")
            for row_number, record, parse_error in batch:
                if parse_error is not None:
                    counts.rejected += 1
                    # Reported at the line the parser names, where it names one (a Zeek row that does not match its
                    # header), else at the record's place among the records.
                    get_db().execute(
                        "INSERT INTO ingestion_errors (job_id, row_number, error_code, message, sample, created_at) VALUES (?, ?, 'PARSE_ERROR', ?, NULL, ?)",
                        (job_id, _error_row(parse_error) or row_number, public_error_message(parse_error, "صياغة السجل غير صالحة"), iso_now()),
                    )
                    continue
                if record is None:
                    raise RuntimeError("import batch contains no record")
                _store_record(job, registered_source, row_number, record, counts)
            checkpoint += len(batch)
            estimated = max(min(int(job["estimated_total"]), maximum_rows), 1)
            progress = min(checkpoint / estimated, 0.9999)
            get_db().execute(
                "UPDATE ingestion_jobs SET accepted = ?, rejected = ?, skipped = ?, total = ?, checkpoint = ?, progress = ?, updated_at = ? WHERE id = ?",
                (counts.accepted, counts.rejected, counts.skipped, checkpoint, checkpoint, progress, iso_now(), job_id),
            )
            if job["case_id"] is not None:
                from .autopsy_domain import touch_case

                touch_case(job["case_id"])
        state = get_db().execute("SELECT status FROM ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
        if state and state["status"] == "cancel_requested":
            _finish_cancellation(job_id, worker_id)
            return _job_row(job_id, "after cancellation")
        if should_stop is not None and should_stop() and not exhausted:
            now = iso_now()
            get_db().execute(
                "UPDATE ingestion_jobs SET status = 'interrupted', worker_id = NULL, lease_expires_at = NULL, available_at = ?, updated_at = ? "
                "WHERE id = ? AND status = 'processing' AND worker_id = ?",
                (now, now, job_id, worker_id),
            )
            return _job_row(job_id, "after a stop request")
    past_limit = _first_row_past_limit(iterator, checkpoint) if checkpoint >= maximum_rows and not exhausted else None
    return _finish_job(job, counts, checkpoint, worker_id, lease_seconds, past_limit)


def _first_row_past_limit(iterator: Iterator[dict[str, Any]], checkpoint: int) -> int | None:
    """The line in the file of the first record past the row limit, or None when the file holds no more. A record the
    parser refuses there is one more all the same (the file goes on past the limit), reported at the line the refusal
    names. Rejected rows are reported by their line in the file too, so the two never disagree."""
    try:
        record = next(iterator)
    except StopIteration:
        return None
    except RECORD_ERRORS as exc:
        return _error_row(exc) or checkpoint + 1
    provenance = record.get("provenance") if isinstance(record, dict) else None
    line = provenance.get("row") if isinstance(provenance, dict) else None
    return line if type(line) is int and line > 0 else checkpoint + 1


def _import_case_authorized(job: sqlite3.Row) -> bool:
    from .autopsy_workspace import case_approved

    if not case_approved(job["case_id"]):
        return False
    if (
        job["source_id"] is not None
        and _import_source(job["source_id"], job["case_id"], job["workspace_id"], actor=job["executor_id"] or job["created_by"]) is None
    ):
        return False
    case = (
        get_db().execute("SELECT status, archived_at FROM incident_cases WHERE id = ? AND workspace_id = ?", (job["case_id"], job["workspace_id"])).fetchone()
    )
    user = get_db().execute("SELECT id, workspace_id, role FROM users WHERE id = ? AND is_active = 1", (job["executor_id"] or job["created_by"],)).fetchone()
    if not case or case["status"] == "closed" or case["archived_at"] or not user:
        return False
    principal = dict(user)
    policy = (
        get_db().execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (user["workspace_id"], user["role"])).fetchone()
    )
    if policy:
        principal["role_permissions"] = json.loads(policy["permissions"])
    return has_permission(principal, "events.create") and case_visible(job["case_id"], principal)


def _attach_import_result(job: sqlite3.Row, event_id: int, alert_ids: list[int]) -> None:
    from .autopsy_intel import enrich_imported_event
    from .cases import record_alert_evidence

    now = iso_now()
    get_db().execute(
        "INSERT OR IGNORE INTO case_events(case_id, event_id, attached_by, attached_at) VALUES (?, ?, ?, ?)", (job["case_id"], event_id, job["created_by"], now)
    )
    for alert_id in alert_ids:
        if not get_db().execute("SELECT 1 FROM alerts WHERE id = ? AND owner_case_id = ?", (alert_id, job["case_id"])).fetchone():
            continue
        get_db().execute(
            "INSERT OR IGNORE INTO case_alerts(case_id, alert_id, attached_by, attached_at) VALUES (?, ?, ?, ?)",
            (job["case_id"], alert_id, job["created_by"], now),
        )
        record_alert_evidence(get_db(), job["case_id"], alert_id, job["created_by"], now)
    enrich_imported_event(job, event_id)


def _safe_import_filename(value: str, content: bytes = b"") -> str:
    return evidence_filename(value, content, "import")


# The normalised fields an import's column mapping may fill.
MAPPABLE_FIELDS = frozenset(
    {
        "event_time",
        "title",
        "event_type",
        "category",
        "severity",
        "description",
        "source_ip",
        "destination_ip",
        "hostname",
        "username",
        "process_name",
        "parent_process",
        "file_hash",
        "http_status",
        "action",
        "outcome",
    }
)
_MAPPING_DESCRIPTION = "Source column or key to the normalized field it fills, each field once, at most 50"
_FORMAT_DESCRIPTION = "auto (detected), csv, json, jsonl, syslog, cef, zeek_tsv, evtx, sysmon_xml, pcap or pcapng; auto when left out"
# What a log import (and its preview) sends as JSON, the log text inline; _upload_options refuses any other field.
IMPORT_FIELDS = {
    "content": text(description="The log text"),
    "filename": text(description="import.log when left out"),
    "format": text(description=_FORMAT_DESCRIPTION),
    "source_id": identifier(nullable=True, description="The log source the events came from"),
    "source_label": text(100, description="A label for where the logs came from"),
    "mapping": {
        "type": "object",
        "maxProperties": 50,
        "additionalProperties": text(choices=MAPPABLE_FIELDS),
        "description": _MAPPING_DESCRIPTION,
    },
    "source_timezone": text(100, description="The IANA time zone of timestamps written without one; UTC when left out"),
    "source_year": integer(1970, 2100, nullable=True, description="The year of timestamps written without one"),
    "encoding": text(choices=("utf-8-sig", "utf-8", "utf-16", "latin-1"), description="utf-8-sig when left out"),
    "delimiter": text(choices=(",", ";", "\t", "|"), description="The CSV delimiter; a comma when left out"),
}
# The same import as a multipart upload: the file, and the options as text parts.
IMPORT_FORM_FIELDS = {
    "file": upload("The log file, within the upload limit"),
    **{key: field for key, field in IMPORT_FIELDS.items() if key in {"format", "source_label", "source_timezone", "encoding", "delimiter"}},
    "source_id": text(pattern="^[0-9]+$", description="The log source the events came from"),
    "mapping": text(10000, description=f"A JSON object: {_MAPPING_DESCRIPTION}"),
    "source_year": text(pattern="^[0-9]{4}$", description="The year of timestamps written without one"),
}


def _upload_payload() -> tuple[str, bytes, str | None, int | None]:
    if request.files:
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            raise ValidationError("الملف مطلوب")
        content = uploaded.stream.read(int(current_app.config["MAX_CONTENT_LENGTH"]) + 1)
        filename = _safe_import_filename(uploaded.filename, content)
        selected_format = request.form.get("format", "auto")
        source_id = int(request.form["source_id"]) if request.form.get("source_id") else None
        return filename, content, selected_format, source_id
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("content"), str):
        raise ValidationError("أرفق ملفًا أو أرسل محتوى نصيًا")
    content = data["content"].encode()
    filename = _safe_import_filename(str(data.get("filename") or "import.log"), content)
    return (
        filename,
        content,
        str(data.get("format") or "auto"),
        data.get("source_id") if isinstance(data.get("source_id"), int) else None,
    )


def _upload_options() -> tuple[int | None, dict[str, Any]]:
    from .autopsy_domain import text_value
    from .cases import _case_row

    case_id = (request.view_args or {}).get("case_id")
    case = _case_row(case_id) if type(case_id) is int else None
    if not case or case["status"] == "closed":
        raise ValidationError("يلزم قضية مفتوحة مخوّل لك العمل عليها")
    data = request.form.to_dict() if request.files else request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) - IMPORT_FIELDS.keys():
        raise ValidationError("في الطلب خيارات استيراد غير معروفة")
    if not request.files and not isinstance(data.get("filename", "import.log"), str):
        raise ValidationError("اسم الملف يجب أن يكون نصًا")
    mapping: Any = data.get("mapping", {})
    if isinstance(mapping, str) and len(mapping) <= 10000:
        mapping = json.loads(mapping)
    if (
        not isinstance(mapping, dict)
        or len(mapping) > 50
        or any(
            not isinstance(key, str) or not 1 <= len(key) <= 100 or not isinstance(value, str) or value not in MAPPABLE_FIELDS for key, value in mapping.items()
        )
    ):
        raise ValidationError("ربط الحقول يحوي حقل مصدر أو حقلًا موحّدًا غير صالح")
    if len(set(mapping.values())) != len(mapping):
        raise ValidationError("اربط كل حقل موحّد مرة واحدة فقط")
    encoding, delimiter = data.get("encoding", "utf-8-sig"), data.get("delimiter", ",")
    if encoding not in ("utf-8-sig", "utf-8", "utf-16", "latin-1") or delimiter not in (",", ";", "\t", "|"):
        raise ValidationError("الترميز أو الفاصل غير مدعوم")
    zone = text_value(data.get("source_timezone", "UTC"), 100, True)
    if not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", zone):
        raise ValidationError("المنطقة الزمنية للمصدر غير صالحة")
    try:
        _resolve_timezone(zone)
    except ZoneInfoNotFoundError as exc:
        raise ValidationError("المنطقة الزمنية للمصدر غير متاحة على هذا الخادم") from exc
    options = {"mapping": mapping, "source_timezone": zone, "encoding": encoding, "delimiter": delimiter}
    if data.get("source_year") not in (None, ""):
        year = data["source_year"]
        if isinstance(year, str) and year.isascii() and year.isdecimal():
            year = int(year)
        if type(year) is not int or not 1970 <= year <= 2100:
            raise ValidationError("سنة المصدر يجب أن تكون بين 1970 و2100")
        options["source_year"] = year
    if data.get("source_label"):
        options["source_label"] = text_value(data["source_label"], 100, True)
        if reserved_source(options["source_label"]):
            raise ValidationError("اسم مصدر جمع السجلات rules_engine محجوز لأحداث قواعد الكشف نفسها")
    if "source_id" in data and data["source_id"] not in (None, ""):
        if request.files:
            if not 1 <= (ascii_integer(str(data["source_id"])) or 0) <= 9223372036854775807:
                raise ValidationError("معرف المصدر يجب أن يكون عددًا صحيحًا")
        elif type(data["source_id"]) is not int or not 1 <= data["source_id"] <= 9223372036854775807:
            raise ValidationError("معرف المصدر يجب أن يكون عددًا صحيحًا")
    return case_id, options


def _import_source(source_id: int | None, case_id: int | None, workspace: int, *, actor: int | None = None):
    if type(source_id) is not int:
        return None
    if case_id is not None:
        from .autopsy_pipeline import case_full_access
        from .autopsy_workspace import case_approved

        if actor is not None:
            row = get_db().execute("SELECT id,workspace_id,role FROM users WHERE id=? AND workspace_id=? AND is_active=1", (actor, workspace)).fetchone()
            principal = dict(row) if row else None
        else:
            principal = current_user()
        if not principal or not case_visible(case_id, principal) or not case_approved(case_id) or not case_full_access(case_id, principal):
            return None
    return (
        get_db()
        .execute(
            "SELECT id,name,type FROM event_sources WHERE id=? AND workspace_id=? AND default_case_id IS ? AND is_active=1",
            (source_id, workspace, case_id),
        )
        .fetchone()
    )


# Reached through the case import views in socify.autopsy_ingestion, which bind the case before delegating here.
@require_permission("events.create")
def preview_import():
    try:
        case_id, options = _upload_options()
        filename, content, selected_format, source_id = _upload_payload()
        source = _import_source(source_id, case_id, workspace_id())
        if source_id is not None and source is None:
            return error_response("SOURCE_NOT_FOUND", "المصدر غير متاح في هذا النطاق", 404)
        format_name, records = parse_records(
            filename, content, selected_format, options.get("source_label") or (source["name"] if source else "file-import"), options
        )
        preview = []
        for index, record in enumerate(records):
            if index >= 20:
                break
            preview.append(record)
        return jsonify(
            {"filename": filename, "format": format_name, "content_hash": hashlib.sha256(content).hexdigest(), "preview": preview, "commit_required": True}
        )
    except (ValueError, json.JSONDecodeError, csv.Error, ElementTree.ParseError) as exc:
        row = _error_row(exc)
        return error_response(
            "IMPORT_PREVIEW_FAILED", public_error_message(exc, "تعذرت قراءة الاستيراد؛ تحقق من صيغته وترميزه"), 422, {"row": row} if row else None
        )


@require_permission("events.create")
def create_import():
    try:
        case_id, options = _upload_options()
        filename, content, selected_format, source_id = _upload_payload()
    except (ValueError, OverflowError) as exc:
        return error_response("INVALID_IMPORT", public_error_message(exc, "تحقق من خيارات الاستيراد"), 422)
    if len(content) > int(current_app.config["MAX_CONTENT_LENGTH"]):
        return error_response("UPLOAD_TOO_LARGE", "الملف يتجاوز الحجم المسموح", 413)
    source = _import_source(source_id, case_id, workspace_id())
    if source_id is not None and source is None:
        return error_response("SOURCE_NOT_FOUND", "المصدر غير متاح في هذا النطاق", 404)
    source_name = options.get("source_label") or (source["name"] if source else "file-import")
    serialized_options = json.dumps(options, sort_keys=True, separators=(",", ":"))
    content_hash = hashlib.sha256(content).hexdigest()

    def matching_import():
        rows = get_db().execute(
            "SELECT * FROM ingestion_jobs WHERE workspace_id = ? AND content_hash = ? AND case_id IS ? AND autopsy_options = ? AND source_id IS ? AND source_name=? "
            f"AND status IN {SQL_LIVE_OR_FINISHED_IMPORT_STATES} ORDER BY id DESC",
            (workspace_id(), content_hash, case_id, serialized_options, source_id, source_name),
        )
        return next((row for row in rows if case_id is None or job_visible(row["id"])), None)

    def queue_full() -> bool:
        queued = get_db().execute(
            "SELECT COUNT(*) FROM ingestion_jobs WHERE workspace_id = ? AND status IN ('queued', 'processing', 'interrupted')", (workspace_id(),)
        )
        return int(queued.fetchone()[0]) >= int(current_app.config["MAX_PENDING_IMPORT_JOBS"])

    duplicate = matching_import()
    if duplicate:
        return jsonify({**_job_view(duplicate), "duplicate": True})
    if queue_full():
        return error_response("IMPORT_QUEUE_FULL", "قائمة مهام الاستيراد ممتلئة؛ أعد المحاولة لاحقًا", 429)
    try:
        format_name, _ = parse_records(filename, content, selected_format, source_name, options)
        estimated_total = _estimated_rows(format_name, content, options)
    except (ValueError, json.JSONDecodeError, csv.Error, ElementTree.ParseError) as exc:
        row = _error_row(exc)
        return error_response("IMPORT_FORMAT_ERROR", public_error_message(exc, "الملف لا يطابق الصيغة المختارة"), 422, {"row": row} if row else None)
    now = iso_now()
    original_filename = request.files["file"].filename if request.files else (request.get_json(silent=True) or {}).get("filename", filename)
    from .autopsy_domain import text_value

    try:
        original_filename = text_value(original_filename, 255, True)
    except ValueError as exc:
        return error_response("INVALID_FILENAME", public_error_message(exc, "اكتب اسم ملف صالحًا بلا مسار"), 422)
    ciphertext = encrypt_bytes(content)
    with transaction():
        duplicate = matching_import()
        if duplicate:
            return jsonify({**_job_view(duplicate), "duplicate": True})
        # Counted again where the job is added: uploads sent at once all passed the first count while the files were
        # parsed, and would otherwise all be queued past the limit.
        if queue_full():
            return error_response("IMPORT_QUEUE_FULL", "قائمة مهام الاستيراد ممتلئة؛ أعد المحاولة لاحقًا", 429)
        cursor = get_db().execute(
            """INSERT INTO ingestion_jobs
            (job_id, workspace_id, source_id, filename, format, content_hash, evidence_ciphertext,
            raw_size, estimated_total, source_name, status, parser_version, created_by, created_at, updated_at, available_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 'socify-import-2', ?, ?, ?, ?)""",
            (
                public_id("IMP"),
                workspace_id(),
                source_id,
                filename,
                format_name,
                content_hash,
                ciphertext,
                len(content),
                estimated_total,
                source_name,
                actor_id(),
                now,
                now,
                now,
            ),
        )
        job_database_id = inserted_id(cursor)
        get_db().execute(
            "UPDATE ingestion_jobs SET case_id = ?, autopsy_options = ?, original_filename = ? WHERE id = ?",
            (case_id, serialized_options, original_filename, job_database_id),
        )
        if case_id is not None:
            from .autopsy_domain import custody, touch_case

            previous = (
                get_db()
                .execute(
                    "SELECT 1 FROM ingestion_jobs WHERE case_id = ? AND content_hash = ? AND source_id IS ? AND source_name=? AND id != ? AND active_version = 1 AND status IN ('completed','completed_with_errors') AND (accepted > 0 OR skipped > 0) LIMIT 1",
                    (case_id, content_hash, source_id, source_name, job_database_id),
                )
                .fetchone()
            )
            get_db().execute("UPDATE ingestion_jobs SET executor_id = ?, active_version = ? WHERE id = ?", (actor_id(), 0 if previous else 1, job_database_id))

            get_db().execute(
                "INSERT INTO autopsy_case_imports(case_id, job_id, attached_by, attached_at) VALUES (?, ?, ?, ?)", (case_id, job_database_id, actor_id(), now)
            )
            get_db().execute(
                "INSERT INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'import', ?, ?, ?, ?, ?, ?)",
                (
                    case_id,
                    str(job_database_id),
                    filename,
                    content_hash,
                    json.dumps({"source": source_name, "options": options, "format": format_name}),
                    actor_id(),
                    now,
                ),
            )
            custody(case_id, "original_import_received", {"job_id": job_database_id, "sha256": content_hash, "bytes": len(content)})
            touch_case(case_id)
        record_audit(get_db(), "create", "import", job_database_id, details={"format": format_name, "sha256": content_hash, "size": len(content)})
    location = {"Location": f"/api/cases/{case_id}/imports/{job_database_id}"}
    if request.args.get("defer") == "1" or not current_app.config["IMPORT_INLINE_EXECUTION"] or case_id is not None and format_name in {"pcap", "pcapng"}:
        return jsonify(_job_view(_job_row(job_database_id, "after creation"))), 202, location
    processed = _process_inline(job_database_id)
    return jsonify(_job_view(processed)), 201 if processed["status"] not in LIVE_IMPORT_STATES else 202, location


# Waiting or running: a client polls the job until it leaves these states.
LIVE_IMPORT_STATES = ("queued", "processing", "interrupted", "cancel_requested")


def _process_inline(job_id: int) -> sqlite3.Row:
    """Process the job inside the request; when a worker takes it over meanwhile, return it as it stands."""
    try:
        return _process_job(job_id)
    except ImportClaimLost:
        return _job_row(job_id, "after another processor took it over")


@require_permission("events.create")
def resume_import(job_id: int):
    row = _job_access(job_id, True)
    if not row:
        return error_response("IMPORT_NOT_FOUND", "مهمة الاستيراد غير موجودة", 404)
    if row["status"] not in {"queued", "interrupted", "failed"}:
        return error_response("IMPORT_NOT_RESUMABLE", "مهمة الاستيراد ليست في حالة قابلة للاستئناف", 409)
    now = iso_now()
    with transaction():
        # Only from the state read above: a worker that claimed the job meanwhile keeps it, and the retry is counted once.
        resumed = get_db().execute(
            """UPDATE ingestion_jobs SET status = 'queued', retry_count = retry_count + 1, completed_at = NULL,
            available_at = ?, worker_id = NULL, lease_expires_at = NULL, updated_at = ? WHERE id = ? AND status = ?""",
            (now, now, job_id, row["status"]),
        )
        if resumed.rowcount != 1:
            return error_response("IMPORT_STATE_CHANGED", "تغيرت حالة مهمة الاستيراد؛ حدّث الصفحة ثم أعد المحاولة", 409)
        if row["case_id"] is not None:
            get_db().execute("UPDATE ingestion_jobs SET executor_id = ? WHERE id = ?", (actor_id(), job_id))
            from .autopsy_domain import custody

            custody(row["case_id"], "import_execution_reauthorized", {"job_id": job_id, "original_uploader": row["created_by"], "executor": actor_id()})
        record_audit(get_db(), "resume", "import", job_id, details={"checkpoint": row["checkpoint"], "retry": int(row["retry_count"]) + 1})
    if not current_app.config["IMPORT_INLINE_EXECUTION"]:
        return jsonify(_job_view(_job_row(job_id, "after resume"))), 202
    processed = _process_inline(job_id)
    return jsonify(_job_view(processed)), 200 if processed["status"] not in LIVE_IMPORT_STATES else 202


@require_permission("events.create")
def cancel_import(job_id: int):
    row = _job_access(job_id, True)
    if not row:
        return error_response("IMPORT_NOT_FOUND", "مهمة الاستيراد غير موجودة", 404)
    if row["status"] not in {"queued", "processing", "interrupted", "failed"}:
        return error_response("IMPORT_NOT_CANCELLABLE", "مهمة الاستيراد ليست في حالة قابلة للإلغاء", 409)
    # A running job is asked to stop at its next batch; any other is cancelled at once.
    status = "cancel_requested" if row["status"] == "processing" else "cancelled"
    now = iso_now()
    with transaction():
        # Only from the state read above: a job a worker claimed meanwhile is not marked cancelled under it.
        cancelled = get_db().execute(
            "UPDATE ingestion_jobs SET status = ?, updated_at = ?, completed_at = ? WHERE id = ? AND status = ?",
            (status, now, None if status == "cancel_requested" else now, job_id, row["status"]),
        )
        if cancelled.rowcount != 1:
            return error_response("IMPORT_STATE_CHANGED", "تغيرت حالة مهمة الاستيراد؛ حدّث الصفحة ثم أعد المحاولة", 409)
        record_audit(get_db(), "cancel", "import", job_id, details={"status": status})
    return jsonify(_job_view(_job_row(job_id, "after cancellation")))
