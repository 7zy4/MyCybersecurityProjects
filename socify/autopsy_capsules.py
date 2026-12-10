import hashlib
import io
import json
import re
import sqlite3
import stat
import struct
import uuid
import zipfile
import zlib
from pathlib import PurePosixPath
from typing import Any

from cryptography.fernet import InvalidToken
from flask import Blueprint, Response, jsonify, request

from .api_contract import answers, form, integer, query, request_body, text, upload
from .autopsy_api import manager
from .autopsy_domain import canonical, custody, text_value
from .autopsy_samples import MAX_SAMPLE_BYTES
from .cases import _case_row, _creation_retry, _reference
from .db import get_db, inserted_id, transaction
from .events import event_lists
from .file_names import attachment_disposition
from .ingestion import _job_content
from .request_limits import StructureLimitError, validate_json_structure
from .security import (
    actor_id,
    cipher,
    current_user,
    decrypt_secret,
    encrypt_bytes,
    encrypt_secret,
    error_response,
    has_permission,
    require_permission,
    workspace_id,
)
from .timeutils import iso_now, iso_timestamp, utc_now
from .validation import ValidationError, public_error_message
from .zip_crypto import SAMPLE_ARCHIVE_PASSWORD, encrypted_zip

autopsy_capsules_api = Blueprint("autopsy_capsules", __name__)
MAX_EXPANDED = 64 * 1024 * 1024
MAX_ARCHIVE = MAX_EXPANDED + 512 * 1024
MAX_MEMBER = 32 * 1024 * 1024
MAX_FILES = 4096
MAX_ROWS = 50000
# What reading a damaged archive can raise, besides SOCify's own refusals: a member whose compressed stream is damaged
# raises zlib.error (an Exception only) or EOFError, which every handler must list or the import ends as a server error.
ZIP_READ_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, KeyError, TypeError, NotImplementedError, RuntimeError, OSError, EOFError, zlib.error)
PATH = re.compile(
    r"(?:data\.json|originals/[1-9][0-9]*\.bin|evidence/[1-9][0-9]*\.txt|samples/[1-9][0-9]*\.bin|reports/[1-9][0-9]*/(?:json|html|pdf|md|docx)|legacy_reports/[1-9][0-9]*\.txt)"
)
CASE_TABLES = (
    "case_notes",
    "case_tasks",
    "case_history",
    "case_evidence",
    "case_technique_annotations",
    "autopsy_case_members",
    "autopsy_case_imports",
    "autopsy_event_occurrences",
    "autopsy_records",
    "autopsy_custody",
    "autopsy_reports",
    "case_reports",
)
SCHEMA = """
CREATE TABLE IF NOT EXISTS autopsy_capsule_archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES incident_cases(id),
    profile TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    id_map TEXT NOT NULL CHECK(json_valid(id_map)),
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_autopsy_capsule_case ON autopsy_capsule_archives(case_id, id);
CREATE INDEX IF NOT EXISTS idx_autopsy_capsule_sha256 ON autopsy_capsule_archives(sha256);
CREATE TRIGGER IF NOT EXISTS autopsy_capsule_immutable_update BEFORE UPDATE ON autopsy_capsule_archives
BEGIN SELECT RAISE(ABORT, 'imported capsule archives are immutable'); END;
CREATE TRIGGER IF NOT EXISTS autopsy_capsule_immutable_delete BEFORE DELETE ON autopsy_capsule_archives
BEGIN SELECT RAISE(ABORT, 'imported capsule archives are immutable'); END;
"""


def migrate(connection):
    statement = ""
    for line in SCHEMA.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            connection.execute(statement)
            statement = ""


def digest(content):
    return hashlib.sha256(content).hexdigest()


def rows(query, values=()):
    found = get_db().execute(query + " LIMIT ?", (*values, MAX_ROWS + 1)).fetchall()
    if len(found) > MAX_ROWS:
        raise ValidationError("تتجاوز الحزمة حد الصفوف؛ استخدم تصدير السجلات المقسم والأرشيف المعتمد لدى الشركة")
    return [dict(row) for row in found]


def full_case_access(case_id):
    from .autopsy_pipeline import case_full_access

    return case_full_access(case_id)


def add_file(files, path, content):
    if len(content) > MAX_MEMBER or len(files) >= MAX_FILES - 1 or sum(map(len, files.values())) + len(content) > MAX_EXPANDED:
        raise ValidationError("تتجاوز الحزمة حدود الحجم أو عدد الملفات المسموح")
    files[path] = content


def export_snapshot(case_id, profile):
    case = _case_row(case_id)
    if case is None:
        raise ValidationError("القضية غير متاحة")
    snapshot: dict[str, Any] = {
        "case": dict(case),
        "context": dict(get_db().execute("SELECT * FROM autopsy_case_context WHERE case_id = ?", (case_id,)).fetchone() or {}),
        "tables": {},
    }
    snapshot["case"].pop("workspace_id", None)
    files: dict[str, bytes] = {}
    for table in CASE_TABLES:
        snapshot["tables"][table] = rows(f"SELECT * FROM {table} WHERE case_id = ? ORDER BY rowid", (case_id,))
    if profile == "team":
        snapshot["tables"]["case_notes"] = [row for row in snapshot["tables"]["case_notes"] if row["visibility"] != "private"]
        snapshot["tables"]["autopsy_records"] = [
            row for row in snapshot["tables"]["autopsy_records"] if json.loads(row["payload"]).get("visibility") != "private"
        ]
    records = {row["id"] for row in snapshot["tables"]["autopsy_records"]}
    snapshot["revisions"] = rows(
        "SELECT r.* FROM autopsy_record_revisions r JOIN autopsy_records a ON a.id = r.record_id WHERE a.case_id = ? ORDER BY r.record_id, r.version",
        (case_id,),
    )
    snapshot["revisions"] = [
        row
        for row in snapshot["revisions"]
        if row["record_id"] in records and (profile == "backup" or json.loads(row["payload"]).get("visibility") != "private")
    ]
    snapshot["events"] = rows("SELECT e.* FROM security_events e JOIN case_events ce ON ce.event_id = e.id WHERE ce.case_id = ? ORDER BY e.id", (case_id,))
    snapshot["event_links"] = rows("SELECT * FROM case_events WHERE case_id = ? ORDER BY event_id", (case_id,))
    snapshot["alerts"] = rows("SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = ? ORDER BY a.id", (case_id,))
    snapshot["alert_links"] = rows("SELECT * FROM case_alerts WHERE case_id = ? ORDER BY alert_id", (case_id,))
    snapshot["alert_events"] = rows(
        "SELECT ae.* FROM alert_events ae JOIN case_alerts ca ON ca.alert_id = ae.alert_id WHERE ca.case_id = ? ORDER BY ae.alert_id, ae.event_id", (case_id,)
    )
    snapshot["imports"] = rows("SELECT * FROM ingestion_jobs WHERE case_id = ? ORDER BY id", (case_id,))
    for job in snapshot["imports"]:
        if job.get("evidence_ciphertext"):
            add_file(files, f"originals/{job['id']}.bin", _job_content(job))
        job.pop("evidence_ciphertext", None)
    # An event the case borrowed from another import (a colleague's case, a team import attached here) keeps its
    # import only when the capsule carries that import with its original; otherwise the link is left out, as restore
    # can only point an event at an import it restores. The event's own provenance still names where it came from.
    carried = {job["id"] for job in snapshot["imports"] if f"originals/{job['id']}.bin" in files}
    for event in snapshot["events"]:
        if event.get("import_job_id") not in carried:
            event["import_job_id"] = None
    snapshot["tables"]["autopsy_event_occurrences"] = [row for row in snapshot["tables"]["autopsy_event_occurrences"] if row.get("job_id") in carried]
    snapshot["actors"] = _case_actors(snapshot)
    snapshot["import_errors"] = rows(
        "SELECT e.* FROM ingestion_errors e JOIN ingestion_jobs j ON j.id = e.job_id WHERE j.case_id = ? ORDER BY e.id", (case_id,)
    )
    for entry in rows(
        "SELECT c.evidence_id, c.ciphertext FROM case_evidence_content c JOIN case_evidence e ON e.id = c.evidence_id WHERE e.case_id = ? ORDER BY e.id",
        (case_id,),
    ):
        add_file(files, f"evidence/{entry['evidence_id']}.txt", decrypt_secret(entry["ciphertext"]).encode())
    snapshot["samples"] = rows(
        "SELECT id, case_id, evidence_id, filename, sha256, size, created_by, created_at FROM autopsy_samples WHERE case_id = ? ORDER BY id", (case_id,)
    )
    if profile == "backup":
        for sample in snapshot["samples"]:
            encrypted = get_db().execute("SELECT ciphertext FROM autopsy_samples WHERE id = ?", (sample["id"],)).fetchone()[0]
            content = cipher().decrypt(encrypted)
            if digest(content) != sample["sha256"]:
                raise ValidationError("بصمة العينة غير مطابقة")
            add_file(files, f"samples/{sample['id']}.bin", content)
    for report in snapshot["tables"]["autopsy_reports"]:
        if profile == "team":
            report.pop("payload", None)
            continue
        for item in rows("SELECT * FROM autopsy_report_files WHERE report_id = ? ORDER BY format", (report["id"],)):
            content = cipher().decrypt(item["content"])
            if digest(content) != item["sha256"]:
                raise ValidationError("بصمة ملف التقرير غير مطابقة")
            add_file(files, f"reports/{report['id']}/{item['format']}", content)
    for report in snapshot["tables"]["case_reports"]:
        content = report.pop("content").encode()
        if digest(content) != report["sha256"]:
            raise ValidationError("بصمة التقرير المؤرشف غير مطابقة")
        if profile == "backup":
            add_file(files, f"legacy_reports/{report['id']}.txt", content)
    snapshot["policy"] = {
        "private_notes": "included" if profile == "backup" else "excluded",
        "sample_binaries": profile == "backup",
        "authentication": "SHA-256 validates integrity, not the external author's identity",
        "foreign_workflow": "Foreign approvals, actor identities and action outcomes are archived and require independent local review",
        "reports": "complete originals" if profile == "backup" else "metadata only; use authorized complete backup for original report contents",
    }
    add_file(files, "data.json", canonical(snapshot).encode())
    manifest = {
        "format": "socify-case-capsule",
        "version": 1,
        "profile": profile,
        "source_reference": case["reference"],
        "created_at": iso_now(),
        "members": [{"path": path, "size": len(content), "sha256": digest(content)} for path, content in sorted(files.items())],
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        archive.writestr("manifest.json", canonical(manifest).encode())
        for path, content in files.items():
            archive.writestr(path, content)
    if output.tell() > MAX_ARCHIVE:
        raise ValidationError("تتجاوز الحزمة الحد المسموح")
    content = output.getvalue()
    # The checks a restore applies, run on the archive just written: the archive's own checks, then every row as the
    # restore would read it (case, imports, events, evidence, samples). An export that could never be restored fails
    # now, not on the day the archive is needed.
    _, written, members = inspect_capsule(content)
    check_restorable(written, members, digest(content))
    return content


# Columns that name a person in the rows a capsule carries.
USER_COLUMNS = frozenset(
    {
        "actor_id",
        "added_by",
        "approved_by",
        "assigned_by",
        "assignee",
        "attached_by",
        "changed_by",
        "completed_by",
        "created_by",
        "creator",
        "executor_id",
        "owner_id",
        "requested_by",
        "reviewed_by",
        "to_user",
        "updated_by",
        "user_id",
    }
)


def _case_actors(snapshot):
    """The people the capsule's rows name (members, authors, assignees, custody and history actors), with their names
    and roles, so a recipient can read who did what; not the exporting team's whole staff list."""
    found = set()

    def collect(row):
        for key, value in row.items():
            if key in USER_COLUMNS and type(value) is int:
                found.add(value)

    collect(snapshot["case"])
    sections = [snapshot[key] for key in ("revisions", "events", "event_links", "alerts", "alert_links", "imports")]
    for row in [row for section in [*sections, *snapshot["tables"].values()] for row in section]:
        collect(row)
        payload = row.get("payload")
        if isinstance(payload, str) and payload.startswith("{"):
            try:
                decoded = json.loads(payload)
            except ValueError:
                continue
            if isinstance(decoded, dict):
                collect(decoded)
    return rows(
        "SELECT u.id, socify_user_name(u.name,u.name_ar,u.name_en) AS name, u.role FROM users u WHERE u.workspace_id = ? AND u.id IN (SELECT value FROM json_each(?)) ORDER BY u.id",
        (workspace_id(), json.dumps(sorted(found))),
    )


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("مفتاح JSON مكرر")
        result[key] = value
    return result


def decode_json(content):
    if not isinstance(content, (str, bytes)):
        raise ValidationError("JSON الحزمة يتطلب نصًا")
    try:
        value = json.loads(
            content, object_pairs_hook=object_pairs, parse_constant=lambda value: (_ for _ in ()).throw(ValueError("JSON numeric constant is invalid"))
        )
        validate_json_structure(value, max_nodes=MAX_ROWS * 100)
        canonical(value).encode()
        return value
    except (UnicodeError, RecursionError, json.JSONDecodeError, StructureLimitError) as exc:
        raise ValidationError("JSON الحزمة غير صالح") from exc


def inspect_capsule(content):
    if not content or len(content) > MAX_ARCHIVE:
        raise ValidationError("حجم الحزمة خارج النطاق")
    preflight_directory(content)
    files, manifest = _read_capsule_archive(content)
    data = decode_json(files["data.json"])
    _check_capsule_shape(data)
    _check_capsule_references(data, files, manifest)
    return manifest, data, files


def _read_bounded(archive, entry, budget):
    """One member's content, read in chunks and never past what the directory declares for it: a stream that expands
    beyond its declared size, or past what is left of the archive's expansion ``budget`` (a one-item list, decreased
    here), is refused as soon as it does, before the excess is held in memory."""
    limit = min(entry.file_size, MAX_MEMBER, budget[0])
    if entry.file_size > limit:
        raise ValidationError("حجم الحزمة بعد التوسيع يتجاوز الحد")
    chunks, total = [], 0
    with archive.open(entry) as stream:
        while chunk := stream.read(min(1024 * 1024, limit + 1 - total)):
            total += len(chunk)
            if total > limit:
                raise ValidationError("حجم الحزمة بعد التوسيع يتجاوز الحد")
            chunks.append(chunk)
    if total != entry.file_size:
        raise ValidationError("بصمة ملف الحزمة أو حجمه غير مطابق")
    budget[0] -= total
    return b"".join(chunks)


def _read_capsule_archive(content):
    """Read the archive's files and manifest within the size and entry limits, verifying each file's digest."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            entries = archive.infolist()
            names = [entry.filename for entry in entries]
            if not 2 <= len(entries) <= MAX_FILES or len(set(names)) != len(names) or "manifest.json" not in names:
                raise ValidationError("فهرس الحزمة ناقص أو مكرر")
            if sum(entry.file_size for entry in entries) > MAX_EXPANDED:
                raise ValidationError("حجم الحزمة بعد التوسيع يتجاوز الحد")
            for entry in entries:
                mode = entry.external_attr >> 16
                if entry.filename != "manifest.json" and not PATH.fullmatch(entry.filename):
                    raise ValidationError("مسار ملف غير مسموح")
                if (
                    entry.is_dir()
                    or stat.S_ISLNK(mode)
                    or stat.S_IFMT(mode) not in {0, stat.S_IFREG}
                    or entry.flag_bits & 1
                    or entry.file_size > MAX_MEMBER
                    or entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                    or entry.file_size > max(entry.compress_size, 1) * 1000
                ):
                    raise ValidationError("خصائص ملف الحزمة غير مسموحة")
            by_name = {entry.filename: entry for entry in entries}
            budget = [MAX_EXPANDED]
            manifest = decode_json(_read_bounded(archive, by_name["manifest.json"], budget))
            if (
                not isinstance(manifest, dict)
                or set(manifest) != {"format", "version", "profile", "source_reference", "created_at", "members"}
                or manifest["format"] != "socify-case-capsule"
                or type(manifest["version"]) is not int
                or manifest["version"] != 1
                or manifest["profile"] not in {"team", "backup"}
            ):
                raise ValidationError("صيغة manifest غير مدعومة")
            if not isinstance(manifest["members"], list) or len(manifest["members"]) != len(entries) - 1:
                raise ValidationError("فهرس manifest لا يطابق الملفات")
            files = {}
            for item in manifest["members"]:
                if (
                    not isinstance(item, dict)
                    or set(item) != {"path", "size", "sha256"}
                    or not isinstance(item["path"], str)
                    or not PATH.fullmatch(item["path"])
                    or item["path"] in files
                    or type(item["size"]) is not int
                    or not isinstance(item["sha256"], str)
                    or item["path"] not in by_name
                ):
                    raise ValidationError("سجل manifest غير صالح")
                if item["size"] != by_name[item["path"]].file_size:
                    raise ValidationError("بصمة ملف الحزمة أو حجمه غير مطابق")
                payload = _read_bounded(archive, by_name[item["path"]], budget)
                if len(payload) != item["size"] or digest(payload) != item["sha256"]:
                    raise ValidationError("بصمة ملف الحزمة أو حجمه غير مطابق")
                files[item["path"]] = payload
            if set(files) != set(names) - {"manifest.json"} or "data.json" not in files:
                raise ValidationError("ملفات غير مفهرسة أو بيانات القضية مفقودة")
    except ZIP_READ_ERRORS as exc:
        raise ValidationError("حزمة ZIP غير صالحة أو تالفة") from exc
    return files, manifest


def _check_capsule_shape(data):
    """Check the capsule's sections, row counts, identifiers and encoded fields before anything is restored."""
    if (
        not isinstance(data, dict)
        or set(data)
        != {
            "case",
            "context",
            "tables",
            "revisions",
            "events",
            "event_links",
            "alerts",
            "alert_links",
            "alert_events",
            "actors",
            "imports",
            "import_errors",
            "samples",
            "policy",
        }
        or not isinstance(data["case"], dict)
        or not isinstance(data["context"], dict)
        or not isinstance(data["tables"], dict)
        or set(data["tables"]) not in (set(CASE_TABLES), set(CASE_TABLES) - {"autopsy_event_occurrences"})
    ):
        raise ValidationError("مخطط بيانات القضية غير مدعوم")
    for key in ("revisions", "events", "event_links", "alerts", "alert_links", "alert_events", "actors", "imports", "import_errors", "samples"):
        if not isinstance(data[key], list) or len(data[key]) > MAX_ROWS or any(not isinstance(row, dict) for row in data[key]):
            raise ValidationError("قائمة بيانات القضية غير صالحة")
    for value in data["tables"].values():
        if not isinstance(value, list) or len(value) > MAX_ROWS or any(not isinstance(row, dict) for row in value):
            raise ValidationError("جدول بيانات القضية غير صالح")
    for values in [data["events"], data["imports"], data["samples"], *data["tables"].values()]:
        identifiers = []
        for row in values:
            if "id" in row:
                identifier = row["id"]
                if type(identifier) is not int or not 1 <= identifier <= 2**63 - 1:
                    raise ValidationError("معرف سجل الحزمة غير صالح")
                identifiers.append(identifier)
        if len(set(identifiers)) != len(identifiers):
            raise ValidationError("معرف سجل الحزمة مكرر")
    for row in data["tables"]["autopsy_records"]:
        if not isinstance(row.get("kind"), str) or not isinstance(decode_json(row.get("payload")), dict):
            raise ValidationError("مخطط إفادة الحزمة غير صالح")
    for row in data["revisions"]:
        if not isinstance(decode_json(row.get("payload")), dict):
            raise ValidationError("مخطط إصدار الإفادة غير صالح")
    for row in data["tables"]["case_evidence"]:
        if not isinstance(row.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
            raise ValidationError("بصمة الدليل غير صالحة")
    for row in data["events"]:
        for key, expected in (("normalized_fields", dict), ("tags", list), ("mitre_ids", list)):
            if not isinstance(decode_json(row.get(key, "{}" if expected is dict else "[]")), expected):
                raise ValidationError("حقول السجل المطبع غير صالحة")


def _check_capsule_references(data, files, manifest):
    """Check text bounds, the team profile's sharing policy, and that every link and import original refers to something the capsule carries."""
    text_value(manifest["source_reference"], 160, True)
    text_value(data["case"].get("title"), 255, True)
    for key in ("severity", "priority", "description"):
        if key in data["case"] and not isinstance(data["case"][key], str):
            raise ValidationError("بيانات القضية غير صالحة")
    if manifest["profile"] == "team" and (
        any(row.get("visibility") == "private" for row in data["tables"]["case_notes"])
        or any(decode_json(row["payload"]).get("visibility") == "private" for row in data["tables"]["autopsy_records"])
        or any(decode_json(row.get("payload")).get("visibility") == "private" for row in data["revisions"])
        or any("payload" in row for row in data["tables"]["autopsy_reports"])
        or any(path.startswith(("samples/", "reports/", "legacy_reports/")) for path in files)
    ):
        raise ValidationError("سياسة مشاركة الحزمة لا تطابق محتواها")
    event_ids = {row["id"] for row in data["events"]}
    if any(row.get("event_id") not in event_ids for row in data["event_links"]):
        raise ValidationError("علاقة سجل الحزمة غير صالحة")
    # Restore recreates only the imports whose originals the capsule carries; an event may point at no other.
    restored_imports = {row["id"] for row in data["imports"] if f"originals/{row['id']}.bin" in files}
    if any(row.get("import_job_id") is not None and row["import_job_id"] not in restored_imports for row in data["events"]):
        raise ValidationError("مرجع مصدر السجل غير موجود")
    if any(
        row.get("evidence_type") == "event" and str(row.get("reference_id")) not in {str(item) for item in event_ids} for row in data["tables"]["case_evidence"]
    ):
        raise ValidationError("مرجع سجل الدليل مفقود")
    import_ids = restored_imports
    occurrence_keys = set()
    for row in data["tables"].get("autopsy_event_occurrences", []):
        if (
            type(row.get("job_id")) is not int
            or row["job_id"] not in import_ids
            or type(row.get("event_id")) is not int
            or row["event_id"] not in event_ids
            or not isinstance(row.get("row_key"), str)
            or not 1 <= len(row["row_key"]) <= 2000
            or row.get("disposition") not in {"accepted", "repeated"}
            or not isinstance(decode_json(row.get("provenance")), dict)
        ):
            raise ValidationError("علاقة أصل السجل غير صالحة")
        occurrence_key = (row["job_id"], row["row_key"])
        if occurrence_key in occurrence_keys:
            raise ValidationError("علاقة أصل السجل مكررة")
        occurrence_keys.add(occurrence_key)
    for row in data["imports"]:
        if f"originals/{row['id']}.bin" not in files and row.get("raw_size", 0):
            raise ValidationError("أصل استيراد مفقود")


def preflight_directory(content):
    if len(content) < 22:
        raise ValidationError("فهرس ZIP مفقود")
    signature, disk, directory_disk, disk_count, total, size, offset, comment = struct.unpack_from("<4s4H2IH", content, len(content) - 22)
    if (
        signature != b"PK\x05\x06"
        or disk
        or directory_disk
        or disk_count != total
        or not 2 <= total <= MAX_FILES
        or comment
        or offset + size != len(content) - 22
    ):
        raise ValidationError("تتطلب الحزمة فهرس ZIP32 واحدًا محدودًا بلا تعليق ختامي")
    cursor, count = offset, 0
    while cursor < offset + size:
        count += 1
        if count > MAX_FILES or cursor + 46 > offset + size or content[cursor : cursor + 4] != b"PK\x01\x02":
            raise ValidationError("فهرس ZIP يتجاوز حدود الملفات أو يحتوي بيانات تالفة")
        name_size, extra_size, comment_size = struct.unpack_from("<3H", content, cursor + 28)
        cursor += 46 + name_size + extra_size + comment_size
        if not 1 <= name_size <= 200 or cursor > offset + size:
            raise ValidationError("سجل فهرس ZIP خارج الحدود")
    if cursor != offset + size or count != total:
        raise ValidationError("عدد ملفات فهرس ZIP غير متطابق")


# What a restored event may carry, column by column: an archive from another installation is checked like new input,
# so a value the interface cannot show (an unknown severity, an oversized or binary field, a hash that does not match
# its raw data) refuses the capsule instead of entering the case.
EVENT_TEXT = {
    "source": (100, True),
    "source_type": (80, False),
    "category": (100, True),
    "event_type": (100, False),
    "title": (255, True),
    "description": (4000, False),
    "source_ip": (512, False),
    "destination_ip": (512, False),
    "username": (512, False),
    "hostname": (512, False),
    "process_name": (512, False),
    "parent_process": (512, False),
    "file_hash": (512, False),
    "action": (512, False),
    "outcome": (512, False),
    "parser_version": (80, False),
}
EVENT_SEVERITIES = {"critical", "high", "medium", "low"}
EVENT_STATUSES = {"open", "investigating", "resolved", "false_positive"}
MAX_RAW_EVENT = 1024 * 1024
# The control characters event text may not keep on restore. Ingestion stores event text as it came, trimmed and bounded
# (socify.events), so a Windows message keeps its carriage returns; those, newlines and tabs stay, and anything else of
# this kind is replaced and counted instead of refusing the whole capsule.
EVENT_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f]")
IMPORT_COUNTERS = ("estimated_total", "checkpoint", "retry_count", "accepted", "rejected", "skipped", "total")
CONTROL_OR_DIRECTION = re.compile("[\x00-\x1f\x7f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _count(value: object) -> int:
    return value if type(value) is int and 0 <= value < 10**12 else 0


def _restored_stamp(value: object, required: bool = False) -> str | None:
    """An archived import time read as new input: ISO 8601 with a timezone, written back in UTC."""
    if value is None and not required:
        return None
    try:
        return iso_timestamp(value)
    except ValueError as exc:
        raise ValidationError("وقت أصل الاستيراد غير صالح") from exc


def _restored_filename(value: object) -> str:
    """An import's file name from another installation: its last path part, with no control or direction characters."""
    name = PurePosixPath(str(value or "").replace("\\", "/")).name
    return CONTROL_OR_DIRECTION.sub("", name).strip()[:255] or "capsule-import"


def _json_text(value: object, kind: type, default: str) -> str:
    """A JSON column as text: the archived value when it decodes to the expected kind, otherwise the column's default."""
    if not isinstance(value, str):
        return default
    try:
        decoded = json.loads(value)
    except ValueError:
        return default
    return value if isinstance(decoded, kind) else default


def _event_text(value: object, limit: int, required: bool) -> tuple[str | None, int]:
    """One archived event text column as ingestion would store it (trimmed, within its length, valid text), and how many
    stray control characters were replaced in it (``EVENT_CONTROL``). The capsule's other text (the case, evidence and
    import names) keeps the strict check of ``text_value``."""
    if value is None and not required:
        return None, 0
    if not isinstance(value, str):
        raise ValidationError("يلزم نص صالح")
    result = value.strip()
    if len(result) > limit or required and not result:
        raise ValidationError("طول النص غير صالح")
    try:
        result.encode("utf-8")
    except UnicodeError as exc:
        raise ValidationError("ترميز النص غير صالح") from exc
    return EVENT_CONTROL.subn("\ufffd", result)


def _event_json(value: object, kind: type, default: str) -> str:
    """An archived event's JSON column, held to what ingestion stores: a bounded object of normalised fields, or tag and
    technique lists as ``socify.events.event_lists`` allows them. Anything else in a well-formed list or object refuses
    the capsule: a dictionary among the technique identifiers would stop the case's graph, which binds each one."""
    text = _json_text(value, kind, default)
    if len(text) > MAX_RAW_EVENT:
        raise ValidationError("حقول السجل المطبع غير صالحة")
    return text


def _restored_event(source: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """The archived event's columns, each checked as new input would be, and how many control characters its text had
    replaced (``_event_text``)."""
    values: dict[str, Any] = {}
    replaced = 0
    for column, (limit, required) in EVENT_TEXT.items():
        values[column], count = _event_text(source.get(column), limit, required)
        replaced += count
    tags = _event_json(source.get("tags"), list, "[]")
    mitre_ids = _event_json(source.get("mitre_ids"), list, "[]")
    try:
        event_lists(json.loads(tags), json.loads(mitre_ids))
    except ValidationError as exc:
        raise ValidationError("حقول السجل المطبع غير صالحة") from exc
    if source.get("severity") not in EVENT_SEVERITIES:
        raise ValidationError("خطورة السجل غير صالحة")
    raw = source.get("raw_data")
    if raw is not None and (not isinstance(raw, str) or len(raw) > MAX_RAW_EVENT):
        raise ValidationError("بيانات السجل الأصلية غير صالحة")
    try:
        event_time = iso_timestamp(source.get("event_time"))
        ingested_at = iso_timestamp(source.get("ingested_at") or source.get("event_time"))
        stamp = iso_timestamp(source["timestamp"]) if source.get("timestamp") else None
    except (ValueError, TypeError) as exc:
        raise ValidationError("وقت السجل غير صالح") from exc
    status = source.get("http_status")
    values.update(
        severity=source["severity"],
        status=source.get("status") if source.get("status") in EVENT_STATUSES else "open",
        autopsy_active=0 if source.get("autopsy_active") == 0 else 1,
        event_time=event_time,
        ingested_at=ingested_at,
        timestamp=stamp,
        http_status=status if type(status) is int and 100 <= status <= 599 else None,
        raw_data=raw,
        raw_hash=hashlib.sha256(raw.encode()).hexdigest() if raw is not None else None,
        normalized_fields=_event_json(source.get("normalized_fields"), dict, "{}"),
        tags=tags,
        mitre_ids=mitre_ids,
    )
    return values, replaced


def table_columns(table, cache):
    """A table's column names, read once per restore (``cache``), not once per row."""
    if table not in cache:
        cache[table] = frozenset(row["name"] for row in get_db().execute(f"PRAGMA table_info({table})"))
    return cache[table]


def insert_values(table, values, cache=None):
    columns = table_columns(table, {} if cache is None else cache)
    selected = {key: value for key, value in values.items() if key in columns}
    if any(not isinstance(value, (str, int, float, bytes, type(None))) for value in selected.values()):
        raise ValidationError("قيمة جدول غير صالحة")
    return inserted_id(get_db().execute(f"INSERT INTO {table} ({','.join(selected)}) VALUES ({','.join('?' for _ in selected)})", tuple(selected.values())))


def _restored_case(case):
    """The archived case's own columns, checked as new input (the strict text check)."""
    return {
        "title": text_value(case["title"], 255, True),
        "description": text_value(case.get("description", ""), 10000),
        "severity": case.get("severity") if case.get("severity") in {"critical", "high", "medium", "low"} else "medium",
        "priority": case.get("priority") if case.get("priority") in {"urgent", "high", "medium", "low"} else "medium",
    }


def check_restorable(data, files, archive_digest):
    """Every row check the restore makes, without writing anything: the case, each carried import, event, evidence record
    and sample. The export runs it on the archive it has just built (export_snapshot). Returns how many control
    characters the events' text would have replaced."""
    _restored_case(data["case"])
    for source in data["imports"]:
        path = f"originals/{int(source['id'])}.bin"
        if path in files:
            _restored_import(source, files[path], archive_digest)
    replaced = sum(_restored_event(source)[1] for source in data["events"])
    for source in data["tables"]["case_evidence"]:
        _restored_evidence(source, files)
    evidence = {str(row["id"]): row for row in data["tables"]["case_evidence"]}
    for source in data["samples"]:
        _restored_sample(source, files, evidence)
    return replaced


def restore_capsule(content, manifest, data, files, archive_digest=None):
    """Restore an inspected capsule (``inspect_capsule``) as a new case of the signed-in team, inside the caller's write
    transaction. The archive's digest is computed once (``archive_digest``, which the import already has): every row
    names it, and hashing the whole archive again per row would hold the database's only write lock for minutes."""
    now, principal = iso_now(), actor_id()
    archive_digest = archive_digest or digest(content)
    columns: dict[str, frozenset[str]] = {}
    case_id = insert_values(
        "incident_cases",
        {
            "reference": _reference(get_db(), workspace_id()),
            "workspace_id": workspace_id(),
            **_restored_case(data["case"]),
            "case_type": "investigation",
            "status": "open",
            "assignee": principal,
            "creator": principal,
            "created_at": now,
            "updated_at": now,
        },
        columns,
    )
    source_context = data["context"]
    get_db().execute("INSERT INTO case_approvals(case_id,state,requested_by,source) VALUES (?,'pending',?,'capsule_restore')", (case_id, principal))
    insert_values(
        "autopsy_case_context",
        {
            "case_id": case_id,
            "reason": "forensic_review",
            "objective": "مراجعة أدلة قضية مستوردة والتحقق من استنتاجاتها قبل اعتمادها محليًا",
            "classification": source_context.get("classification")
            if source_context.get("classification") in {"internal", "confidential", "restricted"}
            else "confidential",
            "created_at": now,
        },
        columns,
    )
    insert_values(
        "autopsy_case_members", {"case_id": case_id, "user_id": principal, "responsibility": "owner", "assigned_by": principal, "assigned_at": now}, columns
    )
    maps: dict[str, dict[str, int]] = {"events": {}, "imports": {}, "evidence": {}, "samples": {}}
    restore = {"case_id": case_id, "archive_digest": archive_digest, "maps": maps, "now": now, "principal": principal, "columns": columns}
    _restore_imports(restore, data, files)
    replaced = _restore_events(restore, data)
    _restore_occurrences(restore, data)
    from .event_identity import restore_declared_identities

    restore_declared_identities(get_db(), case_id)
    _restore_evidence(restore, data, files)
    _restore_samples(restore, data, files)
    identifier = inserted_id(
        get_db().execute(
            "INSERT INTO autopsy_capsule_archives(case_id, profile, source_reference, sha256, ciphertext, id_map, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, manifest["profile"], manifest["source_reference"], archive_digest, cipher().encrypt(content), canonical(maps), principal, now),
        )
    )
    details: dict[str, Any] = {
        "capsule_id": identifier,
        "sha256": archive_digest,
        "source_reference": manifest["source_reference"],
        "profile": manifest["profile"],
        "foreign_workflow": "immutable unverified archive; not approved or executed",
    }
    if replaced:
        # Stray control characters in event text were replaced, not refused (_event_text): the record says how many.
        details["characters_replaced"] = replaced
    custody(case_id, "capsule_imported", details)
    return {
        "case_id": case_id,
        "capsule_id": identifier,
        "sha256": archive_digest,
        "id_map": maps,
        "state": "open",
        "foreign_approvals_trusted": False,
        "characters_replaced": replaced,
    }


def _restored_import(source, payload, archive_digest):
    """An archived import batch's columns, each checked as new input, for the original ``payload`` the capsule carries;
    nothing else the archive says about it is copied. The restore adds its own columns (case, team, people, the
    encrypted original)."""
    payload_digest = digest(payload)
    if payload_digest != source.get("content_hash"):
        raise ValidationError("بصمة أصل الاستيراد غير مطابقة")
    values: dict[str, Any] = {
        "content_hash": payload_digest,
        "format": text_value(source.get("format"), 40, True),
        "source_name": text_value(source.get("source_name") or "file-import", 200, True),
        "parser_version": text_value(source.get("parser_version"), 64, True),
        "created_at": _restored_stamp(source.get("created_at"), True),
        "updated_at": _restored_stamp(source.get("updated_at")),
        "started_at": _restored_stamp(source.get("started_at")),
        "completed_at": _restored_stamp(source.get("completed_at")),
    }
    previous_options = decode_json(source.get("autopsy_options") or "{}")
    if not isinstance(previous_options, dict):
        raise ValidationError("إعدادات أصل الاستيراد غير صالحة")
    restored_options = {
        key: previous_options[key] for key in ("mapping", "source_timezone", "source_year", "source_label", "encoding", "delimiter") if key in previous_options
    }
    disconnected = source.get("source_id") is not None or (
        "capsule_source_job" in previous_options and previous_options.get("capsule_source_kind") != "declared"
    )
    restored_options.update(
        capsule_source_job=int(source["id"]), source_sha256=archive_digest, capsule_source_kind="disconnected" if disconnected else "declared"
    )
    values.update({counter: _count(source.get(counter)) for counter in IMPORT_COUNTERS})
    finished = source.get("status") in {"completed", "completed_with_errors"}
    values.update(
        # The size and name describe the original carried in the capsule, not what the archive claims about it.
        filename=_restored_filename(source.get("filename")),
        original_filename=_restored_filename(source["original_filename"]) if source.get("original_filename") else None,
        active_version=0 if source.get("active_version") == 0 else 1,
        raw_size=len(payload),
        progress=1.0 if finished else 0.0,
        last_error=None,
        status="completed" if finished else "cancelled",
        autopsy_options=canonical(restored_options),
    )
    return values


def _restore_imports(restore, data, files):
    """Restore the import batches whose originals the capsule carries, checking each digest and encrypting it under the current key."""
    case_id, principal, maps = restore["case_id"], restore["principal"], restore["maps"]
    for source in data["imports"]:
        identifier = int(source["id"])
        path = f"originals/{identifier}.bin"
        if path not in files:
            continue
        payload = files[path]
        values = _restored_import(source, payload, restore["archive_digest"])
        values.update(
            case_id=case_id,
            workspace_id=workspace_id(),
            job_id="CAP-" + uuid.uuid4().hex,
            created_by=principal,
            executor_id=principal,
            evidence_ciphertext=encrypt_bytes(payload),
        )
        new_id = insert_values("ingestion_jobs", values, restore["columns"])
        maps["imports"][str(identifier)] = new_id
        insert_values(
            "autopsy_case_imports", {"case_id": case_id, "job_id": new_id, "attached_by": principal, "attached_at": restore["now"]}, restore["columns"]
        )


def _restore_events(restore, data):
    """Restore the case's events under new identifiers, keeping their provenance and import links. Returns how many
    control characters their text had replaced (``_event_text``)."""
    case_id, principal, maps = restore["case_id"], restore["principal"], restore["maps"]
    replaced = 0
    for source in data["events"]:
        identifier = int(source["id"])
        values, count = _restored_event(source)
        replaced += count
        values.update(
            event_id="CAP-EVT-" + uuid.uuid4().hex,
            external_id=str(source.get("event_id", identifier)),
            idempotency_key=f"capsule:{case_id}:{identifier}",
            workspace_id=workspace_id(),
            owner_case_id=case_id,
            created_by=principal,
            provenance=canonical({"capsule_sha256": restore["archive_digest"], "source_event_id": identifier, "source_provenance": source.get("provenance")}),
        )
        if source.get("import_job_id") is not None:
            mapped = maps["imports"].get(str(source["import_job_id"]))
            if mapped is None:
                raise ValidationError("مرجع مصدر السجل غير موجود")
            values["import_job_id"] = mapped
        new_id = insert_values("security_events", values, restore["columns"])
        maps["events"][str(identifier)] = new_id
        insert_values("case_events", {"case_id": case_id, "event_id": new_id, "attached_by": principal, "attached_at": restore["now"]}, restore["columns"])
    return replaced


def _restore_occurrences(restore, data):
    """Restore each event's import occurrences against the restored events and imports."""
    maps = restore["maps"]
    for source in data["tables"].get("autopsy_event_occurrences", []):
        job_id = maps["imports"].get(str(source["job_id"]))
        event_id = maps["events"].get(str(source["event_id"]))
        if job_id is None or event_id is None:
            raise ValidationError("مرجع أصل السجل غير موجود")
        insert_values(
            "autopsy_event_occurrences",
            {
                "case_id": restore["case_id"],
                "job_id": job_id,
                "event_id": event_id,
                "row_key": source["row_key"],
                "provenance": source["provenance"],
                "disposition": source["disposition"],
            },
            restore["columns"],
        )


def _restored_evidence(source, files):
    """An archived evidence record's own columns, checked as new input, and the retained text the capsule carries for it
    (or None), checked against the record's digest."""
    values = {
        "evidence_type": text_value(source["evidence_type"], 100, True),
        "title": text_value(source["title"], 255, True),
        "sha256": text_value(source["sha256"], 64, True),
    }
    content = files.get(f"evidence/{int(source['id'])}.txt")
    if content is None:
        return values, None
    if digest(content) != source["sha256"]:
        raise ValidationError("بصمة محتوى الدليل غير مطابقة")
    return values, content.decode()


def _restore_evidence(restore, data, files):
    """Restore case evidence records and their retained content, pointing references at the restored rows."""
    maps, archive_digest = restore["maps"], restore["archive_digest"]
    for source in data["tables"]["case_evidence"]:
        identifier = int(source["id"])
        reference = str(source["reference_id"])
        if source["evidence_type"] == "event":
            if reference not in maps["events"]:
                raise ValidationError("مرجع سجل الدليل مفقود")
            reference = str(maps["events"][reference])
        elif source["evidence_type"] == "import" and reference in maps["imports"]:
            reference = str(maps["imports"][reference])
        elif source["evidence_type"] in {"import", "alert"}:
            # A row id of the source installation whose row is not restored here (alerts never are): kept under the
            # archive's digest, so it can never name an unrelated local alert or import that has the same number.
            reference = f"capsule:{archive_digest}:{reference}"
        values, content = _restored_evidence(source, files)
        values.update(
            case_id=restore["case_id"],
            reference_id=reference,
            provenance=canonical(
                {
                    "capsule_sha256": archive_digest,
                    "source_evidence_id": identifier,
                    "source_evidence_type": source["evidence_type"],
                    "source_reference_id": str(source["reference_id"]),
                    "source_provenance": source.get("provenance"),
                }
            ),
            added_by=restore["principal"],
            added_at=restore["now"],
        )
        new_id = insert_values("case_evidence", values, restore["columns"])
        maps["evidence"][str(identifier)] = new_id
        if content is not None:
            get_db().execute("INSERT INTO case_evidence_content(evidence_id, ciphertext) VALUES (?, ?)", (new_id, encrypt_secret(content)))


def _restored_sample(source, files, evidence):
    """The sample the capsule carries for an archived sample row, or None when it carries none (a team capsule). It is
    held to what an upload accepts (``MAX_SAMPLE_BYTES``), and the evidence record it names (``evidence``, the archive's
    evidence rows by id) must be a quarantined sample with the same digest: a restored sample cannot hang off some other
    record of the case."""
    content = files.get(f"samples/{int(source['id'])}.bin")
    if content is None:
        return None
    if len(content) > MAX_SAMPLE_BYTES:
        raise ValidationError("حجم العينة يتجاوز ما يقبله رفع العينات")
    record = evidence.get(str(source.get("evidence_id")))
    if (
        record is None
        or record.get("evidence_type") != "quarantined_sample"
        or digest(content) != source.get("sha256")
        or record.get("sha256") != source["sha256"]
    ):
        raise ValidationError("دليل العينة أو بصمتها غير مطابق")
    return content


def _restore_samples(restore, data, files):
    """Restore the samples the capsule carries, checking each digest and linked evidence and encrypting it under the current key."""
    evidence = {str(row["id"]): row for row in data["tables"]["case_evidence"]}
    maps = restore["maps"]
    for source in data["samples"]:
        content = _restored_sample(source, files, evidence)
        if content is None:
            continue
        identifier = int(source["id"])
        evidence_id = maps["evidence"].get(str(source["evidence_id"]))
        if not evidence_id:
            raise ValidationError("دليل العينة أو بصمتها غير مطابق")
        new_id = insert_values(
            "autopsy_samples",
            {
                "case_id": restore["case_id"],
                "evidence_id": evidence_id,
                "filename": _restored_filename(source.get("filename")),
                "sha256": source["sha256"],
                "size": len(content),
                "ciphertext": cipher().encrypt(content),
                "created_by": restore["principal"],
                "created_at": restore["now"],
            },
            restore["columns"],
        )
        maps["samples"][str(identifier)] = new_id


@autopsy_capsules_api.get("/api/cases/<int:case_id>/capsule")
@answers(200, 403, 404, 422)
@query({"profile": text(choices=("team", "backup"), default="team", description="team shares the case; backup also carries the samples and needs a manager")})
@require_permission("cases.export")
@require_permission("evidence.download")
def export_case_capsule(case_id: int):
    profile = request.args.get("profile", "team")
    if set(request.args) - {"profile"} or profile not in {"team", "backup"}:
        return error_response("INVALID_CAPSULE_PROFILE", "حدد مشاركة الفريق أو النسخ الاحتياطي الكامل", 422)
    if profile == "backup" and (not manager() or not has_permission(current_user(), "samples.download")):
        return error_response("PERMISSION_DENIED", "النسخة الكاملة تتطلب المدير وصلاحية تنزيل العينات", 403)
    with transaction():
        if not _case_row(case_id) or not full_case_access(case_id):
            return error_response("CASE_NOT_FOUND", "القضية أو بعض دفعاتها غير متاحة", 404)
        try:
            content = export_snapshot(case_id, profile)
        except (ValueError, InvalidToken) as exc:
            return error_response("CAPSULE_EXPORT_FAILED", public_error_message(exc, "تعذر تصدير حزمة القضية"), 422)
        custody(case_id, "capsule_exported", {"profile": profile, "sha256": digest(content), "bytes": len(content)})
    return Response(
        content,
        mimetype="application/zip",
        headers={
            "Content-Disposition": attachment_disposition(f"SOCify-case-{case_id}-{profile}.zip"),
            "Cache-Control": "no-store",
            "X-Content-SHA256": digest(content),
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )


@autopsy_capsules_api.post("/api/cases/import-capsule")
@answers(201, 403, 409, 422)
@require_permission("cases.create")
@require_permission("evidence.add")
@request_body(form({"file": upload("A case capsule (ZIP) exported from SOCify; at most 64 MiB once expanded")}, required=("file",)))
def import_case_capsule():
    # BoundedRequest allows this path MAX_ARCHIVE plus multipart framing (socify/request_limits.py).
    upload = request.files.get("file")
    if not upload:
        return error_response("INVALID_CAPSULE", "أرفق ملف ZIP واحدًا لحزمة القضية", 422)
    content = upload.stream.read(MAX_ARCHIVE + 1)
    archive_digest = digest(content)
    # A retry after a lost answer names the same key: it gets the case its first attempt restored.
    retry, refusal = _creation_retry({"capsule_sha256": archive_digest})
    if refusal is not None:
        return refusal
    try:
        manifest, data, files = inspect_capsule(content)
        if manifest["profile"] == "backup" and (not manager() or not has_permission(current_user(), "samples.download")):
            return error_response("PERMISSION_DENIED", "استيراد نسخة كاملة يتطلب المدير وصلاحية العينات", 403)
        with transaction():
            if retry is not None:
                receipt = (
                    get_db()
                    .execute(
                        "SELECT request_hash, case_id FROM case_creation_receipts WHERE workspace_id = ? AND actor_id = ? AND request_key = ?",
                        (workspace_id(), actor_id(), retry[0]),
                    )
                    .fetchone()
                )
                if receipt is not None and receipt["request_hash"] != retry[1]:
                    return error_response("CASE_REQUEST_CONFLICT", "تغير محتوى الطلب؛ أعد المحاولة كعملية جديدة", 409)
                if receipt is not None:
                    return jsonify(_restored_result(receipt["case_id"])), 201
            refused = _already_restored(archive_digest)
            if refused is not None:
                return refused
            result = restore_capsule(content, manifest, data, files, archive_digest)
            if retry is not None:
                get_db().execute(
                    "INSERT INTO case_creation_receipts(workspace_id, actor_id, request_key, request_hash, case_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (workspace_id(), actor_id(), retry[0], retry[1], result["case_id"], iso_now()),
                )
    except (ValueError, InvalidToken, sqlite3.IntegrityError, OverflowError, UnicodeError, KeyError, TypeError) as exc:
        return error_response("INVALID_CAPSULE", public_error_message(exc, "حزمة القضية غير صالحة أو تالفة"), 422)
    return jsonify(result), 201


def _already_restored(sha256):
    """The refusal for an archive the team has already restored (a second upload, a double click): restoring it again
    would open a second case with its own copy of every event. The answer names that case when the caller may see it."""
    existing = (
        get_db()
        .execute(
            "SELECT a.case_id FROM autopsy_capsule_archives a JOIN incident_cases c ON c.id = a.case_id WHERE c.workspace_id = ? AND a.sha256 = ? ORDER BY a.id LIMIT 1",
            (workspace_id(), sha256),
        )
        .fetchone()
    )
    if existing is None:
        return None
    case = _case_row(existing["case_id"])
    details = {"case_id": case["id"], "reference": case["reference"]} if case is not None else None
    return error_response("CAPSULE_ALREADY_RESTORED", "استُعيدت هذه الحزمة من قبل في قضية للفريق؛ افتح تلك القضية بدل استعادتها مرة أخرى", 409, details)


def _restored_result(case_id):
    """What the import answered for the case a capsule was restored into, read again for a retried request."""
    archive = get_db().execute("SELECT id, sha256, id_map FROM autopsy_capsule_archives WHERE case_id = ? ORDER BY id LIMIT 1", (case_id,)).fetchone()
    case = get_db().execute("SELECT status FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    # The count of replaced characters is kept only in the restore's custody entry (restore_capsule).
    entry = (
        get_db()
        .execute(
            "SELECT json_extract(details, '$.characters_replaced') FROM autopsy_custody WHERE case_id = ? AND action = 'capsule_imported' ORDER BY id LIMIT 1",
            (case_id,),
        )
        .fetchone()
    )
    return {
        "case_id": case_id,
        "capsule_id": archive["id"],
        "sha256": archive["sha256"],
        "id_map": json.loads(archive["id_map"]),
        "state": case["status"],
        "foreign_approvals_trusted": False,
        "characters_replaced": int(entry[0] or 0) if entry else 0,
    }


def _stored_member(content, path):
    """(manifest, one member's bytes or None) from an archive that was fully inspected when it was imported. Its stored
    copy is authenticated encryption, so a page view or a download reads the manifest and the one member it needs,
    checking that member's size and digest, instead of unpacking and verifying the whole archive on every request."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            manifest = decode_json(archive.read("manifest.json"))
            entry = next((item for item in manifest["members"] if item["path"] == path), None)
            if entry is None:
                return manifest, None
            payload = archive.read(path)
    except ZIP_READ_ERRORS as exc:
        raise ValidationError("حزمة ZIP غير صالحة أو تالفة") from exc
    if len(payload) != entry["size"] or digest(payload) != entry["sha256"]:
        raise ValidationError("بصمة ملف الحزمة أو حجمه غير مطابق")
    return manifest, payload


def archive_access(case_id, archive_id):
    if not _case_row(case_id) or not full_case_access(case_id):
        return None
    row = get_db().execute("SELECT * FROM autopsy_capsule_archives WHERE id = ? AND case_id = ?", (archive_id, case_id)).fetchone()
    if row and row["profile"] == "backup" and (not manager() or not has_permission(current_user(), "samples.download")):
        return None
    return row


@autopsy_capsules_api.get("/api/cases/<int:case_id>/capsules")
@answers(200, 404)
@require_permission("cases.read")
def list_case_capsules(case_id: int):
    if not _case_row(case_id) or not full_case_access(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    scope = "" if manager() and has_permission(current_user(), "samples.download") else " AND profile = 'team'"
    found = (
        get_db()
        .execute(
            f"SELECT id, profile, source_reference, sha256, created_by, created_at FROM autopsy_capsule_archives WHERE case_id = ?{scope} ORDER BY id DESC LIMIT 100",
            (case_id,),
        )
        .fetchall()
    )
    return jsonify({"items": [dict(row) for row in found], "policy": "foreign historical archive; external actors and approvals are never local authority"})


@autopsy_capsules_api.get("/api/cases/<int:case_id>/capsules/<int:archive_id>/snapshot")
@answers(200, 404, 422)
@query(
    {
        "section": text(default="case", description="manifest, a part of the archived case, or one of its tables"),
        "page": integer(1, 1000000, default=1),
        "limit": integer(1, 100, default=50),
    }
)
@require_permission("cases.read")
def capsule_snapshot(case_id: int, archive_id: int):
    row = archive_access(case_id, archive_id)
    if not row:
        return error_response("CAPSULE_NOT_FOUND", "الأرشيف غير متاح", 404)
    section = request.args.get("section", "case")
    try:
        page, limit = int(request.args.get("page", 1)), int(request.args.get("limit", 50))
        if not 1 <= page <= 1000000 or not 1 <= limit <= 100 or set(request.args) - {"section", "page", "limit"}:
            raise ValidationError("الترقيم أو المرشح غير صالح")
        manifest, data = _stored_member(cipher().decrypt(row["ciphertext"]), "data.json")
        snapshot = decode_json(data)
        if section == "manifest":
            value = manifest["members"]
        elif section in snapshot and section != "tables":
            value = snapshot[section]
        elif section in snapshot["tables"]:
            value = snapshot["tables"][section]
        else:
            raise ValidationError("قسم الأرشيف غير معروف")
        items = value if isinstance(value, list) else [value]
        return jsonify(
            {
                "section": section,
                "items": items[(page - 1) * limit : page * limit],
                "total": len(items),
                "page": page,
                "limit": limit,
                "id_map": json.loads(row["id_map"]),
                "foreign_archive": True,
            }
        )
    except (ValueError, InvalidToken) as exc:
        return error_response("INVALID_CAPSULE_VIEW", public_error_message(exc, "تعذر قراءة قسم الأرشيف المحدد"), 422)


@autopsy_capsules_api.get("/api/cases/<int:case_id>/capsules/<int:archive_id>/file/<path:member>")
@answers(200, 404, 409)
@require_permission("cases.read")
@require_permission("evidence.download")
def capsule_file(case_id: int, archive_id: int, member: str):
    row = archive_access(case_id, archive_id)
    if not row or not PATH.fullmatch(member):
        return error_response("CAPSULE_FILE_NOT_FOUND", "الملف غير متاح", 404)
    try:
        _, payload = _stored_member(cipher().decrypt(row["ciphertext"]), member)
    except (ValueError, InvalidToken):
        return error_response("CAPSULE_INTEGRITY_FAILED", "الأرشيف غير سليم", 409)
    if payload is None:
        return error_response("CAPSULE_FILE_NOT_FOUND", "الملف غير متاح", 404)
    payload_digest = digest(payload)
    if member.startswith("samples/"):
        # A sample never reaches a workstation as raw bytes: it leaves in the same encrypted ZIP a sample download gives
        # (socify.autopsy_samples.download_sample), so antivirus does not delete it on arrival and nobody runs it by a
        # double click. The digest is the sample's own.
        number = member.removeprefix("samples/").removesuffix(".bin")
        archive = encrypted_zip(f"capsule-sample-{number}.bin", payload, utc_now())
        with transaction():
            custody(case_id, "capsule_member_downloaded", {"archive_id": archive_id, "member": member, "sha256": payload_digest, "archive": "zip-infected"})
        return Response(
            archive,
            mimetype="application/zip",
            headers={
                "Content-Disposition": attachment_disposition(f"quarantined-capsule-{archive_id}-sample-{number}.zip"),
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "X-Content-SHA256": payload_digest,
                "X-SOCify-Archive-Password": SAMPLE_ARCHIVE_PASSWORD,
                "Cache-Control": "no-store",
                "X-SOCify-Quarantined": "true",
            },
        )
    with transaction():
        custody(case_id, "capsule_member_downloaded", {"archive_id": archive_id, "member": member, "sha256": payload_digest})
    return Response(
        payload,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": attachment_disposition("imported-capsule-evidence.bin"),
            "X-Content-SHA256": payload_digest,
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )
