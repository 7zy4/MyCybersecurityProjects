import hashlib
import hmac
import itertools
import json
import os
import re
import secrets
import sqlite3
import urllib.error
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from flask import Blueprint, current_app, jsonify, request

from .api_contract import answers, boolean, identifier, integer, query, request_body, text
from .audit import record_audit
from .case_states import EVIDENCE_LOCKED
from .db import get_db, inserted_id, transaction
from .events import ingest_event
from .ingestion import _attach_import_result, characters_replaced, parse_records
from .outbound import fetch_source_bytes
from .schema import public_id
from .security import (
    actor_id,
    current_user,
    decrypt_secret,
    encrypt_bytes,
    encrypt_secret,
    error_response,
    require_permission,
    safe_external_endpoint,
    workspace_id,
)
from .timeutils import iso_now
from .validation import ValidationError, ascii_integer, public_error_message

sources_api = Blueprint("sources", __name__)

SOURCE_TYPES = {"synthetic", "file", "syslog", "http", "windows", "linux", "web", "cef"}
MAX_REMOTE_PULL_BYTES = 5 * 1024 * 1024
MAX_INGEST_BATCH_RECORDS = 5000
# What an HTTP header value can carry (a pull sends the credential as its Authorization header): printable Latin-1. A line
# break, any other control character or a character beyond Latin-1 (a zero-width space pasted with a token) is refused
# where the credential is saved, not at every pull.
HEADER_TEXT = re.compile(r"[\x20-\x7e\xa0-\xff]+")


def _fetch_remote_events_bytes(url: str, headers: dict[str, str]) -> tuple[bytes, str]:
    allowlist = {item.strip().lower() for item in os.environ.get("SOCIFY_SOURCE_ALLOWLIST", "").split(",") if item.strip()}
    return fetch_source_bytes(url, headers, allowlist, MAX_REMOTE_PULL_BYTES)


def _source_view(row: sqlite3.Row | None) -> dict[str, Any]:
    if row is None:
        raise RuntimeError("source disappeared during request")
    data = dict(row)
    data.pop("api_key", None)
    data.pop("credential_ciphertext", None)
    token_hash = data.pop("ingest_token_hash", None)
    data["credentials_stored"] = bool(data.pop("credential_configured", 0))
    data["ingest_key_configured"] = bool(token_hash)
    return data


def _linked_account_refused():
    """An ingest key outlives whoever issued it, so a linked MSSP account issues none (socify.teams)."""
    from .teams import DELEGATE_CREDENTIAL_MESSAGE, delegate_persistence_refused

    return delegate_persistence_refused(current_user(), DELEGATE_CREDENTIAL_MESSAGE)


# A linked MSSP account lasts only as long as its grant (socify.teams.delegate_persistence_refused): it may not retire a
# team's source, point a source that holds the team's stored credential somewhere else, or resume a source the team paused.
DELEGATE_SOURCE_MESSAGE = (
    "الحساب المرتبط لا يُنهي مصادر الفريق ولا يغيّر عنوان مصدر يحفظ اعتمادًا ولا يستأنف مصدرًا أوقفه الفريق؛ يتولى ذلك مدير الأمن السيبراني في الفريق"
)
SOURCE_RETIRED_MESSAGE = "أُنهي هذا المصدر نهائيًا؛ يبقى اسمه وسجلاته السابقة للتدقيق، ولاستقبال السجلات من جديد أنشئ مصدرًا آخر"


def _delegate_source_refused():
    from .teams import delegate_persistence_refused

    return delegate_persistence_refused(current_user(), DELEGATE_SOURCE_MESSAGE)


def _source_retired():
    return error_response("SOURCE_RETIRED", SOURCE_RETIRED_MESSAGE, 409)


def _endpoint_host(endpoint: object) -> str | None:
    """The host of a source address, as the audit log records it: the path or query of a pull address may carry a token."""
    if not isinstance(endpoint, str) or not endpoint:
        return None
    try:
        return urlsplit(endpoint).hostname
    except ValueError:
        return None


def _extract_source_token() -> str | None:
    direct = request.headers.get("X-SOCify-Source-Key", "").strip()
    if direct:
        return direct
    auth = request.headers.get("Authorization", "").strip()
    for prefix in ("Bearer ", "Splunk "):
        if auth.startswith(prefix) and len(auth) > len(prefix):
            return auth[len(prefix) :].strip()
    return None


def _batch_records(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """At most one record past the batch limit: the caller refuses an oversized batch without the parser building (and
    holding in memory) every record behind it."""
    return list(itertools.islice(records, MAX_INGEST_BATCH_RECORDS + 1))


def _parse_stream_payload(raw_bytes: bytes, content_type: str, source_name: str) -> tuple[str, list[dict[str, Any]]]:
    if not raw_bytes or not raw_bytes.strip():
        raise ValidationError("الدفعة المرسلة فارغة")
    if len(raw_bytes) > int(current_app.config["MAX_CONTENT_LENGTH"]):
        raise ValidationError("الدفعة تتجاوز حد الرفع المضبوط")
    ct_lower = content_type.lower()
    options = {"mapping": {}, "source_timezone": "UTC"}
    if "ndjson" in ct_lower or "jsonl" in ct_lower:
        fmt, iterator = parse_records("stream.jsonl", raw_bytes, "jsonl", source_name, options)
        return fmt, _batch_records(iterator)
    if "json" in ct_lower or raw_bytes.lstrip().startswith((b"{", b"[")):
        try:
            decoded = json.loads(raw_bytes.decode("utf-8-sig"))
            # Written again with ASCII escapes: an unpaired surrogate escape in one event cannot be encoded as UTF-8, and
            # the parser's record normaliser replaces it (socify.ingestion._readable_record) instead of the whole batch
            # being refused here for it.
            if isinstance(decoded, dict) and isinstance(decoded.get("events"), list):
                serialized = json.dumps(decoded["events"], ensure_ascii=True).encode("utf-8")
                fmt, iterator = parse_records("stream.json", serialized, "json", source_name, options)
                return fmt, _batch_records(iterator)
            if isinstance(decoded, dict) and isinstance(decoded.get("event"), dict):
                serialized = json.dumps([decoded["event"]], ensure_ascii=True).encode("utf-8")
                fmt, iterator = parse_records("stream.json", serialized, "json", source_name, options)
                return fmt, _batch_records(iterator)
        except json.JSONDecodeError:
            if raw_bytes.lstrip().startswith(b"{"):
                fmt, iterator = parse_records("stream.jsonl", raw_bytes, "jsonl", source_name, options)
                return fmt, _batch_records(iterator)
    fmt, iterator = parse_records("stream.log", raw_bytes, "auto", source_name, options)
    return fmt, _batch_records(iterator)


def _source_actor(ws_id: int, target_case_id: int | None, actor: int | None) -> int | None:
    """The account recorded for pushed events: the caller, else the case assignee or creator, else the first active member."""
    effective_actor = actor
    if effective_actor is None:
        owner_row = (
            get_db()
            .execute(
                "SELECT COALESCE(assignee, creator) FROM incident_cases WHERE id = ? AND workspace_id = ?",
                (target_case_id, ws_id),
            )
            .fetchone()
            if target_case_id
            else None
        )
        if owner_row and owner_row[0]:
            effective_actor = int(owner_row[0])
        else:
            fallback_user = get_db().execute("SELECT id FROM users WHERE workspace_id = ? AND is_active = 1 ORDER BY id LIMIT 1", (ws_id,)).fetchone()
            effective_actor = int(fallback_user[0]) if fallback_user else None
    return effective_actor


def _retained_case_batch(
    ws_id: int, source_id: int, target_case_id: int, content_hash: str, fmt: str, now: str, effective_actor: int | None
) -> dict[str, Any] | None:
    """The answer for a batch this case already holds unchanged, after recording the retry; None when the batch is new."""
    retained = (
        get_db()
        .execute(
            """SELECT id, total FROM ingestion_jobs WHERE workspace_id = ? AND source_id = ? AND case_id = ?
           AND content_hash = ? AND status = 'completed' AND active_version = 1 AND (accepted > 0 OR skipped > 0) AND rejected = 0
           ORDER BY id LIMIT 1""",
            (ws_id, source_id, target_case_id, content_hash),
        )
        .fetchone()
    )
    if retained:
        get_db().execute(
            "UPDATE event_sources SET error_rate = 0, last_sync = ?, status = 'connected', updated_at = ? WHERE id = ?",
            (now, now, source_id),
        )
        record_audit(
            get_db(),
            "ingest_retry",
            "source",
            source_id,
            details={"accepted": 0, "skipped": retained["total"], "case_id": target_case_id, "retained_job_id": retained["id"]},
            actor=effective_actor,
            workspace=ws_id,
        )
        return {
            "source_id": source_id,
            "case_id": target_case_id,
            "format": fmt,
            "accepted": 0,
            "rejected": 0,
            "skipped": retained["total"],
            "alerts_triggered": 0,
            "alert_ids": [],
        }
    return None


def _open_case_batch(
    ws_id: int,
    source_id: int,
    source_name: str,
    target_case_id: int,
    fmt: str,
    content_hash: str,
    raw_bytes: bytes,
    records: list[dict[str, Any]],
    effective_actor: int | None,
    now: str,
) -> int:
    """Retain the pushed bytes as an import of the case and record them as its evidence; returns the import row id."""
    ciphertext = encrypt_bytes(raw_bytes)
    cursor = get_db().execute(
        """INSERT INTO ingestion_jobs
           (job_id, workspace_id, source_id, case_id, filename, original_filename, format,
            content_hash, evidence_ciphertext, raw_size, estimated_total, source_name, status,
            parser_version, active_version, autopsy_options, created_by, executor_id, created_at, updated_at, available_at, completed_at, progress)
           VALUES (?, ?, ?, ?, 'siem-stream.log', 'siem-stream.log', ?, ?, ?, ?, ?, ?, 'completed', 'socify-siem', 1, '{}', ?, ?, ?, ?, ?, ?, 1)""",
        (
            public_id("IMP"),
            ws_id,
            source_id,
            target_case_id,
            fmt,
            content_hash,
            ciphertext,
            len(raw_bytes),
            len(records),
            source_name,
            effective_actor,
            effective_actor,
            now,
            now,
            now,
            now,
        ),
    )
    job_db_id = inserted_id(cursor)
    get_db().execute(
        "INSERT INTO autopsy_case_imports(case_id, job_id, attached_by, attached_at) VALUES (?, ?, ?, ?)",
        (target_case_id, job_db_id, effective_actor, now),
    )
    get_db().execute(
        "INSERT INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'import', ?, ?, ?, ?, ?, ?)",
        (
            target_case_id,
            str(job_db_id),
            f"SIEM Stream ({source_name})",
            content_hash,
            json.dumps({"source_id": source_id, "source": source_name, "format": fmt}),
            effective_actor,
            now,
        ),
    )
    return job_db_id


def _store_source_record(
    source_row: sqlite3.Row,
    record: dict[str, Any],
    idx: int,
    content_hash: str,
    effective_actor: int | None,
    target_case_id: int | None,
    job_db_id: int | None,
    job_row: sqlite3.Row | None,
) -> tuple[str, list[int]]:
    """Store one pushed record in its own savepoint; returns whether it was accepted, skipped or rejected, and its alerts."""
    ws_id = int(source_row["workspace_id"])
    source_id = int(source_row["id"])
    source_name = str(source_row["name"])
    record = dict(record)
    record["source"] = source_name
    if record.get("source_type") in (None, "import", "synthetic"):
        record["source_type"] = "http" if source_row["type"] == "http" else str(source_row["type"])
    record["provenance"] = {**record.get("provenance", {}), "file_sha256": content_hash}
    get_db().execute("SAVEPOINT source_row")
    try:
        # Outside a case, ingest_event keys a record that names its own event ID by it within this registered source,
        # so the same event sent again in a later batch is a duplicate, and any other record by its place in this exact
        # batch, so a retried batch stores nothing twice. A case batch keys its rows itself.
        batch_key = f"siem:{source_id}:{content_hash}:{idx}"
        record.pop("idempotency_key", None)
        if target_case_id is not None:
            record["idempotency_key"] = batch_key
        ev_id, triggered, duplicate = ingest_event(
            get_db(),
            record,
            effective_actor,
            ws_id,
            target_case_id,
            job_db_id,
            True,
            import_row=idx,
            transport_key=batch_key,
            key_scope={"source_id": source_id},
        )
        if target_case_id is not None and job_row is not None:
            _attach_import_result(job_row, ev_id, triggered)
        outcome = ("skipped", []) if duplicate else ("accepted", triggered)
        get_db().execute("RELEASE SAVEPOINT source_row")
    except (ValueError, TypeError, OverflowError, sqlite3.Error):
        # TypeError too: a value of a kind the record's fields cannot hold rejects that record, never the whole batch.
        get_db().execute("ROLLBACK TO SAVEPOINT source_row")
        get_db().execute("RELEASE SAVEPOINT source_row")
        return "rejected", []
    return outcome


def _ingest_records_for_source(
    source_row: sqlite3.Row,
    raw_bytes: bytes,
    content_type: str,
    target_case_id: int | None,
    actor: int | None,
) -> dict[str, Any]:
    ws_id = int(source_row["workspace_id"])
    source_id = int(source_row["id"])
    source_name = str(source_row["name"])
    fmt, records = _parse_stream_payload(raw_bytes, content_type, source_name)
    if len(records) > MAX_INGEST_BATCH_RECORDS:
        raise ValidationError("الدفعة تحوي سجلات أكثر مما تقبله الدفعة الواحدة؛ قسّمها إلى دفعات أصغر")

    effective_actor = _source_actor(ws_id, target_case_id, actor)

    content_hash = hashlib.sha256(raw_bytes).hexdigest()
    now = iso_now()
    accepted = 0
    rejected = 0
    skipped = 0
    alert_ids: list[int] = []

    with transaction():
        # Read again where the batch is written: a source or team switched off meanwhile accepts nothing.
        if (
            get_db()
            .execute(
                "SELECT 1 FROM event_sources s JOIN workspaces w ON w.id = s.workspace_id WHERE s.id = ? AND s.is_active = 1 AND w.is_active = 1",
                (source_id,),
            )
            .fetchone()
            is None
        ):
            raise ValidationError("المصدر أو فريقه معطل")
        job_db_id: int | None = None
        if target_case_id is not None:
            case_check = (
                get_db()
                .execute(
                    "SELECT id, status, archived_at FROM incident_cases WHERE id = ? AND workspace_id = ?",
                    (target_case_id, ws_id),
                )
                .fetchone()
            )
            if not case_check or case_check["archived_at"] is not None or case_check["status"] in EVIDENCE_LOCKED:
                raise ValidationError("القضية المرتبطة بالمصدر مغلقة أو غير متاحة")
            retained = _retained_case_batch(ws_id, source_id, target_case_id, content_hash, fmt, now, effective_actor)
            if retained is not None:
                return retained
            job_db_id = _open_case_batch(ws_id, source_id, source_name, target_case_id, fmt, content_hash, raw_bytes, records, effective_actor, now)

        job_row = get_db().execute("SELECT * FROM ingestion_jobs WHERE id = ?", (job_db_id,)).fetchone() if job_db_id else None
        for idx, record in enumerate(records, 1):
            if record.get("__parse_error"):
                rejected += 1
                continue
            outcome, triggered = _store_source_record(source_row, record, idx, content_hash, effective_actor, target_case_id, job_db_id, job_row)
            if outcome == "accepted":
                accepted += 1
                alert_ids.extend(triggered)
            elif outcome == "skipped":
                skipped += 1
            else:
                rejected += 1

        if job_db_id is not None and target_case_id is not None:
            from .autopsy_domain import custody, touch_case

            get_db().execute(
                "UPDATE ingestion_jobs SET accepted = ?, rejected = ?, skipped = ?, total = ?, checkpoint = ?, status=? WHERE id = ?",
                (accepted, rejected, skipped, len(records), len(records), "completed_with_errors" if rejected else "completed", job_db_id),
            )
            custody(
                target_case_id,
                "siem_stream_ingested",
                {"source_id": source_id, "job_id": job_db_id, "accepted": accepted, "alerts": len(alert_ids), "sha256": content_hash},
                actor=effective_actor,
            )
            touch_case(target_case_id)

        total_attempt = accepted + rejected + skipped
        err_rate = (rejected / total_attempt) if total_attempt else 0.0
        get_db().execute(
            "UPDATE event_sources SET rows_ingested = rows_ingested + ?, error_rate = ?, last_sync = ?, status = ?, updated_at = ? WHERE id = ?",
            (accepted, err_rate, now, "connected" if accepted or not rejected else "failed", now, source_id),
        )
        details: dict[str, Any] = {"accepted": accepted, "rejected": rejected, "alerts_triggered": len(alert_ids), "case_id": target_case_id}
        # Text that could not be encoded was replaced, not refused: the record and the answer say how many characters.
        replaced = characters_replaced(records)
        if replaced:
            details["characters_replaced"] = replaced
        record_audit(get_db(), "ingest", "source", source_id, details=details, actor=effective_actor, workspace=ws_id)

    result: dict[str, Any] = {
        "source_id": source_id,
        "case_id": target_case_id,
        "format": fmt,
        "accepted": accepted,
        "rejected": rejected,
        "skipped": skipped,
        "alerts_triggered": len(alert_ids),
        "alert_ids": alert_ids,
    }
    if replaced:
        result["characters_replaced"] = replaced
    return result


def _source_access(case_id: int | None) -> bool:
    """Whether the signed-in person may see and act on a source linked to ``case_id``. A source with no case is the
    team's; one linked to a case follows that case's access, as the case's own pages do: visible to them, approved,
    selected when the team requires a selection, and with every import batch it draws on open to them. Every source
    endpoint applies it, so a source never reaches into a case its user cannot open."""
    if case_id is None:
        return True
    from .autopsy_pipeline import case_full_access
    from .autopsy_workspace import case_approved, selected_ids
    from .cases import _case_row

    if not _case_row(case_id) or not case_approved(case_id) or not case_full_access(case_id):
        return False
    return not current_app.config["REQUIRE_INVESTIGATION_SELECTION"] or case_id in set(selected_ids())


def _case_target_refusal(case_id: int | None):
    """The refusal for linking or pulling into ``case_id``, or None: the case must be open to the person and not closed."""
    if case_id is None:
        return None
    if type(case_id) is not int or not _source_access(case_id):
        return error_response("CASE_NOT_FOUND", "القضية المرتبطة غير متاحة", 404)
    status = get_db().execute("SELECT status FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    if status is None or status["status"] in EVIDENCE_LOCKED:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)
    return None


def _team_source(source_id: int) -> sqlite3.Row | None:
    """A source of the signed-in team that the person may act on (``_source_access``), or None."""
    row = get_db().execute("SELECT * FROM event_sources WHERE id = ? AND workspace_id = ?", (source_id, workspace_id())).fetchone()
    return row if row is not None and _source_access(row["default_case_id"]) else None


@sources_api.get("/api/sources")
@answers(200)
@require_permission("sources.read")
def list_sources():
    rows = get_db().execute("SELECT * FROM event_sources WHERE workspace_id = ? ORDER BY name", (workspace_id(),)).fetchall()
    allowed = {case_id for case_id in {row["default_case_id"] for row in rows} if _source_access(case_id)}
    return jsonify([_source_view(row) for row in rows if row["default_case_id"] in allowed])


# The fields _source_payload() reads. A case's SIEM connector takes neither is_active nor default_case_id: it is active
# and its case is the path's.
SOURCE_FIELDS = {
    "name": text(100, min_length=2, description="Surrounding spaces are ignored"),
    "type": text(choices=SOURCE_TYPES),
    "endpoint": text(500, nullable=True, description="The address a pull reads from"),
    "credential": text(4096, min_length=1, nullable=True, description="Stored encrypted and never shown again; null removes it"),
    "api_key": text(4096, min_length=1, nullable=True, description="An older name for credential, read when credential is absent"),
    "is_active": boolean(),
    "default_case_id": integer(1, nullable=True, description="The one case the source feeds; null for the team's queue"),
    "generate_ingest_key": boolean(description="Issue an ingest key, shown once in the answer"),
}


def _source_payload(require_all: bool = True) -> tuple[dict[str, Any] | None, object | None]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    result: dict[str, Any] = {}
    if require_all or "name" in data:
        name = data.get("name")
        if not isinstance(name, str) or not 2 <= len(name.strip()) <= 100:
            return None, error_response("INVALID_SOURCE_NAME", "اسم المصدر مطلوب وبحد أقصى 100 محرف", 422)
        result["name"] = name.strip()
    if require_all or "type" in data:
        source_type = data.get("type")
        # The type check first: a list or object sent as the type cannot be looked up in the set at all.
        if not isinstance(source_type, str) or source_type not in SOURCE_TYPES:
            return None, error_response("INVALID_SOURCE_TYPE", "نوع المصدر غير مدعوم", 422)
        result["type"] = source_type
    if "endpoint" in data or require_all:
        endpoint = data.get("endpoint")
        if endpoint is not None and (not isinstance(endpoint, str) or len(endpoint) > 500):
            return None, error_response("INVALID_SOURCE_ENDPOINT", "عنوان المصدر غير صالح", 422)
        result["endpoint"] = endpoint.strip() if isinstance(endpoint, str) else None
    if "credential" in data or "api_key" in data:
        credential = data.get("credential", data.get("api_key"))
        if isinstance(credential, str):
            # Trimmed as the name and the address are: a token read from a file usually ends with a line break.
            credential = credential.strip()
        if credential is not None and (not isinstance(credential, str) or not 1 <= len(credential) <= 4096):
            return None, error_response("INVALID_SOURCE_CREDENTIAL", "بيانات الاعتماد غير صالحة", 422)
        if credential is not None and not HEADER_TEXT.fullmatch(credential):
            return None, error_response(
                "INVALID_SOURCE_CREDENTIAL", "بيانات الاعتماد تحوي محرفًا لا يُرسل في ترويسة HTTP؛ أعد لصقها بلا مسافات خفية أو محارف تحكم", 422
            )
        result["credential"] = credential
    if "is_active" in data:
        if not isinstance(data["is_active"], bool):
            return None, error_response("INVALID_SOURCE_STATE", "حدد حالة المصدر: مفعّل أو موقوف", 422)
        result["is_active"] = data["is_active"]
    if "default_case_id" in data:
        cid = data["default_case_id"]
        if cid is not None and (type(cid) is not int or cid < 1):
            return None, error_response("INVALID_SOURCE_CASE", "معرف القضية المرتبطة غير صالح", 422)
        result["default_case_id"] = cid
    if "generate_ingest_key" in data:
        if not isinstance(data["generate_ingest_key"], bool):
            return None, error_response("INVALID_SOURCE_STATE", "حدد إن كان يلزم إنشاء مفتاح استقبال جديد (نعم أو لا)", 422)
        result["generate_ingest_key"] = data["generate_ingest_key"]
    return result, None


@sources_api.post("/api/sources")
@answers(201, 400, 403, 404, 409, 422)
@require_permission("sources.manage")
@request_body(SOURCE_FIELDS, required=("name", "type"))
def create_source():
    data, failure = _source_payload()
    if failure:
        return failure
    if data is None:
        raise RuntimeError("source payload validation did not return data")
    default_case_id = data.pop("default_case_id", None)
    if refusal := _case_target_refusal(default_case_id):
        return refusal
    generate_key = bool(data.pop("generate_ingest_key", False))
    if generate_key and (refusal := _linked_account_refused()):
        return refusal
    raw_ingest_key = secrets.token_urlsafe(32) if generate_key else None
    token_hash = hashlib.sha256(raw_ingest_key.encode()).hexdigest() if raw_ingest_key else None
    credential = data.pop("credential", None)
    ciphertext = encrypt_secret(credential) if isinstance(credential, str) and credential else None
    now = iso_now()
    with transaction():
        cursor = get_db().execute(
            """INSERT INTO event_sources
            (workspace_id, name, type, endpoint, api_key, credential_ciphertext, credential_configured, status,
            is_active, rows_ingested, error_rate, default_case_id, ingest_token_hash, created_at, updated_at)
            VALUES (?, ?, ?, ?, NULL, ?, ?, 'not_tested', ?, 0, 0, ?, ?, ?, ?)""",
            (
                workspace_id(),
                data["name"],
                data["type"],
                data.get("endpoint"),
                ciphertext,
                1 if ciphertext else 0,
                1 if data.get("is_active", True) else 0,
                default_case_id,
                token_hash,
                now,
                now,
            ),
        )
        source_id = inserted_id(cursor)
        record_audit(get_db(), "create", "source", source_id, details={"type": data["type"], "credential_configured": bool(ciphertext)})
    row = get_db().execute("SELECT * FROM event_sources WHERE id = ?", (source_id,)).fetchone()
    payload = _source_view(row)
    if raw_ingest_key:
        payload["ingest_key"] = raw_ingest_key
    return jsonify(payload), 201, {"Location": f"/api/sources/{source_id}"}


def _endpoint_changed(row: sqlite3.Row, updates: dict[str, Any]) -> bool:
    return "endpoint" in updates and (updates["endpoint"] or None) != (row["endpoint"] or None)


def _endpoint_change_refusal(row: sqlite3.Row, data: dict[str, Any], updates: dict[str, Any]):
    """The refusal of a new address for a source that holds a stored credential, or None. A pull sends the stored
    credential to the source's address, so a new address must come with the credential again (or with its removal):
    otherwise whoever may edit the source could send the team's secret anywhere. A linked MSSP account changes no such
    address at all. Checked before the write and again inside it, on the source as it is then."""
    if not _endpoint_changed(row, updates) or not (row["credential_ciphertext"] or row["api_key"]):
        return None
    if refusal := _delegate_source_refused():
        return refusal
    if "credential" not in data:
        return error_response(
            "SOURCE_CREDENTIAL_REQUIRED", "تغيير عنوان المصدر يتطلب إعادة إدخال اعتماده أو حذفه، فلا يُرسل الاعتماد المحفوظ إلى عنوان جديد", 422
        )
    return None


@sources_api.put("/api/sources/<int:source_id>")
@sources_api.patch("/api/sources/<int:source_id>")
@answers(200, 400, 403, 404, 409, 422)
@require_permission("sources.manage")
@request_body({name: field for name, field in SOURCE_FIELDS.items() if name != "generate_ingest_key"}, description="Only the fields sent change")
def update_source(source_id: int):
    row = _team_source(source_id)
    if not row:
        return error_response("SOURCE_NOT_FOUND", "المصدر غير موجود", 404)
    if row["retired_at"]:
        return _source_retired()
    data, failure = _source_payload(False)
    if failure:
        return failure
    if data is None:
        raise RuntimeError("source payload validation did not return data")
    updates: dict[str, Any] = {key: value for key, value in data.items() if key in {"name", "type", "endpoint"}}
    if refusal := _endpoint_change_refusal(row, data, updates):
        return refusal
    if data.get("is_active") is True and not row["is_active"] and (refusal := _delegate_source_refused()):
        return refusal
    if "default_case_id" in data:
        if data["default_case_id"] != row["default_case_id"] and (refusal := _case_target_refusal(data["default_case_id"])):
            return refusal
        updates["default_case_id"] = data["default_case_id"]
    if "is_active" in data:
        updates["is_active"] = 1 if data["is_active"] else 0
        if not data["is_active"]:
            updates["status"] = "disabled"
        elif not row["is_active"]:
            updates["status"] = "not_tested"
    if "credential" in data:
        credential = data["credential"]
        updates["credential_ciphertext"] = encrypt_secret(credential) if isinstance(credential, str) and credential else None
        updates["credential_configured"] = 1 if updates["credential_ciphertext"] else 0
        updates["api_key"] = None
    if not updates:
        return error_response("NO_CHANGES", "لم تُرسل حقول قابلة للتعديل", 422)
    updates["updated_at"] = iso_now()
    assignments = ", ".join(f"{key} = ?" for key in updates)
    with transaction():
        # Read again where the change is written: not a source retired meanwhile (retiring is final), and the address
        # rule decided on the source as it is now, so a credential another manager stored a moment ago is never sent to
        # a new address without being entered again.
        current = get_db().execute("SELECT * FROM event_sources WHERE id = ?", (source_id,)).fetchone()
        if current is None or current["retired_at"]:
            return _source_retired()
        if refusal := _endpoint_change_refusal(current, data, updates):
            return refusal
        details: dict[str, Any] = {"fields": list(updates)}
        if _endpoint_changed(current, updates):
            details.update(previous_endpoint_host=_endpoint_host(current["endpoint"]), endpoint_host=_endpoint_host(updates["endpoint"]))
        changed = get_db().execute(f"UPDATE event_sources SET {assignments} WHERE id = ? AND retired_at IS NULL", (*updates.values(), source_id))
        if changed.rowcount != 1:
            return _source_retired()
        record_audit(get_db(), "update", "source", source_id, details=details)
    return jsonify(_source_view(get_db().execute("SELECT * FROM event_sources WHERE id = ?", (source_id,)).fetchone()))


@sources_api.post("/api/sources/<int:source_id>/rotate-key")
@answers(200, 403, 404, 409)
@require_permission("sources.manage")
def rotate_source_key(source_id: int):
    row = _team_source(source_id)
    if not row:
        return error_response("SOURCE_NOT_FOUND", "المصدر غير موجود", 404)
    if refusal := _linked_account_refused():
        return refusal
    if row["retired_at"]:
        return _source_retired()
    raw_key = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw_key.encode()).hexdigest()
    now = iso_now()
    with transaction():
        rotated = get_db().execute(
            "UPDATE event_sources SET ingest_token_hash = ?, updated_at = ? WHERE id = ? AND retired_at IS NULL", (digest, now, source_id)
        )
        if rotated.rowcount != 1:
            return _source_retired()
        record_audit(get_db(), "rotate_key", "source", source_id)
    updated = get_db().execute("SELECT * FROM event_sources WHERE id = ?", (source_id,)).fetchone()
    return jsonify({**_source_view(updated), "ingest_key": raw_key})


@sources_api.delete("/api/sources/<int:source_id>")
@answers(204, 404, 409)
@require_permission("sources.manage")
def disable_source(source_id: int):
    """Pause a source: it stops receiving logs and keeps its ingest key and stored credential, so it can be resumed."""
    row = _team_source(source_id)
    if not row:
        return error_response("SOURCE_NOT_FOUND", "المصدر غير موجود", 404)
    if row["retired_at"]:
        return _source_retired()
    with transaction():
        get_db().execute(
            "UPDATE event_sources SET is_active = 0, status = 'disabled', updated_at = ? WHERE id = ? AND retired_at IS NULL", (iso_now(), source_id)
        )
        record_audit(get_db(), "disable", "source", source_id)
    return "", 204


@sources_api.post("/api/sources/<int:source_id>/retire")
@answers(200, 403, 404, 409)
@require_permission("sources.manage")
def retire_source(source_id: int):
    """End a source for good: its ingest key, stored credential and address are erased, so nothing can send to it or pull
    with it again, and it cannot be resumed. The row stays, with its name, for the audit trail and the events it brought
    in. Pausing (DELETE) is the reversible way to stop a source."""
    row = _team_source(source_id)
    if not row:
        return error_response("SOURCE_NOT_FOUND", "المصدر غير موجود", 404)
    if refusal := _delegate_source_refused():
        return refusal
    if row["retired_at"]:
        return _source_retired()
    now = iso_now()
    with transaction():
        retired = get_db().execute(
            "UPDATE event_sources SET retired_at = ?, is_active = 0, status = 'retired', ingest_token_hash = NULL, credential_ciphertext = NULL, "
            "credential_configured = 0, api_key = NULL, endpoint = NULL, updated_at = ? WHERE id = ? AND retired_at IS NULL",
            (now, now, source_id),
        )
        if retired.rowcount != 1:
            return _source_retired()
        # Named so the audit keeps them readable: a detail key naming a secret is redacted (socify.security.sensitive_key).
        details = {"ingest_key_withdrawn": bool(row["ingest_token_hash"]), "pull_access_erased": bool(row["credential_ciphertext"] or row["api_key"])}
        record_audit(get_db(), "retire", "source", source_id, details=details)
    return jsonify(_source_view(get_db().execute("SELECT * FROM event_sources WHERE id = ?", (source_id,)).fetchone()))


@sources_api.post("/api/sources/<int:source_id>/test")
@answers(200, 404, 409, 422)
@require_permission("sources.manage")
def test_source(source_id: int):
    row = _team_source(source_id)
    if not row:
        return error_response("SOURCE_NOT_FOUND", "المصدر غير موجود", 404)
    if row["retired_at"]:
        return _source_retired()
    source_type = row["type"]
    status = "unsupported"
    message = "التحقق الشبكي غير مفعّل لهذا النوع"
    if source_type in {"synthetic", "file"}:
        status = "connected"
        message = "المصدر المحلي جاهز للاستيراد"
    elif source_type == "http" and not row["endpoint"]:
        status = "not_configured"
        message = "السحب المباشر متاح لمصادر HTTP المزودة بعنوان صالح"
    elif source_type == "http":
        allowlist = {item.strip().lower() for item in os.environ.get("SOCIFY_SOURCE_ALLOWLIST", "").split(",") if item.strip()}
        safe, reason = safe_external_endpoint(row["endpoint"], allowlist)
        if not allowlist:
            status, message = "not_configured", "المصدر غير مصرح للسحب؛ راجع إعدادات الاتصال"
        elif not safe:
            status, message = "failed", reason
        else:
            # The check reads the address and the allow-list only: nothing is fetched, so the source is not called
            # connected. A pull from the same source fetches and stores its events.
            status, message = "ready", "العنوان مصرح به؛ لم يُجرَ اتصال. استخدم السحب للتحقق من الاستجابة"
    now = iso_now()
    with transaction():
        # The stored status is what the source last received (or its pause), which the source list shows; a check that
        # fetched nothing records only when it ran, so it never shows a paused source as connected or a receiving one as
        # unsupported.
        get_db().execute("UPDATE event_sources SET last_validation = ? WHERE id = ?", (now, source_id))
        result = "success" if status in {"connected", "ready"} else "failure" if status == "failed" else "unsupported"
        record_audit(get_db(), "test", "source", source_id, result=result, details={"status": status})
    response_status = 422 if status == "failed" else 200
    return jsonify({"id": source_id, "status": status, "message": message, "checked_at": now}), response_status


@sources_api.post("/api/sources/<int:source_id>/ingest")
@answers(201, 401, 403, 422, 429)
@query({"case_id": identifier(description="The case to file the records in; it must be the source's default case")})
@request_body(
    whole={
        "type": "string",
        "format": "binary",
        "description": 'Events in any format the importer reads: JSON (an array, {"events": [...]} or {"event": {...}}), '
        "JSON Lines (a Content-Type naming ndjson or jsonl) or log lines; up to 5,000 records within the upload size limit",
    },
    media="*/*",
)
def source_webhook_ingest(source_id: int):
    from .auth import attempts_exhausted, record_failed_attempt, record_rejected_credential

    limiter = f"source-ingest:{source_id}"
    if attempts_exhausted(limiter, "RATE_LIMIT_SOURCE_KEY_ATTEMPTS"):
        return error_response("SOURCE_KEY_RATE_LIMITED", "محاولات كثيرة بمفتاح مصدر غير صالح من هذا العنوان. حاول لاحقًا", 429)
    token = _extract_source_token()
    if not token:
        record_failed_attempt(limiter, "source_key")
        return error_response("INVALID_SOURCE_KEY", "مفتاح إرسال المصدر مفقود أو غير صالح", 401)
    # Read whatever its state, so a key sent to a paused or retired source is still reported to its team (a forgotten
    # collector sending with a revoked key); only an active source receives. A deactivated team hears nothing.
    known = (
        get_db()
        .execute("SELECT s.* FROM event_sources s JOIN workspaces w ON w.id = s.workspace_id WHERE s.id = ? AND w.is_active = 1", (source_id,))
        .fetchone()
    )
    row = known if known is not None and known["is_active"] else None
    expected_hash = str(row["ingest_token_hash"]) if row and row["ingest_token_hash"] else ""
    provided_hash = hashlib.sha256(token.encode()).hexdigest()
    if not row or not expected_hash or not hmac.compare_digest(provided_hash, expected_hash):
        record_failed_attempt(limiter, "source_key")
        if known is not None:
            state = {} if row is not None else {"state": "retired" if known["retired_at"] else "paused"}
            record_rejected_credential("source", source_id, int(known["workspace_id"]), state)
        return error_response("INVALID_SOURCE_KEY", "مفتاح إرسال المصدر مفقود أو غير صالح", 401)
    raw_bytes = request.get_data(cache=False)
    target_case = row["default_case_id"]
    query_case = request.args.get("case_id")
    if query_case:
        if ascii_integer(query_case) is None:
            return error_response("INVALID_CASE", "معرف القضية غير صالح", 422)
        if target_case is None or int(query_case) != target_case:
            return error_response("SOURCE_CASE_MISMATCH", "مفتاح المصدر لا يخول الإرسال إلى هذه القضية", 403)
    try:
        result = _ingest_records_for_source(row, raw_bytes, request.content_type or "", target_case, None)
    except ValueError as exc:
        return error_response("SIEM_INGEST_FAILED", public_error_message(exc, "تعذر قبول دفعة الأحداث؛ تحقق من صيغتها"), 422)
    return jsonify(result), 201


def _execute_source_pull(row: sqlite3.Row, target_case_id: int | None) -> tuple[Any, int]:
    if row["retired_at"]:
        return _source_retired()
    if not row["is_active"]:
        return error_response("SOURCE_DISABLED", "المصدر معطل حاليًا", 409)
    if row["type"] != "http" or not row["endpoint"]:
        return error_response("SOURCE_PULL_UNSUPPORTED", "السحب المباشر متاح لمصادر HTTP المزودة بعنوان صالح", 422)
    allowlist = {item.strip().lower() for item in os.environ.get("SOCIFY_SOURCE_ALLOWLIST", "").split(",") if item.strip()}
    if not allowlist:
        return error_response("SOURCE_ALLOWLIST_REQUIRED", "المصدر غير مصرح للسحب؛ راجع إعدادات الاتصال", 422)
    safe, reason = safe_external_endpoint(row["endpoint"], allowlist)
    if not safe:
        return error_response("UNSAFE_SOURCE_ENDPOINT", reason, 422)
    headers: dict[str, str] = {}
    if row["credential_ciphertext"]:
        try:
            secret = decrypt_secret(row["credential_ciphertext"])
        except ValueError:
            return error_response("SOURCE_CREDENTIAL_UNREADABLE", "تعذر فك اعتماد المصدر بالمفتاح الحالي؛ أعد إدخاله", 409)
        if secret:
            headers["Authorization"] = secret if " " in secret else f"Bearer {secret}"
    try:
        body, content_type = _fetch_remote_events_bytes(str(row["endpoint"]), headers)
        result = _ingest_records_for_source(row, body, content_type, target_case_id, actor_id())
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return error_response("SIEM_PULL_FAILED", public_error_message(exc, "تعذر سحب السجلات من المصدر؛ تحقق من الاتصال والصلاحيات"), 422)
    return jsonify(result), 200


@sources_api.post("/api/sources/<int:source_id>/pull")
@answers(200, 403, 404, 409, 422)
@require_permission("sources.manage")
@request_body(
    {"case_id": identifier(nullable=True, description="The case to pull into; a source bound to a case pulls only into that case")},
    optional=True,
)
def pull_source(source_id: int):
    row = _team_source(source_id)
    if not row:
        return error_response("SOURCE_NOT_FOUND", "المصدر غير موجود", 404)
    body = request.get_json(silent=True) or {}
    target_case = body.get("case_id", row["default_case_id"]) if isinstance(body, dict) else row["default_case_id"]
    if row["default_case_id"] is not None and target_case != row["default_case_id"]:
        # A case-bound source pulls only into its own case, never into the team's queue or another case.
        return error_response("SOURCE_CASE_MISMATCH", "هذا المصدر مرتبط بقضية واحدة ولا يسحب إلى غيرها", 403)
    if refusal := _case_target_refusal(target_case):
        return refusal
    return _execute_source_pull(row, target_case)


@sources_api.get("/api/cases/<int:case_id>/siem-connectors")
@answers(200, 404)
@require_permission("cases.read")
def list_case_siem_connectors(case_id: int):
    if not _source_access(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    rows = (
        get_db()
        .execute(
            "SELECT * FROM event_sources WHERE workspace_id = ? AND default_case_id = ? ORDER BY id DESC",
            (workspace_id(), case_id),
        )
        .fetchall()
    )
    return jsonify({"items": [_source_view(row) for row in rows], "total": len(rows)})


@sources_api.post("/api/cases/<int:case_id>/siem-connectors")
@answers(201, 400, 403, 404, 409, 422)
@require_permission("sources.manage")
@request_body(
    {
        **{name: SOURCE_FIELDS[name] for name in ("name", "type", "endpoint", "credential", "api_key")},
        "generate_ingest_key": boolean(description="A case's connector always gets an ingest key, shown once in the answer, whatever this says"),
    },
    required=("name", "type"),
)
def create_case_siem_connector(case_id: int):
    """A source bound to one case. It issues an ingest key that outlives whoever made it and may pull from an outside
    address, so it needs the same permission as the team's own sources (sources.manage), not just adding evidence."""
    if refusal := _case_target_refusal(case_id):
        return refusal
    if refusal := _linked_account_refused():
        return refusal
    data, failure = _source_payload()
    if failure:
        return failure
    if data is None:
        raise RuntimeError("connector payload validation did not return data")
    credential = data.pop("credential", None)
    ciphertext = encrypt_secret(credential) if isinstance(credential, str) and credential else None
    raw_ingest_key = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_ingest_key.encode()).hexdigest()
    now = iso_now()
    with transaction():
        cursor = get_db().execute(
            """INSERT INTO event_sources
            (workspace_id, name, type, endpoint, api_key, credential_ciphertext, credential_configured, status,
            is_active, rows_ingested, error_rate, default_case_id, ingest_token_hash, created_at, updated_at)
            VALUES (?, ?, ?, ?, NULL, ?, ?, 'not_tested', 1, 0, 0, ?, ?, ?, ?)""",
            (
                workspace_id(),
                data["name"],
                data["type"],
                data.get("endpoint"),
                ciphertext,
                1 if ciphertext else 0,
                case_id,
                token_hash,
                now,
                now,
            ),
        )
        source_id = inserted_id(cursor)
        record_audit(get_db(), "create_case_connector", "source", source_id, details={"case_id": case_id, "type": data["type"]})
    row = get_db().execute("SELECT * FROM event_sources WHERE id = ?", (source_id,)).fetchone()
    return jsonify({**_source_view(row), "ingest_key": raw_ingest_key, "ingest_url": f"/api/sources/{source_id}/ingest"}), 201


@sources_api.post("/api/cases/<int:case_id>/siem-connectors/<int:source_id>/pull")
@answers(200, 404, 409, 422)
@require_permission("sources.manage")
def pull_case_siem_connector(case_id: int, source_id: int):
    if refusal := _case_target_refusal(case_id):
        return refusal
    row = (
        get_db()
        .execute(
            "SELECT * FROM event_sources WHERE id = ? AND workspace_id = ? AND default_case_id = ?",
            (source_id, workspace_id(), case_id),
        )
        .fetchone()
    )
    if not row:
        return error_response("SOURCE_NOT_FOUND", "موصل SIEM غير مرتبط بهذه القضية", 404)
    return _execute_source_pull(row, case_id)
