import hashlib
import json
import sqlite3
from typing import Any

from flask import request

from .db import get_db, inserted_id
from .detection import SEVERITIES, evaluate_rules
from .schema import public_id
from .security import current_user
from .timeutils import iso_now, iso_timestamp
from .validation import ValidationError

EVENT_STATUSES = {"open", "investigating", "resolved", "false_positive"}
SORT_FIELDS = {"event_time": "event_time", "ingested_at": "ingested_at", "severity": "severity", "source": "source", "event_type": "event_type", "id": "id"}


def _raw_object(value: object) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {"message": value}
    if value is None:
        return {}
    return {"value": str(value)}


def _string(value: object, maximum: int, required: bool = False) -> str | None:
    if value is None:
        if required:
            raise ValidationError("حقل نصي مطلوب مفقود")
        return None
    if not isinstance(value, str):
        raise ValidationError("قيمة الحقل يجب أن تكون نصًا")
    normalized = value.strip()
    if required and not normalized:
        raise ValidationError("حقل نصي مطلوب فارغ")
    if len(normalized) > maximum:
        raise ValidationError("نص حقل أطول من الحد المسموح له")
    return normalized or None


def event_lists(tags: object, mitre_ids: object) -> tuple[list[str], list[str]]:
    """An event's tags and ATT&CK identifiers as every stored event holds them: at most 50 tags of 80 characters, and at
    most 20 identifiers, all text. A capsule restore applies the same check to an archived event
    (socify.autopsy_capsules), so it accepts exactly what ingestion stores."""
    if not isinstance(tags, list) or len(tags) > 50 or any(not isinstance(item, str) or len(item) > 80 for item in tags):
        raise ValidationError("الوسوم يجب أن تكون قائمة من 50 نصًا على الأكثر، لا يتجاوز كل منها 80 محرفًا")
    if not isinstance(mitre_ids, list) or len(mitre_ids) > 20 or any(not isinstance(item, str) for item in mitre_ids):
        raise ValidationError("معرفات ATT&CK يجب أن تكون قائمة نصية من 20 معرفًا على الأكثر")
    return tags, mitre_ids


def normalize_event(data: dict[str, Any]) -> dict[str, Any]:
    raw = _raw_object(data.get("raw_payload", data.get("raw_data")))
    source = _string(data.get("source"), 100, True)
    severity = str(data.get("severity", "medium")).lower()
    if severity not in SEVERITIES:
        raise ValidationError("الخطورة يجب أن تكون إحدى القيم critical أو high أو medium أو low")
    category = _string(data.get("category", data.get("event_type", "general")), 100, True)
    event_type = _string(data.get("event_type", raw.get("event_type")), 100) or str(category).lower().replace(" ", "_")
    lowered_category = str(category).casefold()
    if (
        "brute force" in lowered_category
        or "failed login" in lowered_category
        or str(raw.get("outcome", "")).casefold() in {"failed", "failure"}
        and str(raw.get("action", "")).casefold() in {"login", "authenticate"}
    ):
        event_type = "failed_login"
    title = _string(data.get("title", event_type.replace("_", " ").title()), 255, True)
    description = _string(data.get("description", ""), 4000) or ""
    event_time = iso_timestamp(data.get("event_time", data.get("timestamp", iso_now())))
    normalized = data.get("normalized_fields")
    if not isinstance(normalized, dict):
        normalized = {}
    aliases = {
        "source_ip": ("source_ip", "src_ip", "ip"),
        "destination_ip": ("destination_ip", "dst_ip"),
        "username": ("username", "user"),
        "hostname": ("hostname", "host"),
        "process_name": ("process_name", "process"),
        "parent_process": ("parent_process", "parent_process_name"),
        "command_line": ("command_line", "CommandLine", "cmd", "process_command_line"),
        "file_hash": ("file_hash", "sha256"),
        "http_status": ("http_status", "status_code"),
        "action": ("action",),
        "outcome": ("outcome", "result"),
    }
    extracted: dict[str, Any] = {}
    for target, candidates in aliases.items():
        selected = data.get(target)
        if selected is None:
            selected = normalized.get(target)
        if selected is None:
            for candidate in candidates:
                if raw.get(candidate) is not None:
                    selected = raw[candidate]
                    break
        extracted[target] = selected
    for name in ("source_ip", "destination_ip", "username", "hostname", "process_name", "parent_process", "file_hash", "action", "outcome"):
        if extracted[name] is not None:
            extracted[name] = _string(str(extracted[name]), 512)
    if extracted.get("command_line") is not None:
        extracted["command_line"] = _string(str(extracted["command_line"]), 2048)
    if extracted["http_status"] is not None:
        try:
            extracted["http_status"] = int(extracted["http_status"])
        except (TypeError, ValueError) as exc:
            raise ValidationError("رمز حالة HTTP يجب أن يكون عددًا صحيحًا") from exc
    tags, mitre_ids = event_lists(data.get("tags", []), data.get("mitre_ids", []))
    from .content_inspection import RESERVED_FIELDS

    merged_normalized = {
        **{key: value for key, value in normalized.items() if key not in RESERVED_FIELDS},
        **{key: value for key, value in extracted.items() if value is not None},
    }
    raw_serialized = json.dumps(raw, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    external_id = _string(data.get("external_id"), 255)
    idempotency_key = _string(data.get("idempotency_key"), 255)
    return {
        "external_id": external_id,
        "idempotency_key": idempotency_key,
        "source": source,
        "source_type": _string(data.get("source_type"), 80) or "synthetic",
        "severity": severity,
        "category": category,
        "event_type": event_type,
        "title": title,
        "description": description,
        "event_time": event_time,
        "source_ip": extracted["source_ip"],
        "destination_ip": extracted["destination_ip"],
        "username": extracted["username"],
        "hostname": extracted["hostname"],
        "process_name": extracted["process_name"],
        "parent_process": extracted["parent_process"],
        "file_hash": extracted["file_hash"],
        "http_status": extracted["http_status"],
        "action": extracted["action"],
        "outcome": extracted["outcome"],
        "raw_data": raw_serialized,
        "normalized_fields": json.dumps(merged_normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        "tags": json.dumps(tags, ensure_ascii=False, separators=(",", ":")),
        "mitre_ids": json.dumps(mitre_ids, separators=(",", ":")),
        "parser_version": _string(data.get("parser_version"), 80) or "socify-normalizer-2",
        "raw_hash": hashlib.sha256(raw_serialized.encode()).hexdigest(),
        "provenance": json.dumps(data.get("provenance") if isinstance(data.get("provenance"), dict) else {}, ensure_ascii=False, separators=(",", ":")),
    }


# Fields the server or the transport sets on a record (where it came from in a file or batch, and the key derived
# here), left out of the content a client event key covers so that the same event re-sent in another batch matches.
_TRANSPORT_FIELDS = frozenset({"provenance", "idempotency_key"})


def event_reference(value: object) -> str | None:
    """A client's own event ID as short text, or None. Vendors send it as text or as a whole number (Windows logs a
    logon failure as 4625), so a number is kept as its digits; true/false, fractions and anything else are refused."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if value is not None and not isinstance(value, str):
        raise ValidationError("معرف الحدث يجب أن يكون نصًا أو عددًا صحيحًا")
    return _string(value, 80)


def _client_content(data: dict[str, Any], scope: object) -> object:
    """What the client sent, for the client event key: a parsed record carries it as ``raw_payload`` (the parser fills
    defaults such as a missing event time with the time it read the record, so the parsed record of the same event
    differs from batch to batch), anything else is the payload itself.

    The scope is where the record came in, as the caller names it: the registered source a push or an import came
    through, or one marker shared by imports without a registered source. One source's records never match another's,
    and a source name, which a person sets and may give two sources, never decides it. Without a scope (a direct call)
    the record's own source name stands in."""
    raw = data.get("raw_payload")
    record = raw if isinstance(raw, dict) else {key: item for key, item in data.items() if key not in _TRANSPORT_FIELDS}
    return {"scope": scope if scope is not None else {"source": data.get("source")}, "record": record}


def client_event_key(data: dict[str, Any], scope: object = None) -> str | None:
    """The de-duplication key, within its team, of the event ID a client gave (text or a whole number), or None.

    The stored public ID is always the server's: ``security_events.event_id`` is unique across every team, so a value a
    client chose there would let one team's event refuse another team's with the same value, and show that it exists.
    The client's value is kept as the event's ``external_id`` and finds a re-sent event within the same team only.

    The key covers the ID and a hash of the record's canonical content: vendors reuse one code for many events (Windows
    logs every logon failure as 4625), so the ID alone would store the first and skip every later one, and would let a
    holder of one source key hide another source's events by sending their IDs first. Only the same record sent again
    is a duplicate."""
    value = event_reference(data.get("event_id"))
    if not value:
        return None
    from .event_identity import canonical

    try:
        content = canonical(_client_content(data, scope))
    except (TypeError, ValueError) as exc:
        raise ValidationError("محتوى الحدث يجب أن يكون JSON عاديًا") from exc
    return f"event:{value}:{hashlib.sha256(content.encode()).hexdigest()}"


def ingest_event(
    connection: sqlite3.Connection,
    data: dict[str, Any],
    actor: int | None,
    workspace: int,
    case_id: int | None = None,
    import_job_id: int | None = None,
    is_active: bool = True,
    import_row: int | None = None,
    *,
    transport_key: str | None = None,
    key_scope: object = None,
) -> tuple[int, list[int], bool]:
    """Store one event, or find the stored one it repeats; returns (event row id, alert ids, whether it was a repeat).

    Outside a case the event's de-duplication key is chosen here, by one rule for every path: a key the payload gives
    itself, else the client's own event ID with the record's content (client_event_key, within ``key_scope``), else the
    caller's ``transport_key`` (the record's place in its file or batch, so a retried batch stores nothing twice)."""
    normalized = normalize_event(data)
    from .event_identity import identity_key, occurrence_key, retain_occurrence

    job = connection.execute("SELECT * FROM ingestion_jobs WHERE id=?", (import_job_id,)).fetchone() if import_job_id is not None else None
    if import_job_id is not None and (
        type(import_job_id) is not int
        or type(is_active) is not bool
        or not connection.execute(
            "SELECT 1 FROM ingestion_jobs WHERE id = ? AND case_id = ? AND workspace_id = ?", (import_job_id, case_id, workspace)
        ).fetchone()
    ):
        raise ValueError("invalid trusted import context")
    provenance = json.loads(normalized["provenance"])
    row_key = occurrence_key(provenance, import_row)
    if job is not None:
        # Transport retries are distinct from source identity. A source ID alone
        # must never suppress a later observation with different facts.
        normalized["idempotency_key"] = f"import-job:{job['id']}:{hashlib.sha256(row_key.encode()).hexdigest()}"
    identity = identity_key(normalized, job)
    if case_id is not None:
        if (
            type(case_id) is not int
            or not connection.execute("SELECT 1 FROM incident_cases WHERE id = ? AND workspace_id = ? AND archived_at IS NULL", (case_id, workspace)).fetchone()
        ):
            raise ValidationError("القضية غير متاحة لهذا الحدث")
        if normalized["idempotency_key"]:
            normalized["idempotency_key"] = f"case:{case_id}:{normalized['idempotency_key']}"
    else:
        normalized["external_id"] = normalized["external_id"] or event_reference(data.get("event_id"))
        normalized["idempotency_key"] = normalized["idempotency_key"] or client_event_key(data, key_scope) or transport_key
    mitre_ids = json.loads(str(normalized["mitre_ids"]))
    if mitre_ids:
        placeholders = ",".join("?" for _ in mitre_ids)
        known = {
            row["technique_id"]
            for row in connection.execute(f"SELECT technique_id FROM attack_techniques WHERE technique_id IN ({placeholders})", mitre_ids).fetchall()
        }
        unknown = sorted(set(mitre_ids) - known)
        if unknown:
            raise ValidationError("يذكر الحدث معرفات تقنيات ATT&CK ليست في الفهرس")
    idempotency_key = normalized["idempotency_key"]
    if idempotency_key:
        existing = connection.execute(
            "SELECT id FROM security_events WHERE workspace_id = ? AND idempotency_key = ?",
            (workspace, idempotency_key),
        ).fetchone()
        if existing:
            retain_occurrence(connection, int(existing["id"]), job, provenance, repeated=True, row_key=row_key)
            return int(existing["id"]), [], True
    if identity:
        existing = connection.execute("SELECT event_id FROM autopsy_event_identities WHERE identity_key=?", (identity,)).fetchone()
        if existing:
            retain_occurrence(connection, int(existing["event_id"]), job, provenance, repeated=True, row_key=row_key)
            return int(existing["event_id"]), [], True
    if case_id is not None:
        from .content_inspection import inspect_event_fields

        fields = inspect_event_fields(normalized["raw_data"], json.loads(normalized["normalized_fields"]), normalized["description"])
        normalized["normalized_fields"] = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    event_public_id = public_id("EVT")
    now = iso_now()
    (event_id,) = _insert_event(actor, connection, event_public_id, idempotency_key, normalized, now, workspace)
    if case_id is not None:
        connection.execute("UPDATE security_events SET owner_case_id = ? WHERE id = ?", (case_id, event_id))
    if import_job_id is not None:
        connection.execute("UPDATE security_events SET import_job_id = ?, autopsy_active = ? WHERE id = ?", (import_job_id, int(is_active), event_id))
        retain_occurrence(connection, event_id, job, provenance, repeated=False, row_key=row_key)
    if identity:
        connection.execute("INSERT INTO autopsy_event_identities(identity_key,event_id) VALUES (?,?)", (identity, event_id))
    from .watchlist import evaluate_watchlist_for_event

    alerts = evaluate_rules(connection, event_id)
    alerts.extend(evaluate_watchlist_for_event(connection, event_id))
    return event_id, alerts, False


def _insert_event(actor, connection, event_public_id, idempotency_key, normalized, now, workspace):
    """Insert the normalised event as a new security_events row and return its id."""
    cursor = connection.execute(
        """INSERT INTO security_events
        (event_id, external_id, idempotency_key, workspace_id, source, source_type, severity, category,
        event_type, title, description, event_time, ingested_at, timestamp, source_ip, destination_ip, username,
        hostname, process_name, parent_process, file_hash, http_status, action, outcome, raw_data, normalized_fields,
        tags, mitre_ids, status, assigned_to, created_by, parser_version, raw_hash, provenance)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, ?, ?, ?, ?)""",
        (
            event_public_id,
            normalized["external_id"],
            idempotency_key,
            workspace,
            normalized["source"],
            normalized["source_type"],
            normalized["severity"],
            normalized["category"],
            normalized["event_type"],
            normalized["title"],
            normalized["description"],
            normalized["event_time"],
            now,
            normalized["event_time"],
            normalized["source_ip"],
            normalized["destination_ip"],
            normalized["username"],
            normalized["hostname"],
            normalized["process_name"],
            normalized["parent_process"],
            normalized["file_hash"],
            normalized["http_status"],
            normalized["action"],
            normalized["outcome"],
            normalized["raw_data"],
            normalized["normalized_fields"],
            normalized["tags"],
            normalized["mitre_ids"],
            actor,
            normalized["parser_version"],
            normalized["raw_hash"],
            normalized["provenance"],
        ),
    )
    event_id = inserted_id(cursor)
    return (event_id,)


def _event_view(row: sqlite3.Row, include_raw: bool = False) -> dict[str, Any]:
    item = dict(row)
    if item.get("import_job_id") is not None:
        from .event_identity import visible_provenance

        selected = request.args.get("job_id", "")
        job_id = int(selected) if len(selected) <= 19 and selected.isascii() and selected.isdecimal() and 0 < int(selected) <= 2**63 - 1 else None
        occurrence = visible_provenance(get_db(), item["id"], current_user(), job_id)
        if occurrence is None and job_id is not None:
            occurrence = visible_provenance(get_db(), item["id"], current_user())
        if occurrence is None and get_db().execute("SELECT 1 FROM autopsy_event_occurrences WHERE event_id=? LIMIT 1", (item["id"],)).fetchone():
            from werkzeug.exceptions import NotFound

            raise NotFound()
        if occurrence:
            item.update(
                provenance=occurrence["provenance"],
                import_job_id=occurrence["job_id"],
                created_by=occurrence["created_by"],
                ingested_at=occurrence["created_at"],
                autopsy_active=occurrence["active_version"],
            )
            # Internal transport keys can identify a different, restricted batch.
            item.pop("idempotency_key", None)
    for field, fallback in (("normalized_fields", {}), ("tags", []), ("mitre_ids", []), ("provenance", {})):
        try:
            item[field] = json.loads(item.get(field) or json.dumps(fallback))
        except json.JSONDecodeError:
            item[field] = fallback
    if include_raw:
        item["raw_payload"] = _raw_object(item.pop("raw_data", None))
    else:
        item.pop("raw_data", None)
    return item
