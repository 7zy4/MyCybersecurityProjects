import hashlib
import hmac
import json
import re
import sqlite3
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request

from .api_contract import answers, array, boolean, identifier, integer, query, request_body, text
from .audit import record_audit
from .autopsy_pipeline import visibility_sql
from .case_policy import case_policy
from .case_states import EVIDENCE_LOCKED, NO_NEW_WORK, SQL_EVIDENCE_LOCKED
from .case_titles import localized_case_title
from .db import contains, get_db, inserted_id, transaction
from .file_names import attachment_disposition
from .operational import case_scope, case_visible
from .security import (
    actor_id,
    current_user,
    decrypt_secret,
    encrypt_secret,
    error_response,
    has_permission,
    require_permission,
    workspace_id,
)
from .timeutils import iso_now, iso_stamp, utc_now
from .validation import ValidationError, public_error_message

cases_api = Blueprint("cases", __name__)

SEVERITIES = {"critical", "high", "medium", "low"}
PRIORITIES = {"urgent", "high", "medium", "low"}
# Hours to respond by priority, around the clock, for a case without a team policy or an SLA set by hand.
PRIORITY_HOURS = {"urgent": 1, "high": 4, "medium": 24, "low": 72}
# The fields a new case takes (POST /api/incidents and POST /api/cases). _create_case refuses any other, from its
# internal callers too, so its check and the published body are this one set.
CASE_CREATION = {
    "title": text(255, min_length=3, description="The case name in Arabic"),
    "title_en": text(255, description="The case name in English: blank, or 3 characters at least"),
    "reason": text(500, min_length=3, nullable=True, description="Why the case is opened; tactical_triage when left out"),
    "objective": text(2000, min_length=3, nullable=True, description="What the investigation sets out to establish"),
    "classification": text(choices=("internal", "confidential", "restricted"), description="confidential when left out"),
    "description": text(10000),
    "severity": text(choices=SEVERITIES, description="medium when left out"),
    "priority": text(choices=PRIORITIES, description="Follows the severity when left out (critical opens an urgent case)"),
    "assignee": identifier(
        nullable=True, description="An active team member (another than the creator needs cases.assign); the creator when left out, nobody when null"
    ),
    "event_ids": array(identifier(), max_items=100, description="Log events of the team to link"),
    "alert_ids": array(identifier(), max_items=100, description="Alerts of the team to link"),
    "tags": array(text(100), max_items=50, nullable=True),
    "mitre_ids": array(text(100), max_items=20, nullable=True, description="ATT&CK technique identifiers"),
}
TASK_STATUSES = ("pending", "in_progress", "completed", "reviewed")
# An ATT&CK technique recorded on a case (POST /api/incidents/<id>/techniques and POST /api/cases/<id>/attack).
TECHNIQUE_ANNOTATION = {
    "technique_id": text(20, min_length=1, description="A technique of the ATT&CK catalog"),
    "reason": text(2000, min_length=3),
    "assessment": text(choices=("suggested", "verified", "rejected")),
    "event_id": identifier(nullable=True, description="A log event linked to the case; required to verify"),
}
# A case's lifecycle is socify.autopsy_reports.STATES; every status change goes through transition_operational there.
CASE_FIELD_ERRORS = {
    "title": "اسم القضية غير صالح",
    "title_en": "اسم القضية بالإنجليزية غير صالح",
    "description": "وصف القضية غير صالح",
    "team": "الفريق غير صالح",
    "severity": "درجة الخطورة غير صالحة",
    "priority": "الأولوية غير صالحة",
}


def _case_row(case_id: int) -> sqlite3.Row | None:
    """The case row when it exists in the user's team, is not archived and is visible to them; otherwise None."""
    row = get_db().execute("SELECT * FROM incident_cases WHERE id = ? AND workspace_id = ? AND archived_at IS NULL", (case_id, workspace_id())).fetchone()
    user = current_user()
    return row if row and user and case_visible(case_id, user) else None


def _locked_refusal(case_id: int, code: str, message: str):
    """Inside a write transaction: the refusal when the case is no longer available to the person (404) or was closed
    since the request first read it (``code``/``message``, 409), else None. Every write to a case's record re-reads it
    here, so a close or an archive between the first read and the write never lets the write through."""
    current = _case_row(case_id)
    if current is None:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if current["status"] in EVIDENCE_LOCKED:
        return error_response(code, message, 409)
    return None


def _user_valid(user_id: object) -> bool:
    return (
        type(user_id) is int
        and 1 <= user_id <= 9223372036854775807
        and get_db().execute("SELECT 1 FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1", (user_id, workspace_id())).fetchone() is not None
    )


# A case's two lists: how many items each holds at most, and the sentence that refuses one that does not fit.
LIST_LIMITS = {"tags": 50, "mitre_ids": 20}
LIST_REFUSALS = {
    "tags": "الوسوم قائمة من 50 نصًا على الأكثر، لا يتجاوز كل منها 100 محرف",
    "mitre_ids": "معرفات ATT&CK قائمة من 20 نصًا على الأكثر، لا يتجاوز كل منها 100 محرف",
}


def _json_list(value: object, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > LIST_LIMITS[field] or any(not isinstance(item, str) or len(item) > 100 for item in value):
        raise ValidationError(LIST_REFUSALS[field])
    return value


def _history(connection: sqlite3.Connection, case_id: int, action: str, previous: object = None, new: object = None, reason: str | None = None) -> None:
    """Append an entry to the case's history with the actor, before and after values, reason and correlation id."""
    from .security import correlation_id

    connection.execute(
        """INSERT INTO case_history
        (case_id, actor_id, action, previous_value, new_value, reason, correlation_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            case_id,
            actor_id(),
            action,
            json.dumps(previous, ensure_ascii=False, separators=(",", ":")) if previous is not None else None,
            json.dumps(new, ensure_ascii=False, separators=(",", ":")) if new is not None else None,
            reason,
            correlation_id(),
            iso_now(),
        ),
    )


def _reference(connection: sqlite3.Connection, workspace: int) -> str:
    """The team's next case reference, CASE-<year>-<number>. Each team numbers its own cases, so a gap never reveals how
    many cases other teams opened; a number is never reused, even after a case is removed (the team's counter), and an
    existing reference is never repeated. Called inside the creating write transaction, so two creations at once wait
    for each other instead of colliding."""
    year = utc_now().year
    prefix = f"CASE-{year}-"
    highest = connection.execute(
        "SELECT MAX(CAST(substr(reference, ?) AS INTEGER)) FROM incident_cases WHERE workspace_id = ? AND reference GLOB ?",
        (len(prefix) + 1, workspace, prefix + "[0-9]*"),
    ).fetchone()[0]
    counted = connection.execute("SELECT last FROM case_reference_counters WHERE workspace_id = ? AND year = ?", (workspace, year)).fetchone()
    number = max(int(highest or 0), int(counted[0]) if counted else 0) + 1
    connection.execute(
        "INSERT INTO case_reference_counters(workspace_id, year, last) VALUES (?, ?, ?) ON CONFLICT(workspace_id, year) DO UPDATE SET last = excluded.last",
        (workspace, year, number),
    )
    return f"{prefix}{number:06d}"


def _source_visible(owner_case_id: int | None, created_by: int | None = None) -> bool:
    user = current_user() or {}
    if owner_case_id is None:
        return user.get("role") in {"admin", "soc_manager"} or created_by == actor_id()
    return case_visible(owner_case_id, user)


def _attach_event(connection: sqlite3.Connection, case_id: int, event_id: int, *, in_own_import: bool = False) -> bool:
    """Attach one of the team's events to the case, if the person may. Outside a case, a member who is not a manager
    attaches the events they stored themselves, or (``in_own_import``) an event a file they imported holds, stored
    earlier by someone else (the file repeats it): they supplied that event themselves."""
    event = connection.execute(
        "SELECT id, event_id, title, raw_hash, provenance, owner_case_id, created_by, import_job_id FROM security_events WHERE id = ? AND workspace_id = ?",
        (event_id, workspace_id()),
    ).fetchone()
    case = connection.execute("SELECT id FROM incident_cases WHERE id = ? AND workspace_id = ?", (case_id, workspace_id())).fetchone()
    if not event or not case:
        return False
    scope, params = visibility_sql("e", active_only=False)
    if not connection.execute(f"SELECT 1 FROM security_events e WHERE e.id=? AND {scope}", (event_id, *params)).fetchone():
        return False
    already_linked = connection.execute("SELECT 1 FROM case_events WHERE case_id = ? AND event_id = ?", (case_id, event_id)).fetchone()
    if not already_linked and not (in_own_import and event["owner_case_id"] is None) and not _source_visible(event["owner_case_id"], event["created_by"]):
        return False
    from .event_identity import visible_provenance

    occurrence = visible_provenance(connection, event_id, current_user())
    provenance = occurrence["provenance"] if occurrence else event["provenance"]
    now = iso_now()
    connection.execute(
        "INSERT OR IGNORE INTO case_events (case_id, event_id, attached_by, attached_at) VALUES (?, ?, ?, ?)", (case_id, event_id, actor_id(), now)
    )
    connection.execute(
        """INSERT OR IGNORE INTO case_evidence
        (case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at)
        VALUES (?, 'event', ?, ?, ?, ?, ?, ?)""",
        (
            case_id,
            str(event_id),
            event["title"],
            event["raw_hash"] or hashlib.sha256(str(event["event_id"]).encode()).hexdigest(),
            provenance or "{}",
            actor_id(),
            now,
        ),
    )
    return True


def set_case_owner(connection: sqlite3.Connection, case_id: int, owner: int | None, actor: int, now: str) -> None:
    """Inside the caller's write transaction: ``owner`` becomes the case's one owner member, and anyone else recorded as
    owner stays on the case as an investigator; ``None`` (the case left unassigned) leaves no owner member. The members
    list, the report and a shift handoff then name the assignee as the only owner, and the person it was taken from is
    no longer held to work they do not own."""
    connection.execute(
        "UPDATE autopsy_case_members SET responsibility = 'investigator', assigned_by = ?, assigned_at = ? WHERE case_id = ? AND responsibility = 'owner' AND user_id IS NOT ?",
        (actor, now, case_id, owner),
    )
    if owner is not None:
        connection.execute(
            """INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'owner', ?, ?)
            ON CONFLICT(case_id, user_id) DO UPDATE SET responsibility = 'owner', assigned_by = excluded.assigned_by, assigned_at = excluded.assigned_at""",
            (case_id, owner, actor, now),
        )


def _attach_alert(connection: sqlite3.Connection, case_id: int, alert_id: int) -> bool:
    alert = connection.execute(
        "SELECT id, alert_id, reason, dedup_key, evidence, owner_case_id FROM alerts WHERE id = ? AND workspace_id = ?",
        (alert_id, workspace_id()),
    ).fetchone()
    case = connection.execute("SELECT id FROM incident_cases WHERE id = ? AND workspace_id = ?", (case_id, workspace_id())).fetchone()
    if not alert or not case:
        return False
    if not _source_visible(alert["owner_case_id"]):
        return False
    events = connection.execute(
        "SELECT e.id, e.workspace_id, e.owner_case_id, e.created_by, e.import_job_id FROM alert_events ae JOIN security_events e ON e.id=ae.event_id WHERE ae.alert_id=?",
        (alert_id,),
    ).fetchall()
    if any(
        event["workspace_id"] != workspace_id()
        or not _source_visible(event["owner_case_id"], event["created_by"])
        or not connection.execute(
            f"SELECT 1 FROM security_events e WHERE e.id=? AND {visibility_sql('e', active_only=False)[0]}",
            (event["id"], *visibility_sql("e", active_only=False)[1]),
        ).fetchone()
        for event in events
    ):
        return False
    now = iso_now()
    connection.execute(
        "INSERT OR IGNORE INTO case_alerts (case_id, alert_id, attached_by, attached_at) VALUES (?, ?, ?, ?)", (case_id, alert_id, actor_id(), now)
    )
    record_alert_evidence(connection, case_id, alert_id, actor_id(), now)
    for event in events:
        _attach_event(connection, case_id, int(event["id"]))
    return True


def record_alert_evidence(connection: sqlite3.Connection, case_id: int, alert_id: int, actor: int, now: str) -> None:
    """The case's evidence entry for one alert, written alike whichever way the alert reached the case (attached by
    hand, raised by an import, matched by a watchlist scan): titled by the alert's reason, with the alert's identity
    digest (its dedup key, a SHA-256) and its evidence as provenance."""
    alert = connection.execute("SELECT reason, dedup_key, evidence FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if alert is None:
        return
    connection.execute(
        "INSERT OR IGNORE INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'alert', ?, ?, ?, ?, ?, ?)",
        (case_id, str(alert_id), str(alert["reason"])[:255], alert["dedup_key"], alert["evidence"], actor, now),
    )


def _case_view(row: sqlite3.Row | None) -> dict[str, Any]:
    if row is None:
        raise RuntimeError("case disappeared during request")
    item = dict(row)
    # `title` follows the interface language; both stored names stay available for forms and exports.
    item["title_ar"], item["title_en"] = row["title"], row["title_en"]
    item["title"] = localized_case_title(row["title"], row["title_en"])
    item["tags"] = json.loads(item["tags"] or "[]")
    item["mitre_ids"] = json.loads(item["mitre_ids"] or "[]")
    item["overdue"] = bool(item["sla_due_at"] and not item["sla_paused_at"] and item["status"] not in NO_NEW_WORK and item["sla_due_at"] < iso_now())
    context = get_db().execute("SELECT * FROM autopsy_case_context WHERE case_id = ?", (row["id"],)).fetchone()
    item["context"] = dict(context) if context else None
    from .autopsy_workspace import approval

    item["approval"] = approval(row["id"])
    scope, scope_args = case_scope(current_user() or {})
    item["related_case_ids"] = [
        related[0]
        for related in get_db().execute(
            f"SELECT c.id FROM case_relationships rel JOIN incident_cases c ON c.id=CASE WHEN rel.first_id=? THEN rel.second_id ELSE rel.first_id END WHERE (rel.first_id=? OR rel.second_id=?) AND c.workspace_id=? AND c.archived_at IS NULL{scope}",
            (row["id"], row["id"], row["id"], workspace_id(), *scope_args),
        )
    ]
    from .autopsy_pipeline import case_full_access

    item["full_case_access"] = case_full_access(row["id"])
    if not item["full_case_access"]:
        allowed = {
            "id",
            "reference",
            "title",
            "status",
            "severity",
            "priority",
            "created_at",
            "updated_at",
            "version",
            "context",
            "full_case_access",
            "approval",
            "related_case_ids",
        }
        item = {key: value for key, value in item.items() if key in allowed}
        if item["context"]:
            item["context"] = {key: value for key, value in item["context"].items() if key in {"case_id", "reason", "objective", "classification"}}
    return item


# The filters of the case list, read by GET /api/incidents and by GET /api/cases, which serves the same list.
CASE_LIST_QUERY = {
    "page": integer(1, 1000000, default=1, description="The page, counted from 1; below 1 reads as 1"),
    "page_size": integer(1, 100, default=50, description="Cases per page; values outside 1 to 100 are brought within it"),
    "q": text(200, description="Matches the reference and either title literally"),
    "status": text(description="An exact status"),
    "severity": text(description="An exact severity"),
    "priority": text(description="An exact priority"),
    "assignee": text(description="An exact assignee ID"),
}


@cases_api.get("/api/incidents")
@answers(200, 422)
@query(CASE_LIST_QUERY)
@require_permission("cases.read")
def list_cases():
    try:
        page = max(int(request.args.get("page", 1)), 1)
        if page > 1000000:
            raise ValueError
        page_size = min(max(int(request.args.get("page_size", 50)), 1), 100)
    except ValueError:
        return error_response("INVALID_PAGINATION", "قيم الترقيم غير صالحة", 422)
    clauses = ["c.workspace_id = ?", "c.archived_at IS NULL"]
    parameters: list[object] = [workspace_id()]
    visibility, visibility_args = case_scope(current_user() or {})
    if visibility:
        clauses.append(visibility.removeprefix(" AND "))
        parameters.extend(visibility_args)
    for parameter, column in (
        ("status", "c.status"),
        ("severity", "c.severity"),
        ("priority", "c.priority"),
        ("assignee", "c.assignee"),
    ):
        value = request.args.get(parameter)
        if value:
            clauses.append(f"{column} = ?")
            parameters.append(value)
    query = request.args.get("q", "").strip()
    if query:
        if len(query) > 200:
            return error_response("QUERY_TOO_LONG", "نص البحث طويل جدًا", 422)
        # % and _ in the search are letters to find, not wildcards.
        like = contains(query)
        clauses.append(r"(c.reference LIKE ? ESCAPE '\' OR c.title LIKE ? ESCAPE '\' OR c.title_en LIKE ? ESCAPE '\')")
        parameters.extend([like, like, like])
    where = " AND ".join(clauses)
    total = int(get_db().execute(f"SELECT COUNT(*) FROM incident_cases c WHERE {where}", parameters).fetchone()[0])
    rows = (
        get_db()
        .execute(
            f"""SELECT c.*, socify_user_name(u.name,u.name_ar,u.name_en) AS assignee_name,
        (SELECT COUNT(*) FROM case_evidence e WHERE e.case_id = c.id) AS evidence_count,
        (SELECT COUNT(*) FROM case_tasks t WHERE t.case_id = c.id AND t.status NOT IN ('completed', 'reviewed')) AS pending_tasks
        FROM incident_cases c LEFT JOIN users u ON u.id = c.assignee
        WHERE {where} ORDER BY c.updated_at DESC, c.id DESC LIMIT ? OFFSET ?""",
            (*parameters, page_size, (page - 1) * page_size),
        )
        .fetchall()
    )
    return jsonify({"items": [_case_view(row) for row in rows], "total": total, "page": page, "page_size": page_size})


@cases_api.post("/api/incidents")
@answers(201, 400, 403, 404, 409, 422)
@require_permission("cases.create")
@request_body(CASE_CREATION, required=("title",))
def create_case():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    retry, refusal = _creation_retry(data)
    if refusal is not None:
        return refusal
    return _create_case(data, retry)


def _creation_retry(request_body: object):
    """(retry pair, refusal): the request's Idempotency-Key with the digest of what it asks for, so a retry after a lost
    answer returns the case the first attempt made instead of opening a second one; (None, None) without the header."""
    key = request.headers.get("Idempotency-Key")
    if key is None:
        return None, None
    try:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{8,128}", key):
            raise ValueError
        digest = hashlib.sha256(json.dumps(request_body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return None, error_response("INVALID_CASE_REQUEST", "معرف إعادة المحاولة أو بيانات القضية غير صالحة", 422)
    return (key, digest), None


def _case_creation_receipt(retry: tuple[str, str]):
    row = (
        get_db()
        .execute(
            "SELECT request_hash,case_id FROM case_creation_receipts WHERE workspace_id=? AND actor_id=? AND request_key=?",
            (workspace_id(), actor_id(), retry[0]),
        )
        .fetchone()
    )
    if row is None:
        return None
    if row["request_hash"] != retry[1]:
        return error_response("CASE_REQUEST_CONFLICT", "تغير محتوى الطلب؛ أعد المحاولة كعملية جديدة", 409)
    case = _case_row(row["case_id"])
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    # Current scope and view apply, including a colleague's later assignment or approval.
    return jsonify(_case_view(case)), 201, {"Location": f"/api/incidents/{case['id']}"}


def _create_case(data: dict[str, Any], retry: tuple[str, str] | None = None, *, then: Callable[[int], None] | None = None):
    """Create a case; `then(case_id)` runs inside the same transaction, so whatever it writes commits or rolls back with the case."""
    if retry is not None:
        recovered = _case_creation_receipt(retry)
        if recovered is not None:
            return recovered
    reason = data["reason"] if "reason" in data and data["reason"] is not None else "tactical_triage"
    objective = data["objective"] if "objective" in data and data["objective"] is not None else "التحقيق الأولي السريع وتحديد المؤشرات والإجراء المناسب"
    classification = data.get("classification", "confidential")
    from .autopsy_domain import text_value

    if set(data) - CASE_CREATION.keys():
        return error_response("UNKNOWN_CASE_FIELDS", "حقول غير مسموحة في نموذج القضية", 422)
    if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 500 or not isinstance(objective, str) or not 3 <= len(objective.strip()) <= 2000:
        return error_response("CASE_PURPOSE_REQUIRED", "حدد سبب فتح القضية وهدف التحقيق", 422)
    if not isinstance(classification, str) or classification not in {"internal", "confidential", "restricted"}:
        return error_response("INVALID_CLASSIFICATION", "تصنيف السرية غير صالح", 422)
    try:
        text_value(data.get("title"), 255, True)
        text_value(reason, 500, True)
        text_value(objective, 2000, True)
    except ValueError as exc:
        return error_response("INVALID_CASE", public_error_message(exc, "تحقق من حقول القضية"), 422)
    # With no assignee, the case is the creator's own.
    data.setdefault("assignee", actor_id())
    title = data.get("title")
    description = data.get("description", "")
    severity = str(data.get("severity", "medium")).lower()
    # A critical case is urgent unless the request says otherwise; other severities share their name with a priority.
    priority = str(data.get("priority", "urgent" if severity == "critical" else severity if severity in PRIORITIES else "medium")).lower()
    assignee = data.get("assignee")
    if not isinstance(title, str) or not 3 <= len(title.strip()) <= 255 or not isinstance(description, str) or len(description) > 10000:
        return error_response("INVALID_CASE", "عنوان التحقيق مطلوب ويجب ألا يتجاوز 255 محرفًا", 422)
    title_en = data.get("title_en", "")
    if not isinstance(title_en, str) or len(title_en) > 255 or 0 < len(title_en.strip()) < 3:
        return error_response("INVALID_CASE", "اسم القضية بالإنجليزية من 3 إلى 255 محرفًا", 422)
    # The English name and the description are text a report and the screen print: control characters are refused in
    # them as in the Arabic name, on creation and on every change.
    for field, value, maximum in (("title_en", title_en, 255), ("description", description, 10000)):
        try:
            text_value(value, maximum)
        except ValueError:
            return error_response("INVALID_CASE", CASE_FIELD_ERRORS[field], 422)
    if severity not in SEVERITIES or priority not in PRIORITIES:
        return error_response("INVALID_CASE_PRIORITY", "درجة الخطورة أو الأولوية غير صالحة", 422)
    if assignee is not None and not _user_valid(assignee):
        return error_response("INVALID_ASSIGNEE", "المحلل المحدد غير متاح في مساحة العمل", 422)
    if assignee is not None and assignee != actor_id() and not has_permission(current_user(), "cases.assign"):
        # Opening a case for someone else hands them its access, the same decision as assigning an existing case.
        return error_response("PERMISSION_DENIED", "إسناد القضية لعضو آخر للمدير", 403)
    try:
        tags = _json_list(data.get("tags"), "tags")
        mitre_ids = _json_list(data.get("mitre_ids"), "mitre_ids")
    except ValueError as exc:
        return error_response("INVALID_CASE_METADATA", public_error_message(exc, "تحقق من حقول القضية"), 422)
    event_ids = data.get("event_ids", [])
    alert_ids = data.get("alert_ids", [])
    # type() is int, not isinstance: true and false are ints to Python and must not link record 1 or 0; the range keeps
    # every value bindable as an SQLite integer.
    if not isinstance(event_ids, list) or any(type(item) is not int or not 1 <= item <= 9223372036854775807 for item in event_ids) or len(event_ids) > 100:
        return error_response("INVALID_EVENT_LINKS", "قائمة السجلات غير صالحة", 422)
    if not isinstance(alert_ids, list) or any(type(item) is not int or not 1 <= item <= 9223372036854775807 for item in alert_ids) or len(alert_ids) > 100:
        return error_response("INVALID_ALERT_LINKS", "قائمة التنبيهات غير صالحة", 422)
    now = iso_now()
    sla_hours = PRIORITY_HOURS[priority]
    sla_due = iso_stamp(utc_now() + timedelta(hours=sla_hours))
    user = current_user()
    # A case takes its creator's team; the creation body has no team field (CASE_CREATION).
    team = (user.get("team") if user else "") or ""
    if not isinstance(team, str) or len(team.strip()) > 120:
        return error_response("INVALID_CASE_FIELD", CASE_FIELD_ERRORS["team"], 422)
    team = team.strip()
    try:
        with transaction():
            if retry is not None:
                recovered = _case_creation_receipt(retry)
                if recovered is not None:
                    return recovered
            for event_id in event_ids:
                event = (
                    get_db()
                    .execute("SELECT owner_case_id, created_by FROM security_events WHERE id = ? AND workspace_id = ?", (event_id, workspace_id()))
                    .fetchone()
                )
                if not event or not _source_visible(event["owner_case_id"], event["created_by"]):
                    return error_response("EVENT_NOT_FOUND", "السجل غير موجود", 404)
            for alert_id in alert_ids:
                alert = get_db().execute("SELECT owner_case_id FROM alerts WHERE id = ? AND workspace_id = ?", (alert_id, workspace_id())).fetchone()
                if not alert or not _source_visible(alert["owner_case_id"]):
                    return error_response("ALERT_NOT_FOUND", "التنبيه غير موجود", 404)
            cursor = get_db().execute(
                """INSERT INTO incident_cases
                (reference, workspace_id, title, title_en, description, case_type, severity, priority, status,
                assignee, team, sla_due_at, creator, reporter, tags, mitre_ids, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    _reference(get_db(), workspace_id()),
                    workspace_id(),
                    title.strip(),
                    title_en.strip(),
                    description.strip(),
                    "investigation",
                    severity,
                    priority,
                    assignee,
                    team,
                    sla_due,
                    actor_id(),
                    actor_id(),
                    json.dumps(tags, ensure_ascii=False),
                    json.dumps(mitre_ids),
                    now,
                    now,
                ),
            )
            case_id = inserted_id(cursor)
            _record_case_setup(alert_ids, assignee, case_id, classification, event_ids, now, objective, reason)
            from .team_sla import apply_to_new_case

            apply_to_new_case(case_id, severity, now)
            from .notifications import notify

            notify([assignee], "case_assigned", workspace=workspace_id(), case_id=case_id, actor=actor_id())
            if then is not None:
                then(case_id)
            if retry is not None:
                get_db().execute(
                    "INSERT INTO case_creation_receipts(workspace_id,actor_id,request_key,request_hash,case_id,created_at) VALUES (?,?,?,?,?,?)",
                    (workspace_id(), actor_id(), retry[0], retry[1], case_id, now),
                )
    except LinkUnavailableError as exc:
        # An event or alert checked above was taken by another case before this one could link it; nothing was written.
        return error_response(exc.code, exc.message, 404)
    row = _case_row(case_id)
    return jsonify(_case_view(row)), 201, {"Location": f"/api/incidents/{case_id}"}


class LinkUnavailableError(LookupError):
    """An event or alert a new case was to link is no longer available to it; ``code`` and ``message`` are the answer."""

    def __init__(self, code: str, message: str):
        super().__init__(code)
        self.code, self.message = code, message


def _record_case_setup(alert_ids, assignee, case_id, classification, event_ids, now, objective, reason):
    """Write what every new case starts with: its context, approval state, members, linked events and alerts, default tasks, history entry and audit record."""
    get_db().execute(
        "INSERT INTO autopsy_case_context(case_id, reason, objective, classification, created_at) VALUES (?, ?, ?, ?, ?)",
        (case_id, str(reason).strip(), str(objective).strip(), classification, now),
    )
    if current_app.config.get("REQUIRE_CASE_APPROVAL"):
        get_db().execute("INSERT INTO case_approvals(case_id,state,requested_by) VALUES (?,'pending',?)", (case_id, actor_id()))
    else:
        get_db().execute(
            "INSERT INTO case_approvals(case_id,state,requested_by,reviewed_by,reviewed_at,reason,source) VALUES (?,'approved',?,?,?,'Direct tactical investigation','direct_investigation')",
            (case_id, actor_id(), actor_id(), now),
        )
    # The creator is on the case as an investigator, and its assignee (the creator, by default) is its one owner: the
    # rule every reassignment, claim and handoff keeps from then on.
    get_db().execute(
        "INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'investigator', ?, ?)",
        (case_id, actor_id(), actor_id(), now),
    )
    set_case_owner(get_db(), case_id, assignee, actor_id(), now)
    for event_id in event_ids:
        if not _attach_event(get_db(), case_id, event_id):
            raise LinkUnavailableError("EVENT_NOT_FOUND", "السجل غير موجود")
    for alert_id in alert_ids:
        if not _attach_alert(get_db(), case_id, alert_id):
            raise LinkUnavailableError("ALERT_NOT_FOUND", "التنبيه غير موجود")
    get_db().executemany(
        "INSERT INTO case_tasks (case_id, title, system_key, required, status, assignee, created_at) VALUES (?, ?, ?, 1, 'pending', ?, ?)",
        [
            (case_id, "Validate primary evidence", "validate_evidence", assignee, now),
            (case_id, "Document response decision", "document_response", assignee, now),
        ],
    )
    _history(get_db(), case_id, "case_created", None, {"status": "new"})
    record_audit(get_db(), "create", "case", case_id, details={"events": event_ids, "alerts": alert_ids})


@cases_api.post("/api/alerts/<int:alert_id>/case")
@answers(201, 403, 404, 409, 422)
@require_permission("cases.create")
@request_body(
    {key: field for key, field in CASE_CREATION.items() if key != "alert_ids"},
    optional=True,
    description="Every field is filled from the alert when left out; the alert in the path is the one linked",
)
def case_from_alert(alert_id: int):
    alert = (
        get_db().execute("SELECT reason, severity, mitre_technique_ids FROM alerts WHERE id = ? AND workspace_id = ?", (alert_id, workspace_id())).fetchone()
    )
    if not alert:
        return error_response("ALERT_NOT_FOUND", "التنبيه غير موجود", 404)
    data = request.get_json(silent=True)
    # The retry digest covers the alert and the body as sent, before the alert's defaults are filled in.
    retry, refusal = _creation_retry({"alert_id": alert_id, "body": data})
    if refusal is not None:
        return refusal
    body = data if isinstance(data, dict) else {}
    body.setdefault("title", f"تحقيق: {alert['reason'][:180]}")
    body.setdefault("title_en", f"Investigation: {alert['reason'][:180]}" if alert["reason"].isascii() else "")
    body.setdefault("description", alert["reason"])
    body.setdefault("severity", alert["severity"])
    # A critical alert opens an urgent case; the other severities share their names with priorities.
    body.setdefault("priority", "urgent" if alert["severity"] == "critical" else alert["severity"] if alert["severity"] in PRIORITIES else "medium")
    body["alert_ids"] = [alert_id]
    body.setdefault("mitre_ids", json.loads(alert["mitre_technique_ids"] or "[]"))
    return _create_case(body, retry)


@cases_api.get("/api/incidents/<int:case_id>")
@case_policy(before_approval={"GET"}, batch_member={"GET"})
@answers(200, 404)
@require_permission("cases.read")
def case_detail(case_id: int):
    from .autopsy_api import case_summary

    return case_summary(case_id)


@cases_api.patch("/api/incidents/<int:case_id>")
@answers(200, 400, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "version": integer(1, description="The case version the change was made on"),
        "title": text(255, min_length=3),
        "title_en": text(255, description="Blank, or 3 characters at least"),
        "description": text(10000),
        "team": text(120),
        "severity": text(choices=SEVERITIES),
        "priority": text(choices=PRIORITIES),
        "assignee": identifier(nullable=True, description="An active team member, or null for nobody; a change needs cases.assign"),
        "assigned_to": identifier(nullable=True, description="Another name for assignee"),
        "tags": array(text(100), max_items=50, nullable=True),
        "mitre_ids": array(text(100), max_items=20, nullable=True),
        "status": text(
            description="Moves the case to this status instead, as POST /api/incidents/{case_id}/transitions does; sent with reason and version only"
        ),
        "reason": text(2000, description="Recorded with the change; required with status"),
    },
    required=("version",),
)
def update_case(case_id: int):
    from .autopsy_domain import text_value

    row = _case_row(case_id)
    if not row:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    if type(data.get("version")) is not int:
        return error_response("INVALID_CASE_UPDATE", "أرسل الإصدار والحقول المعروفة", 422)
    supplied_version = data.get("version")
    if supplied_version is not None and supplied_version != row["version"]:
        return error_response("CASE_VERSION_CONFLICT", "تم تعديل التحقيق في جلسة أخرى. حدّث البيانات ثم أعد المحاولة", 409, {"current_version": row["version"]})
    if "status" in data:
        # The reason as sent: the transition checks it (text of 2000 characters at most, no control characters).
        return _transition(case_id, row, str(data["status"]), data.get("reason") or "", data)
    if row["status"] in EVIDENCE_LOCKED:
        # A closed case keeps the record it was closed on; reopening it is a transition.
        return error_response("CASE_CLOSED", "أعد فتح القضية قبل تعديلها", 409)
    # The reason recorded with the change, checked as a status move checks its own: stored whole, or nothing when blank.
    change_reason = None
    if data.get("reason") is not None:
        try:
            change_reason = text_value(data["reason"], 2000) or None
        except ValueError:
            return error_response("INVALID_CASE_FIELD", "سبب التغيير يجب ألا يتجاوز 2000 محرف", 422)
    updates: dict[str, Any] = {}
    for field, maximum in (("title", 255), ("title_en", 255), ("description", 10000), ("team", 120)):
        if field in data:
            value = data[field]
            # The Arabic name needs three characters; the English name may be blank (older cases) or three or more.
            # Control characters are refused, as when the case was created.
            try:
                cleaned = text_value(value, maximum)
            except ValueError:
                return error_response("INVALID_CASE_FIELD", CASE_FIELD_ERRORS[field], 422)
            short = len(cleaned) < 3 if field == "title" else field == "title_en" and 0 < len(cleaned) < 3
            if short or len(value) > maximum:
                return error_response("INVALID_CASE_FIELD", CASE_FIELD_ERRORS[field], 422)
            updates[field] = cleaned
    for field, allowed in (("severity", SEVERITIES), ("priority", PRIORITIES)):
        if field in data:
            if not isinstance(data[field], str) or data[field] not in allowed:
                return error_response("INVALID_CASE_FIELD", CASE_FIELD_ERRORS[field], 422)
            updates[field] = data[field]
    if "assigned_to" in data or "assignee" in data:
        assignee = data.get("assignee", data.get("assigned_to"))
        if assignee != row["assignee"] and not has_permission(current_user(), "cases.assign"):
            # Assigning grants the new analyst access to the case, the same decision as adding a case member.
            return error_response("PERMISSION_DENIED", "إسناد القضية لعضو آخر للمدير", 403)
        if assignee != row["assignee"] and assignee is not None and row["status"] in NO_NEW_WORK:
            # A cancelled or false-positive case is no one's open work: it is reopened before it is handed to someone.
            return error_response("CASE_CLOSED", "لا يمكن استلام ملكية قضية مغلقة أو ملغاة", 409)
        if assignee is not None and not _user_valid(assignee):
            return error_response("INVALID_ASSIGNEE", "المحلل المحدد غير متاح", 422)
        updates["assignee"] = assignee
    for field in ("tags", "mitre_ids"):
        if field in data:
            try:
                updates[field] = json.dumps(_json_list(data[field], field), ensure_ascii=False)
            except ValueError as exc:
                return error_response("INVALID_CASE_FIELD", public_error_message(exc, "حقل القضية غير صالح"), 422)
    if not updates:
        return error_response("NO_CHANGES", "لم تُرسل حقول قابلة للتعديل", 422)
    now = iso_now()
    assignments = ", ".join(f"{field} = ?" for field in updates)
    with transaction():
        changed = get_db().execute(
            f"UPDATE incident_cases SET {assignments}, updated_at = ?, version = version + 1 "
            f"WHERE id = ? AND version = ? AND archived_at IS NULL AND status NOT IN {SQL_EVIDENCE_LOCKED}",
            (*updates.values(), now, case_id, row["version"]),
        )
        if changed.rowcount != 1:
            current = get_db().execute("SELECT status, archived_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
            if current is None or current["archived_at"] is not None:
                # Archived meanwhile: the case is gone from the team's list, as it is for the next request.
                return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
            if current["status"] in EVIDENCE_LOCKED:
                return error_response("CASE_CLOSED", "أعد فتح القضية قبل تعديلها", 409)
            return error_response("CASE_VERSION_CONFLICT", "تم تعديل التحقيق في جلسة أخرى", 409)
        _history(get_db(), case_id, "case_updated", {key: row[key] for key in updates}, updates, change_reason)
        record_audit(get_db(), "update", "case", case_id, details={"fields": list(updates)})
        if "assignee" in updates and updates["assignee"] != row["assignee"]:
            from .notifications import notify

            set_case_owner(get_db(), case_id, updates["assignee"], actor_id(), now)
            notify([updates["assignee"]], "case_assigned", workspace=workspace_id(), case_id=case_id, actor=actor_id())
        if updates.get("severity", row["severity"]) != row["severity"]:
            from .team_sla import rebase_on_severity

            rebase_on_severity(case_id, updates["severity"])
        if updates.get("priority", row["priority"]) != row["priority"]:
            from .team_sla import rebase_on_priority

            rebase_on_priority(case_id, PRIORITY_HOURS[updates["priority"]])
    return jsonify(_case_view(_case_row(case_id)))


def _transition(case_id: int, row: sqlite3.Row, target: str, reason: str, data: dict[str, Any]):
    from .autopsy_reports import transition_operational

    return transition_operational(case_id, row, target, reason, data)


@cases_api.post("/api/incidents/<int:case_id>/transitions")
@case_policy(before_approval={"POST"})
@answers(200, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {"status": text(), "reason": text(2000, min_length=1), "version": integer(1, description="The case version the change was made on")},
    required=("status", "reason", "version"),
)
def transition_case(case_id: int):
    row = _case_row(case_id)
    if not row:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("status"), str):
        return error_response("TARGET_STATUS_REQUIRED", "حدد الحالة الجديدة", 422)
    supplied_version = data.get("version")
    if supplied_version is not None and supplied_version != row["version"]:
        return error_response("CASE_VERSION_CONFLICT", "تم تعديل التحقيق في جلسة أخرى", 409, {"current_version": row["version"]})
    return _transition(case_id, row, data["status"], str(data.get("reason") or ""), data)


@cases_api.post("/api/incidents/<int:case_id>/notes")
@answers(201, 404, 409, 422)
@require_permission("notes.add")
@request_body(
    {"body": text(5000, min_length=1), "note": text(5000, min_length=1, description="Another name for body"), "visibility": text(choices=("team", "private"))},
    required_any=(("body", "note"),),
    description="The note text in body (or note); team visibility when left out",
)
def add_note(case_id: int):
    row = _case_row(case_id)
    if not row:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if row["status"] == "closed":
        return error_response("CASE_CLOSED", "القضية مغلقة؛ تابع الإجراءات التصحيحية أو أعد فتحها بسبب موثق", 409)
    data = request.get_json(silent=True)
    body = data.get("body", data.get("note")) if isinstance(data, dict) else None
    visibility = data.get("visibility", "team") if isinstance(data, dict) else "team"
    if not isinstance(body, str) or not 1 <= len(body.strip()) <= 5000 or not isinstance(visibility, str) or visibility not in {"team", "private"}:
        return error_response("INVALID_NOTE", "نص الملاحظة مطلوب وبحد أقصى 5000 محرف", 422)
    now = iso_now()
    with transaction():
        if refusal := _locked_refusal(case_id, "CASE_CLOSED", "القضية مغلقة؛ تابع الإجراءات التصحيحية أو أعد فتحها بسبب موثق"):
            return refusal
        cursor = get_db().execute(
            "INSERT INTO case_notes (case_id, author_id, body, visibility, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (case_id, actor_id(), body.strip(), visibility, now, now),
        )
        note_id = inserted_id(cursor)
        _history(get_db(), case_id, "note_added", None, {"note_id": note_id})
        record_audit(get_db(), "create", "case_note", note_id, details={"case_id": case_id})
    note = (
        get_db()
        .execute(
            "SELECT n.*, socify_user_name(u.name,u.name_ar,u.name_en) AS author_name FROM case_notes n JOIN users u ON u.id = n.author_id WHERE n.id = ?",
            (note_id,),
        )
        .fetchone()
    )
    return jsonify(dict(note)), 201


@cases_api.post("/api/incidents/<int:case_id>/events")
@answers(201, 404, 409, 422)
@require_permission("evidence.add")
@request_body({"event_id": identifier(description="A log event of the team")}, required=("event_id",))
def add_case_event(case_id: int):
    row = _case_row(case_id)
    if not row:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if row["status"] in EVIDENCE_LOCKED:
        return error_response("CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق التحقيق", 409)
    data = request.get_json(silent=True)
    event_id = data.get("event_id") if isinstance(data, dict) else None
    if type(event_id) is not int:
        return error_response("EVENT_ID_REQUIRED", "حدد السجل المطلوب", 422)
    with transaction():
        if refusal := _locked_refusal(case_id, "CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق التحقيق"):
            return refusal
        if not _attach_event(get_db(), case_id, event_id):
            return error_response("EVENT_NOT_FOUND", "السجل غير موجود", 404)
        _history(get_db(), case_id, "evidence_added", None, {"event_id": event_id})
        record_audit(get_db(), "attach", "case_event", event_id, details={"case_id": case_id})
    return jsonify({"case_id": case_id, "event_id": event_id}), 201


@cases_api.post("/api/incidents/<int:case_id>/alerts")
@answers(201, 404, 409, 422)
@require_permission("evidence.add")
@request_body({"alert_id": identifier(description="An alert of the team")}, required=("alert_id",))
def add_case_alert(case_id: int):
    row = _case_row(case_id)
    if not row:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if row["status"] in EVIDENCE_LOCKED:
        return error_response("CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق التحقيق", 409)
    data = request.get_json(silent=True)
    alert_id = data.get("alert_id") if isinstance(data, dict) else None
    if type(alert_id) is not int:
        return error_response("ALERT_ID_REQUIRED", "حدد التنبيه المطلوب", 422)
    with transaction():
        if refusal := _locked_refusal(case_id, "CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق التحقيق"):
            return refusal
        if not _attach_alert(get_db(), case_id, alert_id):
            return error_response("ALERT_NOT_FOUND", "التنبيه غير موجود", 404)
        _history(get_db(), case_id, "alert_attached", None, {"alert_id": alert_id})
        record_audit(get_db(), "attach", "case_alert", alert_id, details={"case_id": case_id})
    return jsonify({"case_id": case_id, "alert_id": alert_id}), 201


@cases_api.post("/api/incidents/<int:case_id>/evidence")
@answers(201, 400, 404, 409, 422)
@require_permission("evidence.add")
@request_body(
    {
        "type": text(choices=("ioc", "artifact", "raw_log")),
        "reference_id": text(255, min_length=1),
        "title": text(255, min_length=1),
        "content": text(description="Stored encrypted; at most 1 MiB in UTF-8"),
    },
    required=("type", "reference_id", "title", "content"),
)
def add_evidence(case_id: int):
    row = _case_row(case_id)
    if not row:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if row["status"] in EVIDENCE_LOCKED:
        return error_response("CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق التحقيق", 409)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    evidence_type = data.get("type")
    reference = data.get("reference_id")
    title = data.get("title")
    content = data.get("content")
    if (
        not isinstance(evidence_type, str)
        or evidence_type not in {"ioc", "artifact", "raw_log"}
        or not isinstance(reference, str)
        or not 1 <= len(reference) <= 255
        or not isinstance(title, str)
        or not 1 <= len(title) <= 255
        or not isinstance(content, str)
        or len(content.encode()) > 1048576
    ):
        return error_response("INVALID_EVIDENCE", "بيانات الدليل غير صالحة أو تتجاوز الحجم المسموح", 422)
    digest = hashlib.sha256(content.encode()).hexdigest()
    now = iso_now()
    try:
        with transaction():
            if refusal := _locked_refusal(case_id, "CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق التحقيق"):
                return refusal
            cursor = get_db().execute(
                "INSERT INTO case_evidence (case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (case_id, evidence_type, reference, title, digest, json.dumps({"source": "user", "content_length": len(content.encode())}), actor_id(), now),
            )
            evidence_id = inserted_id(cursor)
            get_db().execute(
                "INSERT INTO case_evidence_content (evidence_id, ciphertext) VALUES (?, ?)",
                (evidence_id, encrypt_secret(content)),
            )
            _history(get_db(), case_id, "evidence_added", None, {"evidence_id": evidence_id, "sha256": digest})
            record_audit(get_db(), "create", "case_evidence", evidence_id, details={"case_id": case_id, "sha256": digest})
    except sqlite3.IntegrityError:
        return error_response("DUPLICATE_EVIDENCE", "هذا الدليل مرتبط بالتحقيق مسبقًا", 409)
    return jsonify({"id": evidence_id, "sha256": digest}), 201


@cases_api.get("/api/incidents/<int:case_id>/evidence/<int:evidence_id>")
@answers(200, 404)
@require_permission("cases.read")
def evidence_detail(case_id: int, evidence_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    evidence = get_db().execute("SELECT * FROM case_evidence WHERE id = ? AND case_id = ?", (evidence_id, case_id)).fetchone()
    if not evidence:
        return error_response("EVIDENCE_NOT_FOUND", "الدليل غير موجود", 404)
    accessed_at = iso_now()
    with transaction():
        get_db().execute("UPDATE case_evidence SET accessed_at = ? WHERE id = ?", (accessed_at, evidence_id))
        _history(get_db(), case_id, "evidence_accessed", None, {"evidence_id": evidence_id, "sha256": evidence["sha256"]})
        record_audit(get_db(), "read", "case_evidence", evidence_id, details={"case_id": case_id, "sha256": evidence["sha256"]})
    result = dict(evidence)
    result["accessed_at"] = accessed_at
    result["provenance"] = json.loads(result["provenance"] or "{}")
    result["content_available"] = get_db().execute("SELECT 1 FROM case_evidence_content WHERE evidence_id = ?", (evidence_id,)).fetchone() is not None
    return jsonify(result)


@cases_api.get("/api/incidents/<int:case_id>/evidence/<int:evidence_id>/content")
@answers(200, 403, 404, 409)
@require_permission("cases.read")
def evidence_content(case_id: int, evidence_id: int):
    if not has_permission(current_user(), "evidence.download"):
        return error_response("PERMISSION_DENIED", "تنزيل الأصل يتطلب صلاحية مستقلة", 403)
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    evidence = (
        get_db()
        .execute(
            "SELECT e.sha256, c.ciphertext FROM case_evidence e LEFT JOIN case_evidence_content c ON c.evidence_id = e.id WHERE e.id = ? AND e.case_id = ?",
            (evidence_id, case_id),
        )
        .fetchone()
    )
    if not evidence:
        return error_response("EVIDENCE_NOT_FOUND", "الدليل غير موجود", 404)
    if evidence["ciphertext"] is None:
        return error_response("EVIDENCE_CONTENT_UNAVAILABLE", "المحتوى الأصلي غير محفوظ لهذا الدليل؛ راجع مرجع المصدر", 409)
    try:
        content = decrypt_secret(evidence["ciphertext"]).encode()
        if not hmac.compare_digest(hashlib.sha256(content).hexdigest(), evidence["sha256"]):
            raise ValueError("digest mismatch")
    except ValueError:
        record_audit(get_db(), "read", "case_evidence", evidence_id, result="denied", details={"case_id": case_id, "reason": "integrity_failure"})
        return error_response("EVIDENCE_INTEGRITY_FAILURE", "تعذر التحقق من سلامة المحتوى", 409)
    with transaction():
        get_db().execute("UPDATE case_evidence SET accessed_at = ? WHERE id = ?", (iso_now(), evidence_id))
        _history(get_db(), case_id, "evidence_downloaded", None, {"evidence_id": evidence_id, "sha256": evidence["sha256"]})
        record_audit(get_db(), "download", "case_evidence", evidence_id, details={"case_id": case_id, "sha256": evidence["sha256"]})
    return Response(
        content,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": attachment_disposition(f"evidence-{evidence_id}.txt"),
            "X-Evidence-SHA256": evidence["sha256"],
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@cases_api.post("/api/incidents/<int:case_id>/imports")
@answers(200, 403, 404, 409, 422)
@require_permission("evidence.add")
@request_body(
    {"job_id": identifier(), "after_id": integer(0, description="The next_after_id of the previous page; 0 when left out")},
    required=("job_id",),
)
def attach_import(case_id: int):
    from .ingestion import _job_access

    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or type(data.get("job_id")) is not int or type(data.get("after_id", 0)) is not int or data.get("after_id", 0) < 0:
        return error_response("INVALID_IMPORT_LINK", "حدد رقم الاستيراد ومؤشر صفحة صحيحين", 422)
    job = _job_access(data["job_id"])
    if not job:
        return error_response("IMPORT_NOT_FOUND", "الاستيراد غير موجود ضمن نطاق القضية", 404)
    # Every import is made inside a case now; the events this attaches belong to team imports of earlier releases,
    # which belong to no case. Attaching a file attaches every event it holds, so a member who is not a manager
    # attaches only the imports they made themselves.
    if job["created_by"] != actor_id() and (current_user() or {}).get("role") not in {"admin", "soc_manager"}:
        return error_response("PERMISSION_DENIED", "ربط استيراد قام به عضو آخر للمدير", 403)
    # A finished import, every row stored or one rejected along the way (its stored rows are attached; the rejected ones
    # are listed on the import itself).
    if job["status"] not in {"completed", "completed_with_errors"}:
        return error_response("IMPORT_NOT_READY", "انتظر اكتمال الاستيراد قبل ربطه", 409)
    # The events the import stored or found already stored, by its job; rows keyed by their place in the file also find
    # those an earlier import of the same file stored, and every team import completed before the job was recorded.
    rows = (
        get_db()
        .execute(
            """SELECT id, id IN (SELECT event_id FROM ingestion_job_events WHERE job_id = ?) AS held FROM security_events
            WHERE workspace_id = ? AND id > ? AND (id IN (SELECT event_id FROM ingestion_job_events WHERE job_id = ?) OR idempotency_key LIKE ?)
            ORDER BY id LIMIT 201""",
            (job["id"], workspace_id(), data.get("after_id", 0), job["id"], f"import:{job['content_hash']}:%"),
        )
        .fetchall()
    )
    own_import = job["created_by"] == actor_id()
    try:
        with transaction():
            if refusal := _locked_refusal(case_id, "CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق التحقيق"):
                return refusal
            added = 0
            for event in rows[:200]:
                existing = get_db().execute("SELECT 1 FROM case_events WHERE case_id = ? AND event_id = ?", (case_id, event["id"])).fetchone()
                if not _attach_event(get_db(), case_id, event["id"], in_own_import=own_import and bool(event["held"])):
                    # One event the file matches is not this person's to attach (a colleague stored it, or it sits in
                    # a batch they cannot see): the page is attached whole or not at all.
                    raise LinkUnavailableError("IMPORT_EVENTS_UNAVAILABLE", "بعض سجلات هذا الاستيراد غير متاحة لك؛ لم يُربط شيء")
                added += not bool(existing)
            if added:
                _history(get_db(), case_id, "import_attached", None, {"job_id": job["id"], "added": added, "sha256": job["content_hash"]})
                record_audit(get_db(), "attach", "case_import", job["id"], details={"case_id": case_id, "added": added})
    except LinkUnavailableError as exc:
        return error_response(exc.code, exc.message, 409)
    return jsonify({"added": added, "has_more": len(rows) > 200, "next_after_id": rows[min(len(rows), 200) - 1]["id"] if rows else data.get("after_id", 0)})


@cases_api.post("/api/incidents/<int:case_id>/techniques")
@answers(201, 400, 404, 409, 422)
@require_permission("cases.update")
@request_body(TECHNIQUE_ANNOTATION, required=("technique_id", "reason", "assessment"))
def annotate_technique(case_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON", 400)
    technique, reason, assessment, event_id = data.get("technique_id"), data.get("reason"), data.get("assessment"), data.get("event_id")
    if (
        not isinstance(technique, str)
        or not 1 <= len(technique) <= 20
        or not isinstance(reason, str)
        or not 3 <= len(reason.strip()) <= 2000
        or not isinstance(assessment, str)
        or assessment not in {"suggested", "verified", "rejected"}
        or event_id is not None
        and type(event_id) is not int
    ):
        return error_response("INVALID_TECHNIQUE_ANNOTATION", "حدد تقنية وتصنيفًا وسببًا ودليلًا صالحًا", 422)
    technique_row = get_db().execute("SELECT technique_id, attack_version FROM attack_techniques WHERE technique_id = ?", (technique,)).fetchone()
    if not technique_row:
        return error_response("TECHNIQUE_NOT_FOUND", "التقنية غير موجودة في كتالوج ATT&CK", 422)
    if event_id is not None and not get_db().execute("SELECT 1 FROM case_events WHERE case_id = ? AND event_id = ?", (case_id, event_id)).fetchone():
        return error_response("CASE_EVENT_NOT_FOUND", "الدليل غير مرتبط بهذه القضية", 422)
    if assessment == "verified" and event_id is None:
        return error_response("TECHNIQUE_EVIDENCE_REQUIRED", "الربط المتحقق يتطلب سجلًا مرتبطًا بالقضية", 422)
    with transaction():
        # A case archived or hidden since the first read is not found; a closed one is locked.
        if (refused := _locked_refusal(case_id, "CASE_EVIDENCE_LOCKED", "أعد فتح القضية قبل إضافة استنتاج جديد")) is not None:
            return refused
        cursor = get_db().execute(
            "INSERT INTO case_technique_annotations (case_id, technique_id, attack_version, event_id, assessment, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, technique, technique_row["attack_version"], event_id, assessment, reason.strip(), actor_id(), iso_now()),
        )
        annotation_id = inserted_id(cursor)
        _history(get_db(), case_id, "technique_annotated", None, {"id": annotation_id, "technique_id": technique, "assessment": assessment}, reason.strip())
        record_audit(
            get_db(), "create", "case_technique_annotation", annotation_id, details={"case_id": case_id, "technique_id": technique, "assessment": assessment}
        )
    return jsonify({"id": annotation_id}), 201


@cases_api.post("/api/incidents/<int:case_id>/tasks")
@answers(201, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "title": text(255, min_length=2),
        "assignee": identifier(nullable=True, description="An active team member"),
        "required": boolean(description="Closing the case waits for it"),
    },
    required=("title",),
)
def add_task(case_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if case["status"] == "closed":
        return error_response("CASE_CLOSED", "المهام مقفلة بعد إغلاق القضية", 409)
    data = request.get_json(silent=True)
    payload = data if isinstance(data, dict) else {}
    title = payload.get("title")
    assignee = payload.get("assignee")
    # "required" is a boolean or absent: a text such as "false" is refused, never stored as its truthiness (required).
    required = payload.get("required", False)
    if not isinstance(title, str) or not 2 <= len(title.strip()) <= 255 or assignee is not None and not _user_valid(assignee) or not isinstance(required, bool):
        return error_response("INVALID_TASK", "بيانات المهمة غير صالحة", 422)
    with transaction():
        if refusal := _locked_refusal(case_id, "CASE_CLOSED", "المهام مقفلة بعد إغلاق القضية"):
            return refusal
        cursor = get_db().execute(
            "INSERT INTO case_tasks (case_id, title, required, status, assignee, created_at) VALUES (?, ?, ?, 'pending', ?, ?)",
            (case_id, title.strip(), 1 if required else 0, assignee, iso_now()),
        )
        task_id = inserted_id(cursor)
        _history(get_db(), case_id, "task_added", None, {"task_id": task_id})
        record_audit(get_db(), "create", "case_task", task_id, details={"case_id": case_id})
    return jsonify({"id": task_id}), 201


def task_status_change(task: sqlite3.Row, status: str):
    """(refusal, columns to write, audit marker) for moving a task to ``status``, inside the write transaction.

    Review is a second person's sign-off on completed work: only a completed task is reviewed, the person who
    completed it is kept and the reviewer is recorded beside them, and nobody reviews their own work while the team
    has another manager (a team with a single manager may go on, and the record says the review was the completer's
    own). Undoing a review is again a reviewer's decision."""
    from .autopsy_workspace import another_reviewer

    reviewer = has_permission(current_user(), "reports.approve")
    if task["status"] == "reviewed" and not reviewer:
        return error_response("PERMISSION_DENIED", "إعادة فتح مهمة مراجَعة للمدير أو المراجع", 403), {}, {}
    now = iso_now()
    if status == "reviewed":
        if task["status"] != "completed":
            return error_response("TASK_NOT_COMPLETED", "تُراجع المهمة بعد إكمالها", 409), {}, {}
        marker = {}
        if task["completed_by"] == actor_id():
            if another_reviewer():
                return error_response("TASK_SELF_REVIEW", "لا يراجع منفّذ المهمة عمله؛ يراجعها مدير آخر في الفريق", 403), {}, {}
            marker = {"self_reviewed": True}
        return None, {"status": status, "reviewed_by": actor_id(), "reviewed_at": now}, marker
    if status == "completed" and task["status"] == "reviewed":
        # Undoing a review takes back the sign-off only: the person who completed the work, and when, stay on the task.
        return None, {"status": status, "reviewed_by": None, "reviewed_at": None}, {}
    if status == "completed":
        return None, {"status": status, "completed_by": actor_id(), "completed_at": now, "reviewed_by": None, "reviewed_at": None}, {}
    return None, {"status": status, "completed_by": None, "completed_at": None, "reviewed_by": None, "reviewed_at": None}, {}


# The task moves a reviewer makes without the right to change the case: marking completed work reviewed, and taking
# that sign-off back. Every other move of a task is a change to the case.
REVIEW_MOVES = frozenset({"completed", "reviewed"})


def _task_move_refusal(task: sqlite3.Row, status: str):
    """The refusal of a task move the user may not make, or None. Holders of cases.update move tasks as before; a holder
    of reports.approve alone (the reviewer) makes the two review moves only. A log assignment's task keeps its own rule
    below: only its assignee or a manager moves it (an assignee always holds cases.update)."""
    if has_permission(current_user(), "cases.update"):
        return None
    if has_permission(current_user(), "reports.approve") and status in REVIEW_MOVES and task["status"] in REVIEW_MOVES:
        return None
    return error_response("PERMISSION_DENIED", "ليست لديك الصلاحية اللازمة لهذا الإجراء", 403)


@cases_api.patch("/api/incidents/<int:case_id>/tasks/<int:task_id>")
@answers(200, 403, 404, 409, 422)
@require_permission("cases.read")
@request_body(
    {
        "status": text(choices=TASK_STATUSES),
        "expected_status": text(choices=TASK_STATUSES, nullable=True, description="The status the change was made on; a task that moved since is refused"),
    },
    required=("status",),
)
def update_task(case_id: int, task_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if case["status"] == "closed":
        return error_response("CASE_CLOSED", "المهام مقفلة بعد إغلاق القضية", 409)
    task = get_db().execute("SELECT * FROM case_tasks WHERE id = ? AND case_id = ?", (task_id, case_id)).fetchone()
    data = request.get_json(silent=True)
    status = data.get("status") if isinstance(data, dict) else None
    if not task or not isinstance(status, str) or status not in TASK_STATUSES:
        return error_response("INVALID_TASK_UPDATE", "المهمة أو حالتها غير صالحة", 422)
    if (refusal := _task_move_refusal(task, status)) is not None:
        return refusal
    if status == "reviewed" and not has_permission(current_user(), "reports.approve"):
        # Review is a second person's sign-off, given by a manager or reviewer.
        return error_response("PERMISSION_DENIED", "مراجعة المهمة للمدير أو المراجع", 403)
    assignment = get_db().execute("SELECT id, assignee FROM team_log_assignments WHERE task_id = ?", (task_id,)).fetchone()
    if assignment:
        if assignment["assignee"] != actor_id() and (current_user() or {}).get("role") not in {"admin", "soc_manager"}:
            return error_response("PERMISSION_DENIED", "المهمة مخصصة لعضو آخر", 403)
        from .teams import update_assignment_status

        return update_assignment_status(assignment["id"], status, data.get("expected_status") if isinstance(data, dict) else None)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "المهام مقفلة بعد إغلاق القضية", 409)
        task = get_db().execute("SELECT * FROM case_tasks WHERE id = ? AND case_id = ?", (task_id, case_id)).fetchone()
        if not task:
            return error_response("INVALID_TASK_UPDATE", "المهمة أو حالتها غير صالحة", 422)
        # Again on the task as it is now: one that moved since the first read may no longer be a review move.
        if (refusal := _task_move_refusal(task, status)) is not None:
            return refusal
        if status == task["status"]:
            return jsonify({"id": task_id, "status": status, "updated": False, "case_version_before": case["version"], "case_version": case["version"]})
        expected = data.get("expected_status") if isinstance(data, dict) else None
        if expected is not None and expected != task["status"]:
            return error_response("TASK_CHANGED", "تغيرت المهمة. حدّث القائمة قبل المتابعة", 409)
        refusal, changes, marker = task_status_change(task, status)
        if refusal is not None:
            return refusal
        get_db().execute(f"UPDATE case_tasks SET {', '.join(f'{column} = ?' for column in changes)} WHERE id = ?", (*changes.values(), task_id))
        _history(get_db(), case_id, "task_updated", task["status"], status)
        record_audit(get_db(), "update", "case_task", task_id, details={"case_id": case_id, "from": task["status"], "to": status, **marker})
        version = get_db().execute("SELECT version FROM incident_cases WHERE id=?", (case_id,)).fetchone()[0]
        return jsonify({"id": task_id, "status": status, "updated": True, "case_version_before": case["version"], "case_version": version})


@cases_api.get("/api/incidents/<int:case_id>/report")
@answers(200, 403, 404, 409, 422)
@query(
    {
        "format": text(choices=("json", "html"), default="json"),
        "revision": integer(1, description="A stored revision of the report; the latest when absent"),
    }
)
@require_permission("cases.read")
def get_report(case_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "التحقيق غير موجود", 404)
    if not has_permission(current_user(), "evidence.download"):
        return error_response("PERMISSION_DENIED", "تنزيل التقرير المؤرشف يتطلب صلاحية تنزيل الأدلة", 403)
    report_format = request.args.get("format", "json")
    if report_format not in {"json", "html"}:
        return error_response("REPORT_FORMAT_UNSUPPORTED", "الصيغ المتاحة هي JSON و HTML", 422)
    revision_value = request.args.get("revision")
    try:
        revision = int(revision_value) if revision_value is not None else None
        if revision is not None and revision < 1:
            raise ValueError
    except ValueError:
        return error_response("REPORT_REVISION_INVALID", "إصدار التقرير غير صالح", 422)
    row = (
        get_db()
        .execute(
            "SELECT * FROM case_reports WHERE case_id = ? AND format = ? AND (? IS NULL OR revision = ?) ORDER BY revision DESC LIMIT 1",
            (case_id, report_format, revision, revision),
        )
        .fetchone()
    )
    if not row:
        return error_response("REPORT_NOT_FOUND", "لا يوجد تقرير مؤرشف؛ أنشئ تقريرًا من مساحة القضية", 404)
    if hashlib.sha256(row["content"].encode()).hexdigest() != row["sha256"]:
        return error_response("REPORT_INTEGRITY_FAILED", "بصمة التقرير المؤرشف غير مطابقة", 409)
    mimetype = "application/json" if report_format == "json" else "text/html; charset=utf-8"
    return Response(
        row["content"],
        mimetype=mimetype,
        headers={"Content-Disposition": attachment_disposition(f"{case['reference']}.{report_format}"), "X-Report-SHA256": row["sha256"]},
    )
