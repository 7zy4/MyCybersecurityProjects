import json

from flask import Blueprint, jsonify, request

from .api_contract import answers, integer, query, request_body, text
from .attack import _metadata
from .autopsy_api import records_for_case
from .autopsy_ingestion import LOG_FILTERS, log_query, metadata_scope
from .autopsy_pipeline import case_full_access
from .case_counts import consistent_read
from .case_policy import case_policy
from .cases import TECHNIQUE_ANNOTATION, _case_row, annotate_technique
from .chronology_time import sql_utc_key
from .db import contains, get_db
from .event_identity import visible_provenance
from .security import current_user, error_response, require_permission
from .timeline_activity import activity
from .validation import ValidationError, public_error_message
from .visualization import build_graph

autopsy_investigation_api = Blueprint("autopsy_investigation", __name__)


@autopsy_investigation_api.get("/api/cases/<int:case_id>/timeline")
@case_policy(batch_member={"GET"})
@answers(200, 404, 422)
@query({**LOG_FILTERS, "page": integer(1, 1000000, default=1), "limit": integer(1, 100, default=50)})
@require_permission("cases.read")
@consistent_read
def case_timeline(case_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    try:
        if set(request.args) - {"q", "severity", "start", "end", "page", "limit", "job_id"}:
            raise ValidationError("مرشح غير معروف")
        page, limit = int(request.args.get("page", 1)), int(request.args.get("limit", 50))
        if not 1 <= page <= 1000000 or not 1 <= limit <= 100:
            raise ValidationError("الترقيم خارج النطاق")
        where, args = log_query(case_id)
    except ValueError as exc:
        return error_response("INVALID_TIMELINE_FILTER", public_error_message(exc, "حدد مرشحًا وفترة وترقيمًا صالحًا"), 422)
    source, where, total, relation = metadata_scope(where, args)
    rows = (
        get_db()
        .execute(
            f"WITH page AS MATERIALIZED (SELECT ce.event_id,ce.time_known,{sql_utc_key('ce.event_time')} AS ordered_time FROM {source} WHERE {where} ORDER BY ce.time_known DESC,{sql_utc_key('ce.event_time')},ce.event_id LIMIT ? OFFSET ?) SELECT e.id,e.title,e.event_time,e.ingested_at,e.source,e.event_type,e.severity,e.provenance,e.normalized_fields FROM page JOIN security_events e ON e.id=page.event_id ORDER BY page.time_known DESC,page.ordered_time,page.event_id",
            (*args, limit + 1, (page - 1) * limit),
        )
        .fetchall()
    )
    items = []
    for row in rows[:limit]:
        row = dict(row)
        occurrence = visible_provenance(get_db(), row["id"], current_user(), int(request.args["job_id"]) if request.args.get("job_id") else None)
        if occurrence:
            row.update(provenance=occurrence["provenance"], ingested_at=occurrence["created_at"])
        normalized, provenance = json.loads(row["normalized_fields"] or "{}"), json.loads(row["provenance"] or "{}")
        known = normalized.get("event_time_known") is True
        items.append(
            {
                **{key: value for key, value in dict(row).items() if key not in {"normalized_fields", "provenance"}},
                "event_time": row["event_time"] if known else None,
                "time_basis": provenance.get("event_time_basis", "legacy_timestamp_not_verified"),
                "observed_time_known": known,
            }
        )
    return jsonify(
        {
            "items": items,
            "total": total,
            "total_relation": relation,
            "has_next": len(rows) > limit,
            "page": page,
            "limit": limit,
            "annotations": records_for_case(case_id, "timeline", 100) if case_full_access(case_id) else [],
            "bookmarks": records_for_case(case_id, "bookmark", 500) if case_full_access(case_id) else [],
            "views": records_for_case(case_id, "timeline_view", 100) if case_full_access(case_id) else [],
            "limits": "القائمة المطبَّعة مرقّمة؛ التعليقات والمناظر محدودة العدد، ولكل منها ترقيم مستقل في واجهة السجلات البرمجية",
        }
    )


@autopsy_investigation_api.get("/api/cases/<int:case_id>/timeline/activity")
@case_policy(batch_member={"GET"})
@answers(200, 403, 404, 422)
@query(
    {
        **LOG_FILTERS,
        "scope": text(
            choices=("logs", "all"),
            default="logs",
            description="logs: the log list's filters; all: the combined timeline's, whose records and notes are counted but not drawn",
        ),
    }
)
@require_permission("cases.read")
@consistent_read
def case_timeline_activity(case_id: int):
    """Logs per stretch of time for the list's filters, what is not drawn and why, and the case's markers: one request per
    filter change, beside the list rather than in it, so a page turn never recounts and a failure leaves the list alone.
    A member limited to some import batches may ask for it, as for the list beside it: the counts are their batches'
    logs and the only marker is the case's creation time."""
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    try:
        if set(request.args) - {"q", "severity", "start", "end", "job_id", "scope"}:
            raise ValidationError("مرشح غير معروف")
        scope = request.args.get("scope", "logs")
        if scope not in {"logs", "all"}:
            raise ValidationError("نطاق المخطط غير معروف")
        if scope == "all" and request.args.get("job_id"):
            raise ValidationError("مرشح الدفعة لا يُستخدم مع الخط الشامل")
        # Read once for the request: the combined timeline's refusal here, and the markers' visibility.
        full_access = case_full_access(case_id)
        if scope == "all" and not full_access:
            return error_response("BATCH_SCOPE_REQUIRED", "الخط الشامل يحتاج نطاق القضية الكامل؛ استخدم خط السجلات المصرح بها", 403)
        where, args = log_query(case_id)
    except ValueError as exc:
        return error_response("INVALID_TIMELINE_FILTER", public_error_message(exc, "حدد مرشحًا وفترة صالحين"), 422)
    # The list's own count in the list's own order, so the total and its relation are the list's under every filter.
    source, where, total, relation = metadata_scope(where, args)
    return jsonify(activity(case_id, case, scope, source, where, args, total, relation, full_access=full_access))


@autopsy_investigation_api.get("/api/cases/<int:case_id>/graph")
@answers(200, 403, 404, 422)
@query(
    {
        "limit": integer(1, 100, default=30),
        "severity": LOG_FILTERS["severity"],
        "start": LOG_FILTERS["start"],
        "end": LOG_FILTERS["end"],
    }
)
@require_permission("cases.read")
def case_graph(case_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if not case_full_access(case_id):
        return error_response("BATCH_ACCESS_REQUIRED", "الرسم الكامل يحتاج نطاق القضية الكامل؛ السجلات المصرح بها متاحة في الخط الزمني", 403)
    try:
        if set(request.args) - {"limit", "severity", "start", "end"}:
            raise ValidationError("مرشح الرسم غير معروف")
        limit = int(request.args.get("limit", 30))
        if not 1 <= limit <= 100:
            raise ValidationError("حد الرسم من 1 إلى 100 سجل")
        return jsonify(
            {
                **build_graph(limit, case_id),
                "case_id": case_id,
                "limitations": "علاقات ملاحظة في السجلات المحددة؛ لا تثبت سببية الهجوم أو نجاحه. الرسم محدود ولا يمثل كل سجلات القضية.",
            }
        )
    except ValueError as exc:
        return error_response("INVALID_GRAPH_FILTER", public_error_message(exc, "حدد مرشحًا وفترة صالحين"), 422)


@autopsy_investigation_api.get("/api/cases/<int:case_id>/attack")
@answers(200, 403, 404, 422)
@query({"q": text(100, description="Literal text in the technique")})
@require_permission("cases.read")
def case_attack(case_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if not case_full_access(case_id):
        return error_response("BATCH_ACCESS_REQUIRED", "توثيق MITRE الكامل يحتاج نطاق القضية الكامل", 403)
    query = request.args.get("q", "").strip()
    if len(query) > 100 or set(request.args) - {"q"}:
        return error_response("INVALID_ATTACK_SEARCH", "البحث يتجاوز الحدود أو يحتوي مرشحًا غير معروف", 422)
    techniques = (
        get_db()
        .execute(
            "SELECT technique_id, name, tactic, attack_version, deprecated, revoked FROM attack_techniques "
            "WHERE technique_id LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' ORDER BY technique_id LIMIT 50",
            (contains(query), contains(query)),
        )
        .fetchall()
    )
    annotations = (
        get_db()
        .execute(
            "SELECT a.*, t.name FROM case_technique_annotations a LEFT JOIN attack_techniques t ON t.technique_id = a.technique_id WHERE a.case_id = ? ORDER BY a.id DESC LIMIT 200",
            (case_id,),
        )
        .fetchall()
    )
    return jsonify({"items": [dict(row) for row in techniques], "annotations": [dict(row) for row in annotations], "limit": 50, **_metadata()})


@autopsy_investigation_api.post("/api/cases/<int:case_id>/attack")
@answers(201, 400, 404, 409, 422)
@require_permission("cases.update")
@request_body(TECHNIQUE_ANNOTATION, required=("technique_id", "reason", "assessment"))
def case_attack_annotate(case_id: int):
    return annotate_technique(case_id)
