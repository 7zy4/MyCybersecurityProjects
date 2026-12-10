import hashlib
import json
from typing import Any

from cryptography.fernet import InvalidToken
from flask import Blueprint, Response, current_app, g, jsonify, request

from .api_contract import answers, integer, request_body, text
from .api_tokens import accepts_token
from .autopsy_api import case_summary, manager, record_view
from .autopsy_domain import canonical, custody, text_value
from .autopsy_pipeline import CASE_ALERT_SQL, case_full_access
from .autopsy_report_render import FORMATS, MEMBER_FIELDS
from .case_policy import case_policy
from .case_states import NO_NEW_WORK
from .cases import _case_row, _history, set_case_owner
from .chronology_time import sql_utc_key
from .db import get_db, inserted_id, transaction
from .file_names import attachment_disposition
from .regulatory_reports import LANGUAGES, TEMPLATES
from .security import actor_id, cipher, current_user, error_response, has_permission, require_permission
from .timeutils import iso_now
from .validation import ValidationError, public_error_message

autopsy_reports_api = Blueprint("autopsy_reports", __name__)
# A new case may go straight to the manager: an analyst escalates it with the quick report before any triage. A false
# positive is a verdict that can be reached at any point before containment, with the reason every transition carries.
STATES = {
    "new": {"open", "triaged", "investigating", "escalated", "false_positive", "cancelled"},
    "open": {"triaged", "investigating", "escalated", "false_positive", "cancelled"},
    "triaged": {"investigating", "escalated", "false_positive", "awaiting_review"},
    "investigating": {"contained", "escalated", "false_positive", "awaiting_review"},
    "escalated": {"investigating", "false_positive", "awaiting_review"},
    "contained": {"remediated", "recovered", "awaiting_review"},
    "remediated": {"recovered", "awaiting_review"},
    "recovered": {"awaiting_review"},
    "false_positive": {"awaiting_review", "reopened"},
    "awaiting_review": {"investigating", "closed"},
    "closed": {"reopened"},
    # A legacy state: no path creates a case in it now, and no transition leads to it. Cases stored in it still move on.
    "resolved": {"investigating", "awaiting_review"},
    "reopened": {"investigating", "contained", "awaiting_review"},
    "cancelled": {"reopened"},
}


def bounded_rows(sql, args, maximum):
    rows = get_db().execute(sql + " LIMIT ?", (*args, maximum + 1)).fetchall()
    if len(rows) > maximum:
        raise ValidationError("حجم التقرير تجاوز الحد؛ قلل العناصر المكررة أو استخدم تصدير السجلات المنفصل")
    return [dict(row) for row in rows]


def build_snapshot(case, revision: int, profile: str, template: str = "investigation", language: str = "ar"):
    """The report's immutable snapshot. People are named in the report's language (their English or Arabic display
    name), so an English report never carries Arabic names the team also gave in English."""
    from flask import g

    previous = g.get("name_language")
    g.name_language = language
    try:
        return _build_snapshot(case, revision, profile, template, language)
    finally:
        if previous is None:
            g.pop("name_language", None)
        else:
            g.name_language = previous


def _build_snapshot(case, revision: int, profile: str, template: str, language: str):
    case_id = case["id"]
    case_fields = ("reference", "title", "title_en", "status", "severity", "priority", "created_at", "closed_at", "version")
    payload = {
        "schema": "socify-report/1",
        "revision": revision,
        "source_version": case["version"],
        "generated_at": iso_now(),
        "profile": profile,
        "template": template,
        "language": language,
        "case": {key: case[key] for key in case_fields},
        "summary": {},
        "records": {},
    }
    context = (
        get_db()
        .execute(
            "SELECT reason, objective, classification, attack_outcome, alert_verdict, legal_hold, retention_until FROM autopsy_case_context WHERE case_id = ?",
            (case_id,),
        )
        .fetchone()
    )
    payload["context"] = dict(context) if context else {"reason": "قضية موروثة؛ راجع الهدف والنطاق قبل الاعتماد"}
    if profile == "full":
        payload["legacy_closure"] = {
            key: case[key]
            for key in ("disposition", "root_cause", "impact", "response_summary", "evidence_summary", "lessons_learned", "validation")
            if case[key]
        }
    counts = {
        name: get_db().execute(f"SELECT COUNT(*) FROM {table} WHERE case_id = ?", (case_id,)).fetchone()[0]
        for name, table in (("normalized_logs", "case_events"), ("evidence", "case_evidence"))
    }
    # The same alerts the snapshot lists and the case's alert tab shows.
    counts["alerts"] = get_db().execute(f"SELECT COUNT(*) FROM alerts a WHERE {CASE_ALERT_SQL}", (case_id, case_id)).fetchone()[0]
    counts["historical_normalized_logs"] = counts["normalized_logs"]
    counts["normalized_logs"] = get_db().execute("SELECT COUNT(*) FROM case_events WHERE case_id=? AND active_event=1", (case_id,)).fetchone()[0]
    payload["summary"] = {
        "counts": counts,
        "classification": payload["context"].get("classification"),
        "attack_outcome": payload["context"].get("attack_outcome", "unknown"),
        "alert_verdict": payload["context"].get("alert_verdict", "undetermined"),
        "status_at_preparation": case["status"],
    }
    payload["limitations"] = [
        "المعالجة محلية دون إثراء شبكي. نتائج سمعة خارجية مستوردة لا تثبت إرسال المنصة أي بيانات.",
        "يعكس التقرير الأدلة المحفوظة ونطاق الفحص؛ غياب سجل أو تنبيه ليس دليلًا على غياب الاختراق.",
        "لا تُدرج الملاحظات الخاصة في التقرير. ملف السجلات الكامل منفصل عن فهرس الأدلة المهمّة.",
        "بصمات وسلسلة حيازة داخل قاعدة البيانات تكشف التعديل العرضي ولا تمنع مسؤول قاعدة بيانات مميزًا من العبث أو إعادة بناء السلسلة.",
    ]
    if profile == "metadata_only_v1":
        # Both names are the case's own words; a redacted copy carries neither.
        payload["case"]["title"] = "قضية منقحة للعرض الإحصائي"
        payload["case"]["title_en"] = None
        payload["context"] = {key: value for key, value in payload["context"].items() if key in {"classification", "attack_outcome", "alert_verdict"}}
        payload["limitations"].append("نسخة منقحة تقتصر على البيانات الإحصائية والحالة؛ لا تصلح وحدها لاعتماد إغلاق القضية.")
        return payload
    records = bounded_rows(
        """SELECT r.*,
           CASE WHEN trim(COALESCE(author.name,'') || COALESCE(author.name_ar,'') || COALESCE(author.name_en,'')) != ''
                THEN socify_user_name(author.name,author.name_ar,author.name_en) END AS created_by_name,
           CASE WHEN trim(COALESCE(editor.name,'') || COALESCE(editor.name_ar,'') || COALESCE(editor.name_en,'')) != ''
                THEN socify_user_name(editor.name,editor.name_ar,editor.name_en) END AS updated_by_name
           FROM autopsy_records r
           LEFT JOIN users author ON author.id=r.created_by AND author.workspace_id=?
           LEFT JOIN users editor ON editor.id=r.updated_by AND editor.workspace_id=?
           WHERE r.case_id=? AND COALESCE(json_extract(r.payload, '$.visibility'), 'team') != 'private' ORDER BY r.id""",
        (case["workspace_id"], case["workspace_id"], case_id),
        2000,
    )
    for row in records:
        payload["records"].setdefault(row["kind"], []).append({key: value for key, value in record_view(row).items() if key != "case_id"})
    from .autopsy_workflow import factual_metrics, sla_status

    payload["metrics"] = factual_metrics(case, {kind: [row["payload"] for row in records] for kind, records in payload["records"].items()})
    from .autopsy_scope import investigation_scope

    payload["scope"] = investigation_scope({kind: [row["payload"] for row in records] for kind, records in payload["records"].items()})
    payload["workflow"] = {
        "sla": sla_status(case),
        "collections": payload["records"].get("collection_request", []),
        "postmortems": payload["records"].get("postmortem", []),
    }
    _snapshot_case_material(case, case_id, payload)
    from .branding import brand_for

    # The team's report identity (an MSSP client's own name and logo) is frozen with the snapshot.
    brand = brand_for(int(case["workspace_id"]))
    if brand:
        payload["brand"] = brand
    if template != "investigation":
        # Regulatory templates also read the compliance record and the containment actions taken.
        from .compliance import report_view

        payload["compliance"] = report_view(case)
        payload["containment"] = bounded_rows(
            "SELECT action, target_type, target_value, state, dry_run, executed_at, rolled_back_at FROM containment_actions WHERE case_id = ? ORDER BY id",
            (case_id,),
            500,
        )
    previous, valid, count = "0" * 64, True, 0
    for entry in get_db().execute("SELECT * FROM autopsy_custody WHERE case_id = ? ORDER BY id", (case_id,)):
        material = [case_id, entry["actor_id"], entry["action"], entry["details"], entry["previous_hash"], entry["created_at"]]
        valid = valid and entry["previous_hash"] == previous and hashlib.sha256(canonical(material).encode()).hexdigest() == entry["entry_hash"]
        previous, count = entry["entry_hash"], count + 1
    payload["custody"] = {"entries": count, "head_sha256": previous, "integrity_valid": valid}
    _name_members(payload, int(case["workspace_id"]))
    if len(canonical(payload).encode()) > 4 * 1024 * 1024:
        raise ValidationError("حجم التقرير يتجاوز 4 MiB؛ استخدم حزمة القضية للأرشيف الكامل")
    return payload


def _name_members(payload, workspace):
    """Record each member's name beside every field that holds their account (<field>_name), in the snapshot's language
    and under the same rule as the members list, so the copy names people as they were named when it was prepared. An
    account the team no longer holds is left unnamed (None); the reader's formats then print «عضو رقم N»."""
    found: list[dict[str, Any]] = []

    def collect(value):
        if isinstance(value, dict):
            if any(key in MEMBER_FIELDS and type(item) is int for key, item in value.items()):
                found.append(value)
            for item in value.values():
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)

    collect(payload)
    accounts = sorted({item for record in found for key, item in record.items() if key in MEMBER_FIELDS and type(item) is int})
    if not accounts:
        return
    names = dict(
        get_db()
        .execute(
            "SELECT id, CASE WHEN trim(COALESCE(name,'') || COALESCE(name_ar,'') || COALESCE(name_en,'')) != '' "
            "THEN socify_user_name(name,name_ar,name_en) END FROM users WHERE workspace_id = ? AND id IN (SELECT value FROM json_each(?))",
            (workspace, json.dumps(accounts)),
        )
        .fetchall()
    )
    for record in found:
        named: dict[str, Any] = {}
        for key, item in record.items():
            named[key] = item
            if key in MEMBER_FIELDS and type(item) is int and f"{key}_name" not in record:
                named[f"{key}_name"] = names.get(item)
        record.clear()
        record.update(named)


def _snapshot_case_material(case, case_id, payload):
    """Add the case's bounded members, evidence, imports, alerts, quick report assessment, observables, tasks, techniques, timeline, content inspection, telemetry, shared notes, history and chronology to the snapshot."""
    payload["members"] = bounded_rows(
        "SELECT m.user_id, socify_user_name(u.name,u.name_ar,u.name_en) AS name, u.role, m.responsibility FROM autopsy_case_members m JOIN users u ON u.id = m.user_id WHERE m.case_id = ? ORDER BY m.user_id",
        (case_id,),
        200,
    )
    payload["evidence"] = bounded_rows(
        "SELECT id, evidence_type, title, sha256, added_by, added_at FROM case_evidence WHERE case_id = ? ORDER BY id", (case_id,), 2000
    )
    payload["imports"] = bounded_rows(
        "SELECT j.id, j.original_filename, j.filename, j.content_hash AS sha256, j.format, j.parser_version, j.status, j.accepted, j.rejected, j.skipped, j.total, j.autopsy_options, j.active_version, j.created_at FROM ingestion_jobs j JOIN autopsy_case_imports a ON a.job_id = j.id WHERE a.case_id = ? ORDER BY j.id",
        (case_id,),
        1000,
    )
    payload["alerts"] = bounded_rows(
        f"SELECT a.id, r.name AS title, a.severity, a.status, a.reason, a.evidence AS matching_events, a.detected_at, review.payload AS review FROM alerts a JOIN rules r ON r.id = a.rule_id LEFT JOIN autopsy_alert_reviews review ON review.alert_id=a.id AND review.case_id=? WHERE {CASE_ALERT_SQL} ORDER BY a.id",
        (case_id, case_id, case_id),
        2000,
    )
    from .quick_reports import _report_view

    payload["investigation_assessment"] = _report_view(get_db().execute("SELECT * FROM case_quick_reports WHERE case_id=?", (case_id,)).fetchone())
    for alert in payload["alerts"]:
        alert["review"] = json.loads(alert["review"]) if alert["review"] else None
        # The logs the alert matched, read from its stored evidence ({"event_ids": [...]}, and the watchlist entry
        # behind a watchlist match), so the reader sees them as a labelled list rather than the stored JSON text.
        evidence = _json_object(alert.pop("matching_events"))
        alert["matching_events"] = [item for item in evidence.get("event_ids", []) if type(item) is int]
        if type(evidence.get("watchlist_id")) is int:
            alert["watchlist_entry"] = evidence["watchlist_id"]
    payload["observables"] = bounded_rows(
        "SELECT o.type,o.value,o.enrichment,(SELECT COUNT(*) FROM autopsy_observable_links l JOIN security_events e ON e.id=l.event_id WHERE l.observable_id=o.id AND e.autopsy_active=1) AS active_occurrences FROM autopsy_observables o WHERE o.case_id=? ORDER BY o.id",
        (case_id,),
        2000,
    )
    for observable in payload["observables"]:
        observable["enrichment"] = json.loads(observable["enrichment"])
    payload["tasks"] = bounded_rows(
        "SELECT id, title, system_key, assignee, status, required, completed_at FROM case_tasks WHERE case_id = ? ORDER BY id", (case_id,), 1000
    )
    payload["techniques"] = bounded_rows(
        "SELECT technique_id, attack_version, event_id, assessment, reason, created_by, created_at FROM case_technique_annotations WHERE case_id = ? ORDER BY id",
        (case_id,),
        1000,
    )
    payload["evidenced_timeline"] = bounded_rows(
        "SELECT e.id, e.title, e.event_time, e.source, e.event_type, e.severity, e.raw_hash, e.provenance, e.normalized_fields FROM case_evidence ce JOIN security_events e ON e.id=CAST(ce.reference_id AS INTEGER) AND ce.reference_id=CAST(e.id AS TEXT) WHERE ce.case_id=? AND ce.evidence_type='event' "
        f"ORDER BY {sql_utc_key('e.event_time')},e.id",
        (case_id,),
        2000,
    )
    from .content_inspection import inspection_snapshot

    payload["content_inspection"] = inspection_snapshot(get_db(), case_id, case["workspace_id"])
    from .network_insights import telemetry_report

    payload.update(telemetry_report(get_db(), case_id, case["workspace_id"]))
    payload["shared_notes"] = bounded_rows(
        "SELECT id,author_id,body,created_at,updated_at,version FROM case_notes WHERE case_id = ? AND visibility = 'team' ORDER BY id", (case_id,), 1000
    )
    payload["history"] = bounded_rows(
        "SELECT action, previous_value, new_value, reason, actor_id, created_at FROM case_history WHERE case_id = ? ORDER BY id", (case_id,), 3000
    )
    from .autopsy_chronology import report_chronology

    payload["chronology"] = report_chronology(payload)


def _json_object(text) -> dict[str, Any]:
    try:
        value = json.loads(text) if text else {}
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def report_queue_full(workspace):
    return (
        get_db()
        .execute(
            "SELECT COUNT(*) FROM autopsy_jobs j JOIN incident_cases c ON c.id=j.case_id WHERE c.workspace_id=? AND j.state IN ('queued','processing')",
            (workspace,),
        )
        .fetchone()[0]
        >= 20
    )


def person_report_queue_full(user_id: int) -> bool:
    """Whether this person already has SOCIFY_REPORT_JOBS_PER_PERSON reports being prepared. Anyone who reads a case may
    ask for its report, so without a limit of their own one account (a read-only role included) could fill the team's
    whole queue; read inside the write transaction that adds the job."""
    in_flight = (
        get_db()
        .execute("SELECT COUNT(*) FROM autopsy_jobs WHERE kind = 'report' AND created_by = ? AND state IN ('queued', 'processing')", (user_id,))
        .fetchone()[0]
    )
    return int(in_flight) >= int(current_app.config["REPORT_JOBS_PER_PERSON"])


@autopsy_reports_api.post("/api/cases/<int:case_id>/reports")
@answers(202, 403, 404, 409, 422, 429)
@require_permission("cases.read")
@request_body(
    {
        "version": integer(1, description="The case version the request was made on"),
        "profile": text(
            choices=("full", "metadata_only_v1"), description="full when left out; the full report needs evidence.download and every batch of the case"
        ),
        "template": text(choices=TEMPLATES, description="investigation when left out; the regulatory templates need the full profile"),
        "language": text(choices=LANGUAGES, description="ar when left out"),
    },
    required=("version",),
)
def create_report(case_id: int):
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or type(data.get("version")) is not int
        or not isinstance(data.get("profile", "full"), str)
        or data.get("profile", "full") not in {"full", "metadata_only_v1"}
        or data.get("template", "investigation") not in TEMPLATES
        or data.get("language", "ar") not in LANGUAGES
    ):
        return error_response("INVALID_REPORT", "حدد إصدار القضية وسياسة المشاركة", 422)
    profile = data.get("profile", "full")
    template, language = data.get("template", "investigation"), data.get("language", "ar")
    if template != "investigation" and profile != "full":
        return error_response("INVALID_REPORT", "التقارير التنظيمية تحتاج التقرير الكامل", 422)
    if profile == "full" and not has_permission(current_user(), "evidence.download"):
        return error_response("PERMISSION_DENIED", "التقرير الكامل يتطلب صلاحية تنزيل الأدلة", 403)
    with transaction(immediate=False):
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["version"] != data["version"]:
            return error_response("CASE_VERSION_CONFLICT", "تغيرت القضية؛ حدّث قبل إعداد التقرير", 409)
        if not case_full_access(case_id):
            return error_response("BATCH_SCOPE_REQUIRED", "التقرير الكامل يحتاج الوصول إلى كل دفعات القضية", 403)
        if report_queue_full(case["workspace_id"]):
            return error_response("JOB_QUEUE_FULL", "طابور المعالجة ممتلئ؛ أعد المحاولة بعد انتهاء الأعمال الحالية", 429)
        # Before the snapshot too, not only where the job is added: building it reads the whole case, and a person at
        # their limit would otherwise have it built on every request only to be refused afterwards.
        if person_report_queue_full(actor_id()):
            return error_response("REPORT_JOBS_PER_PERSON", "لديك تقارير قيد الإعداد بالحد المسموح؛ انتظر انتهاء أحدها ثم أعد المحاولة", 429)
        revision = get_db().execute("SELECT COALESCE(MAX(revision), 0) + 1 FROM autopsy_reports WHERE case_id = ?", (case_id,)).fetchone()[0]
        try:
            payload = build_snapshot(case, revision, profile, template, language)
        except ValueError as exc:
            return error_response("REPORT_TOO_LARGE", public_error_message(exc, "يتجاوز التقرير الحد المسموح"), 422)
    serialized = canonical(payload)
    digest = hashlib.sha256(serialized.encode()).hexdigest()
    with transaction():
        g.pop("current_user", None)
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if not has_permission(current_user(), "cases.read") or profile == "full" and not has_permission(current_user(), "evidence.download"):
            return error_response("PERMISSION_DENIED", "تغيرت صلاحيات إعداد التقرير", 403)
        if not case_full_access(case_id):
            return error_response("BATCH_SCOPE_REQUIRED", "تغير نطاق الوصول إلى دفعات القضية", 403)
        next_revision = get_db().execute("SELECT COALESCE(MAX(revision), 0) + 1 FROM autopsy_reports WHERE case_id = ?", (case_id,)).fetchone()[0]
        if case["version"] != data["version"] or revision != next_revision:
            return error_response("CASE_VERSION_CONFLICT", "تغيرت القضية أو إصدارات التقرير؛ حدّث قبل إعداد نسخة جديدة", 409)
        if report_queue_full(case["workspace_id"]):
            return error_response("JOB_QUEUE_FULL", "طابور المعالجة ممتلئ؛ أعد المحاولة بعد انتهاء الأعمال الحالية", 429)
        if person_report_queue_full(actor_id()):
            return error_response("REPORT_JOBS_PER_PERSON", "لديك تقارير قيد الإعداد بالحد المسموح؛ انتظر انتهاء أحدها ثم أعد المحاولة", 429)
        report_id = inserted_id(
            get_db().execute(
                "INSERT INTO autopsy_reports(case_id, revision, payload, sha256, source_version, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (case_id, revision, serialized, digest, case["version"], actor_id(), iso_now()),
            )
        )
        job_id = inserted_id(
            get_db().execute(
                "INSERT INTO autopsy_jobs(case_id, kind, parameters, created_by, created_at) VALUES (?, 'report', ?, ?, ?)",
                (case_id, canonical({"report_id": report_id}), actor_id(), iso_now()),
            )
        )
        custody(
            case_id,
            "report_snapshot_created",
            {"report_id": report_id, "revision": revision, "source_version": case["version"], "sha256": digest, "profile": profile, "template": template},
        )
    return jsonify({"id": report_id, "job_id": job_id, "revision": revision, "sha256": digest, "state": "queued"}), 202


@autopsy_reports_api.get("/api/cases/<int:case_id>/reports/<int:report_id>")
@answers(200, 404)
@accepts_token("reports:read")
@require_permission("cases.read")
def get_report(case_id: int, report_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    row = get_db().execute("SELECT * FROM autopsy_reports WHERE id = ? AND case_id = ?", (report_id, case_id)).fetchone()
    if not row:
        return error_response("REPORT_NOT_FOUND", "التقرير غير متاح", 404)
    result = {key: value for key, value in dict(row).items() if key != "payload"}
    result["formats"] = [item[0] for item in get_db().execute("SELECT format FROM autopsy_report_files WHERE report_id = ? ORDER BY format", (report_id,))]
    result["job"] = dict(
        get_db()
        .execute(
            "SELECT id, state, error_code, attempts FROM autopsy_jobs WHERE case_id = ? AND kind = 'report' AND json_extract(parameters, '$.report_id') = ? ORDER BY id DESC LIMIT 1",
            (case_id, report_id),
        )
        .fetchone()
        or {}
    )
    payload = json.loads(row["payload"])
    result["profile"] = payload["profile"]
    if payload["profile"] == "metadata_only_v1" or has_permission(current_user(), "evidence.download") or has_permission(current_user(), "reports.approve"):
        result["payload"] = payload
    return jsonify(result)


@autopsy_reports_api.get("/api/cases/<int:case_id>/reports/<int:report_id>/files/<report_format>")
@answers(200, 403, 404, 409)
@accepts_token("reports:read")
@require_permission("cases.read")
def download_report(case_id: int, report_id: int, report_format: str):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    row = (
        get_db()
        .execute(
            "SELECT r.payload, f.* FROM autopsy_report_files f JOIN autopsy_reports r ON r.id = f.report_id WHERE r.id = ? AND r.case_id = ? AND f.format = ?",
            (report_id, case_id, report_format),
        )
        .fetchone()
    )
    if not row or report_format not in FORMATS:
        return error_response("REPORT_FILE_NOT_FOUND", "الملف غير متاح أو لم يجهز بعد", 404)
    if json.loads(row["payload"])["profile"] == "full" and not has_permission(current_user(), "evidence.download"):
        return error_response("PERMISSION_DENIED", "الملف الكامل يتطلب صلاحية تنزيل الأدلة", 403)
    try:
        content = cipher().decrypt(row["content"])
    except InvalidToken:
        return error_response("REPORT_INTEGRITY_FAILED", "تعذر فك الملف؛ تحقق من المفتاح وسلامة التخزين", 409)
    if hashlib.sha256(content).hexdigest() != row["sha256"]:
        return error_response("REPORT_INTEGRITY_FAILED", "بصمة الملف غير مطابقة؛ لا تستخدم النسخة", 409)
    with transaction():
        custody(case_id, "report_downloaded", {"report_id": report_id, "format": report_format, "sha256": row["sha256"]})
    response = Response(content, mimetype=FORMATS[report_format])
    response.headers["Content-Disposition"] = attachment_disposition(f"SOCify-case-{case_id}-report-{report_id}.{report_format}")
    response.headers["X-Content-SHA256"] = row["sha256"]
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; sandbox"
    return response


@autopsy_reports_api.post("/api/cases/<int:case_id>/reports/<int:report_id>/approve")
@answers(200, 403, 404, 409, 422)
@require_permission("reports.approve")
@request_body(
    {
        "version": integer(1, description="The case version the request was made on"),
        "override_reason": text(1000, description="Why a manager approves a report they prepared themselves (10 characters at least)"),
    },
    required=("version",),
)
def approve_report(case_id: int, report_id: int):
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict) or type(data.get("version")) is not int:
            raise ValidationError("حدد إصدار القضية وسبب الاستثناء إن لزم")
        override = text_value(data.get("override_reason", ""), 1000)
    except ValueError as exc:
        return error_response("INVALID_REPORT_APPROVAL", public_error_message(exc, "تحقق من بيانات اعتماد التقرير"), 422)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        row = get_db().execute("SELECT * FROM autopsy_reports WHERE id = ? AND case_id = ?", (report_id, case_id)).fetchone()
        if not row:
            return error_response("REPORT_NOT_FOUND", "التقرير غير متاح", 404)
        if case["version"] != data["version"] or row["source_version"] != case["version"] or row["state"] != "draft":
            return error_response("STALE_REPORT", "اعتمد مسودة جديدة تطابق إصدار القضية الحالي", 409)
        if json.loads(row["payload"])["profile"] != "full" or get_db().execute(
            "SELECT COUNT(*) FROM autopsy_report_files WHERE report_id = ?", (report_id,)
        ).fetchone()[0] != len(FORMATS):
            return error_response("REPORT_NOT_READY", "الاعتماد يتطلب تقريرًا كاملًا بجميع ملفاته", 409)
        if row["created_by"] == actor_id() and not (manager() and len(override) >= 10):
            return error_response("INDEPENDENT_REVIEW_REQUIRED", "يلزم مراجع آخر أو استثناء مدير مسبب لا يقل عن 10 أحرف", 403)
        get_db().execute("UPDATE autopsy_reports SET state = 'approved', approved_by = ?, approved_at = ? WHERE id = ?", (actor_id(), iso_now(), report_id))
        custody(
            case_id, "report_approved", {"report_id": report_id, "sha256": row["sha256"], "source_version": row["source_version"], "override_reason": override}
        )
        from .notifications import case_people, notify

        notify([row["created_by"], *case_people(case_id)], "report_approved", workspace=int(case["workspace_id"]), case_id=case_id, actor=actor_id())
    return jsonify({"id": report_id, "state": "approved", "sha256": row["sha256"]})


def closure_gaps(case_id: int, version: int):
    rows = get_db().execute("SELECT kind, payload FROM autopsy_records WHERE case_id = ?", (case_id,)).fetchall()
    records: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        records.setdefault(row["kind"], []).append(json.loads(row["payload"]))
    gaps = []
    if not get_db().execute("SELECT 1 FROM case_evidence WHERE case_id = ? LIMIT 1", (case_id,)).fetchone():
        gaps.append("أدلة محفوظة")
    if not records.get("root_cause"):
        gaps.append("تحليل سبب جذري أو توثيق عدم إمكان تحديده")
    if any(item.get("status") in {"raised", "acknowledged"} for item in records.get("escalation", [])):
        gaps.append("تصعيد لم تتم الاستجابة له")
    responses = records.get("response", [])
    if not any(item.get("phase") == "validation" and item.get("status") in {"succeeded", "not_applicable"} for item in responses):
        gaps.append("نتيجة التحقق من الاستجابة أو سبب عدم انطباقها")
    if any(step["required"] and step["status"] not in {"completed", "not_applicable"} for record in records.get("playbook", []) for step in record["steps"]):
        gaps.append("خطوات كتيب استجابة إلزامية")
    if (
        get_db()
        .execute("SELECT 1 FROM case_tasks WHERE case_id = ? AND required = 1 AND status NOT IN ('completed', 'reviewed') LIMIT 1", (case_id,))
        .fetchone()
    ):
        gaps.append("مهام إلزامية")
    if (
        get_db().execute("SELECT 1 FROM autopsy_jobs WHERE case_id = ? AND state IN ('queued', 'processing') LIMIT 1", (case_id,)).fetchone()
        or get_db()
        .execute("SELECT 1 FROM ingestion_jobs WHERE case_id = ? AND status IN ('queued', 'processing', 'interrupted') LIMIT 1", (case_id,))
        .fetchone()
    ):
        gaps.append("أعمال معالجة لم تنته")
    if (
        not get_db()
        .execute("SELECT 1 FROM autopsy_reports WHERE case_id = ? AND source_version = ? AND state = 'approved' LIMIT 1", (case_id, version))
        .fetchone()
    ):
        gaps.append("تقرير كامل معتمد مطابق لإصدار القضية الحالي")
    return gaps


def closure_readiness(case):
    destinations = {
        "أدلة محفوظة": "logs",
        "تحليل سبب جذري أو توثيق عدم إمكان تحديده": "investigation",
        "تصعيد لم تتم الاستجابة له": "response",
        "نتيجة التحقق من الاستجابة أو سبب عدم انطباقها": "response",
        "خطوات كتيب استجابة إلزامية": "response",
        "مهام إلزامية": "summary",
        "أعمال معالجة لم تنته": "logs",
        "تقرير كامل معتمد مطابق لإصدار القضية الحالي": "reports",
    }
    missing = [] if case["status"] == "closed" else closure_gaps(case["id"], case["version"])
    if case["status"] not in {"awaiting_review", "closed"}:
        missing.insert(0, "نقل القضية إلى انتظار المراجعة")
    return {
        "closed": case["status"] == "closed",
        "ready": case["status"] == "awaiting_review" and not missing,
        "can_close": has_permission(current_user(), "cases.close"),
        "missing": [{"label": label, "tab": destinations.get(label, "summary")} for label in missing],
    }


def record_case_transition(case_id, case, target, reason):
    """Persist a validated transition inside the caller's write transaction. A case that starts taking work again (any
    move out of closed, cancelled or false positive into a working state, a reopen or a false positive sent to review)
    does not count the time it took none as response time, and comes back without an owner who has left it."""
    now = iso_now()
    resuming = case["status"] in NO_NEW_WORK and target not in NO_NEW_WORK
    stopped_at = _work_stopped(case) if resuming else None
    get_db().execute(
        "UPDATE incident_cases SET status = ?, closed_at = ?, updated_at = ?, version = version + 1 WHERE id = ?",
        (target, now if target == "closed" else None, now, case_id),
    )
    _history(get_db(), case_id, "status_changed", case["status"], target, reason)
    custody(case_id, "case_transition", {"from": case["status"], "to": target, "reason": reason, "source_version": case["version"]})
    if stopped_at is not None:
        _exclude_stopped_interval(case_id, stopped_at, now)
    if resuming:
        _release_departed_owner(case_id, case["assignee"], now)
    from .notifications import case_transition

    case_transition(case, target, actor_id())


# The reason stored on the pause and resume a reopen writes, shown with the case's other SLA actions.
STOPPED_INTERVAL_REASON = "المدة التي قضتها القضية منتهية لا تُحتسب من مهلة الاستجابة"
# The reason of the history entry written when a case starts taking work again and its owner has left it.
DEPARTED_OWNER_REASON = "أُعيد فتح القضية ومسؤولها السابق لم يعد عضوًا فيها؛ القضية بانتظار من يستلمها"


def _release_departed_owner(case_id, assignee, now):
    """A closed case keeps the name of the person who handled it, even after they are taken off it or their account is
    deactivated (the record of finished work, and their figures). When it starts taking work again and that person is no
    longer on it (a case with access by membership whose member they no longer are, or an account no longer active), it
    comes back unassigned, in the claim queue, instead of owned by someone who cannot reach it."""
    if assignee is None or not get_db().execute("SELECT 1 FROM autopsy_case_context WHERE case_id = ?", (case_id,)).fetchone():
        return
    user = get_db().execute("SELECT role, is_active FROM users WHERE id = ?", (assignee,)).fetchone()
    # A manager or team administrator reaches every case by role, not by membership (they are never removed from one).
    on_case = user is not None and (
        user["role"] in {"admin", "soc_manager"}
        or get_db().execute("SELECT 1 FROM autopsy_case_members WHERE case_id = ? AND user_id = ?", (case_id, assignee)).fetchone() is not None
    )
    if user is not None and user["is_active"] and on_case:
        return
    get_db().execute("UPDATE incident_cases SET assignee = NULL WHERE id = ?", (case_id,))
    set_case_owner(get_db(), case_id, None, actor_id(), now)
    _history(get_db(), case_id, "case_updated", {"assignee": assignee}, {"assignee": None}, DEPARTED_OWNER_REASON)


def _work_stopped(case):
    """When a case about to be reopened stopped taking work, as stored: its closing time, or for a cancelled case or one
    given the false-positive verdict (which keep none) its move into that state; None when neither is recorded."""
    if case["closed_at"]:
        return case["closed_at"]
    row = (
        get_db()
        .execute(
            "SELECT created_at FROM case_history WHERE case_id = ? AND action = 'status_changed' AND new_value = ? ORDER BY id DESC LIMIT 1",
            (case["id"], json.dumps(case["status"])),
        )
        .fetchone()
    )
    return row["created_at"] if row else None


def _exclude_stopped_interval(case_id, stopped_at, now):
    """On reopen, the time the case spent closed (or cancelled, or set aside as a false positive) is not response time:
    on an SLA policy it is recorded as a pause from the stop to now and the due date follows the policy again; on the
    fixed budget the due date moves later by the same interval, and the interval is added to the time the case keeps
    excluded, so a later change of priority and the deadline sweep count the budget without it."""
    from datetime import timedelta

    from .autopsy_api import insert_record
    from .autopsy_workflow import sla_status
    from .team_sla import sync_due_date
    from .timeutils import iso_stamp, parse_timestamp

    if get_db().execute("SELECT 1 FROM autopsy_records WHERE case_id = ? AND kind = 'workflow_sla' LIMIT 1", (case_id,)).fetchone():
        # A pause a person left open when the case was closed already covers the closed time, and its reason may still
        # hold: it stays in force until a person resumes it, so nothing is written for it.
        if sla_status(_case_row(case_id))["status"] != "paused":
            for action, moment in (("pause", stopped_at), ("resume", now)):
                insert_record(case_id, "workflow_sla_action", {"action": action, "reason": STOPPED_INTERVAL_REASON, "at": moment, "actor_id": actor_id()})
        sync_due_date(_case_row(case_id))
        return
    due = get_db().execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()["sla_due_at"]
    if due:
        interval = max(timedelta(0), parse_timestamp(now) - parse_timestamp(stopped_at))
        get_db().execute(
            "UPDATE incident_cases SET sla_due_at = ?, sla_excluded_seconds = sla_excluded_seconds + ? WHERE id = ?",
            (iso_stamp(parse_timestamp(due) + interval), int(interval.total_seconds()), case_id),
        )


def transition_operational(case_id, row, target, reason, data):
    if not isinstance(data, dict) or set(data) - {"status", "reason", "version"} or type(data.get("version")) is not int:
        return error_response("INVALID_TRANSITION", "حدد الحالة والسبب وإصدار القضية فقط", 422)
    try:
        reason = text_value(reason, 2000, True)
    except ValueError as exc:
        return error_response("INVALID_TRANSITION", public_error_message(exc, "انتقال الحالة غير مسموح"), 422)
    from .autopsy_workspace import case_approved, selection_refusal

    # The transition routes are open before approval for one move only: a pending or rejected case may be cancelled, so
    # a request nobody will approve can be ended. Every other move waits for approval, and an approved case keeps the
    # investigation-selection rule the request guard applies to its other work.
    if not case_approved(case_id):
        if target != "cancelled":
            return error_response("CASE_APPROVAL_REQUIRED", "بانتظار اعتماد المدير؛ لا يُتاح قبله إلا إلغاء القضية", 409)
    elif (refused := selection_refusal(case_id)) is not None:
        return refused
    if target not in STATES.get(row["status"], set()):
        return error_response("ILLEGAL_CASE_TRANSITION", "الانتقال غير متاح من الحالة الحالية", 409)
    if target == "closed" and not has_permission(current_user(), "cases.close"):
        return error_response("PERMISSION_DENIED", "إغلاق القضية يتطلب المدير", 403)
    with transaction():
        fresh = _case_row(case_id)
        if not fresh or fresh["version"] != data["version"] or row["version"] != data["version"]:
            return error_response("CASE_VERSION_CONFLICT", "تغيرت القضية؛ حدّث قبل الانتقال", 409)
        if target == "closed":
            gaps = closure_gaps(case_id, fresh["version"])
            if gaps:
                return error_response("CASE_CLOSURE_INCOMPLETE", "أكمل متطلبات الإغلاق", 409, {"missing": gaps})
        from .containment import unsettled_refusal

        # Closure, cancellation and the false-positive verdict stop new work on the case, rollbacks and decisions
        # included: containment is settled first.
        refused = unsettled_refusal(case_id, target)
        if refused is not None:
            return refused
        record_case_transition(case_id, fresh, target, reason)
    return case_summary(case_id)


@autopsy_reports_api.post("/api/cases/<int:case_id>/transitions")
@case_policy(before_approval={"POST"})
@answers(200, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {"status": text(), "reason": text(2000, min_length=1), "version": integer(1, description="The case version the request was made on")},
    required=("status", "reason", "version"),
)
def transition_case(case_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("status"), str):
        return error_response("INVALID_TRANSITION", "حدد الحالة والسبب والإصدار", 422)
    return transition_operational(case_id, case, data["status"], data.get("reason"), data)


@autopsy_reports_api.get("/api/cases/<int:case_id>/jobs/<int:job_id>")
@answers(200, 404)
@require_permission("cases.read")
def get_job(case_id: int, job_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    row = (
        get_db()
        .execute(
            "SELECT * FROM autopsy_jobs WHERE id = ? AND case_id = ?",
            (job_id, case_id),
        )
        .fetchone()
    )
    if not row:
        return error_response("JOB_NOT_FOUND", "العمل غير متاح", 404)
    if row["kind"] == "sample":
        from .autopsy_samples import sample_job_view

        return jsonify(sample_job_view(row, case))
    if row["kind"] == "detection":
        from .autopsy_detection import detection_job_view

        return jsonify(detection_job_view(row, case))
    data = {
        key: row[key] for key in ("id", "kind", "state", "error_code", "attempts", "created_by", "created_at", "started_at", "completed_at", "available_at")
    }
    return jsonify(data)


@autopsy_reports_api.post("/api/cases/<int:case_id>/jobs/<int:job_id>/<action>")
@answers(200, 403, 404, 409, 429)
@require_permission("cases.read")
def job_action(case_id: int, job_id: int, action: str):
    if action not in {"cancel", "retry"}:
        return error_response("JOB_ACTION_NOT_FOUND", "الإجراء غير متاح", 404)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        job = get_db().execute("SELECT * FROM autopsy_jobs WHERE id = ? AND case_id = ?", (job_id, case_id)).fetchone()
        if not job:
            return error_response("JOB_NOT_FOUND", "العمل غير متاح", 404)
        if job["created_by"] != actor_id() and not manager():
            return error_response("PERMISSION_DENIED", "التحكم بالعمل لمؤلفه أو المدير", 403)
        if action == "cancel":
            if job["state"] not in {"queued", "processing"}:
                return error_response("JOB_STATE_CONFLICT", "العمل ليس قيد التنفيذ", 409)
            get_db().execute(
                "UPDATE autopsy_jobs SET state = 'cancelled', completed_at = ?, worker_id = NULL, lease_expires_at = NULL WHERE id = ?", (iso_now(), job_id)
            )
        else:
            if job["kind"] == "detection":
                from .autopsy_detection import detection_job_view

                if not detection_job_view(job, case)["can_retry"]:
                    return error_response("DETECTION_RETRY_NOT_ALLOWED", "تغير نطاق الفحص أو صلاحياته؛ ابدأ فحصًا جديدًا بعد مراجعة القضية", 409)
            if job["kind"] in {"sample", "detection"} and (case["status"] in NO_NEW_WORK or not has_permission(current_user(), "cases.update")):
                return error_response("ANALYSIS_NOT_ALLOWED", "إعادة التحليل تحتاج قضية مفتوحة وصلاحية تعديلها", 403)
            if job["state"] not in {"failed", "cancelled"} or job["attempts"] >= 3:
                return error_response("JOB_STATE_CONFLICT", "راجع سبب الفشل ثم أنشئ طلب معالجة جديدًا", 409)
            # A retry queues the job again, so it meets the limits a new request meets: the team's queue, and for a
            # report its author's own limit. A job cancelled while queued keeps attempts at 0, so without them cancel and
            # retry would fill the queue past both.
            if report_queue_full(case["workspace_id"]):
                return error_response("JOB_QUEUE_FULL", "طابور المعالجة ممتلئ؛ أعد المحاولة بعد انتهاء الأعمال الحالية", 429)
            if job["kind"] == "report" and person_report_queue_full(job["created_by"]):
                if job["created_by"] == actor_id():
                    return error_response("REPORT_JOBS_PER_PERSON", "لديك تقارير قيد الإعداد بالحد المسموح؛ انتظر انتهاء أحدها ثم أعد المحاولة", 429)
                return error_response("REPORT_JOBS_PER_PERSON", "لدى صاحب التقرير تقارير قيد الإعداد بالحد المسموح؛ انتظر انتهاء أحدها ثم أعد المحاولة", 429)
            get_db().execute("UPDATE autopsy_jobs SET state = 'queued', error_code = NULL, completed_at = NULL, available_at = NULL WHERE id = ?", (job_id,))
        custody(case_id, "job_" + action, {"job_id": job_id, "kind": job["kind"]})
    return jsonify({"id": job_id, "state": "cancelled" if action == "cancel" else "queued"})
