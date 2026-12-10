import json
import re
import sqlite3
from typing import Any

from flask import Blueprint, Response, jsonify, render_template, request
from markupsafe import Markup

from .api_contract import answers, integer, query, request_body, structure, text
from .audit import record_audit
from .autopsy_domain import custody, touch_case
from .autopsy_pipeline import visibility_sql
from .case_counts import consistent_read
from .case_states import NO_NEW_WORK, SQL_NO_NEW_WORK
from .case_titles import localized_case_title
from .cases import _case_row
from .db import get_db, transaction
from .security import actor_id, current_user, error_response, has_permission, require_permission, workspace_id
from .timeutils import iso_now, parse_timestamp
from .validation import BIDI_CONTROLS, ValidationError, public_error_message

quick_reports_api = Blueprint("quick_reports", __name__)

QUICK_REPORT_QUESTIONS: list[dict[str, Any]] = [
    {
        "id": "incident_classification",
        "label": "1. تصنيف الحادثة (Incident classification)",
        "default": "",
        "options": [
            {"value": "phishing_bec", "label": "تصيد احتيالي / انتحال بريد (Phishing / BEC)"},
            {"value": "malware_execution", "label": "برمجية خبيثة / ملف مشبوه (Malware / suspicious file)"},
            {"value": "unauthorized_access", "label": "وصول غير مصرح / تخمين كلمات مرور (Unauthorized access / brute force)"},
            {"value": "web_application_attack", "label": "هجوم على تطبيق ويب / استغلال ثغرة (Web attack / exploitation)"},
            {"value": "ransomware_sabotage", "label": "فدية / تخريب أو مسح سجلات (Ransomware / log tampering)"},
            {"value": "data_exfiltration", "label": "تسريب بيانات أو اتصال C2 مشبوه (Data exfiltration / C2)"},
            {"value": "policy_violation_recon", "label": "استطلاع شبكي / مخالفة سياسة أمنية (Reconnaissance / policy violation)"},
            {"value": "benign_activity", "label": "نشاط تشغيلي سليم / فحص مصرح (Authorized / benign activity)"},
            {"value": "undetermined_pending_evidence", "label": "لم يتحدد التصنيف بعد (Classification pending evidence)"},
        ],
    },
    {
        "id": "initial_vector",
        "label": "2. مدخل الهجوم أو مصدر التنبيه (Initial vector and source)",
        "default": "",
        "options": [
            {"value": "email_attachment_or_link", "label": "مرفق أو رابط في بريد إلكتروني (Email attachment / link)"},
            {"value": "siem_builtin_rule", "label": "تنبيه قواعد SIEM المدمجة (Built-in SIEM detection rule)"},
            {"value": "watchlist_ioc_match", "label": "تطابق مع قائمة مراقبة IPs/الإيميلات المشبوهة (Watchlist IOC match)"},
            {"value": "external_web_endpoint", "label": "واجهة ويب أو خدمة مواجهة للإنترنت (Public web / API endpoint)"},
            {"value": "endpoint_process_activity", "label": "نشاط مشبوه على جهاز طرفي أو خادم (Endpoint / server process)"},
            {"value": "identity_vpn_login", "label": "تسجيل دخول هوية أو VPN (Identity / VPN authentication)"},
            {"value": "ctf_or_offline_log_pack", "label": "حزمة سجلات خارجية / فرز سريع خارج الدوام (Offline log pack / rapid triage)"},
        ],
    },
    {
        "id": "triage_verdict",
        "label": "3. حكم الفرز والتحقيق الأولي (Triage determination)",
        "default": "",
        "options": [
            {"value": "confirmed_true_positive", "label": "حادثة أمنية مؤكدة (Confirmed true positive)"},
            {"value": "suspicious_needs_deep_forensics", "label": "اشتباه مرتفع يتطلب أدوات جنائية ثقيلة (Suspicious - needs deep forensics)"},
            {"value": "benign_true_positive", "label": "تنبيه صحيح لنشاط مصرح به (Benign true positive / authorized)"},
            {"value": "false_positive", "label": "إيجابي كاذب / ضجيج قاعدة (False positive)"},
            {"value": "undetermined_pending_evidence", "label": "غير محدد بانتظار أدلة إضافية (Undetermined - awaiting evidence)"},
        ],
    },
    {
        "id": "impact_scope",
        "label": "4. نطاق التأثير المرصود (Observed impact scope)",
        "default": "",
        "options": [
            {"value": "no_compromise_blocked", "label": "لم يحدث اختراق - تم الرصد أو الإحباط مبكرًا (Blocked / no compromise)"},
            {"value": "single_user_or_host", "label": "محصور في مستخدم واحد أو جهاز واحد (Single user / host)"},
            {"value": "multiple_hosts_or_accounts", "label": "ممتد لعدة أجهزة أو حسابات داخلية (Multiple hosts / accounts)"},
            {"value": "critical_server_or_domain", "label": "يمس خادمًا حساسًا أو البنية التحتية للهوية (Critical server / identity infrastructure)"},
            {"value": "scope_under_assessment", "label": "قيد الحصر الميداني الأولي (Scope under assessment)"},
        ],
    },
    {
        "id": "data_exposure",
        "label": "5. تأثر البيانات الحساسة (Sensitive data exposure)",
        "default": "",
        "options": [
            {"value": "none_observed", "label": "لا توجد مؤشرات تسريب بيانات (No exposure observed)"},
            {"value": "credentials_at_risk", "label": "احتمالية انكشاف بيانات اعتماد تتطلب التدوير (Credentials at risk)"},
            {"value": "internal_business_data", "label": "وصول محتمل لبيانات عمل داخلية (Internal data accessed)"},
            {"value": "confirmed_exfiltration", "label": "مؤشرات تسريب بيانات خارج الشبكة (Confirmed exfiltration indicators)"},
            {"value": "not_applicable", "label": "غير منطبق على طبيعة التنبيه (Not applicable)"},
        ],
    },
    {
        "id": "file_and_email_assessment",
        "label": "6. نتيجة الفحص الساكن للملفات والبريد (File and email static assessment)",
        "default": "",
        "options": [
            {"value": "malicious_artifact_identified", "label": "رُصد ملف/مرفق خبيث أو متنكر بالفحص الساكن (Malicious / disguised artifact)"},
            {"value": "suspicious_headers_or_links", "label": "انتحال مرسل أو روابط تصيد مشبوهة في البريد (Spoofed headers / phishing URLs)"},
            {"value": "static_clean_needs_sandbox", "label": "الفحص الساكن منخفض الإشارة ويتطلب Sandbox معزول (Needs dynamic sandbox)"},
            {"value": "no_files_involved", "label": "لا يتضمن التحقيق ملفات أو رسائل بريد (No files / emails involved)"},
        ],
    },
    {
        "id": "containment_status",
        "label": "7. إجراء الاحتواء المنفذ (Containment action taken)",
        "default": "",
        "options": [
            {
                "value": "indicators_added_to_watchlist_and_block",
                "label": "أُضيفت المؤشرات لقائمة المراقبة وأوصي بالحظر الفوري (Watchlisted and block requested)",
            },
            {"value": "host_isolated_or_account_disabled", "label": "تم عزل الجهاز أو تجميد الحساب المتأثر (Host isolated / account disabled)"},
            {"value": "monitoring_enhanced", "label": "تعزيز المراقبة دون حاجة لعزل فوري (Enhanced monitoring)"},
            {"value": "pending_manager_authorization", "label": "بانتظار توجيه واعتماد مدير الأمن السيبراني (Pending cybersecurity manager approval)"},
            {"value": "no_action_needed", "label": "لا يلزم إجراء احتواء (No containment needed)"},
            {"value": "not_performed_pending_evidence", "label": "لم يُنفذ احتواء بانتظار الأدلة (No containment performed - awaiting evidence)"},
        ],
    },
    {
        "id": "recommended_next_step",
        "label": "8. التوصية والخطوة التالية (Recommended next step)",
        "default": "",
        "options": [
            {"value": "escalate_ir_deep_dive", "label": "تصعيد لفريق الاستجابة للحوادث للتحليل الجنائي العميق (Escalate to deep DFIR)"},
            {"value": "block_iocs_and_reset_credentials", "label": "حظر المؤشرات المشبوهة وإعادة تعيين كلمات المرور (Block IOCs and reset credentials)"},
            {"value": "tune_detection_rule", "label": "ضبط قاعدة الكشف لتقليل الضجيج (Tune detection rule)"},
            {"value": "close_after_manager_review", "label": "إغلاق القضية بعد مراجعة واعتماد المدير (Close after manager review)"},
            {
                "value": "collect_and_validate_evidence",
                "label": "جمع الأدلة والتحقق منها قبل اتخاذ قرار الاستجابة (Collect and validate evidence before response)",
            },
        ],
    },
    {
        "id": "urgency_level",
        "label": "9. أولوية التصعيد الإداري (Manager escalation priority)",
        "default": "",
        "options": [
            {"value": "immediate_p1", "label": "فورية وحرجة (P1 - Immediate executive action)"},
            {"value": "high_p2", "label": "عالية خلال المناوبة الحالية (P2 - High shift priority)"},
            {"value": "routine_p3", "label": "اعتيادية للمراجعة والتوثيق (P3 - Routine manager review)"},
            {"value": "informational_p4", "label": "للعلم والإغلاق (P4 - Informational)"},
        ],
    },
]

QUESTION_OPTION_MAP: dict[str, dict[str, str]] = {q["id"]: {opt["value"]: opt["label"] for opt in q["options"]} for q in QUICK_REPORT_QUESTIONS}
DEFAULT_ANSWERS: dict[str, str] = {}
MANAGER_DECISIONS = {"approved", "needs_followup", "closed"}
QUICK_REPORT_ALERT_LIMIT = 20
QUICK_REPORT_NOTE_LIMIT = 10
QUICK_REPORT_TEXT_LIMIT = 2000
# The body the analyst saves or escalates: every question answered from its list, and a short note.
QUICK_REPORT = {
    "answers": structure({question: text(choices=options) for question, options in QUESTION_OPTION_MAP.items()}, required=QUESTION_OPTION_MAP),
    "executive_note": text(280, nullable=True, description="Direction-control characters are removed before the length is checked"),
    "case_version": integer(description="The case's current version; a different one is refused with 409"),
}


def migrate(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS case_quick_reports (
            case_id INTEGER PRIMARY KEY REFERENCES incident_cases(id),
            workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
            answers_json TEXT NOT NULL CHECK(json_valid(answers_json)),
            executive_note TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft', 'escalated', 'acknowledged')),
            prepared_by INTEGER NOT NULL REFERENCES users(id),
            escalated_by INTEGER REFERENCES users(id),
            escalated_at TEXT,
            acknowledged_by INTEGER REFERENCES users(id),
            acknowledged_at TEXT,
            manager_decision TEXT,
            manager_comment TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_quick_reports_ws_status ON case_quick_reports(workspace_id, status, escalated_at DESC)")


def _validate_answers(raw_answers: object) -> dict[str, str]:
    if not isinstance(raw_answers, dict) or not raw_answers:
        raise ValidationError("اختر الإجابات من القوائم المنسدلة المعتمدة")
    unknown_keys = set(raw_answers) - set(QUESTION_OPTION_MAP)
    if unknown_keys:
        raise ValidationError(f"أسئلة غير معروفة في التقرير: {', '.join(sorted(unknown_keys))}")
    validated: dict[str, str] = {}
    for q in QUICK_REPORT_QUESTIONS:
        qid = q["id"]
        val = raw_answers.get(qid)
        if not isinstance(val, str) or val not in QUESTION_OPTION_MAP[qid]:
            raise ValidationError(f"قيمة غير معتمدة للسؤال {qid}؛ يجب الاختيار من القائمة المنسدلة فقط")
        validated[qid] = val
    return validated


NOTE_LIMIT_MESSAGE = "الملاحظة المختصرة يجب ألا تتجاوز 280 محرفًا"
COMMENT_LIMIT_MESSAGE = "تعليق المدير يجب ألا يتجاوز 500 محرف"


def _free_text(value: object, limit: int, message: str) -> str:
    """A note or comment a person typed: text only, within its limit, and without the direction controls that would
    reorder the printed report around it."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError(message)
    text = BIDI_CONTROLS.sub("", value).strip()
    if len(text) > limit:
        raise ValidationError(message)
    return text


def _is_manager_user() -> bool:
    user = current_user()
    if not user:
        return False
    return has_permission(user, "team.manage") or str(user.get("role") or "") in {"admin", "soc_manager", "team_admin"}


def _report_view(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    answers = json.loads(row["answers_json"])
    resolved_qa = [
        {
            "id": q["id"],
            "question": q["label"],
            "answer_value": answers.get(q["id"], q["default"]),
            "answer_label": QUESTION_OPTION_MAP[q["id"]].get(answers.get(q["id"], ""), "—"),
        }
        for q in QUICK_REPORT_QUESTIONS
    ]
    return {
        "case_id": row["case_id"],
        "status": row["status"],
        "answers": answers,
        "resolved_questions": resolved_qa,
        "executive_note": row["executive_note"],
        "prepared_by": row["prepared_by"],
        "escalated_by": row["escalated_by"],
        "escalated_at": row["escalated_at"],
        "acknowledged_by": row["acknowledged_by"],
        "acknowledged_at": row["acknowledged_at"],
        "manager_decision": row["manager_decision"],
        "manager_comment": row["manager_comment"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "print_url": f"/cases/{row['case_id']}/quick-report/print",
    }


def _report_excerpt(value: object, limit: int = QUICK_REPORT_TEXT_LIMIT) -> str:
    """Keep narrative excerpts bounded without rendering arbitrary payloads."""
    if not isinstance(value, str):
        return ""
    return value[:limit] + ("…" if len(value) > limit else "")


def _shared_evidence_notes(case_row: sqlite3.Row) -> tuple[list[dict[str, Any]], int]:
    # Reports are shareable: private notes stay excluded even for their author
    # or a manager. The route's full-case guard also protects partial origins.
    scope, scope_args = visibility_sql("ce")
    source = f"""FROM autopsy_records r
        JOIN case_events ce ON ce.case_id=r.case_id AND ce.event_id=json_extract(r.payload,'$.event_id')
        JOIN security_events e ON e.id=ce.event_id AND e.workspace_id=?
        WHERE r.case_id=? AND r.kind='bookmark'
        AND json_extract(r.payload,'$.visibility')='team'
        AND ce.active_event=1 AND e.autopsy_active=1 AND {scope}"""
    args = (case_row["workspace_id"], case_row["id"], *scope_args)
    total = int(get_db().execute("SELECT COUNT(*) " + source, args).fetchone()[0])
    rows = (
        get_db()
        .execute(
            """SELECT r.id,r.payload,r.created_at,r.updated_at,e.id AS event_id,e.title AS event_title,
            e.description,CASE WHEN ce.time_known=1 THEN ce.event_time END AS event_time """
            + source
            + " ORDER BY r.id DESC LIMIT ?",
            (*args, QUICK_REPORT_NOTE_LIMIT),
        )
        .fetchall()
    )
    items = []
    for row in rows:
        payload = json.loads(row["payload"])
        items.append(
            {
                "id": row["id"],
                "title": _report_excerpt(payload.get("title"), 255),
                "notes": _report_excerpt(payload.get("notes")),
                "event_id": row["event_id"],
                "event_title": _report_excerpt(row["event_title"], 255),
                "event_time": row["event_time"],
                "source_description": _report_excerpt(row["description"]),
                "documented_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        )
    return items, total


def _collect_case_auto_summary(case_row: sqlite3.Row) -> dict[str, Any]:
    from .watchlist import WATCHLIST_MARKER, match_view

    case_id = int(case_row["id"])
    db = get_db()
    # The person responsible is the case's assignee: a case nobody owns is reported unassigned, never as its creator's.
    owner_row = (
        db.execute("SELECT COALESCE(socify_user_name(name,name_ar,name_en), email) AS name, role FROM users WHERE id = ?", (case_row["assignee"],)).fetchone()
        if case_row["assignee"] is not None
        else None
    )
    logs_count = int(db.execute("SELECT COUNT(*) FROM case_events WHERE case_id = ? AND active_event = 1", (case_id,)).fetchone()[0])
    alerts_rows = db.execute(
        """SELECT a.id, a.alert_id, a.severity, a.reason, a.trace, a.status, a.detected_at,
                  review.payload AS review,review.changed_at AS reviewed_at
           FROM case_alerts ca
           JOIN alerts a ON a.id = ca.alert_id
           LEFT JOIN autopsy_alert_reviews review ON review.alert_id=a.id AND review.case_id=ca.case_id
           WHERE ca.case_id = ? AND a.workspace_id=?
           ORDER BY a.id DESC LIMIT ?""",
        (case_id, case_row["workspace_id"], QUICK_REPORT_ALERT_LIMIT),
    ).fetchall()
    alerts_total = int(db.execute("SELECT COUNT(*) FROM case_alerts WHERE case_id = ?", (case_id,)).fetchone()[0])
    # Counted over every alert of the case, as the alert count beside it is, not over the ones the report lists. A
    # watchlist alert's reason starts with the marker socify.watchlist writes.
    watchlist_total = int(
        db.execute(
            "SELECT COUNT(*) FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id WHERE ca.case_id = ? AND a.workspace_id = ? AND substr(a.reason, 1, ?) = ?",
            (case_id, case_row["workspace_id"], len(WATCHLIST_MARKER), WATCHLIST_MARKER),
        ).fetchone()[0]
    )

    analysis_rows = db.execute(
        "SELECT id, payload, created_at FROM autopsy_records WHERE case_id = ? AND kind = 'analysis' ORDER BY id DESC LIMIT 20",
        (case_id,),
    ).fetchall()
    static_items: list[dict[str, Any]] = []
    for a_row in analysis_rows:
        p = json.loads(a_row["payload"])
        method = p.get("method") or p.get("engine") or "static_analysis"
        if isinstance(method, str) and re.sub(r"^v\d+_", "", method) == "email_static_triage":
            static_items.append(
                {
                    "id": a_row["id"],
                    "kind": "email",
                    "name": _report_excerpt(p.get("title"), 255) or None,
                    "sha256": p.get("sha256") or "",
                    "verdict": p.get("email_verdict"),
                    "risk_score": p.get("email_risk_score", 0),
                    "sender": _report_excerpt(p.get("sender_email"), 320) or None,
                    "attachments_count": len(p.get("attachments") or []),
                }
            )
        else:
            static_items.append(
                {
                    "id": a_row["id"],
                    "kind": "file",
                    "name": _report_excerpt(p.get("filename") or p.get("title"), 255) or None,
                    "sha256": p.get("sha256") or "",
                    "verdict": p.get("verdict"),
                    "risk_score": p.get("risk_score", 0),
                    "file_type": _report_excerpt(p.get("file_type_observation"), 255) or None,
                    "extension_mismatch": bool(p.get("extension_mismatch")),
                }
            )

    alerts = []
    for row in alerts_rows:
        item = dict(row)
        # A watchlist alert's reason is a fixed English sentence: the report puts what it matched in its own words.
        item["watchlist_match"] = match_view(item.pop("trace"))
        review = json.loads(item.pop("review") or "{}")
        item["review"] = {
            "verdict": _report_excerpt(review.get("verdict", "undetermined"), 30),
            "attack_outcome": _report_excerpt(review.get("attack_outcome", "unknown"), 30),
            "reason": _report_excerpt(review.get("reason")),
        }
        alerts.append(item)
    evidence_notes, evidence_notes_count = _shared_evidence_notes(case_row)
    watchlist_alerts = [r for r in alerts if str(r["reason"]).startswith(WATCHLIST_MARKER)]
    return {
        "case": {
            "id": case_id,
            "reference": case_row["reference"],
            "title": localized_case_title(case_row["title"], case_row["title_en"]),
            "severity": case_row["severity"],
            "priority": case_row["priority"],
            "status": case_row["status"],
            "owner_name": owner_row["name"] if owner_row else None,
            "owner_role": owner_row["role"] if owner_row else "",
            "created_at": case_row["created_at"],
            "updated_at": case_row["updated_at"],
        },
        "logs_count": logs_count,
        "alerts_count": alerts_total,
        "alerts": alerts,
        "alerts_limit": QUICK_REPORT_ALERT_LIMIT,
        "evidence_notes": evidence_notes,
        "evidence_notes_count": evidence_notes_count,
        "evidence_notes_limit": QUICK_REPORT_NOTE_LIMIT,
        "watchlist_hits_count": watchlist_total,
        "watchlist_hits": watchlist_alerts,
        "static_triage_items": static_items,
    }


@quick_reports_api.get("/api/cases/<int:case_id>/quick-report")
@answers(200, 404)
@require_permission("cases.read")
@consistent_read
def get_quick_report(case_id: int):
    from .autopsy_reports import closure_readiness

    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    row = get_db().execute("SELECT * FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
    return jsonify(
        {
            "case_id": case_id,
            "questions": QUICK_REPORT_QUESTIONS,
            "default_answers": DEFAULT_ANSWERS,
            "ai_suggested_answers": _ai_suggestions(case_id),
            "report": _report_view(row),
            "auto_summary": _collect_case_auto_summary(case),
            "can_acknowledge_as_manager": _is_manager_user() and has_permission(current_user(), "cases.update") and case["status"] not in NO_NEW_WORK,
            "closure": closure_readiness(case),
            "case_version": case["version"],
            "print_url": f"/cases/{case_id}/quick-report/print",
        }
    )


def _ai_suggestions(case_id: int) -> dict[str, str]:
    from .ai_triage import suggested_quick_report

    return suggested_quick_report(case_id)


@quick_reports_api.put("/api/cases/<int:case_id>/quick-report")
@answers(200, 400, 404, 409, 422)
@require_permission("cases.update")
@request_body(QUICK_REPORT, required=("answers",))
def save_quick_report(case_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] in NO_NEW_WORK:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    try:
        answers = _validate_answers(body.get("answers"))
        note = _free_text(body.get("executive_note"), 280, NOTE_LIMIT_MESSAGE)
    except ValueError as exc:
        return error_response("INVALID_QUICK_REPORT", public_error_message(exc, "تحقق من حقول التقرير وإجاباته"), 422)

    now = iso_now()
    user_id = actor_id()
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] in NO_NEW_WORK:
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        if "case_version" in body and (type(body["case_version"]) is not int or body["case_version"] != case["version"]):
            return error_response("CASE_VERSION_CONFLICT", "تغيرت القضية؛ حدّث قبل الحفظ", 409)
        prior = get_db().execute("SELECT status FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
        if prior:
            next_status = prior["status"] if prior["status"] == "escalated" else "draft"
            get_db().execute(
                """UPDATE case_quick_reports SET answers_json = ?, executive_note = ?, status = ?, prepared_by = ?, updated_at = ?,
                   acknowledged_by = NULL, acknowledged_at = NULL, manager_decision = NULL, manager_comment = '' WHERE case_id = ?""",
                (json.dumps(answers, ensure_ascii=False), note, next_status, user_id, now, case_id),
            )
        else:
            get_db().execute(
                """INSERT INTO case_quick_reports
                   (case_id, workspace_id, answers_json, executive_note, status, prepared_by, created_at, updated_at)
                   VALUES (?, ?, ?, ?, 'draft', ?, ?, ?)""",
                (case_id, case["workspace_id"], json.dumps(answers, ensure_ascii=False), note, user_id, now, now),
            )
        custody(case_id, "quick_dropdown_report_saved", {"verdict": answers["triage_verdict"], "urgency": answers["urgency_level"]})
        touch_case(case_id)
    saved = get_db().execute("SELECT * FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
    return jsonify({"report": _report_view(saved), "auto_summary": _collect_case_auto_summary(case)}), 200


@quick_reports_api.post("/api/cases/<int:case_id>/quick-report/escalate")
@answers(200, 400, 404, 409, 422)
@require_permission("cases.update")
@request_body(QUICK_REPORT, optional=True, description="Without answers the report saved before is escalated as it stands")
def escalate_quick_report(case_id: int):
    from .autopsy_reports import STATES, record_case_transition

    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] in NO_NEW_WORK:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)

    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)

    now = iso_now()
    user_id = actor_id()
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] in NO_NEW_WORK:
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        if "case_version" in body and (type(body["case_version"]) is not int or body["case_version"] != case["version"]):
            return error_response("CASE_VERSION_CONFLICT", "تغيرت القضية؛ حدّث قبل التصعيد", 409)
        existing = get_db().execute("SELECT * FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
        if "answers" in body:
            try:
                answers = _validate_answers(body.get("answers"))
                note = _free_text(body.get("executive_note", existing["executive_note"] if existing else ""), 280, NOTE_LIMIT_MESSAGE)
            except ValueError as exc:
                return error_response("INVALID_QUICK_REPORT", public_error_message(exc, "تحقق من حقول التقرير وإجاباته"), 422)
            if existing:
                get_db().execute(
                    """UPDATE case_quick_reports
                       SET answers_json = ?, executive_note = ?, status = 'escalated', prepared_by = ?, escalated_by = ?, escalated_at = ?, updated_at = ?,
                           acknowledged_by = NULL, acknowledged_at = NULL, manager_decision = NULL, manager_comment = ''
                       WHERE case_id = ?""",
                    (json.dumps(answers, ensure_ascii=False), note, user_id, user_id, now, now, case_id),
                )
            else:
                get_db().execute(
                    """INSERT INTO case_quick_reports
                       (case_id, workspace_id, answers_json, executive_note, status, prepared_by, escalated_by, escalated_at, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 'escalated', ?, ?, ?, ?, ?)""",
                    (case_id, case["workspace_id"], json.dumps(answers, ensure_ascii=False), note, user_id, user_id, now, now, now),
                )
        else:
            if not existing:
                return error_response("QUICK_REPORT_MISSING", "احفظ إجابات التقرير المنسدلة أولًا قبل التصعيد للمدير", 422)
            get_db().execute(
                """UPDATE case_quick_reports SET status = 'escalated', escalated_by = ?, escalated_at = ?, updated_at = ?,
                   acknowledged_by = NULL, acknowledged_at = NULL, manager_decision = NULL, manager_comment = '' WHERE case_id = ?""",
                (user_id, now, now, case_id),
            )

        if "escalated" in STATES.get(case["status"], set()):
            # The case moves to escalated as any transition does (history, custody, notifications), and only from a
            # state the lifecycle allows it from; otherwise the report is escalated and the case keeps its state.
            record_case_transition(case_id, case, "escalated", "تصعيد التقرير السريع للمدير")
        else:
            touch_case(case_id)
        custody(case_id, "quick_report_escalated_to_manager", {"escalated_by": user_id, "escalated_at": now})
        record_audit(get_db(), "escalate_quick_report", "case", case_id, details={"escalated_by": user_id})
        from .notifications import managers, notify

        notify(managers(int(case["workspace_id"])), "escalated", workspace=int(case["workspace_id"]), case_id=case_id, actor=user_id)

    updated_row = get_db().execute("SELECT * FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
    return jsonify({"report": _report_view(updated_row)}), 200


# Reports a page of the escalated-reports inbox holds by default and at most.
INBOX_PAGE, INBOX_PAGE_MAX = 25, 100


@quick_reports_api.get("/api/reports/escalated")
@answers(200, 422)
@query(
    {
        "page": integer(1, 1000000, default=1),
        "page_size": integer(1, INBOX_PAGE_MAX, default=INBOX_PAGE),
        "include_closed": text(description="1 also lists reports whose case takes no new work (closed, canceled or a false positive)"),
    }
)
@require_permission("cases.read")
def list_escalated_reports():
    from .soc_insights import authorized_cases

    try:
        page = int(request.args.get("page", 1))
        page_size = int(request.args.get("page_size", INBOX_PAGE))
        if not 1 <= page <= 1000000 or not 1 <= page_size <= INBOX_PAGE_MAX:
            raise ValueError
    except ValueError:
        return error_response("INVALID_PAGINATION", "قيم الترقيم غير صالحة", 422)
    # The inbox is a work list: a report whose case takes no new work (closed, cancelled, a false positive) needs nothing
    # from the manager, so it is listed only when asked for; the case page still shows it.
    include_closed = request.args.get("include_closed") == "1"
    # The cases every case list shows the person: their membership, batches they may open, the session's selection and,
    # when the team requires it, approval.
    scope, scope_args = authorized_cases()
    where = f"qr.workspace_id = ? AND qr.status IN ('escalated', 'acknowledged') AND {scope}"
    if not include_closed:
        where += f" AND c.status NOT IN {SQL_NO_NEW_WORK}"
    total = int(
        get_db()
        .execute(f"SELECT COUNT(*) FROM case_quick_reports qr JOIN incident_cases c ON c.id = qr.case_id WHERE {where}", (workspace_id(), *scope_args))
        .fetchone()[0]
    )
    rows = (
        get_db()
        .execute(
            f"""SELECT qr.*, c.reference AS case_reference, socify_case_title(c.title, c.title_en) AS case_title, c.severity AS case_severity, c.status AS case_status,
                      COALESCE(socify_user_name(u.name,u.name_ar,u.name_en), u.email) AS investigator_name
               FROM case_quick_reports qr
               JOIN incident_cases c ON c.id = qr.case_id
               LEFT JOIN users u ON u.id = COALESCE(qr.escalated_by, qr.prepared_by)
               WHERE {where}
               ORDER BY CASE WHEN qr.status = 'escalated' THEN 0 ELSE 1 END, qr.escalated_at DESC, qr.updated_at DESC, qr.case_id DESC
               LIMIT ? OFFSET ?""",
            (workspace_id(), *scope_args, page_size, (page - 1) * page_size),
        )
        .fetchall()
    )
    items: list[dict[str, Any]] = []
    for row in rows:
        answers = json.loads(row["answers_json"])
        items.append(
            {
                "case_id": row["case_id"],
                "case_reference": row["case_reference"],
                "case_title": row["case_title"],
                "case_severity": row["case_severity"],
                "case_status": row["case_status"],
                "status": row["status"],
                "investigator_name": row["investigator_name"] or "—",
                "incident_classification": answers.get("incident_classification"),
                "incident_classification_label": QUESTION_OPTION_MAP["incident_classification"].get(answers.get("incident_classification", ""), "—"),
                "triage_verdict": answers.get("triage_verdict"),
                "triage_verdict_label": QUESTION_OPTION_MAP["triage_verdict"].get(answers.get("triage_verdict", ""), "—"),
                "urgency_level": answers.get("urgency_level"),
                "urgency_level_label": QUESTION_OPTION_MAP["urgency_level"].get(answers.get("urgency_level", ""), "—"),
                "escalated_at": row["escalated_at"],
                "acknowledged_at": row["acknowledged_at"],
                "manager_decision": row["manager_decision"],
                "manager_comment": row["manager_comment"],
                "print_url": f"/cases/{row['case_id']}/quick-report/print",
            }
        )
    return jsonify(
        {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": page * page_size < total,
            "can_acknowledge": _is_manager_user(),
        }
    )


@quick_reports_api.post("/api/cases/<int:case_id>/quick-report/acknowledge")
@answers(200, 400, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "decision": text(choices=MANAGER_DECISIONS, description="Read case-insensitively, surrounding spaces ignored"),
        "comment": text(500, nullable=True),
        "case_version": integer(description="The case's current version; required to close the case"),
    },
    required=("decision",),
)
def acknowledge_escalated_report(case_id: int):
    from .autopsy_reports import closure_readiness, record_case_transition

    if not _is_manager_user():
        return error_response("FORBIDDEN", "اعتماد التقارير المصعدة مخصص لمدير الأمن السيبراني", 403)
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    decision = str(body.get("decision") or "").strip().lower()
    if decision not in MANAGER_DECISIONS:
        return error_response("INVALID_DECISION", "اختر قرار المدير: اعتماد أو طلب متابعة أو إغلاق", 422)
    try:
        comment = _free_text(body.get("comment"), 500, COMMENT_LIMIT_MESSAGE)
    except ValidationError:
        return error_response("INVALID_COMMENT", COMMENT_LIMIT_MESSAGE, 422)
    if "case_version" in body and type(body["case_version"]) is not int:
        return error_response("INVALID_CASE_VERSION", "حدد إصدار القضية الحالي", 422)
    if decision == "closed" and type(body.get("case_version")) is not int:
        return error_response("INVALID_CASE_VERSION", "حدد إصدار القضية الحالي", 422)

    now = iso_now()
    user_id = actor_id()
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] in NO_NEW_WORK:
            return error_response("CASE_CLOSED", "أعد فتح القضية قبل تعديل قرار المراجعة", 409)
        if "case_version" in body and case["version"] != body["case_version"]:
            return error_response("CASE_VERSION_CONFLICT", "تغيرت القضية؛ حدّث قبل الاعتماد", 409)
        existing = get_db().execute("SELECT * FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
        if not existing:
            return error_response("QUICK_REPORT_MISSING", "لا يوجد تقرير سريع محفوظ لهذه القضية", 404)
        if existing["status"] not in ("escalated", "acknowledged"):
            # A draft is the analyst's unfinished work: deciding it would put a report nobody sent in the inbox. A case
            # without an escalated report is closed through its normal transition.
            return error_response("QUICK_REPORT_NOT_ESCALATED", "لم يُصعَّد التقرير السريع بعد", 409)
        if decision == "closed":
            readiness = closure_readiness(case)
            if not readiness["can_close"]:
                return error_response("PERMISSION_DENIED", "إغلاق القضية يتطلب صلاحية الإغلاق", 403)
            if not readiness["ready"]:
                return error_response("CASE_CLOSURE_INCOMPLETE", "أكمل متطلبات الإغلاق", 409, {"missing": readiness["missing"]})
            from .containment import unsettled_refusal

            refused = unsettled_refusal(case_id, "closed")
            if refused is not None:
                return refused
            record_case_transition(case_id, case, "closed", comment or "اعتماد إغلاق القضية بعد المراجعة")
        get_db().execute(
            """UPDATE case_quick_reports
               SET status = 'acknowledged', acknowledged_by = ?, acknowledged_at = ?, manager_decision = ?, manager_comment = ?, updated_at = ?
               WHERE case_id = ?""",
            (user_id, now, decision, comment, now, case_id),
        )
        if decision != "closed":
            touch_case(case_id)
        custody(case_id, "quick_report_manager_acknowledged", {"decision": decision, "manager_id": user_id})
        record_audit(get_db(), "acknowledge_quick_report", "case", case_id, details={"decision": decision})
        from .notifications import notify

        # The person who escalated and the one who prepared the report (one may have left the team since); notify()
        # leaves out the manager who decided, and each person is notified once.
        notify(
            {existing["escalated_by"], existing["prepared_by"]} - {None},
            "escalation_decided",
            workspace=int(case["workspace_id"]),
            case_id=case_id,
            actor=user_id,
        )

    updated = get_db().execute("SELECT * FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
    return jsonify({"report": _report_view(updated)}), 200


def _bilingual(value: object) -> str:
    """The reader's half of a stored "Arabic (English)" label, or the whole value; None reads as an em dash."""
    raw = str(value if value is not None else "—")
    parts = re.fullmatch(r"(.*)\s+\(([^()]*)\)", raw)
    if parts:
        language = request.headers.get("X-SOCify-Language", request.cookies.get("socify-language")) or request.accept_languages.best_match(
            ("ar", "en"), default="ar"
        )
        if language != "en":
            return parts[1]
        # A question's number («1. ») belongs to both halves, so the English one keeps it ("1. Incident classification"),
        # as the quick report form and the investigation report show it.
        number = re.match(r"\d+\.\s", parts[1])
        return (number.group(0) if number else "") + parts[2]
    return raw


@quick_reports_api.app_template_filter("dash")
def _dash(value: object) -> object:
    """Missing values print as an em dash; the template escapes whatever this returns."""
    return "—" if value is None else value


@quick_reports_api.app_template_filter("utc_time")
def _utc_time(value: object) -> object:
    """A stored timestamp as YYYY-MM-DD HH:MM:SS in UTC, like the report's generation time; an unreadable one prints as stored."""
    if value is None or value == "":
        return "—"
    try:
        return parse_timestamp(value).strftime("%Y-%m-%d %H:%M:%S")
    except ValidationError:
        return value


def _badge_tone(raw: object) -> str:
    level = str(raw or "").strip().lower()
    if level in {"critical", "malicious", "immediate_p1"}:
        return "critical"
    if level in {"high", "high_risk", "suspicious"}:
        return "high"
    if level == "medium":
        return "medium"
    if level == "low":
        return "low"
    return "neutral"


@quick_reports_api.get("/cases/<int:case_id>/quick-report/print")
@require_permission("cases.read")
@consistent_read
def print_quick_report(case_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    row = get_db().execute("SELECT * FROM case_quick_reports WHERE case_id = ?", (case_id,)).fetchone()
    report = _report_view(row)
    summary = _collect_case_auto_summary(case)
    cmeta = summary["case"]

    if not report:
        return error_response("REPORT_ANSWERS_REQUIRED", "احفظ إجابات التحقيق قبل طباعة التقرير", 409)
    from .autopsy_report_render import (
        ENUM_LABELS,
        FIELD_ENUM_LABELS,
        MANAGER_DECISION_LABELS,
        QUICK_REPORT_STATUS_LABELS,
        network_report_content,
        report_table,
    )
    from .content_inspection import inspection_snapshot
    from .network_insights import telemetry_report
    from .watchlist import ATTACHMENT_WORDS, INDICATOR_WORDS, NOTE_WORDS

    try:
        inspected = inspection_snapshot(get_db(), case_id, case["workspace_id"])
        telemetry = telemetry_report(get_db(), case_id, case["workspace_id"])
    except ValueError as exc:
        return error_response("REPORT_CONTENT_LIMIT", public_error_message(exc, "يتجاوز محتوى التقرير الحد المسموح"), 422)

    # report_table escapes every key and value it writes (tests/security/test_report_table_escaping.py); its output is the
    # only HTML this page takes as markup, and Jinja escapes everything else.
    def escaped_table(value):
        table = report_table(value, localize=True)
        return Markup(table)  # noqa: S704  # nosec B704

    inspected_tables = [escaped_table(item) for item in inspected or []]
    telemetry_sections = [
        (title, escaped_table(network_report_content(telemetry[key]) if key == "network_analysis" else telemetry[key]))
        for title, key in (
            ("تحليل الشبكة", "network_analysis"),
            ("نتائج الأجهزة", "endpoint_results"),
            ("أمن الأنظمة والحاويات", "runtime_events"),
            ("تنبيهات الشبكة", "network_alerts"),
            ("تسجيل الدخول", "logon_events"),
        )
        if telemetry[key]
    ]
    document = render_template(
        "quick_report_print.html",
        case_id=case_id,
        cmeta=cmeta,
        summary=summary,
        report=report,
        status_label=QUICK_REPORT_STATUS_LABELS.get(report["status"], report["status"]),
        status_tone=_badge_tone(report["status"]),
        manager_label=MANAGER_DECISION_LABELS.get(report["manager_decision"], ""),
        generated_at=iso_now()[:19].replace("T", " "),
        inspected=inspected_tables,
        telemetry_sections=telemetry_sections,
        bilingual=_bilingual,
        # The page words a case status, severities and verdicts; a case status reads as the case screen words it, so an
        # open case is «فرز أولي» here too (the report snapshot words it the same way).
        label=lambda value: FIELD_ENUM_LABELS["case_status"].get(value) or ENUM_LABELS.get(value, value),
        tone=_badge_tone,
        indicator_words=INDICATOR_WORDS,
        note_words=NOTE_WORDS,
        attachment_words=ATTACHMENT_WORDS,
    )
    response = Response(document, status=200, mimetype="text/html; charset=utf-8")
    # The page carries case evidence: never kept by a shared or browser cache.
    response.headers["Cache-Control"] = "private, no-store"
    return response
