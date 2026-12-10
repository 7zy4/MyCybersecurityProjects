import hashlib
import json

from cryptography.fernet import InvalidToken
from flask import Blueprint, jsonify, request

from .analysis_transport import AnalysisUnavailableError
from .api_contract import answers, form, identifier, query, request_body, text, upload
from .autopsy_api import insert_record
from .autopsy_pipeline import case_full_access
from .autopsy_worker import compute_triage
from .cases import _case_row
from .db import get_db, transaction
from .email_static import (  # noqa: F401  # the inspectors are part of this module's interface
    LIMITATION,
    MAX_ATTACHMENTS,
    MAX_MIME_DEPTH,
    MAX_MIME_PARTS,
    MAXIMUM,
    MailText,
    _walk_mime_parts,
    inspect_email,
    inspect_email_with_attachment_triage,
)
from .security import cipher, error_response, require_permission
from .validation import ValidationError, public_error_message

autopsy_email_api = Blueprint("autopsy_email", __name__)


@autopsy_email_api.post("/api/cases/<int:case_id>/samples/<int:sample_id>/email-review")
@answers(200, 201, 404, 409, 422, 503)
@require_permission("cases.update")
@require_permission("evidence.download")
@request_body({}, description="An empty object: the message is the quarantined sample in the path")
def review_email(case_id: int, sample_id: int):
    if request.get_json(silent=True) != {}:
        return error_response("INVALID_EMAIL_REVIEW", "أرسل كائن JSON فارغًا لتحليل الرسالة المحجورة", 422)
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] == "closed":
        return error_response("CASE_CLOSED", "أعد فتح القضية قبل إضافة تحليل", 409)
    sample = get_db().execute("SELECT * FROM autopsy_samples WHERE case_id=? AND id=?", (case_id, sample_id)).fetchone()
    if not sample:
        return error_response("SAMPLE_NOT_FOUND", "العينة غير متاحة", 404)
    if not sample["filename"].lower().endswith(".eml") or sample["size"] > MAXIMUM:
        return error_response("INVALID_EMAIL_FILE", "اختر أصل EML محجورًا لا يتجاوز 2 MiB", 422)
    try:
        content = cipher().decrypt(sample["ciphertext"])
        if hashlib.sha256(content).hexdigest() != sample["sha256"]:
            raise InvalidToken
        parsed = compute_triage("email_review", content, sample["filename"])
    except InvalidToken:
        return error_response("SAMPLE_INTEGRITY_FAILED", "تعذر التحقق من سلامة أصل الرسالة", 409)
    except (AnalysisUnavailableError, TimeoutError):
        return error_response("ANALYSIS_UNAVAILABLE", "خدمة التحليل المعزول غير متاحة الآن. أعد المحاولة بعد قليل", 503)
    except (ValueError, UnicodeError, RecursionError) as exc:
        return error_response("INVALID_EMAIL_FILE", public_error_message(exc, "ملف البريد غير صالح"), 422)
    with transaction():
        case = _case_row(case_id)
        if not case or not case_full_access(case_id):
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة ضمن النطاق الحالي", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "أعد فتح القضية قبل إضافة تحليل", 409)
        prior = (
            get_db()
            .execute(
                "SELECT id,payload FROM autopsy_records WHERE case_id=? AND kind='analysis' AND json_extract(payload,'$.method')='eml_static_v1' AND json_extract(payload,'$.sample_id')=? ORDER BY id DESC LIMIT 1",
                (case_id, sample_id),
            )
            .fetchone()
        )
        if prior:
            return jsonify({"id": prior["id"], "payload": json.loads(prior["payload"]), "duplicate": True})
        payload = {
            "title": parsed["headers"]["Subject"][:255] or sample["filename"],
            "method": "eml_static_v1",
            "sample_id": sample_id,
            "evidence_id": sample["evidence_id"],
            "sha256": sample["sha256"],
            **parsed,
        }
        identifier = insert_record(case_id, "analysis", payload)
    return jsonify({"id": identifier, "payload": payload}), 201


@autopsy_email_api.get("/api/cases/<int:case_id>/email-reviews")
@answers(200, 404, 422)
@query({"before": identifier(description="The next_before cursor of the previous page")})
@require_permission("cases.read")
def email_reviews(case_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    try:
        if set(request.args) - {"before"}:
            raise ValueError
        before = int(request.args["before"]) if "before" in request.args else 2**63 - 1
        if not 1 <= before <= 2**63 - 1:
            raise ValueError
    except ValueError:
        return error_response("INVALID_PAGE", "الصفحة غير صالحة", 422)
    rows = (
        get_db()
        .execute(
            "SELECT id,payload,created_at FROM autopsy_records WHERE case_id=? AND kind='analysis' AND (json_extract(payload,'$.method') IN ('eml_static_v1', 'email_static_triage') OR json_extract(payload,'$.method') GLOB 'v[0-9]*_email_static_triage') AND id<? ORDER BY id DESC LIMIT 11",
            (case_id, before),
        )
        .fetchall()
    )
    return jsonify(
        {
            "items": [{"id": row["id"], "payload": json.loads(row["payload"]), "created_at": row["created_at"]} for row in rows[:10]],
            "next_before": rows[9]["id"] if len(rows) > 10 else None,
        }
    )


@autopsy_email_api.post("/api/cases/<int:case_id>/email-triage")
@answers(200, 201, 404, 409, 422, 503)
@require_permission("evidence.add")
@request_body(
    {"raw_eml": text(description="The message source; up to 5 MiB as a file instead"), "filename": text(255, description="message.eml when left out")},
    form({"file": upload("The .eml message, at most 5 MiB")}, required=("file",)),
    required=("raw_eml",),
)
def quick_email_triage(case_id: int):
    from .autopsy_domain import canonical, custody, text_value
    from .autopsy_samples import quarantine_or_get_sample

    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] == "closed":
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)

    upload = request.files.get("file")
    try:
        if upload:
            original_name = text_value(upload.filename or "message.eml", 255, True)
            if any(ch in original_name for ch in ("/", "\\")):
                raise ValidationError("أرسل اسم ملف دون مسار")
            content = upload.stream.read(5 * 1024 * 1024 + 1)
        else:
            body = request.get_json(silent=True) or {}
            if not isinstance(body, dict) or not isinstance(body.get("raw_eml"), str):
                raise ValidationError("أرفق ملف .eml في حقل file أو أرسل raw_eml نصيًا")
            original_name = text_value(str(body.get("filename") or "message.eml"), 255, True)
            content = body["raw_eml"].encode("utf-8")
        if not original_name.lower().endswith(".eml"):
            original_name = f"{original_name}.eml"
        # The message and its attachments are parsed in the isolated analysis process, never here.
        parsed = compute_triage("email", content, original_name)
    except (AnalysisUnavailableError, TimeoutError):
        return error_response("ANALYSIS_UNAVAILABLE", "خدمة التحليل المعزول غير متاحة الآن. أعد المحاولة بعد قليل", 503)
    except (ValueError, UnicodeError, RecursionError) as exc:
        return error_response("INVALID_EMAIL_FILE", public_error_message(exc, "ملف البريد غير صالح"), 422)

    with transaction():
        case = _case_row(case_id)
        if not case or not case_full_access(case_id):
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة ضمن النطاق الحالي", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        sample_id, evidence_id, digest, duplicate_sample = quarantine_or_get_sample(case_id, original_name, content, "email_static_triage")
        payload = {
            "title": parsed["headers"]["Subject"][:255] or get_db().execute("SELECT filename FROM autopsy_samples WHERE id=?", (sample_id,)).fetchone()[0],
            "method": "email_static_triage",
            "sample_id": sample_id,
            "evidence_id": evidence_id,
            "sha256": digest,
            **parsed,
        }
        prior = (
            get_db()
            .execute(
                "SELECT id FROM autopsy_records WHERE case_id=? AND kind='analysis' AND payload=? ORDER BY id DESC LIMIT 1",
                (case_id, canonical(payload)),
            )
            .fetchone()
        )
        if prior:
            return jsonify(
                {"id": prior["id"], "sample_id": sample_id, "evidence_id": evidence_id, "duplicate_sample": True, "duplicate": True, "payload": payload}
            )
        analysis_id = insert_record(case_id, "analysis", payload)
        custody(
            case_id,
            "quick_email_triage_completed",
            {
                "sample_id": sample_id,
                "analysis_id": analysis_id,
                "sha256": digest,
                "verdict": parsed["email_verdict"],
                "attachments": len(parsed["attachments"]),
            },
        )
    return jsonify({"id": analysis_id, "sample_id": sample_id, "evidence_id": evidence_id, "duplicate_sample": duplicate_sample, "payload": payload}), 201
