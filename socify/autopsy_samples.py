import contextlib
import hashlib
import json
import re
from datetime import UTC, datetime

from cryptography.fernet import InvalidToken
from flask import Blueprint, Response, current_app, jsonify, request

from .api_contract import answers, form, identifier, integer, query, request_body, text, upload
from .autopsy_api import insert_record, manager
from .autopsy_domain import canonical, custody, text_value
from .case_states import NO_NEW_WORK
from .cases import _case_row
from .db import get_db, inserted_id, transaction
from .file_names import attachment_disposition, evidence_filename
from .security import actor_id, cipher, current_user, encrypt_secret, error_response, has_permission, require_permission
from .timeutils import iso_now, utc_now
from .validation import ValidationError, ascii_integer, public_error_message
from .zip_crypto import SAMPLE_ARCHIVE_PASSWORD, encrypted_zip

autopsy_samples_api = Blueprint("autopsy_samples", __name__)
# The largest sample a case holds, uploaded or restored from a capsule: the isolated analysis refuses anything larger.
MAX_SAMPLE_BYTES = 10 * 1024 * 1024


@autopsy_samples_api.get("/api/cases/<int:case_id>/samples")
@answers(200, 404, 422)
@query({"limit": integer(1, 200, default=200), "before": identifier(description="The next_before cursor of the previous page")})
@require_permission("cases.read")
def list_samples(case_id: int):
    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    try:
        limit = int(request.args.get("limit", 200))
        before = int(request.args["before"]) if "before" in request.args else 2**63 - 1
        if not 1 <= limit <= 200 or not 1 <= before <= 2**63 - 1 or set(request.args) - {"limit", "before"}:
            raise ValueError
    except ValueError:
        return error_response("INVALID_PAGINATION", "قيم الترقيم غير صالحة", 422)
    # Newest first, a page at a time: the next page starts before the last sample listed.
    found = (
        get_db()
        .execute(
            "SELECT id, evidence_id, filename, sha256, size, created_by, created_at FROM autopsy_samples WHERE case_id = ? AND id < ? ORDER BY id DESC LIMIT ?",
            (case_id, before, limit + 1),
        )
        .fetchall()
    )
    rows = found[:limit]
    jobs = (
        get_db()
        .execute(
            "SELECT * FROM autopsy_jobs WHERE id IN (SELECT MAX(id) FROM autopsy_jobs WHERE case_id=? AND kind='sample' GROUP BY json_extract(parameters,'$.sample_id'))",
            (case_id,),
        )
        .fetchall()
    )
    latest = {json.loads(job["parameters"])["sample_id"]: sample_job_view(job, case) for job in jobs}
    return jsonify(
        {
            "items": [{**dict(row), "last_job": latest.get(row["id"])} for row in rows],
            "has_more": len(found) > limit,
            "next_before": rows[-1]["id"] if len(found) > limit else None,
            "policy": "quarantined; never executed",
        }
    )


def sample_job_view(job, case):
    result = {
        key: job[key] for key in ("id", "kind", "state", "error_code", "attempts", "created_by", "created_at", "started_at", "completed_at", "available_at")
    }
    control = job["created_by"] == actor_id() or manager()
    result["can_cancel"] = control and job["state"] in {"queued", "processing"}
    result["can_retry"] = (
        control
        and job["state"] in {"cancelled", "failed"}
        and job["attempts"] < 3
        and case["status"] not in NO_NEW_WORK
        and has_permission(current_user(), "cases.update")
    )
    result["result_record_id"] = json.loads(job["result"] or "{}").get("record_id")
    return result


@autopsy_samples_api.post("/api/cases/<int:case_id>/samples")
@answers(200, 201, 404, 409, 422)
@require_permission("evidence.add")
@request_body(form({"file": upload("The sample, at most 10 MiB; it is kept quarantined and never run")}, required=("file",)))
def upload_sample(case_id: int):
    upload = request.files.get("file")
    try:
        if not upload:
            raise ValidationError("أرفق العينة فقط في حقل file")
        name = text_value(upload.filename, 255, True)
        if any(char in name for char in ("/", "\\")):
            raise ValidationError("أرسل اسم ملف دون مسار")
        maximum = min(int(current_app.config["MAX_CONTENT_LENGTH"]), MAX_SAMPLE_BYTES)
        content = upload.stream.read(maximum + 1)
        if not content or len(content) > maximum:
            raise ValidationError("العينة فارغة أو تتجاوز الحد المسموح")
        original_name = name
        name = evidence_filename(name, content, "sample")
    except ValueError as exc:
        return error_response("INVALID_SAMPLE", public_error_message(exc, "ملف العينة غير صالح"), 422)
    digest = hashlib.sha256(content).hexdigest()
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "أعد فتح القضية قبل إضافة عينة", 409)
        duplicate = get_db().execute("SELECT id FROM autopsy_samples WHERE case_id = ? AND sha256 = ?", (case_id, digest)).fetchone()
        if duplicate:
            return jsonify({"id": duplicate["id"], "duplicate": True, "sha256": digest})
        evidence = inserted_id(
            get_db().execute(
                "INSERT INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'quarantined_sample', ?, ?, ?, ?, ?, ?)",
                (
                    case_id,
                    digest,
                    name,
                    digest,
                    canonical({"source": "manual_sample_upload", "bytes": len(content), "download_route": "samples", "original_filename": original_name}),
                    actor_id(),
                    iso_now(),
                ),
            )
        )
        identifier = inserted_id(
            get_db().execute(
                "INSERT INTO autopsy_samples(case_id, evidence_id, filename, sha256, size, ciphertext, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (case_id, evidence, name, digest, len(content), cipher().encrypt(content), actor_id(), iso_now()),
            )
        )
        custody(case_id, "sample_quarantined", {"sample_id": identifier, "evidence_id": evidence, "sha256": digest, "bytes": len(content)})
    return jsonify({"id": identifier, "evidence_id": evidence, "sha256": digest, "size": len(content), "quarantined": True}), 201


@autopsy_samples_api.get("/api/cases/<int:case_id>/samples/<int:sample_id>/download")
@answers(200, 404, 409)
@require_permission("samples.download")
def download_sample(case_id: int, sample_id: int):
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    row = get_db().execute("SELECT * FROM autopsy_samples WHERE case_id = ? AND id = ?", (case_id, sample_id)).fetchone()
    if not row:
        return error_response("SAMPLE_NOT_FOUND", "العينة غير متاحة", 404)
    try:
        content = cipher().decrypt(row["ciphertext"])
        if hashlib.sha256(content).hexdigest() != row["sha256"]:
            raise ValidationError("Sample digest mismatch")
    except (InvalidToken, ValueError):
        return error_response("SAMPLE_INTEGRITY_FAILED", "تعذر التحقق من سلامة العينة", 409)
    # The sample leaves inside a ZIP encrypted with the conventional password "infected": the analyst's antivirus does
    # not delete it on arrival and nobody runs it by a double click (socify.zip_crypto). The digest is the sample's own.
    archive = encrypted_zip(_member_name(row["filename"], sample_id), content, utc_now())
    with transaction():
        custody(case_id, "sample_downloaded", {"sample_id": sample_id, "sha256": row["sha256"], "archive": "zip-infected"})
    return Response(
        archive,
        mimetype="application/zip",
        headers={
            "Content-Disposition": attachment_disposition(f"quarantined-{sample_id}.zip"),
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Content-SHA256": row["sha256"],
            "X-SOCify-Archive-Password": SAMPLE_ARCHIVE_PASSWORD,
            "Cache-Control": "no-store",
            "X-SOCify-Quarantined": "true",
        },
    )


# Names Windows keeps for devices, with or without an extension (CON.txt is the console too): a file of that name cannot
# be extracted on the analyst's workstation.
WINDOWS_DEVICE_NAMES = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{digit}" for digit in range(10)), *(f"LPT{digit}" for digit in range(10))})


def _member_name(filename: object, sample_id: int) -> str:
    """The sample's name inside the archive: its stored name reduced to plain ASCII letters, digits, dot, dash and
    underscore, or quarantined-<id>.bin when nothing usable remains or the name is a Windows device name."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(filename or "")).strip("._")[:120]
    if not cleaned or cleaned.split(".", 1)[0].upper() in WINDOWS_DEVICE_NAMES:
        return f"quarantined-{sample_id}.bin"
    return cleaned


@autopsy_samples_api.post("/api/cases/<int:case_id>/samples/<int:sample_id>/analyze")
@answers(200, 202, 404, 409, 422, 429)
@require_permission("cases.update")
@request_body(
    {"yara_pack_id": identifier(description="A published local YARA package of the team; the built-in rules when left out")},
    description="An empty object, or the YARA package to scan with",
)
def queue_analysis(case_id: int, sample_id: int):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or ("yara_pack_id" in data and (type(data["yara_pack_id"]) is not int or data["yara_pack_id"] < 1)):
        return error_response("INVALID_ANALYSIS", "أرسل كائنًا فارغًا أو رقم حزمة YARA محلية منشورة", 422)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        # A closed, cancelled or false-positive case starts no analysis job (socify.case_states).
        if case["status"] in NO_NEW_WORK:
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        sample = get_db().execute("SELECT id FROM autopsy_samples WHERE case_id = ? AND id = ?", (case_id, sample_id)).fetchone()
        if not sample:
            return error_response("SAMPLE_NOT_FOUND", "العينة غير متاحة", 404)
        parameters = {"sample_id": sample_id}
        if "yara_pack_id" in data:
            pack = (
                get_db()
                .execute("SELECT id,sha256 FROM autopsy_yara_packs WHERE id=? AND workspace_id=?", (data["yara_pack_id"], case["workspace_id"]))
                .fetchone()
            )
            if not pack:
                return error_response("YARA_PACK_NOT_FOUND", "الحزمة غير متاحة في الفريق", 404)
            parameters.update(yara_pack_id=pack["id"], yara_pack_sha256=pack["sha256"])
        prior = (
            get_db()
            .execute(
                "SELECT id,parameters FROM autopsy_jobs WHERE case_id = ? AND kind = 'sample' AND json_extract(parameters, '$.sample_id') = ? AND state IN ('queued', 'processing')",
                (case_id, sample_id),
            )
            .fetchone()
        )
        if prior:
            if json.loads(prior["parameters"]).get("yara_pack_id") != parameters.get("yara_pack_id"):
                return error_response("ANALYSIS_ALREADY_QUEUED", "انتظر التحليل الحالي قبل تغيير حزمة القواعد", 409)
            return jsonify({"id": prior["id"], "duplicate": True})
        active = (
            get_db()
            .execute(
                "SELECT COUNT(*) FROM autopsy_jobs j JOIN incident_cases c ON c.id = j.case_id WHERE c.workspace_id = ? AND j.state IN ('queued', 'processing')",
                (case["workspace_id"],),
            )
            .fetchone()[0]
        )
        if active >= 20:
            return error_response("JOB_QUEUE_FULL", "طابور التحليل ممتلئ", 429)
        identifier = inserted_id(
            get_db().execute(
                "INSERT INTO autopsy_jobs(case_id, kind, parameters, created_by, created_at) VALUES (?, 'sample', ?, ?, ?)",
                (case_id, canonical(parameters), actor_id(), iso_now()),
            )
        )
        custody(case_id, "sample_analysis_queued", {"job_id": identifier, **parameters})
    return jsonify({"id": identifier, "state": "queued"}), 202


def parse_vt_report(content, expected_hash):
    if not content or len(content) > 1024 * 1024:
        raise ValidationError("تقرير VirusTotal فارغ أو يتجاوز 1 MiB")
    try:
        document = json.loads(content)
        data = document["data"]
        attributes = data["attributes"]
        if not isinstance(data, dict) or data.get("type") != "file" or not isinstance(attributes, dict):
            raise ValidationError("استخدم JSON لنتيجة ملف VirusTotal v3")
        actual = attributes.get("sha256")
        if not isinstance(actual, str) or actual.lower() != expected_hash or data.get("id", actual).lower() != expected_hash:
            raise ValidationError("بصمة التقرير لا تطابق العينة أو المؤشر المحدد")
        stats = attributes["last_analysis_stats"]
        keys = {"harmless", "type-unsupported", "suspicious", "confirmed-timeout", "timeout", "failure", "malicious", "undetected"}
        if not isinstance(stats, dict) or not stats or set(stats) - keys or any(type(value) is not int or not 0 <= value <= 10000 for value in stats.values()):
            raise ValidationError("إحصاءات الفحص غير صالحة")
        stamp = attributes["last_analysis_date"]
        if type(stamp) is not int or stamp < 0:
            raise ValidationError("توقيت الفحص غير صالح")
        examined = datetime.fromtimestamp(stamp, UTC).isoformat().replace("+00:00", "Z")
        engines = attributes.get("last_analysis_results", {})
        if not isinstance(engines, dict) or len(engines) > 300:
            raise ValidationError("عدد محركات الفحص غير صالح")
        results = []
        for name, item in engines.items():
            if not isinstance(item, dict) or item.get("category") not in keys:
                raise ValidationError("نتيجة محرك الفحص غير صالحة")
            results.append({"engine": text_value(name, 160, True), "category": item["category"], "result": text_value(item.get("result") or "", 1000)})
    except (KeyError, TypeError, AttributeError, OverflowError, OSError, json.JSONDecodeError, RecursionError) as exc:
        raise ValidationError("مخطط تقرير VirusTotal غير صالح") from exc
    return {
        "source": "VirusTotal v3 manual import",
        "sha256": expected_hash,
        "examined_at": examined,
        "stats": stats,
        "engines": results,
        "authenticity": "unverified external report; manually supplied",
        "network": "No data, hash, file or request sent to VirusTotal",
        "limitations": "تقرير مستورد غير متحقق التوقيع، يعكس وقت الفحص المذكور ولا يثبت سلامة الملف أو صحة جميع النتائج",
    }


@autopsy_samples_api.post("/api/cases/<int:case_id>/reputation/virustotal")
@answers(200, 201, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    form(
        {
            "file": upload("A VirusTotal file report (JSON), at most 1 MiB"),
            "sample_id": text(pattern="^[0-9]+$", description="The case sample the report is about"),
            "indicator_id": text(pattern="^[0-9]+$", description="The SHA-256 indicator of the case the report is about"),
        },
        required=("file",),
        description="The report, with exactly one of sample_id and indicator_id",
    )
)
def import_virustotal(case_id: int):
    upload = request.files.get("file")
    try:
        if not upload or set(request.form) not in ({"sample_id"}, {"indicator_id"}):
            raise ValidationError("حدد عينة أو مؤشر SHA-256 وأرفق تقرير JSON فقط")
        field = next(iter(request.form))
        raw_id = request.form[field]
        if not raw_id.isascii() or not raw_id.isdigit() or not 1 <= int(raw_id) <= 2**63 - 1:
            raise ValidationError("معرف العينة أو المؤشر غير صالح")
        content = upload.stream.read(1024 * 1024 + 1)
        with transaction():
            case = _case_row(case_id)
            if not case:
                return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
            if case["status"] == "closed":
                return error_response("CASE_CLOSED", "القضية مغلقة", 409)
            if field == "sample_id":
                row = get_db().execute("SELECT sha256, evidence_id FROM autopsy_samples WHERE case_id = ? AND id = ?", (case_id, int(raw_id))).fetchone()
            else:
                row = (
                    get_db()
                    .execute(
                        "SELECT json_extract(payload, '$.value') AS sha256, json_extract(payload, '$.evidence_id') AS evidence_id FROM autopsy_records WHERE case_id = ? AND id = ? AND kind = 'indicator' AND json_extract(payload, '$.type') = 'sha256'",
                        (case_id, int(raw_id)),
                    )
                    .fetchone()
                )
            if not row:
                raise ValidationError("العينة أو مؤشر SHA-256 غير متاح في القضية")
            payload = parse_vt_report(content, row["sha256"])
            source_sha = hashlib.sha256(content).hexdigest()
            prior = (
                get_db()
                .execute(
                    "SELECT id FROM autopsy_records WHERE case_id = ? AND kind = 'reputation' AND json_extract(payload, '$.source_sha256') = ?",
                    (case_id, source_sha),
                )
                .fetchone()
            )
            if prior:
                return jsonify({"id": prior["id"], "duplicate": True})
            evidence_id = inserted_id(
                get_db().execute(
                    "INSERT INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'reputation_report', ?, ?, ?, ?, ?, ?)",
                    (
                        case_id,
                        f"vt:{source_sha}",
                        "Manually imported VirusTotal file report",
                        source_sha,
                        canonical({"source": "manual VirusTotal JSON", "subject_sha256": row["sha256"]}),
                        actor_id(),
                        iso_now(),
                    ),
                )
            )
            get_db().execute("INSERT INTO case_evidence_content(evidence_id, ciphertext) VALUES (?, ?)", (evidence_id, encrypt_secret(content.decode("utf-8"))))
            payload.update({field: int(raw_id), "evidence_id": evidence_id, "source_sha256": source_sha, "imported_at": iso_now(), "imported_by": actor_id()})
            record = insert_record(case_id, "reputation", payload)
    except (ValueError, UnicodeError) as exc:
        return error_response("INVALID_REPUTATION_REPORT", public_error_message(exc, "تقرير السمعة غير صالح"), 422)
    return jsonify({"id": record, "payload": payload}), 201


def quarantine_or_get_sample(case_id: int, original_name: str, content: bytes, source_tag: str = "quick_static_triage") -> tuple[int, int, str, bool]:
    digest = hashlib.sha256(content).hexdigest()
    safe_name = evidence_filename(original_name, content, "sample")
    existing = get_db().execute("SELECT id, evidence_id FROM autopsy_samples WHERE case_id = ? AND sha256 = ?", (case_id, digest)).fetchone()
    if existing:
        return int(existing["id"]), int(existing["evidence_id"]), digest, True
    evidence_id = inserted_id(
        get_db().execute(
            "INSERT INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'quarantined_sample', ?, ?, ?, ?, ?, ?)",
            (
                case_id,
                digest,
                safe_name,
                digest,
                canonical({"source": source_tag, "bytes": len(content), "download_route": "samples", "original_filename": original_name}),
                actor_id(),
                iso_now(),
            ),
        )
    )
    sample_id = inserted_id(
        get_db().execute(
            "INSERT INTO autopsy_samples(case_id, evidence_id, filename, sha256, size, ciphertext, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, evidence_id, safe_name, digest, len(content), cipher().encrypt(content), actor_id(), iso_now()),
        )
    )
    custody(case_id, "sample_quarantined", {"sample_id": sample_id, "evidence_id": evidence_id, "sha256": digest, "bytes": len(content), "source": source_tag})
    return sample_id, evidence_id, digest, False


def _triage_pack(case, identifier):
    if identifier is None or identifier == "":
        return None
    pack_id = identifier if type(identifier) is int else ascii_integer(identifier)
    if pack_id is None or not 1 <= pack_id <= 9223372036854775807:
        raise ValidationError("اختر حزمة YARA منشورة")
    pack = (
        get_db()
        .execute("SELECT id,name,version,sha256,source FROM autopsy_yara_packs WHERE id=? AND workspace_id=?", (pack_id, case["workspace_id"]))
        .fetchone()
    )
    if not pack:
        raise LookupError("الحزمة غير متاحة في الفريق")
    if hashlib.sha256(pack["source"].encode()).hexdigest() != pack["sha256"]:
        raise ValidationError("تعذر التحقق من سلامة حزمة YARA")
    return pack


def _retain_triage(case_id, sample_id, evidence_id, triage, duplicate_sample=True):
    payload = {
        "title": f"Quick Static Triage | {triage['filename'][:180]}",
        "method": "quick_static_triage",
        "sample_id": sample_id,
        "evidence_id": evidence_id,
        **triage,
    }
    prior = (
        get_db()
        .execute("SELECT id FROM autopsy_records WHERE case_id=? AND kind='analysis' AND payload=? ORDER BY id DESC LIMIT 1", (case_id, canonical(payload)))
        .fetchone()
    )
    if prior:
        identifier = prior["id"]
    else:
        identifier = insert_record(case_id, "analysis", payload)
        custody(
            case_id,
            "quick_static_triage_completed",
            {"sample_id": sample_id, "analysis_id": identifier, "sha256": triage["sha256"], "verdict": triage["verdict"], "risk_score": triage["risk_score"]},
        )
    return jsonify(
        {
            "id": identifier,
            "analysis_id": identifier,
            "sample_id": sample_id,
            "evidence_id": evidence_id,
            "duplicate_sample": duplicate_sample,
            "duplicate": bool(prior),
            "triage": payload,
        }
    ), 200 if prior else 201


@autopsy_samples_api.post("/api/cases/<int:case_id>/quick-file-triage")
@answers(200, 201, 404, 409, 422, 503)
@require_permission("evidence.add")
@request_body(
    form(
        {
            "file": upload("The suspect file, at most 10 MiB; it is inspected without being run"),
            "yara_pack_id": text(pattern="^[0-9]+$", description="A published local YARA package of the team"),
        },
        required=("file",),
    )
)
def quick_file_triage(case_id: int):
    from .analysis_transport import AnalysisUnavailableError
    from .autopsy_worker import compute_triage

    upload = request.files.get("file")
    try:
        if not upload:
            raise ValidationError("أرفق الملف المشتبه في حقل file")
        original_name = text_value(upload.filename or "sample.bin", 255, True)
        if any(char in original_name for char in ("/", "\\")):
            raise ValidationError("أرسل اسم ملف دون مسار")
        maximum = min(int(current_app.config["MAX_CONTENT_LENGTH"]), 10 * 1024 * 1024)
        content = upload.stream.read(maximum + 1)
        if not content or len(content) > maximum:
            raise ValidationError("الملف فارغ أو يتجاوز الحد المسموح (10 MiB)")
        raw_pack_id = request.form.get("yara_pack_id")
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        pack = _triage_pack(case, raw_pack_id)
        # The upload is parsed in the isolated analysis process, never in the web process.
        triage = compute_triage("file", content, original_name, upload.mimetype, pack["source"] if pack else None)
        if pack:
            triage["yara_pack"] = {key: pack[key] for key in ("id", "name", "version", "sha256")}
    except (AnalysisUnavailableError, TimeoutError):
        return error_response("ANALYSIS_UNAVAILABLE", "خدمة التحليل المعزول غير متاحة الآن. أعد المحاولة بعد قليل", 503)
    except LookupError as exc:
        return error_response("YARA_PACK_NOT_FOUND", public_error_message(exc, "حزمة قواعد الفحص غير متاحة"), 404)
    except ValueError as exc:
        return error_response("INVALID_SAMPLE", public_error_message(exc, "ملف العينة غير صالح"), 422)

    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        sample_id, evidence_id, digest, duplicate_sample = quarantine_or_get_sample(case_id, original_name, content, "quick_file_triage")
        return _retain_triage(case_id, sample_id, evidence_id, triage, duplicate_sample)


@autopsy_samples_api.post("/api/cases/<int:case_id>/samples/<int:sample_id>/quick-triage")
@answers(200, 201, 404, 409, 422, 503)
@require_permission("cases.update")
@request_body(
    {"yara_pack_id": identifier(description="A published local YARA package of the team; the built-in rules when left out")},
    description="An empty object, or the YARA package to scan with",
)
def quick_triage_existing_sample(case_id: int, sample_id: int):
    from .analysis_transport import AnalysisUnavailableError
    from .autopsy_worker import compute_triage

    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] == "closed":
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("INVALID_ANALYSIS", "أرسل كائنًا فارغًا أو رقم حزمة YARA محلية منشورة", 422)
    try:
        pack = _triage_pack(case, data.get("yara_pack_id"))
    except LookupError as exc:
        return error_response("YARA_PACK_NOT_FOUND", public_error_message(exc, "حزمة قواعد الفحص غير متاحة"), 404)
    except ValueError as exc:
        return error_response("INVALID_ANALYSIS", public_error_message(exc, "تعذر إكمال الفحص"), 422)
    row = get_db().execute("SELECT * FROM autopsy_samples WHERE case_id = ? AND id = ?", (case_id, sample_id)).fetchone()
    if not row:
        return error_response("SAMPLE_NOT_FOUND", "العينة غير متاحة", 404)
    try:
        content = cipher().decrypt(row["ciphertext"])
        if hashlib.sha256(content).hexdigest() != row["sha256"]:
            raise ValidationError("Sample digest mismatch")
    except (InvalidToken, ValueError):
        return error_response("SAMPLE_INTEGRITY_FAILED", "تعذر التحقق من سلامة العينة", 409)
    ev_row = get_db().execute("SELECT provenance FROM case_evidence WHERE id = ?", (row["evidence_id"],)).fetchone()
    original_name = row["filename"]
    if ev_row and ev_row["provenance"]:
        with contextlib.suppress(json.JSONDecodeError):
            original_name = json.loads(ev_row["provenance"]).get("original_filename") or original_name
    previous = (
        get_db()
        .execute(
            "SELECT payload FROM autopsy_records WHERE case_id=? AND kind='analysis' AND json_extract(payload,'$.sample_id')=? AND json_extract(payload,'$.method')='quick_static_triage' AND json_extract(payload,'$.filename')=? ORDER BY id DESC LIMIT 1",
            (case_id, sample_id, original_name),
        )
        .fetchone()
    )
    mime = json.loads(previous["payload"]).get("declared_mime") if previous else None
    try:
        triage = compute_triage("file", content, original_name, mime, pack["source"] if pack else None)
    except (AnalysisUnavailableError, TimeoutError):
        return error_response("ANALYSIS_UNAVAILABLE", "خدمة التحليل المعزول غير متاحة الآن. أعد المحاولة بعد قليل", 503)
    except ValueError as exc:
        return error_response("INVALID_ANALYSIS", public_error_message(exc, "تعذر إكمال الفحص"), 422)
    if pack:
        triage["yara_pack"] = {key: pack[key] for key in ("id", "name", "version", "sha256")}
    with transaction():
        case = _case_row(case_id)
        if not case or case["status"] == "closed":
            return error_response("CASE_CLOSED", "القضية مغلقة أو غير متاحة", 409)
        return _retain_triage(case_id, sample_id, row["evidence_id"], triage)
