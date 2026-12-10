import json

from flask import Blueprint, jsonify, request

from . import playbook_pack
from .api_contract import answers, array, boolean, identifier, integer, request_body, structure, text
from .autopsy_api import insert_record, manager, record_view
from .autopsy_domain import canonical, custody, text_value, touch_case
from .cases import _case_row
from .containment.connectors import ACTIONS as CONTAINMENT_ACTIONS
from .db import get_db, inserted_id, transaction
from .playbook_pack import TECHNIQUE
from .security import actor_id, current_user, error_response, require_permission, workspace_id
from .timeutils import iso_now
from .validation import ValidationError, public_error_message

autopsy_procedures_api = Blueprint("autopsy_procedures", __name__)
PHASES = {"triage", "analysis", "containment", "eradication", "recovery", "validation", "review"}
STEP_ROLES = {"any", "l1", "l2", "investigator", "reviewer", "manager"}


# A checklist item (evidence to collect, a reason to escalate): Arabic text, with English beside it.
CHECKLIST_ITEM = structure({"ar": text(300, min_length=1), "en": text(300)}, required=("ar",))
# One step of a procedure template, as validate_steps checks it.
STEP = structure(
    {
        "title": text(255, min_length=1),
        "title_en": text(255),
        "description": text(2000),
        "description_en": text(2000),
        "phase": text(choices=PHASES, description="analysis when left out"),
        "role": text(choices=STEP_ROLES, description="any when left out"),
        "required": boolean(description="Completing it needs evidence; true when left out"),
        "approval_required": boolean(description="A manager approves its completion; false when left out"),
        "evidence": array(CHECKLIST_ITEM, max_items=10, nullable=True),
        "containment": text(choices=CONTAINMENT_ACTIONS.keys(), nullable=True, description="The containment action the step leads to"),
    },
    required=("title",),
)
STEP_FIELDS = frozenset(STEP["properties"])
STEP_STATUSES = ("pending", "in_progress", "completed", "failed", "not_applicable")


def _evidence(value):
    """An evidence checklist: up to 10 items, each Arabic text with an optional English text."""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 10:
        raise ValidationError("قائمة الأدلة من 10 عناصر على الأكثر")
    items = []
    for item in value:
        if not isinstance(item, dict) or set(item) - {"ar", "en"}:
            raise ValidationError("عنصر الأدلة نص عربي ونص إنجليزي اختياري")
        items.append({"ar": text_value(item.get("ar"), 300, True), "en": text_value(item.get("en", ""), 300)})
    return items


def validate_details(value):
    """Template details: a summary, escalation criteria and match rules, all optional and bounded."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - {"summary", "escalate", "match"}:
        raise ValidationError("تفاصيل القالب غير معروفة")
    summary = value.get("summary") or {}
    escalate = value.get("escalate") or []
    match = value.get("match") or {}
    if not isinstance(summary, dict) or set(summary) - {"ar", "en"} or not isinstance(escalate, list) or len(escalate) > 10:
        raise ValidationError("ملخص القالب ومعايير التصعيد غير صالحة")
    if not isinstance(match, dict) or set(match) - {"techniques", "keywords"}:
        raise ValidationError("قواعد المطابقة غير صالحة")
    techniques, keywords = match.get("techniques") or [], match.get("keywords") or []
    if not isinstance(techniques, list) or len(techniques) > 20 or not all(isinstance(item, str) and TECHNIQUE.fullmatch(item) for item in techniques):
        raise ValidationError("تقنيات المطابقة معرّفات ATT&CK فقط")
    if not isinstance(keywords, list) or len(keywords) > 20 or not all(isinstance(item, str) and 2 <= len(item.strip()) <= 60 for item in keywords):
        raise ValidationError("كلمات المطابقة من 2 إلى 60 محرفًا")
    return {
        "summary": {"ar": text_value(summary.get("ar", ""), 1000), "en": text_value(summary.get("en", ""), 1000)},
        "escalate": _evidence(escalate),
        "match": {"techniques": techniques, "keywords": [item.strip() for item in keywords]},
    }


def validate_steps(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 30:
        raise ValidationError("يتطلب القالب من خطوة إلى 30 خطوة")
    steps = []
    for entry in value:
        if not isinstance(entry, dict) or set(entry) - STEP_FIELDS:
            raise ValidationError("حقول الخطوة غير معروفة")
        if entry.get("containment") is not None and entry.get("containment") not in CONTAINMENT_ACTIONS:
            raise ValidationError("إجراء الاحتواء المرتبط غير معروف")
        if (
            not isinstance(entry.get("phase", "analysis"), str)
            or not isinstance(entry.get("role", "any"), str)
            or entry.get("phase", "analysis") not in PHASES
            or entry.get("role", "any") not in STEP_ROLES
        ):
            raise ValidationError("مرحلة أو دور الخطوة غير صالح")
        if type(entry.get("required", True)) is not bool or type(entry.get("approval_required", False)) is not bool:
            raise ValidationError("الإلزام والموافقة يتطلبان قيمة منطقية")
        steps.append(
            {
                "title": text_value(entry.get("title"), 255, True),
                "title_en": text_value(entry.get("title_en", ""), 255),
                "description": text_value(entry.get("description", ""), 2000),
                "description_en": text_value(entry.get("description_en", ""), 2000),
                "evidence": _evidence(entry.get("evidence")),
                "containment": entry.get("containment"),
                "phase": entry.get("phase", "analysis"),
                "role": entry.get("role", "any"),
                "required": entry.get("required", True),
                "approval_required": entry.get("approval_required", False),
            }
        )
    return steps


@autopsy_procedures_api.get("/api/autopsy/procedures")
@answers(200)
@require_permission("cases.read")
def templates_list():
    scope = "" if manager() else " AND state = 'published'"
    rows = (
        get_db().execute(f"SELECT * FROM autopsy_templates WHERE workspace_id = ?{scope} ORDER BY name, version DESC LIMIT 200", (workspace_id(),)).fetchall()
    )
    return jsonify(
        {
            "items": [{**dict(row), "steps": json.loads(row["steps"]), "details": json.loads(row["details"]) if row["details"] else None} for row in rows],
            "can_manage": manager(),
            "pack": {"version": playbook_pack.PACK_VERSION, "installed": playbook_pack.installed(get_db(), workspace_id())},
        }
    )


@autopsy_procedures_api.post("/api/autopsy/procedures")
@answers(201, 422)
@require_permission("playbooks.manage")
@request_body(
    {
        "name": text(160, min_length=1),
        "name_en": text(160),
        "steps": array(STEP, min_items=1, max_items=30),
        "details": structure(
            {
                "summary": structure({"ar": text(1000), "en": text(1000)}, nullable=True),
                "escalate": array(CHECKLIST_ITEM, max_items=10, nullable=True, description="When to escalate"),
                "match": structure(
                    {
                        "techniques": array(
                            text(pattern=f"^{TECHNIQUE.pattern}$"), max_items=20, nullable=True, description="ATT&CK techniques the template suits"
                        ),
                        "keywords": array(text(60, min_length=2), max_items=20, nullable=True),
                    },
                    nullable=True,
                ),
            },
            nullable=True,
            description="Shown with the template and used to recommend it",
        ),
    },
    required=("name", "steps"),
)
def template_create():
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict) or not {"name", "steps"} <= set(data):
            raise ValidationError("أرسل اسم القالب وخطواته فقط")
        name, steps = text_value(data["name"], 160, True), validate_steps(data["steps"])
        name_en, extra = text_value(data.get("name_en", ""), 160) or None, validate_details(data.get("details"))
    except (ValueError, TypeError) as exc:
        return error_response("INVALID_PROCEDURE", public_error_message(exc, "قالب الإجراءات غير صالح"), 422)
    with transaction():
        version = (
            get_db()
            .execute("SELECT COALESCE(MAX(version), 0) + 1 FROM autopsy_templates WHERE workspace_id = ? AND name = ?", (workspace_id(), name))
            .fetchone()[0]
        )
        identifier = inserted_id(
            get_db().execute(
                "INSERT INTO autopsy_templates(workspace_id, name, name_en, version, steps, details, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (workspace_id(), name, name_en, version, canonical(steps), canonical(extra) if extra else None, actor_id(), iso_now()),
            )
        )
    return jsonify({"id": identifier, "version": version, "state": "draft"}), 201


@autopsy_procedures_api.post("/api/autopsy/procedures/<int:template_id>/publish")
@answers(200, 404, 409)
@require_permission("playbooks.manage")
def template_publish(template_id: int):
    with transaction():
        row = get_db().execute("SELECT * FROM autopsy_templates WHERE id = ? AND workspace_id = ?", (template_id, workspace_id())).fetchone()
        if not row:
            return error_response("PROCEDURE_NOT_FOUND", "القالب غير متاح", 404)
        if row["state"] != "draft":
            return error_response("PROCEDURE_STATE_CONFLICT", "انشر إصدارًا جديدًا بدل تغيير المنشور", 409)
        get_db().execute(
            "UPDATE autopsy_templates SET state = 'superseded' WHERE workspace_id = ? AND name = ? AND state = 'published'", (workspace_id(), row["name"])
        )
        get_db().execute("UPDATE autopsy_templates SET state = 'published' WHERE id = ?", (template_id,))
        from .audit import record_audit

        record_audit(get_db(), "publish", "autopsy_procedure", template_id, details={"version": row["version"]})
    return jsonify({"id": template_id, "state": "published"})


@autopsy_procedures_api.post("/api/autopsy/procedures/seed")
@answers(200, 403)
@require_permission("playbooks.manage")
def seed_templates():
    """Add the SOCify playbook pack: new playbooks published, changed pack playbooks as drafts for review."""
    if not manager():
        return error_response("PERMISSION_DENIED", "إضافة كتيبات SOCify لمدير الأمن السيبراني", 403)
    with transaction():
        result = playbook_pack.install(get_db(), workspace_id(), actor_id())
        from .audit import record_audit

        record_audit(get_db(), "install", "playbook_pack", None, details={"pack_version": playbook_pack.PACK_VERSION, **result})
    return jsonify({**result, "pack_version": playbook_pack.PACK_VERSION})


@autopsy_procedures_api.get("/api/cases/<int:case_id>/procedures/recommendations")
@answers(200, 404)
@require_permission("cases.read")
def case_recommendations(case_id: int):
    """Published playbooks whose match rules fit this case, with the reasons; those already on the case are left out."""
    if not _case_row(case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    # A playbook already on the case (any version of the same template name) is not suggested again.
    names = {
        row[0]
        for row in get_db().execute(
            "SELECT t.name FROM autopsy_records r JOIN autopsy_templates t ON t.id = json_extract(r.payload, '$.template_id') "
            "WHERE r.case_id = ? AND r.kind = 'playbook' AND t.workspace_id = ?",
            (case_id, workspace_id()),
        )
    }
    texts, techniques = playbook_pack.case_signals(get_db(), case_id)
    items = [item for item in playbook_pack.recommend(get_db(), workspace_id(), texts, techniques) if item["name"] not in names]
    return jsonify({"items": items})


@autopsy_procedures_api.post("/api/cases/<int:case_id>/procedures")
@answers(200, 201, 404, 409, 422)
@require_permission("playbooks.request")
@request_body({"template_id": identifier(description="A published template of the team")}, required=("template_id",))
def apply_template(case_id: int):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or type(data.get("template_id")) is not int:
        return error_response("INVALID_PROCEDURE", "حدد القالب المنشور", 422)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        row = (
            get_db()
            .execute("SELECT * FROM autopsy_templates WHERE id = ? AND workspace_id = ? AND state = 'published'", (data["template_id"], workspace_id()))
            .fetchone()
        )
        if not row:
            return error_response("PROCEDURE_NOT_FOUND", "القالب المنشور غير متاح", 404)
        prior = (
            get_db()
            .execute(
                "SELECT * FROM autopsy_records WHERE case_id = ? AND kind = 'playbook' AND json_extract(payload, '$.template_id') = ?", (case_id, row["id"])
            )
            .fetchone()
        )
        if prior:
            return jsonify({**record_view(prior), "duplicate": True})
        extra = json.loads(row["details"]) if row["details"] else {}
        payload = {
            "template_id": row["id"],
            "template_name": row["name"],
            "template_name_en": row["name_en"],
            "template_version": row["version"],
            "summary": extra.get("summary"),
            "escalate": extra.get("escalate") or [],
            "execution_mode": "documentation_only",
            "steps": [{**step, "status": "pending", "evidence_id": None, "notes": ""} for step in json.loads(row["steps"])],
        }
        record_id = insert_record(case_id, "playbook", payload)
    return jsonify({"id": record_id, "version": 1, "payload": payload}), 201


@autopsy_procedures_api.patch("/api/cases/<int:case_id>/procedures/<int:record_id>/steps/<int:step_id>")
@answers(200, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "version": integer(1, description="The procedure record version the change was made on"),
        "status": text(choices=STEP_STATUSES),
        "evidence_id": identifier(nullable=True, description="Evidence of this case; needed to complete a required step"),
        "notes": text(2000, description="Why the step failed or does not apply (3 characters at least)"),
    },
    required=("version", "status"),
)
def update_step(case_id: int, record_id: int, step_id: int):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or type(data.get("version")) is not int or not isinstance(data.get("status"), str) or data.get("status") not in STEP_STATUSES:
        return error_response("INVALID_PROCEDURE_STEP", "حدد الإصدار والحالة والدليل والملاحظة", 422)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        row = get_db().execute("SELECT * FROM autopsy_records WHERE id = ? AND case_id = ? AND kind = 'playbook'", (record_id, case_id)).fetchone()
        if not row:
            return error_response("PROCEDURE_NOT_FOUND", "إجراء القضية غير متاح", 404)
        if row["version"] != data["version"]:
            return error_response("RECORD_VERSION_CONFLICT", "تغير إجراء القضية؛ حدّث البيانات", 409)
        payload = json.loads(row["payload"])
        if not 1 <= step_id <= len(payload["steps"]):
            return error_response("STEP_NOT_FOUND", "الخطوة غير متاحة", 404)
        step = payload["steps"][step_id - 1]
        if step["status"] in {"completed", "not_applicable"} and not manager():
            return error_response("APPROVAL_REQUIRED", "إعادة فتح خطوة معتمدة تتطلب المدير", 403)
        role = {"analyst": "l1", "l1_analyst": "l1", "l2_responder": "l2", "investigator": "investigator", "reviewer": "reviewer"}.get(
            str((current_user() or {}).get("role"))
        )
        if not manager() and step["role"] not in {"any", role}:
            return error_response("PERMISSION_DENIED", "الخطوة مخصصة لدور آخر", 403)
        try:
            notes = text_value(data.get("notes", ""), 2000)
            evidence = data.get("evidence_id")
            if evidence is not None and (
                type(evidence) is not int or not get_db().execute("SELECT 1 FROM case_evidence WHERE id = ? AND case_id = ?", (evidence, case_id)).fetchone()
            ):
                raise ValidationError("الدليل غير متاح في القضية")
            if data["status"] == "completed" and step["required"] and not evidence:
                raise ValidationError("إكمال خطوة إلزامية يتطلب دليلًا")
            if data["status"] in {"failed", "not_applicable"} and len(notes) < 3:
                raise ValidationError("سجل سبب الفشل أو عدم الانطباق")
            if data["status"] == "not_applicable" and step["required"] and not manager():
                return error_response("APPROVAL_REQUIRED", "تجاوز خطوة إلزامية يتطلب اعتماد المدير", 403)
        except ValueError as exc:
            return error_response("INVALID_PROCEDURE_STEP", public_error_message(exc, "خطوة الإجراء غير صالحة"), 422)
        target = "awaiting_approval" if data["status"] == "completed" and step["approval_required"] and not manager() else data["status"]
        previous, now = step["status"], iso_now()
        step.update(status=target, evidence_id=evidence, notes=notes, updated_by=actor_id(), updated_at=now)
        # Who did the work and when stays with the step: recorded when it is completed (also when it then waits for
        # approval), kept when a manager approves it, and cleared only when the step is reopened.
        if previous == "awaiting_approval" and target == "completed" and step.get("completed_by") is not None:
            step.update(approved_by=actor_id(), approved_at=now)
        elif target in {"awaiting_approval", "completed", "not_applicable"}:
            for key in ("approved_by", "approved_at"):
                step.pop(key, None)
            step.update(completed_by=actor_id(), completed_at=now)
            if target != "awaiting_approval":
                step["approved_by"] = actor_id() if manager() else None
                if manager():
                    step["approved_at"] = now
        else:
            for key in ("completed_by", "completed_at", "approved_by", "approved_at"):
                step.pop(key, None)
        version, serialized = row["version"] + 1, canonical(payload)
        get_db().execute(
            "UPDATE autopsy_records SET payload = ?, version = ?, updated_by = ?, updated_at = ? WHERE id = ?",
            (serialized, version, actor_id(), iso_now(), record_id),
        )
        get_db().execute(
            "INSERT INTO autopsy_record_revisions(record_id, version, payload, actor_id, created_at) VALUES (?, ?, ?, ?, ?)",
            (record_id, version, serialized, actor_id(), iso_now()),
        )
        custody(case_id, "procedure_step_updated", {"record_id": record_id, "step_id": step_id, "status": target, "version": version})
        touch_case(case_id)
    return jsonify({"id": record_id, "version": version, "payload": payload})
