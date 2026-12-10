"""Case authorization, manager review and explicit investigation selection."""

from flask import Blueprint, current_app, jsonify, request, session

from .api_contract import answers, array, identifier, integer, request_body, text
from .audit import record_audit
from .case_policy import ANY_METHOD, case_policy, declared_policy, request_case_id
from .db import get_db, transaction
from .security import actor_id, current_user, error_response, has_permission, require_permission, workspace_id
from .timeutils import iso_now
from .validation import public_error_message

autopsy_workspace_api = Blueprint("autopsy_workspace", __name__)


def migrate(connection):
    connection.execute("""CREATE TABLE IF NOT EXISTS case_approvals (
        case_id INTEGER PRIMARY KEY REFERENCES incident_cases(id),
        state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected')),
        version INTEGER NOT NULL DEFAULT 1, requested_by INTEGER REFERENCES users(id),
        reviewed_by INTEGER REFERENCES users(id), reviewed_at TEXT, reason TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'v4_request')""")
    connection.execute("""CREATE TABLE IF NOT EXISTS case_relationships (
        first_id INTEGER NOT NULL REFERENCES incident_cases(id), second_id INTEGER NOT NULL REFERENCES incident_cases(id),
        reason TEXT NOT NULL, created_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL,
        PRIMARY KEY(first_id,second_id), CHECK(first_id < second_id))""")
    connection.execute("""CREATE TABLE IF NOT EXISTS demo_accounts (
        user_id INTEGER PRIMARY KEY REFERENCES users(id))""")
    # Only rows present during migration are grandfathered. Every subsequent create records a pending request.
    if not connection.execute("SELECT 1 FROM schema_meta WHERE key='v4_case_approval_migrated'").fetchone():
        connection.execute("""INSERT OR IGNORE INTO case_approvals(case_id,state,requested_by,source,reason)
            SELECT id,'approved',creator,'v3_migration','Retained case access' FROM incident_cases""")
        connection.execute("INSERT INTO schema_meta(key,value,updated_at) VALUES ('v4_case_approval_migrated','1',?)", (iso_now(),))


def approval(case_id):
    row = get_db().execute("SELECT * FROM case_approvals WHERE case_id=?", (case_id,)).fetchone()
    return dict(row) if row else {"case_id": case_id, "state": "pending", "version": 1, "source": "missing_review"}


def case_approved(case_id):
    """True when case approval is off or the case has been approved."""
    return not current_app.config["REQUIRE_CASE_APPROVAL"] or approval(case_id)["state"] == "approved"


def approved_cases_sql(alias):
    """SQL condition keeping the cases whose work has begun: all of them when approval is off, the approved ones when it
    is on. Deadline sweeps read it, so a case nobody may work yet (pending or rejected) sends no reminders."""
    if not current_app.config["REQUIRE_CASE_APPROVAL"]:
        return "1 = 1"
    return f"EXISTS (SELECT 1 FROM case_approvals approved WHERE approved.case_id = {alias}.id AND approved.state = 'approved')"


def can_review():
    return (current_user() or {}).get("role") in {"soc_manager", "admin"} and has_permission(current_user(), "cases.override")


def another_reviewer():
    """True when the team has an active manager or administrator other than the signed-in one; a client team's linked
    account does not count."""
    return (
        get_db()
        .execute(
            "SELECT 1 FROM users WHERE workspace_id = ? AND id != ? AND is_active = 1 AND delegate_of IS NULL AND role IN ('soc_manager', 'admin') LIMIT 1",
            (workspace_id(), actor_id()),
        )
        .fetchone()
        is not None
    )


def awaits_another_reviewer(review):
    """True when ``review`` is the signed-in manager's own pending request and another of the team's managers is there to
    approve it, so the approval route would refuse it as theirs."""
    return review.get("state") == "pending" and review.get("requested_by") == actor_id() and another_reviewer()


def selected_ids():
    """The one or two cases chosen in this session's investigation workspace, dropped when no longer visible, approved or related."""
    from .operational import case_visible

    identifiers = session.get("investigation_cases", [])
    user = current_user()
    if not user or not isinstance(identifiers, list) or not 1 <= len(identifiers) <= 2:
        return []
    if any(
        type(value) is not int or not 1 <= value <= 9223372036854775807 or not case_visible(value, user) or not case_approved(value) for value in identifiers
    ):
        session.pop("investigation_cases", None)
        return []
    if len(identifiers) == 2 and not related(*identifiers):
        session.pop("investigation_cases", None)
        return []
    return identifiers


def related(first, second):
    return get_db().execute("SELECT 1 FROM case_relationships WHERE first_id=? AND second_id=?", tuple(sorted((first, second)))).fetchone() is not None


def selection_scope_sql(alias="c"):
    """SQL condition and arguments limiting cases to the session's selection when investigation selection is required."""
    if not current_app.config["REQUIRE_INVESTIGATION_SELECTION"]:
        return "", []
    identifiers = selected_ids()
    return f" AND {alias}.id IN (" + (",".join("?" for _ in identifiers) or "NULL") + ")", identifiers


def guard_workspace():
    from .cases import _case_row

    policy = declared_policy()
    case_id = request_case_id()
    if not case_id or not current_user() or not _case_row(case_id):
        return None
    if request.method in policy.before_approval:
        return None
    if not case_approved(case_id):
        return error_response("CASE_APPROVAL_REQUIRED", "بانتظار اعتماد المدير؛ أعمال القضية مقفلة", 409)
    return None if policy.outside_selection else selection_refusal(case_id)


def selection_refusal(case_id):
    """The refusal for a case this session has not chosen into the investigation workspace while that choice is
    required, else None."""
    if current_app.config["REQUIRE_INVESTIGATION_SELECTION"] and case_id not in selected_ids():
        return error_response("CASE_SELECTION_REQUIRED", "اختر هذه القضية من صفحة القضايا قبل استخدام أدواتها", 403)
    return None


@autopsy_workspace_api.get("/api/investigation-selection")
@answers(200)
@require_permission("cases.read")
def selection_get():
    ids = selected_ids()
    rows = [
        dict(get_db().execute("SELECT id,reference,socify_case_title(title,title_en) AS title FROM incident_cases WHERE id=?", (value,)).fetchone())
        for value in ids
    ]
    return jsonify({"case_ids": ids, "items": rows, "required": current_app.config["REQUIRE_INVESTIGATION_SELECTION"]})


@autopsy_workspace_api.post("/api/investigation-selection")
@answers(200, 404, 409, 422)
@require_permission("cases.read")
@request_body(
    {"case_ids": array(identifier(), min_items=1, max_items=2, unique=True, description="One approved case, or two linked by a manager")},
    required=("case_ids",),
)
def selection_set():
    from .cases import _case_row

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "case_ids" not in data:
        return error_response("INVALID_SELECTION", "حدد قائمة القضايا فقط", 422)
    ids = data["case_ids"]
    if (
        not isinstance(ids, list)
        or not 1 <= len(ids) <= 2
        or any(type(value) is not int or not 1 <= value <= 9223372036854775807 for value in ids)
        or len(set(ids)) != len(ids)
    ):
        return error_response("INVALID_SELECTION", "اختر قضية واحدة أو قضيتين مرتبطتين فقط", 422)
    if any(not _case_row(value) for value in ids):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if any(not case_approved(value) for value in ids):
        return error_response("CASE_APPROVAL_REQUIRED", "اختر قضايا معتمدة فقط", 409)
    if len(ids) == 2 and not related(*ids):
        return error_response("CASES_NOT_RELATED", "يجب أن يعتمد المدير علاقة القضيتين أولًا", 422)
    session["investigation_cases"] = ids
    record_audit(get_db(), "selection_changed", "investigation", ids[0], details={"case_ids": ids})
    return selection_get()


@autopsy_workspace_api.post("/api/cases/<int:case_id>/approval")
@case_policy(before_approval=ANY_METHOD)
@answers(200, 403, 404, 409, 422)
@require_permission("cases.override")
@request_body(
    {
        "decision": text(choices=("approved", "rejected")),
        "version": integer(1, description="The approval request's version"),
        "reason": text(1000, min_length=3),
    },
    required=("decision", "version", "reason"),
)
def review_case(case_id):
    from .autopsy_domain import custody, text_value
    from .cases import _case_row, _history

    if not can_review():
        return error_response("PERMISSION_DENIED", "اعتماد القضية مخصص للمدير", 403)
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or not {"decision", "version", "reason"} <= data.keys()
        or not isinstance(data.get("decision"), str)
        or data["decision"] not in {"approved", "rejected"}
    ):
        return error_response("INVALID_REVIEW", "حدد قرار الاعتماد وإصداره وسببه", 422)
    if type(data["version"]) is not int or not isinstance(data["reason"], str) or not 3 <= len(data["reason"].strip()) <= 1000:
        return error_response("INVALID_REVIEW", "سبب القرار مطلوب مع إصدار صحيح", 422)
    try:
        data["reason"] = text_value(data["reason"], 1000, True)
    except ValueError as exc:
        return error_response("INVALID_REVIEW", public_error_message(exc, "بيانات المراجعة غير صالحة"), 422)
    with transaction():
        if not _case_row(case_id):
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        row = approval(case_id)
        if row["source"] == "missing_review" or row["state"] != "pending" or row["version"] != data["version"]:
            return error_response("REVIEW_CONFLICT", "سبق اتخاذ القرار أو تغير إصدار الطلب", 409)
        # A manager's own request is approved by another of the team's managers when there is one; a team with a single
        # manager may go on, and the record says the approval was the requester's own. Withdrawing one's own request by
        # rejecting it needs nobody else.
        self_approved = data["decision"] == "approved" and row.get("requested_by") == actor_id()
        if self_approved and another_reviewer():
            return error_response("CASE_SELF_REVIEW", "لا يعتمد صاحب الطلب طلبه؛ يراجعه مدير آخر في الفريق", 403)
        marker = {"self_approved": True} if self_approved else {}
        get_db().execute(
            "UPDATE case_approvals SET state=?,version=version+1,reviewed_by=?,reviewed_at=?,reason=? WHERE case_id=? AND version=?",
            (data["decision"], actor_id(), iso_now(), data["reason"].strip(), case_id, data["version"]),
        )
        _history(get_db(), case_id, "case_" + data["decision"], "pending", data["decision"], data["reason"].strip())
        custody(case_id, "case_" + data["decision"], {"reason": data["reason"].strip(), **marker})
        record_audit(get_db(), "review", "case", case_id, details={"decision": data["decision"], **marker})
    return jsonify(approval(case_id))


@autopsy_workspace_api.post("/api/cases/<int:case_id>/approval/request")
@case_policy(before_approval=ANY_METHOD)
@answers(200, 404, 409, 422)
@require_permission("cases.update")
@request_body({"version": integer(1, description="The refused request's version"), "reason": text(1000, min_length=3)}, required=("version", "reason"))
def request_approval_again(case_id):
    """Ask again after a rejection, with what changed as the reason: a rejected request is answered, not final, and the
    case's people (or a manager) may put the case back in front of the managers. Cancelling the case instead is a
    transition, open before approval too."""
    from .autopsy_domain import custody, text_value
    from .case_states import NO_NEW_WORK
    from .cases import _case_row, _history

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not {"version", "reason"} <= data.keys() or type(data["version"]) is not int or not isinstance(data["reason"], str):
        return error_response("INVALID_REVIEW", "حدد إصدار الطلب وسبب إعادته", 422)
    try:
        reason = text_value(data["reason"], 1000, True).strip()
    except ValueError as exc:
        return error_response("INVALID_REVIEW", public_error_message(exc, "بيانات الطلب غير صالحة"), 422)
    if len(reason) < 3:
        return error_response("INVALID_REVIEW", "حدد إصدار الطلب وسبب إعادته", 422)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] in NO_NEW_WORK:
            return error_response("CASE_CLOSED", "القضية منتهية؛ أعد فتحها قبل طلب اعتمادها", 409)
        row = approval(case_id)
        if row["source"] == "missing_review" or row["state"] != "rejected" or row["version"] != data["version"]:
            return error_response("REVIEW_CONFLICT", "يُعاد الطلب بعد رفضه فقط، وبإصداره الحالي", 409)
        get_db().execute(
            "UPDATE case_approvals SET state='pending',version=version+1,requested_by=?,reviewed_by=NULL,reviewed_at=NULL,reason=? WHERE case_id=? AND version=?",
            (actor_id(), reason, case_id, data["version"]),
        )
        _history(get_db(), case_id, "case_approval_requested", "rejected", "pending", reason)
        custody(case_id, "case_approval_requested", {"reason": reason})
        record_audit(get_db(), "case_approval_requested", "case", case_id)
    return jsonify(approval(case_id))


@autopsy_workspace_api.post("/api/cases/<int:case_id>/relationships")
@case_policy(before_approval=ANY_METHOD)
@answers(200, 403, 404, 409, 422)
@require_permission("cases.override")
@request_body(
    {"related_case_id": identifier(description="Another case of the team"), "reason": text(1000, min_length=3)}, required=("related_case_id", "reason")
)
def link_cases(case_id):
    from .autopsy_domain import text_value
    from .cases import _case_row

    if not can_review():
        return error_response("PERMISSION_DENIED", "ربط القضايا مخصص للمدير", 403)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "reason" not in data or type(data.get("related_case_id")) is not int:
        return error_response("INVALID_RELATIONSHIP", "حدد القضية المرتبطة والسبب", 422)
    target = data["related_case_id"]
    if target == case_id or not 1 <= target <= 9223372036854775807 or not isinstance(data["reason"], str) or not 3 <= len(data["reason"].strip()) <= 1000:
        return error_response("INVALID_RELATIONSHIP", "علاقة القضية أو سببها غير صالح", 422)
    try:
        data["reason"] = text_value(data["reason"], 1000, True)
    except ValueError as exc:
        return error_response("INVALID_RELATIONSHIP", public_error_message(exc, "علاقة السجلات غير صالحة"), 422)
    with transaction():
        if not _case_row(case_id) or not _case_row(target):
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if not case_approved(case_id) or not case_approved(target):
            return error_response("CASE_APPROVAL_REQUIRED", "اعتمد القضيتين قبل الربط", 409)
        get_db().execute(
            "INSERT OR IGNORE INTO case_relationships(first_id,second_id,reason,created_by,created_at) VALUES (?,?,?,?,?)",
            (*sorted((case_id, target)), data["reason"].strip(), actor_id(), iso_now()),
        )
        record_audit(get_db(), "case_linked", "case", case_id, details={"related_case_id": target, "reason": data["reason"].strip()})
    return jsonify({"linked": True})


def demo_enabled():
    return current_app.config["DEMO_MODE"] and current_app.config["ENV_NAME"] == "development"


@autopsy_workspace_api.get("/api/demo/accounts")
@answers(200)
@require_permission("cases.read")
def demo_accounts():
    if not demo_enabled() or not get_db().execute("SELECT 1 FROM demo_accounts WHERE user_id=?", (actor_id(),)).fetchone():
        return jsonify({"enabled": False, "items": []})
    rows = get_db().execute(
        "SELECT u.id,socify_user_name(u.name,u.name_ar,u.name_en) AS name,u.role FROM users u JOIN demo_accounts d ON d.user_id=u.id WHERE u.workspace_id=? AND u.is_active=1 ORDER BY u.id",
        (workspace_id(),),
    )
    return jsonify({"enabled": True, "items": [dict(row) for row in rows]})


@autopsy_workspace_api.post("/api/demo/switch")
@answers(200, 404, 422)
@require_permission("cases.read")
@request_body({"user_id": identifier(description="A registered demo account of the same team")}, required=("user_id",))
def demo_switch():
    import hashlib

    from .auth import _start_session

    if not demo_enabled() or not get_db().execute("SELECT 1 FROM demo_accounts WHERE user_id=?", (actor_id(),)).fetchone():
        return error_response("DEMO_DISABLED", "تبديل حساب التجربة غير متاح", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or type(data.get("user_id")) is not int or not 1 <= data["user_id"] <= 9223372036854775807:
        return error_response("INVALID_ACCOUNT", "حدد حساب تجربة صالح", 422)
    with transaction():
        user = (
            get_db()
            .execute(
                "SELECT u.* FROM users u JOIN demo_accounts d ON d.user_id=u.id WHERE u.id=? AND u.workspace_id=? AND u.is_active=1 AND NOT EXISTS(SELECT 1 FROM mfa_enrollments m WHERE m.user_id=u.id AND m.enabled=1)",
                (data["user_id"], workspace_id()),
            )
            .fetchone()
        )
        if not user:
            return error_response("ACCOUNT_UNAVAILABLE", "حساب التجربة غير متاح", 404)
        record_audit(get_db(), "demo_account_switch", "auth", data["user_id"])
        raw = session.get("session_id")
        if raw:
            get_db().execute("UPDATE auth_sessions SET revoked_at=? WHERE session_hash=?", (iso_now(), hashlib.sha256(raw.encode()).hexdigest()))
        result = _start_session(user)
    return jsonify(result)
