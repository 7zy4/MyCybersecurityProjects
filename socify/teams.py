import hashlib
import json
import secrets
import sqlite3
from datetime import timedelta

from flask import Blueprint, jsonify, request

from .api_contract import answers, array, integer, query, request_body, text
from .audit import record_audit
from .case_policy import case_policy
from .case_states import NO_NEW_WORK, SQL_NO_NEW_WORK
from .db import contains, get_db, inserted_id, transaction
from .operational import case_scope, case_visible
from .roles import TEAM_ROLES
from .security import actor_id, current_user, error_response, has_permission, login_required, require_permission, workspace_id
from .timeutils import iso_now, iso_stamp, utc_now
from .validation import ValidationError, public_error_message

teams_api = Blueprint("teams", __name__)


def allowed_roles():
    """Roles a team manager may give: every active role except the team administrator (socify.roles)."""
    return TEAM_ROLES


def manager():
    return (current_user() or {}).get("role") in {"admin", "soc_manager"}


DELEGATE_GRANT_MESSAGE = "سحب وصول حساب مرتبط لمدير الأمن السيبراني نفسه أو لمدير المزود"
HANDOFF_MESSAGE = "حدد بديلًا قبل سحب الوصول والمهام"


DELEGATE_TEAM_MESSAGE = "الحساب المرتبط لا يدعو أعضاء ولا يغير أدوارهم أو صلاحياتهم ولا يوقفهم؛ يتولى ذلك مدير الأمن السيبراني في الفريق"
DELEGATE_CREDENTIAL_MESSAGE = "الحساب المرتبط لا يصدر مفاتيح استقبال ولا ينشئ تكاملات استقبال أو يعدلها؛ يتولى ذلك مدير الأمن السيبراني في الفريق"
MANAGEMENT_ROLES = frozenset({"soc_manager", "admin"})


def withdraw_issued_invitations(user_id: int, connection: sqlite3.Connection | None = None) -> int:
    """Delete the unused team invitations a person issued. An invitation acts with its issuer's authority, so it ends
    with a credential event on them (password change or reset, MFA removal or reset, role change, deactivation) and with
    a linked account's grant; otherwise it would still create a permanent member after that authority is gone. Returns
    how many were withdrawn."""
    database = connection or get_db()
    return int(database.execute("DELETE FROM team_invitations WHERE created_by = ? AND consumed_at IS NULL", (user_id,)).rowcount)


def grant_team_administrator(email: str) -> int:
    """Server operator action (scripts.bootstrap_team): make an existing active account its team's administrator, only
    while that team has no active administrator. Unlocking or resetting a member's MFA needs ``users.manage``, which only
    an administrator holds, so a team whose first account was created as a manager had nobody to do it; this is the way
    out, and it never adds a second administrator behind an existing one's back (they promote members on the
    administration page). The account's sessions end so the role takes effect at the next sign-in; recorded in its team
    as a role change by the server operator. Runs in the caller's application context and transaction. Raises
    ValueError with the reason; returns the account id."""
    from .auth import end_person_sessions

    user = get_db().execute("SELECT id, workspace_id, role, is_active, delegate_of FROM users WHERE lower(email) = ?", (email.strip().lower(),)).fetchone()
    if user is None:
        raise ValueError("الحساب غير موجود في قاعدة البيانات المحددة؛ لن يُنشأ حساب بديل")
    if not user["is_active"] or user["delegate_of"] is not None:
        raise ValueError("الحساب معطل أو حساب مرتبط بمزود خدمة مدارة؛ لا يصبح مسؤول الفريق")
    if user["role"] == "admin":
        raise ValueError("الحساب مسؤول الفريق أصلًا")
    workspace = int(user["workspace_id"])
    if get_db().execute("SELECT 1 FROM users WHERE workspace_id = ? AND role = 'admin' AND is_active = 1 AND delegate_of IS NULL", (workspace,)).fetchone():
        raise ValueError("للفريق مسؤول فريق نشط؛ هو من يمنح دور مسؤول الفريق")
    get_db().execute("UPDATE users SET role = 'admin' WHERE id = ?", (user["id"],))
    get_db().execute("UPDATE workspace_memberships SET role = 'admin' WHERE workspace_id = ? AND user_id = ?", (workspace, user["id"]))
    ended = end_person_sessions(int(user["id"]), "role_changed")
    details = {"from": user["role"], "to": "admin", "origin": "local_server_administrator", "sessions_ended": ended}
    record_audit(get_db(), "role_change", "user", user["id"], details=details, workspace=workspace)
    return int(user["id"])


def delegate_persistence_refused(actor, message: str = DELEGATE_TEAM_MESSAGE):
    """A linked MSSP account lasts only as long as its provider's grant, so it may not create or change anything that
    would outlive the grant: an invitation, a member's role or activation, the team's role policy, a log source's ingest
    key or an alert intake integration (API tokens are refused for the same reason, socify.api_tokens). Those stay with
    the team's own managers. Returns the refusal, or None for anyone else. Every such endpoint applies it."""
    if (actor or {}).get("delegate_of"):
        return error_response("DELEGATE_ACCOUNT_MANAGED", message, 403)
    return None


PROMOTION_STEP_UP_MESSAGE = "ترقية إلى مدير: أدخل كلمة مرورك للمتابعة"
MANAGEMENT_STEP_UP_MESSAGE = "تغيير يمس صلاحيات الإدارة: أدخل كلمة مرورك للمتابعة"
INVITATION_STEP_UP_MESSAGE = "دعوة مدير: أدخل كلمة مرورك للمتابعة"


def member_change_needs_step_up(member, updates) -> bool:
    """A change that hands out or takes away management: promoting a member to manager or administrator, switching a
    manager or administrator back on, demoting one to another role, or switching one off. The acting manager confirms
    it with their password (socify.auth.step_up_refusal)."""
    active = bool(member["is_active"])
    promoted = updates.get("role") in MANAGEMENT_ROLES and updates.get("role") != member["role"]
    reactivated = updates.get("is_active") == 1 and not active and updates.get("role", member["role"]) in MANAGEMENT_ROLES
    demoted = "role" in updates and active and member["role"] in MANAGEMENT_ROLES and updates["role"] not in MANAGEMENT_ROLES
    switched_off = updates.get("is_active") == 0 and active and member["role"] in MANAGEMENT_ROLES
    return bool(promoted or reactivated or demoted or switched_off)


def removes_last_manager(member, updates, workspace: int, user_id: int) -> bool:
    """The change would leave the team with none of its own active managers or administrators (a linked account never
    counts, native_managers). Checked before any password is asked for, since an impossible change needs no
    confirmation, and again inside the write transaction on the account as it is."""
    if member["delegate_of"] is not None or not member["is_active"] or member["role"] not in MANAGEMENT_ROLES:
        return False
    if updates.get("role", member["role"]) in MANAGEMENT_ROLES and updates.get("is_active") != 0:
        return False
    return native_managers(workspace, excluding=user_id) < 1


def removes_last_admin(member, updates, workspace: int, user_id: int) -> bool:
    """The change would leave the team with no active administrator of its own: demoting or switching off the last one.
    Only an administrator manages accounts (users.manage), so a team left without one could never restore its own access.
    Checked before any password is asked for, and again inside the write transaction on the account as it is."""
    if member["delegate_of"] is not None or not member["is_active"] or member["role"] != "admin":
        return False
    if updates.get("role", "admin") == "admin" and updates.get("is_active") != 0:
        return False
    remaining = (
        get_db()
        .execute(
            "SELECT COUNT(*) FROM users WHERE workspace_id = ? AND is_active = 1 AND role = 'admin' AND delegate_of IS NULL AND id IS NOT ?",
            (workspace, user_id),
        )
        .fetchone()[0]
    )
    return int(remaining) < 1


def delegate_withdrawal_refused(member, actor) -> bool:
    """The team's own manager may withdraw a linked MSSP account at once; another linked account may not, since its
    authority comes from the same provider whose grant it would end. Every way of deactivating a member applies it."""
    return member["delegate_of"] is not None and bool((actor or {}).get("delegate_of"))


# Work counts only on a case that is still open work: a closed, cancelled, false-positive or archived case is history, so
# what a member did there never blocks their deactivation and a handoff never rewrites it.
OPEN_CASE = f"c.archived_at IS NULL AND c.status NOT IN {SQL_NO_NEW_WORK}"


def member_open_work(workspace: int, user_id: int) -> tuple[list, dict[str, int]]:
    """What a member still holds in the team's open cases: the cases to hand over (assigned, owned, or holding the
    member's open tasks, corrective actions or escalations) and a count of each kind of open work. A member who holds any
    of it is not deactivated without a handoff, through the team page or the administration page, so no live work is
    orphaned."""
    database = get_db()
    cases = database.execute(
        f"SELECT DISTINCT c.id FROM incident_cases c WHERE c.workspace_id = ? AND {OPEN_CASE} AND (c.assignee = ? OR EXISTS (SELECT 1 FROM case_tasks t WHERE t.case_id = c.id AND t.assignee = ? AND t.status NOT IN ('completed', 'reviewed')) OR EXISTS (SELECT 1 FROM autopsy_case_members m WHERE m.case_id = c.id AND m.user_id = ? AND m.responsibility = 'owner') OR EXISTS (SELECT 1 FROM autopsy_records r WHERE r.case_id = c.id AND ((r.kind = 'corrective' AND json_extract(r.payload, '$.owner_id') = ? AND json_extract(r.payload, '$.status') != 'validated') OR (r.kind = 'escalation' AND json_extract(r.payload, '$.to_user') = ? AND json_extract(r.payload, '$.status') IN ('raised', 'acknowledged'))))) ORDER BY c.id LIMIT 2001",  # nosec B608  # fixed SQL list
        (workspace, user_id, user_id, user_id, user_id, user_id),
    ).fetchall()

    def count(sql: str, *parameters) -> int:
        return int(database.execute(sql, (workspace, user_id, *parameters)).fetchone()[0])

    counts = {
        "open_cases": len(cases),
        "open_tasks": count(
            f"SELECT COUNT(*) FROM case_tasks t JOIN incident_cases c ON c.id = t.case_id WHERE c.workspace_id = ? AND t.assignee = ? AND t.status NOT IN ('completed', 'reviewed') AND {OPEN_CASE}"  # nosec B608  # fixed SQL list
        ),
        "open_assignments": count(
            f"SELECT COUNT(*) FROM team_log_assignments a JOIN incident_cases c ON c.id = a.case_id WHERE a.workspace_id = ? AND a.assignee = ? AND a.state != 'completed' AND {OPEN_CASE}"  # nosec B608  # fixed SQL list
        ),
        "open_corrective": count(
            f"SELECT COUNT(*) FROM autopsy_records r JOIN incident_cases c ON c.id = r.case_id WHERE c.workspace_id = ? AND r.kind = 'corrective' AND json_extract(r.payload, '$.owner_id') = ? AND json_extract(r.payload, '$.status') != 'validated' AND {OPEN_CASE}"  # nosec B608  # fixed SQL list
        ),
        "open_escalations": count(
            f"SELECT COUNT(*) FROM autopsy_records r JOIN incident_cases c ON c.id = r.case_id WHERE c.workspace_id = ? AND r.kind = 'escalation' AND json_extract(r.payload, '$.to_user') = ? AND json_extract(r.payload, '$.status') IN ('raised', 'acknowledged') AND {OPEN_CASE}"  # nosec B608  # fixed SQL list
        ),
    }
    return cases, counts


def native_manager_ids(workspace: int) -> list[int]:
    """The team's own active managers and admins (never a linked MSSP account): who must act on what a provider left."""
    return [
        int(row[0])
        for row in get_db().execute(
            "SELECT id FROM users WHERE workspace_id = ? AND is_active = 1 AND role IN ('soc_manager', 'admin') AND delegate_of IS NULL ORDER BY id",
            (workspace,),
        )
    ]


def native_managers(workspace: int, excluding: int | None = None) -> int:
    """Active managers and admins of a team who are its own members. A linked MSSP account never counts: it lasts only as
    long as the provider's grant, so a team kept managed only by one would be left with no manager once it is revoked."""
    return int(
        get_db()
        .execute(
            "SELECT COUNT(*) FROM users WHERE workspace_id = ? AND is_active = 1 AND role IN ('soc_manager', 'admin') AND delegate_of IS NULL AND id IS NOT ?",
            (workspace, excluding),
        )
        .fetchone()[0]
    )


DELEGATE_ROLE_MESSAGE = "دور الحساب المرتبط يحدده مزود الخدمة المدارة في صلاحيته، ويُغيَّر من هناك"


@teams_api.get("/api/team")
@answers(200, 403)
@login_required
def team_detail():
    from .mssp import affiliations
    from .security import effective_permissions

    # Everyone in the team sees its active members by name and role, to pick colleagues in forms. Addresses, former
    # members and the team's role policy are account administration: for those who hold users.read only.
    directory = has_permission(current_user(), "users.read")
    rows = (
        get_db()
        .execute(
            "SELECT id, socify_user_name(name,name_ar,name_en) AS name, email, role, is_active, delegate_of FROM users WHERE workspace_id = ?"
            + ("" if directory else " AND is_active = 1")
            + " ORDER BY id",
            (workspace_id(),),
        )
        .fetchall()
    )
    providers = affiliations([row["id"] for row in rows if row["delegate_of"] is not None])
    members = []
    for row in rows:
        member = {key: row[key] for key in ("id", "name", "email", "role", "is_active")}
        # A linked MSSP account has a placeholder address nobody can receive mail at; show whom it acts for instead.
        member["is_delegate"] = row["delegate_of"] is not None
        if member["is_delegate"]:
            member["email"] = None
            member["provider_name"] = providers.get(row["id"])
        if not directory:
            member["email"] = None
        members.append(member)
    roles = []
    for role in sorted(allowed_roles()) if directory else ():
        available = effective_permissions({"role": role})
        policy = get_db().execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (workspace_id(), role)).fetchone()
        roles.append(
            {"role": role, "permissions": sorted(set(json.loads(policy[0])) & available) if policy else sorted(available), "available": sorted(available)}
        )
    scope = "" if manager() else " AND a.assignee = ?"
    args: list[object] = [workspace_id()] if manager() else [workspace_id(), actor_id()]
    membership, parameters = case_scope(current_user() or {})
    scope += membership
    args.extend(parameters)
    from .autopsy_workspace import selection_scope_sql

    selected_scope, selected_args = selection_scope_sql()
    scope += selected_scope
    args.extend(selected_args)
    assignments = [
        dict(row)
        for row in get_db()
        .execute(
            f"SELECT a.*, t.status AS task_status, socify_user_name(u.name,u.name_ar,u.name_en) AS assignee_name, c.reference, socify_case_title(c.title, c.title_en) AS case_title, j.filename FROM team_log_assignments a JOIN case_tasks t ON t.id = a.task_id JOIN users u ON u.id = a.assignee JOIN incident_cases c ON c.id = a.case_id JOIN ingestion_jobs j ON j.id = a.job_id WHERE a.workspace_id = ?{scope} ORDER BY a.id DESC LIMIT 100",
            args,
        )
        .fetchall()
    ]
    if not has_permission(current_user(), "cases.read"):
        assignments = []
    from .autopsy_pipeline import job_visible

    assignments = [assignment for assignment in assignments if job_visible(assignment["job_id"])]
    # can_manage covers the team's work (assignments, handoffs); its membership (invitations, roles, role policy,
    # deactivation) is for the team's own managers only, never a linked MSSP account (delegate_persistence_refused).
    can_members = manager() and delegate_persistence_refused(current_user()) is None
    return jsonify({"members": members, "roles": roles, "assignments": assignments, "can_manage": manager(), "can_manage_members": can_members})


@teams_api.get("/api/team/assignments")
@answers(200, 422)
@query(
    {
        "q": text(200, description="Literal text in the task or case"),
        "status": text(choices=("", "pending", "in_progress", "completed", "reviewed")),
        "scope": text(choices=("me", "team"), default="me", description="team is for managers; anyone else sees their own"),
        "page": integer(1, 1000000, default=1),
    }
)
@require_permission("cases.read")
def list_assignments():
    query = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    scope = request.args.get("scope", "me")
    page_text = request.args.get("page", "1")
    if len(query) > 200 or status not in {"", "pending", "in_progress", "completed", "reviewed"} or scope not in {"me", "team"}:
        return error_response("INVALID_TASK_FILTER", "حدد مرشحات المهام الصحيحة", 422)
    if len(page_text) > 7 or not page_text.isascii() or not page_text.isdecimal() or not 1 <= int(page_text) <= 1000000:
        return error_response("INVALID_TASK_FILTER", "حدد صفحة صحيحة", 422)
    page, page_size = int(page_text), 25
    where = "a.workspace_id = ? AND c.archived_at IS NULL"
    args: list[object] = [workspace_id()]
    if scope == "me" or not manager():
        where += " AND a.assignee = ?"
        args.append(actor_id())
    from .autopsy_workspace import selection_scope_sql

    membership, parameters = case_scope(current_user() or {})
    selection, selected = selection_scope_sql()
    where += membership + selection
    args.extend([*parameters, *selected])
    if not manager():
        where += " AND (NOT EXISTS (SELECT 1 FROM autopsy_batch_access b WHERE b.job_id=j.id AND b.restricted=1) OR j.created_by=? OR EXISTS (SELECT 1 FROM autopsy_batch_members m WHERE m.job_id=j.id AND m.user_id=?))"
        args.extend([actor_id(), actor_id()])
    if status:
        where += " AND t.status = ?"
        args.append(status)
    if query:
        value = contains(query.lower())
        where += (
            " AND ("
            + " OR ".join(f"LOWER({field}) LIKE ? ESCAPE '\\'" for field in ("a.instructions", "c.title", "c.title_en", "c.reference", "j.filename"))
            + ")"
        )
        args.extend([value] * 5)
    source = "FROM team_log_assignments a JOIN case_tasks t ON t.id=a.task_id JOIN users u ON u.id=a.assignee JOIN incident_cases c ON c.id=a.case_id JOIN ingestion_jobs j ON j.id=a.job_id"
    total = get_db().execute(f"SELECT COUNT(*) {source} WHERE {where}", args).fetchone()[0]
    rows = (
        get_db()
        .execute(
            f"SELECT a.*, t.status AS task_status, c.status AS case_status, c.reference, socify_case_title(c.title, c.title_en) AS case_title, j.filename, socify_user_name(u.name,u.name_ar,u.name_en) AS assignee_name {source} WHERE {where} ORDER BY a.id DESC LIMIT ? OFFSET ?",
            [*args, page_size, (page - 1) * page_size],
        )
        .fetchall()
    )
    items = []
    for row in rows:
        item = dict(row)
        item["can_update"] = bool(
            has_permission(current_user(), "cases.update") and row["case_status"] != "closed" and (manager() or row["assignee"] == actor_id())
        )
        items.append(item)
    return jsonify({"items": items, "total": total, "page": page, "page_size": page_size})


@teams_api.post("/api/team/invitations")
@answers(201, 403, 422, 429)
@login_required
@request_body(
    {
        "email": text(254, format="email"),
        "role": text(choices=TEAM_ROLES),
        "current_password": text(72, description="The inviting manager's own password, needed to invite a manager"),
    },
    required=("email", "role"),
)
def invite_member():
    from .auth import re_email, step_up_refusal

    if not manager():
        return error_response("PERMISSION_DENIED", "إدارة الدعوات للمدير فقط", 403)
    refused = delegate_persistence_refused(current_user())
    if refused is not None:
        return refused
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("email"), str)
        or not re_email(data["email"])
        or not isinstance(data.get("role"), str)
        or data["role"] not in allowed_roles()
    ):
        return error_response("INVALID_INVITATION_REQUEST", "حدد البريد والدور المسموح", 422)
    if data["role"] in MANAGEMENT_ROLES:
        # An invitation as manager hands out management as a promotion does, so it is confirmed the same way.
        refused = step_up_refusal(current_user() or {}, data.get("current_password"), INVITATION_STEP_UP_MESSAGE)
        if refused is not None:
            return refused
    email = data["email"].strip().lower()
    token = secrets.token_urlsafe(32)
    now = utc_now()
    expires = iso_stamp(now + timedelta(days=1))
    with transaction():
        # One live invitation per address: a new link (another role, a lost message) ends the earlier ones.
        get_db().execute(
            "UPDATE team_invitations SET expires_at = ? WHERE workspace_id = ? AND email = ? AND consumed_at IS NULL AND expires_at > ?",
            (iso_now(), workspace_id(), email, iso_now()),
        )
        get_db().execute(
            "INSERT INTO team_invitations (workspace_id, email, role, token_hash, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (workspace_id(), email, data["role"], hashlib.sha256(token.encode()).hexdigest(), actor_id(), expires),
        )
        record_audit(get_db(), "invite", "team", workspace_id(), details={"role": data["role"], "email": email})
    return jsonify({"invitation_token": token, "expires_at": expires}), 201


@teams_api.patch("/api/team/members/<int:user_id>")
@answers(200, 403, 404, 409, 422, 429)
@login_required
@request_body(
    {
        "role": text(choices=TEAM_ROLES),
        "current_password": text(72, description="The acting manager's own password, needed to promote to or demote from manager"),
    },
    required=("role",),
)
def change_member(user_id):
    if not manager():
        return error_response("PERMISSION_DENIED", "تغيير الأدوار للمدير فقط", 403)
    from .auth import end_person_sessions, step_up_refusal

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("role"), str) or data["role"] not in allowed_roles():
        return error_response("INVALID_ROLE", "الدور غير مسموح", 422)
    member_query = "SELECT role, is_active, delegate_of FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1"
    before = get_db().execute(member_query, (user_id, workspace_id())).fetchone()
    verified = False
    message = PROMOTION_STEP_UP_MESSAGE if data["role"] in MANAGEMENT_ROLES else MANAGEMENT_STEP_UP_MESSAGE
    if before is not None and before["delegate_of"] is None and before["role"] != "admin":
        refused = delegate_persistence_refused(current_user())
        if refused is None and removes_last_manager(before, {"role": data["role"]}, workspace_id(), user_id):
            refused = error_response("LAST_MANAGER", "لا يمكن إزالة آخر مدير", 409)
        if refused is None and member_change_needs_step_up(before, {"role": data["role"]}):
            # Promoting a member to manager, or a manager to another role, is confirmed with the acting manager's
            # password, before the write transaction.
            refused = step_up_refusal(current_user() or {}, data.get("current_password"), message)
            verified = refused is None
        if refused is not None:
            return refused
    with transaction():
        member = get_db().execute(member_query, (user_id, workspace_id())).fetchone()
        if not member or member["role"] == "admin":
            return error_response("MEMBER_NOT_FOUND", "العضو غير متاح", 404)
        if member["delegate_of"] is not None:
            return error_response("DELEGATE_ROLE_MANAGED", DELEGATE_ROLE_MESSAGE, 409)
        refused = delegate_persistence_refused(current_user())
        if refused is not None:
            return refused
        if member["role"] == data["role"]:
            # The member already holds the role (a form left open while another manager changed it): nothing changes,
            # so no session ends, no token or invitation is withdrawn and no role change is recorded.
            return jsonify({"updated": False})
        if removes_last_manager(member, {"role": data["role"]}, workspace_id(), user_id):
            return error_response("LAST_MANAGER", "لا يمكن إزالة آخر مدير", 409)
        if member_change_needs_step_up(member, {"role": data["role"]}) and not verified:
            return error_response("REAUTHENTICATION_REQUIRED", message, 403)
        get_db().execute("UPDATE users SET role = ? WHERE id = ?", (data["role"], user_id))
        get_db().execute("UPDATE workspace_memberships SET role = ? WHERE workspace_id = ? AND user_id = ?", (data["role"], workspace_id(), user_id))
        # Sessions opened under the old role end, with the person's linked accounts in client teams, and a demoted
        # manager's API tokens end with the management role they relied on.
        end_person_sessions(user_id, "role_changed")
        if data["role"] not in MANAGEMENT_ROLES:
            from .api_tokens import revoke_person_tokens

            revoke_person_tokens(user_id, "role_changed")
        details: dict[str, object] = {"from": member["role"], "to": data["role"]}
        # Invitations the person issued end when they leave the management roles that let them invite; a move between
        # those roles (manager to administrator or back) keeps them.
        withdrawn = withdraw_issued_invitations(user_id) if data["role"] not in MANAGEMENT_ROLES else 0
        if withdrawn:
            details["invitations_withdrawn"] = withdrawn
        record_audit(get_db(), "role_change", "user", user_id, details=details)
    return jsonify({"updated": True})


@teams_api.put("/api/team/roles/<role>")
@answers(200, 403, 422)
@login_required
@request_body(
    {"permissions": array(text(), description="The permissions the role keeps in this team, within the role's own")},
    required=("permissions",),
)
def role_policy(role):
    from .security import effective_permissions

    if not manager():
        return error_response("PERMISSION_DENIED", "إدارة الصلاحيات للمدير فقط", 403)
    refused = delegate_persistence_refused(current_user())
    if refused is not None:
        return refused
    data = request.get_json(silent=True)
    permissions = data.get("permissions") if isinstance(data, dict) else None
    if (
        role not in allowed_roles() - {"soc_manager"}
        or not isinstance(permissions, list)
        or any(not isinstance(value, str) for value in permissions)
        or not set(permissions).issubset(effective_permissions({"role": role}))
    ):
        return error_response("INVALID_ROLE_POLICY", "اختر صلاحيات ضمن حدود الدور الأساسية", 422)
    with transaction():
        get_db().execute(
            "INSERT INTO team_role_permissions (workspace_id, role, permissions) VALUES (?, ?, ?) ON CONFLICT(workspace_id, role) DO UPDATE SET permissions = excluded.permissions",
            (workspace_id(), role, json.dumps(sorted(set(permissions)))),
        )
        record_audit(get_db(), "permissions_change", "team_role", role, details={"permissions": permissions})
    return jsonify({"updated": True})


@teams_api.post("/api/team/assignments")
@case_policy(case_from="body")
@answers(200, 201, 403, 409, 422)
@login_required
@request_body(
    {
        "job_id": integer(description="A completed import of the case"),
        "case_id": integer(description="The case the import belongs to"),
        "assignee": integer(description="An active member of the team"),
        "instructions": text(2000, min_length=3, description="Surrounding spaces are ignored"),
    },
    required=("job_id", "case_id", "assignee", "instructions"),
)
def assign_logs():
    from .cases import _case_row, _history
    from .ingestion import _job_access

    if not manager():
        return error_response("PERMISSION_DENIED", "إسناد السجلات للمدير فقط", 403)
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or any(type(data.get(key)) is not int for key in ("job_id", "case_id", "assignee"))
        or not isinstance(data.get("instructions"), str)
        or not 3 <= len(data["instructions"].strip()) <= 2000
    ):
        return error_response("INVALID_ASSIGNMENT", "حدد الاستيراد والقضية والعضو والتعليمات", 422)
    case, job = _case_row(data["case_id"]), _job_access(data["job_id"])
    member = (
        get_db()
        .execute("SELECT id, role, workspace_id FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1", (data["assignee"], workspace_id()))
        .fetchone()
    )
    # Any team role may take the work its permissions allow (checked below); the role list is not repeated here.
    if not case or not job or not member or member["role"] not in allowed_roles():
        return error_response("ASSIGNMENT_SCOPE_INVALID", "اختر قضية واستيرادًا مشتركين وعضوًا من الفريق", 422)
    if job["case_id"] != case["id"]:
        return error_response("ASSIGNMENT_SCOPE_INVALID", "دفعة السجلات تابعة لقضية أخرى", 422)
    if job["status"] not in {"completed", "completed_with_errors"} or case["status"] in NO_NEW_WORK:
        return error_response("ASSIGNMENT_NOT_READY", "يلزم استيراد مكتمل وقضية مفتوحة", 409)
    policy = get_db().execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (workspace_id(), member["role"])).fetchone()
    principal = dict(member)
    if policy:
        principal["role_permissions"] = json.loads(policy[0])
    if not all(has_permission(principal, permission) for permission in ("cases.read", "cases.update", "events.read")):
        return error_response("ASSIGNEE_PERMISSION_REQUIRED", "العضو لا يملك صلاحية تنفيذ مهام التحقيق", 422)
    missing = (
        get_db()
        .execute(
            "SELECT 1 FROM security_events e WHERE e.workspace_id = ? AND e.idempotency_key LIKE ? AND NOT EXISTS (SELECT 1 FROM case_events ce WHERE ce.case_id = ? AND ce.event_id = e.id) LIMIT 1",
            (workspace_id(), f"import:{job['content_hash']}:%", case["id"]),
        )
        .fetchone()
    )
    if missing:
        return error_response("CASE_LOGS_REQUIRED", "اربط سجلات الاستيراد بالقضية أولًا", 409)
    with transaction():
        if get_db().execute("SELECT status FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0] in NO_NEW_WORK:
            return error_response("ASSIGNMENT_NOT_READY", "القضية مغلقة", 409)
        from .autopsy_pipeline import job_visible

        if not job_visible(job["id"], principal):
            return error_response("ASSIGNEE_BATCH_ACCESS_REQUIRED", "العضو لا يستطيع فتح الدفعة. أضفه من إدارة الدفعة ثم أعد الإسناد", 422)
        duplicate = (
            get_db()
            .execute(
                "SELECT id FROM team_log_assignments WHERE workspace_id = ? AND job_id = ? AND case_id = ? AND assignee = ?",
                (workspace_id(), job["id"], case["id"], data["assignee"]),
            )
            .fetchone()
        )
        if duplicate:
            return jsonify({"id": duplicate["id"], "duplicate": True})
        get_db().execute(
            "INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'investigator', ?, ?) ON CONFLICT(case_id, user_id) DO NOTHING",
            (case["id"], data["assignee"], actor_id(), iso_now()),
        )
        task = get_db().execute(
            "INSERT INTO case_tasks (case_id, title, required, status, assignee, created_at) VALUES (?, ?, 1, 'pending', ?, ?)",
            (case["id"], data["instructions"].strip()[:255], data["assignee"], iso_now()),
        )
        assignment = get_db().execute(
            "INSERT INTO team_log_assignments (workspace_id, job_id, case_id, task_id, assignee, assigned_by, instructions, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (workspace_id(), job["id"], case["id"], inserted_id(task), data["assignee"], actor_id(), data["instructions"].strip(), iso_now()),
        )
        identifier = inserted_id(assignment)
        _history(get_db(), case["id"], "logs_assigned", None, {"assignment_id": identifier, "assignee": data["assignee"], "job_id": job["id"]})
        record_audit(get_db(), "assign", "team_logs", identifier, details={"case_id": case["id"], "assignee": data["assignee"]})
        from .notifications import notify

        notify([data["assignee"]], "batch_assigned", workspace=workspace_id(), case_id=int(case["id"]), actor=actor_id())
    return jsonify({"id": identifier}), 201


@teams_api.patch("/api/team/assignments/<int:assignment_id>")
# The assignee may see only the batch the work is on; the view checks that batch itself (job_visible), as it always has.
@case_policy(case_from="assignment", batch_member=("PATCH",))
@answers(200, 403, 404, 409, 422)
@login_required
@request_body(
    {
        "status": text(choices=("in_progress", "completed")),
        "expected_status": text(description="The task status the person saw; refused with 409 TASK_CHANGED when it has changed since"),
    },
    required=("status",),
)
def update_assignment(assignment_id):
    if not has_permission(current_user(), "cases.update"):
        return error_response("PERMISSION_DENIED", "الدور لا يسمح بتحديث مهام التحقيق", 403)
    data = request.get_json(silent=True)
    status = data.get("status") if isinstance(data, dict) else None
    if not isinstance(status, str) or status not in {"in_progress", "completed"}:
        return error_response("INVALID_ASSIGNMENT_STATE", "حالة المهمة غير صالحة", 422)
    return update_assignment_status(assignment_id, status, data.get("expected_status") if isinstance(data, dict) else None)


def update_assignment_status(assignment_id, status, expected_status=None):
    from .cases import _history, task_status_change

    with transaction():
        row = (
            get_db()
            .execute(
                "SELECT a.*, c.status AS case_status, c.version AS case_version, t.status AS task_status FROM team_log_assignments a JOIN incident_cases c ON c.id = a.case_id JOIN case_tasks t ON t.id=a.task_id WHERE a.id = ? AND a.workspace_id = ?",
                (assignment_id, workspace_id()),
            )
            .fetchone()
        )
        if not row or not manager() and row["assignee"] != actor_id():
            return error_response("ASSIGNMENT_NOT_FOUND", "المهمة غير موجودة", 404)
        if status in {"reviewed", "pending"} and not manager():
            # The assignee starts and completes the work; reviewing it or sending it back is the manager's decision.
            return error_response("PERMISSION_DENIED", "مراجعة المهمة وإعادة فتحها للمدير", 403)
        if not case_visible(row["case_id"], current_user() or {}):
            return error_response("ASSIGNMENT_NOT_FOUND", "المهمة غير متاحة بعد سحب عضوية القضية", 404)
        from .autopsy_pipeline import job_visible

        if not job_visible(row["job_id"]):
            return error_response("ASSIGNMENT_NOT_FOUND", "دفعة المهمة غير متاحة", 404)
        if row["case_status"] == "closed":
            return error_response("CASE_CLOSED", "المهمة مقفلة مع القضية", 409)
        if status == row["task_status"]:
            return jsonify(
                {"id": row["task_id"], "status": status, "updated": False, "case_version_before": row["case_version"], "case_version": row["case_version"]}
            )
        if expected_status is not None and expected_status != row["task_status"]:
            return error_response("TASK_CHANGED", "تغيرت المهمة. حدّث القائمة قبل المتابعة", 409)
        # The task follows the same review rules as any other (socify.cases.task_status_change).
        task = get_db().execute("SELECT * FROM case_tasks WHERE id = ?", (row["task_id"],)).fetchone()
        refusal, changes, marker = task_status_change(task, status)
        if refusal is not None:
            return refusal
        completed = status in {"completed", "reviewed"}
        # The assignment shows the task's own completion time (a review keeps the time the work was completed).
        completed_at = changes.get("completed_at", task["completed_at"]) if completed else None
        get_db().execute(f"UPDATE case_tasks SET {', '.join(f'{column} = ?' for column in changes)} WHERE id = ?", (*changes.values(), row["task_id"]))
        get_db().execute(
            "UPDATE team_log_assignments SET state = ?, completed_at = ? WHERE id = ?",
            ("completed" if completed else "assigned" if status == "pending" else status, completed_at, assignment_id),
        )
        _history(get_db(), row["case_id"], "assigned_logs_updated", None, {"assignment_id": assignment_id, "status": status})
        record_audit(get_db(), "update", "team_logs", assignment_id, details={"status": status, "case_id": row["case_id"], **marker})
        version = get_db().execute("SELECT version FROM incident_cases WHERE id=?", (row["case_id"],)).fetchone()[0]
    return jsonify({"id": row["task_id"], "status": status, "updated": True, "case_version_before": row["case_version"], "case_version": version})


@teams_api.post("/api/team/members/<int:user_id>/deactivate")
@answers(200, 403, 404, 409, 422, 429)
@login_required
@request_body(
    {
        "handoff_to": integer(nullable=True, description="Another member who takes over the open work"),
        "reason": text(1000, min_length=1, description="Surrounding spaces are ignored"),
        "current_password": text(72, description="The acting manager's own password, needed to switch a manager off"),
    },
    required=("reason",),
)
def deactivate_member(user_id: int):
    from .autopsy_domain import custody, text_value

    if not manager():
        return error_response("PERMISSION_DENIED", "إيقاف عضو وتسليم مسؤولياته للمدير فقط", 403)
    from .auth import end_person_sessions, step_up_refusal

    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict):
            raise ValidationError("حدد سبب الإيقاف والبديل إن كانت هناك مسؤوليات")
        reason = text_value(data.get("reason"), 1000, True)
        target = data.get("handoff_to")
        if target is not None and (type(target) is not int or target == user_id):
            raise ValidationError("حدد عضوًا آخر لتسليم المسؤوليات")
    except ValueError as exc:
        return error_response("INVALID_HANDOFF", public_error_message(exc, "تحقق من أعضاء التسليم والمسؤوليات"), 422)
    if user_id == actor_id():
        # Nobody switches off the session they are using; another manager does it, with a handoff.
        return error_response("SELF_DISABLE_DENIED", "لا يمكن تعطيل حساب الجلسة الحالية", 409)
    member_query = "SELECT id, role, is_active, delegate_of FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1"
    before = get_db().execute(member_query, (user_id, workspace_id())).fetchone()
    verified = False
    if before is not None and before["delegate_of"] is None and before["role"] != "admin":
        refused = delegate_persistence_refused(current_user())
        if refused is None and removes_last_manager(before, {"is_active": 0}, workspace_id(), user_id):
            # An impossible change is refused before any password is asked for.
            refused = error_response("LAST_MANAGER", "لا يمكن إيقاف آخر مدير", 409)
        if refused is None and member_change_needs_step_up(before, {"is_active": 0}):
            # Switching off a manager is confirmed with the acting manager's password, before the write transaction.
            refused = step_up_refusal(current_user() or {}, data.get("current_password"), "إيقاف مدير: أدخل كلمة مرورك للمتابعة")
            verified = refused is None
        if refused is not None:
            return refused
    with transaction():
        member = get_db().execute(member_query, (user_id, workspace_id())).fetchone()
        if not member or member["role"] == "admin":
            return error_response("MEMBER_NOT_FOUND", "العضو غير متاح", 404)
        if delegate_withdrawal_refused(member, current_user()):
            return error_response("DELEGATE_GRANT_MANAGED", DELEGATE_GRANT_MESSAGE, 403)
        if member["delegate_of"] is None:
            # A linked account never switches off one of the team's own members (it would outlast the grant).
            refused = delegate_persistence_refused(current_user())
            if refused is not None:
                return refused
            if member_change_needs_step_up(member, {"is_active": 0}) and not verified:
                return error_response("REAUTHENTICATION_REQUIRED", "إيقاف مدير: أدخل كلمة مرورك للمتابعة", 403)
        if removes_last_manager(member, {"is_active": 0}, workspace_id(), user_id):
            return error_response("LAST_MANAGER", "لا يمكن إيقاف آخر مدير", 409)
        cases, open_work = member_open_work(workspace_id(), user_id)
        if len(cases) > 2000:
            return error_response("HANDOFF_TOO_LARGE", "انقل المسؤوليات على دفعات قبل إيقاف العضو", 409)
        if any(open_work.values()) and target is None:
            return error_response("HANDOFF_REQUIRED", HANDOFF_MESSAGE, 409, open_work)
        if target is not None:
            replacement = (
                get_db()
                .execute("SELECT id, role, workspace_id FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1", (target, workspace_id()))
                .fetchone()
            )
            if not replacement:
                return error_response("HANDOFF_MEMBER_NOT_FOUND", "البديل غير متاح", 422)
            principal = dict(replacement)
            policy = (
                get_db()
                .execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (workspace_id(), replacement["role"]))
                .fetchone()
            )
            if policy:
                principal["role_permissions"] = json.loads(policy[0])
            if not has_permission(principal, "cases.read") or not has_permission(principal, "cases.update"):
                return error_response("HANDOFF_PERMISSION_REQUIRED", "البديل يحتاج صلاحية قراءة القضية وتحديثها", 422)
            duplicate = (
                get_db()
                .execute(
                    "SELECT 1 FROM team_log_assignments a JOIN team_log_assignments b ON a.workspace_id = b.workspace_id AND a.job_id = b.job_id AND a.case_id = b.case_id WHERE a.workspace_id = ? AND a.assignee = ? AND b.assignee = ? AND a.state != 'completed' LIMIT 1",
                    (workspace_id(), user_id, target),
                )
                .fetchone()
            )
            if duplicate:
                return error_response("HANDOFF_ASSIGNMENT_CONFLICT", "البديل لديه إسناد لهذه الدفعة؛ اختر بديلًا آخر أو عالج الإسناد الحالي أولًا", 409)
            from .cases import set_case_owner

            for case in cases:
                # The replacement owns the cases the member was assigned; in the others (the member's open tasks,
                # corrective actions or escalations only) they join as an investigator, so no case gets a second owner.
                if get_db().execute("SELECT 1 FROM incident_cases WHERE id = ? AND assignee = ?", (case["id"], user_id)).fetchone():
                    set_case_owner(get_db(), case["id"], target, actor_id(), iso_now())
                else:
                    get_db().execute(
                        "INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'investigator', ?, ?) ON CONFLICT(case_id, user_id) DO NOTHING",
                        (case["id"], target, actor_id(), iso_now()),
                    )
                get_db().execute(
                    "UPDATE incident_cases SET assignee = CASE WHEN assignee = ? THEN ? ELSE assignee END WHERE id = ?", (user_id, target, case["id"])
                )
                get_db().execute(
                    "UPDATE case_tasks SET assignee = ? WHERE case_id = ? AND assignee = ? AND status NOT IN ('completed', 'reviewed')",
                    (target, case["id"], user_id),
                )
                custody(case["id"], "member_responsibilities_handed_off", {"from": user_id, "to": target, "reason": reason})
                get_db().execute(
                    "INSERT OR IGNORE INTO autopsy_batch_members(job_id,user_id) SELECT j.id,? FROM ingestion_jobs j JOIN autopsy_batch_access a ON a.job_id=j.id AND a.restricted=1 WHERE j.case_id=? AND (j.created_by=? OR EXISTS (SELECT 1 FROM autopsy_batch_members m WHERE m.job_id=j.id AND m.user_id=?))",
                    (target, case["id"], user_id, user_id),
                )
                handoff_records(case["id"], user_id, target, reason)
            get_db().execute(
                f"UPDATE team_log_assignments SET assignee = ? WHERE workspace_id = ? AND assignee = ? AND state != 'completed' AND case_id IN (SELECT c.id FROM incident_cases c WHERE {OPEN_CASE})",  # nosec B608  # fixed SQL list
                (target, workspace_id(), user_id),
            )
        grants_ended = 0
        if member["delegate_of"] is not None:
            from .mssp import revoke_delegate

            # Same effect as the provider revoking: the grant ends, recorded in both teams, so neither view keeps a
            # grant for an account that can no longer act.
            grants_ended = revoke_delegate(user_id, actor_id(), reason)
        else:
            from .mssp import revoke_member_grants

            # A provider member leaving their home team leaves every client too: no linked account outlives its owner.
            grants_ended = revoke_member_grants(user_id, actor_id(), reason)
        get_db().execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_id,))
        end_person_sessions(user_id, "deactivated")
        from .api_tokens import revoke_person_tokens

        revoke_person_tokens(user_id, "deactivated")
        from .mssp import withdraw_case_connector_keys

        details = {"handoff_to": target, "reason": reason, "cases": len(cases)}
        if member["delegate_of"] is not None or grants_ended:
            details["grants_revoked"] = grants_ended
        # What acted with the member's own authority ends with it: the invitations they issued and the ingest keys they
        # issued through a case's SIEM connector. The team's log source keys and intake secrets stay (team assets).
        withdrawn = {
            "invitations_withdrawn": withdraw_issued_invitations(user_id),
            "ingest_keys_withdrawn": withdraw_case_connector_keys(user_id, workspace_id()),
        }
        details.update({key: count for key, count in withdrawn.items() if count})
        record_audit(get_db(), "deactivate", "user", user_id, details=details)
    return jsonify({"deactivated": True, "handoff_to": target, "cases_transferred": len(cases), "grants_revoked": grants_ended})


@teams_api.post("/api/cases/<int:case_id>/handoff")
@answers(200, 403, 404, 409, 422)
@login_required
@request_body(
    {
        "from_user": integer(1, description="The case member handing the work over"),
        "to_user": integer(1, description="The member taking it; not from_user"),
        "version": integer(1, description="The case's current version"),
        "reason": text(1000, min_length=1, description="Surrounding spaces are ignored"),
    },
    required=("from_user", "to_user", "version", "reason"),
)
def shift_handoff(case_id: int):
    from .autopsy_domain import custody, member_has_open_work, text_value, touch_case
    from .cases import _case_row, set_case_owner

    if not manager() or not all(has_permission(current_user(), permission) for permission in ("cases.update", "cases.assign")):
        return error_response("PERMISSION_DENIED", "تسليم المناوبة للمدير المخول فقط", 403)
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict) or not {"from_user", "to_user", "version", "reason"} <= data.keys():
            raise ValidationError("حدد المسؤول السابق والبديل والإصدار والسبب")
        source, target = data["from_user"], data["to_user"]
        if any(type(item) is not int or item < 1 for item in (source, target, data["version"])) or source == target:
            raise ValidationError("حدد عضوين مختلفين وإصدارًا صالحًا")
        reason = text_value(data["reason"], 1000, True)
    except ValueError as exc:
        return error_response("INVALID_HANDOFF", public_error_message(exc, "تحقق من أعضاء التسليم والمسؤوليات"), 422)
    with transaction():
        case = _case_row(case_id)
        if not case:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["version"] != data["version"]:
            return error_response("VERSION_CONFLICT", "تغيرت القضية؛ حدث الصفحة قبل التسليم", 409)
        if case["status"] == "closed":
            return error_response("CASE_CLOSED", "أعد فتح القضية قبل تغيير المسؤوليات", 409)
        member = (
            get_db()
            .execute(
                "SELECT m.responsibility FROM autopsy_case_members m JOIN users u ON u.id=m.user_id AND u.is_active=1 WHERE m.case_id=? AND m.user_id=?",
                (case_id, source),
            )
            .fetchone()
        )
        replacement = (
            get_db().execute("SELECT id,role,workspace_id FROM users WHERE id=? AND workspace_id=? AND is_active=1", (target, workspace_id())).fetchone()
        )
        if not member or not replacement:
            return error_response("HANDOFF_MEMBER_NOT_FOUND", "المسؤول أو البديل غير متاح في الفريق", 422)
        if member["responsibility"] == "previous_shift" and case["assignee"] != source and not member_has_open_work(case_id, source):
            return error_response("HANDOFF_ALREADY_COMPLETED", "هذا العضو سلم مناوبته بالفعل؛ حدد المسؤول الحالي", 409)
        principal = dict(replacement)
        policy = (
            get_db().execute("SELECT permissions FROM team_role_permissions WHERE workspace_id=? AND role=?", (workspace_id(), principal["role"])).fetchone()
        )
        if policy:
            principal["role_permissions"] = json.loads(policy[0])
        if not all(has_permission(principal, permission) for permission in ("cases.read", "cases.update")):
            return error_response("HANDOFF_PERMISSION_REQUIRED", "البديل يحتاج صلاحية قراءة القضية وتحديثها", 422)
        duplicate = (
            get_db()
            .execute(
                "SELECT 1 FROM team_log_assignments a JOIN team_log_assignments b ON a.job_id=b.job_id AND a.case_id=b.case_id WHERE a.case_id=? AND a.assignee=? AND b.assignee=? AND a.state!='completed' LIMIT 1",
                (case_id, source, target),
            )
            .fetchone()
        )
        if duplicate:
            return error_response("HANDOFF_ASSIGNMENT_CONFLICT", "البديل لديه إسناد لهذه الدفعة؛ عالج الإسناد الحالي أولًا", 409)
        responsibility = get_db().execute("SELECT responsibility FROM autopsy_case_members WHERE case_id=? AND user_id=?", (case_id, source)).fetchone()[0]
        # Ownership passes with the assignee's shift only; anyone else (a past shift, or a membership still marked owner
        # from before) hands on an investigator's part, so the case keeps one owner.
        if case["assignee"] == source:
            responsibility = "owner"
        elif responsibility in {"previous_shift", "owner"}:
            responsibility = "investigator"
        if responsibility == "owner":
            set_case_owner(get_db(), case_id, target, actor_id(), iso_now())
        else:
            get_db().execute(
                "INSERT INTO autopsy_case_members(case_id,user_id,responsibility,assigned_by,assigned_at) VALUES (?,?,?,?,?) ON CONFLICT(case_id,user_id) DO UPDATE SET responsibility=excluded.responsibility,assigned_by=excluded.assigned_by,assigned_at=excluded.assigned_at",
                (case_id, target, responsibility, actor_id(), iso_now()),
            )
        get_db().execute(
            "UPDATE autopsy_case_members SET responsibility='previous_shift',assigned_by=?,assigned_at=? WHERE case_id=? AND user_id=?",
            (actor_id(), iso_now(), case_id, source),
        )
        get_db().execute("UPDATE incident_cases SET assignee=CASE WHEN assignee=? THEN ? ELSE assignee END WHERE id=?", (source, target, case_id))
        get_db().execute(
            "UPDATE case_tasks SET assignee=? WHERE case_id=? AND assignee=? AND status NOT IN ('completed','reviewed')", (target, case_id, source)
        )
        get_db().execute(
            "INSERT OR IGNORE INTO autopsy_batch_members(job_id,user_id) SELECT j.id,? FROM ingestion_jobs j JOIN autopsy_batch_access a ON a.job_id=j.id AND a.restricted=1 WHERE j.case_id=? AND (j.created_by=? OR EXISTS (SELECT 1 FROM autopsy_batch_members m WHERE m.job_id=j.id AND m.user_id=?))",
            (target, case_id, source, source),
        )
        get_db().execute("UPDATE team_log_assignments SET assignee=? WHERE case_id=? AND assignee=? AND state!='completed'", (target, case_id, source))
        handoff_records(case_id, source, target, reason)
        touch_case(case_id)
        custody(case_id, "shift_handed_off", {"from": source, "to": target, "reason": reason, "previous_access": "retained; account remains active"})
        record_audit(get_db(), "shift_handoff", "case", case_id, details={"from": source, "to": target, "reason": reason})
        from .notifications import notify

        notify([target], "handoff", workspace=workspace_id(), case_id=case_id, actor=actor_id())
    return jsonify({"handed_off": True, "from_user": source, "to_user": target, "previous_access": "retained"})


def handoff_records(case_id, source, target, reason):
    from .autopsy_api import insert_record
    from .autopsy_domain import canonical, custody, touch_case

    target_role = get_db().execute("SELECT role FROM users WHERE id = ?", (target,)).fetchone()[0]
    target_level = {"analyst": "l1", "l1_analyst": "l1", "l2_responder": "l2", "investigator": "investigation"}.get(target_role, "management")

    rows = (
        get_db()
        .execute(
            "SELECT * FROM autopsy_records WHERE case_id = ? AND ((kind = 'corrective' AND json_extract(payload, '$.owner_id') = ? AND json_extract(payload, '$.status') != 'validated') OR (kind = 'escalation' AND json_extract(payload, '$.to_user') = ? AND json_extract(payload, '$.status') IN ('raised', 'acknowledged')))",
            (case_id, source, source),
        )
        .fetchall()
    )
    for row in rows:
        payload = json.loads(row["payload"])
        if row["kind"] == "corrective":
            payload["owner_id"] = target
        else:
            forwarded = {key: value for key, value in payload.items() if key not in {"acknowledged_at", "responded_at", "response"}}
            forwarded.update(
                to_user=target,
                from_user=actor_id(),
                from_level="management",
                to_level=target_level,
                raised_at=iso_now(),
                status="raised",
                reason=f"تسليم مسؤولية: {reason}. التصعيد السابق {row['id']}: {payload['reason']}"[:2000],
            )
            identifier = insert_record(case_id, "escalation", forwarded)
            payload.update(status="returned", response=f"أعاد المدير الإسناد في التصعيد {identifier}: {reason}")
        serialized, version = canonical(payload), row["version"] + 1
        get_db().execute(
            "UPDATE autopsy_records SET payload = ?, version = ?, updated_by = ?, updated_at = ? WHERE id = ?",
            (serialized, version, actor_id(), iso_now(), row["id"]),
        )
        get_db().execute(
            "INSERT INTO autopsy_record_revisions(record_id, version, payload, actor_id, created_at) VALUES (?, ?, ?, ?, ?)",
            (row["id"], version, serialized, actor_id(), iso_now()),
        )
        custody(case_id, "record_responsibility_handed_off", {"record_id": row["id"], "version": version, "from": source, "to": target, "reason": reason})
        touch_case(case_id)
