"""MSSP: one provider team serving several client teams, each still a separate team (workspace).

The operator links a client team to a provider team (``python -m scripts.mssp link``); nobody can do that from the
web. The provider's manager then grants a member of the provider team a role in a linked client team. A grant creates
a linked account inside the client team: a real member of that team, visible in its member list, with no password.
Switching to a client moves the session onto that account, so every existing team-scoped query, case scope and
permission applies unchanged and nothing from another team is reachable. The linked account works only inside a
session started by its owner while the grant is active: it cannot sign in, cannot hold API tokens, and revoking the
grant deactivates it and ends its sessions at once. Nothing it does may outlive the grant: it issues no invitations, no
log-source ingest keys and no alert intake integrations, and changes no native member's role or activation, nor the
team's role policy (socify.teams.delegate_persistence_refused). Ending a grant withdraws any unused invitation it
issued, switches off any intake integration it created and withdraws any ingest key it issued (sources and case SIEM
connectors) before that rule (retire_delegate_setup); the upgrade that brought the rule did the same for every linked
account (retire_linked_account_setup, migration 3). A credential
event on its owner (password change, MFA removal or reset, role change, deactivation) ends its sessions too
(socify.auth.end_person_sessions).

The command view shows the provider's member, for each client they hold a grant for, counts that need attention:
open and critical cases, missed response deadlines, regulatory deadlines and the load per analyst.
"""

import hashlib
import json
import secrets
import sqlite3
from datetime import timedelta
from typing import Any

import bcrypt
from flask import Blueprint, jsonify, request, session

from .api_contract import answers, integer, request_body, text
from .audit import record_audit
from .case_states import SQL_NO_NEW_WORK
from .db import get_db, inserted_id, transaction
from .security import actor_id, current_user, error_response, login_required, require_permission
from .timeutils import iso_now, iso_stamp, utc_now

mssp_api = Blueprint("mssp", __name__)

MANAGER_ROLES = {"soc_manager", "admin"}
GRANT_ROLES = ("soc_manager", "l2_responder", "l1_analyst", "investigator", "reviewer", "auditor")

SCHEMA = """
CREATE TABLE IF NOT EXISTS mssp_tenants (
    provider_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    tenant_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    linked_at TEXT NOT NULL,
    PRIMARY KEY (provider_workspace_id, tenant_workspace_id),
    CHECK (provider_workspace_id != tenant_workspace_id)
);
CREATE TABLE IF NOT EXISTS tenant_grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    tenant_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    delegate_user_id INTEGER NOT NULL REFERENCES users(id),
    role TEXT NOT NULL,
    granted_by INTEGER NOT NULL REFERENCES users(id),
    granted_at TEXT NOT NULL,
    revoked_by INTEGER REFERENCES users(id),
    revoked_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_grant_active ON tenant_grants(user_id, tenant_workspace_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_tenant_grant_delegate ON tenant_grants(delegate_user_id)
"""


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)
    if "delegate_of" not in {row[1] for row in connection.execute("PRAGMA table_info(users)")}:
        connection.execute("ALTER TABLE users ADD COLUMN delegate_of INTEGER REFERENCES users(id)")
    # A linked account re-granted with another role once kept its first role in the membership; the account's role
    # (set from the grant) is the one in force.
    connection.execute(
        "UPDATE workspace_memberships SET role = (SELECT u.role FROM users u WHERE u.id = workspace_memberships.user_id) "
        "WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = workspace_memberships.user_id AND u.workspace_id = workspace_memberships.workspace_id "
        "AND u.delegate_of IS NOT NULL AND u.role != workspace_memberships.role)"
    )
    # A linked account carries its owner's own name; the provider is shown beside it, never inside it. Accounts created
    # before this rule had " (<provider>)" appended to every name field.
    connection.execute(
        "UPDATE users SET name = (SELECT o.name FROM users o WHERE o.id = users.delegate_of), "
        "name_ar = (SELECT o.name_ar FROM users o WHERE o.id = users.delegate_of), "
        "name_en = (SELECT o.name_en FROM users o WHERE o.id = users.delegate_of) "
        "WHERE delegate_of IS NOT NULL AND EXISTS (SELECT 1 FROM users o WHERE o.id = users.delegate_of AND "
        "(o.name IS NOT users.name OR o.name_ar IS NOT users.name_ar OR o.name_en IS NOT users.name_en))"
    )
    from .teams import withdraw_issued_invitations

    # Linked accounts once could invite members; an unused invitation from one would create a permanent member of the
    # client team after the grant ends. Linked accounts no longer invite, so every such invitation still open is withdrawn,
    # recorded in the client team it was for.
    for row in connection.execute(
        "SELECT u.id, u.workspace_id FROM users u WHERE u.delegate_of IS NOT NULL "
        "AND EXISTS (SELECT 1 FROM team_invitations i WHERE i.created_by = u.id AND i.consumed_at IS NULL)"
    ).fetchall():
        withdrawn = withdraw_issued_invitations(int(row[0]), connection)
        record_audit(
            connection, "withdraw", "team_invitation", row[0], details={"invitations_withdrawn": withdrawn, "origin": "upgrade"}, workspace=int(row[1])
        )


def link(connection: sqlite3.Connection, provider: int, tenant: int) -> None:
    """Operator action: let a provider team serve a client team (both must exist and be active), recorded in both teams.

    Running it again for a linked pair re-affirms the link: the client team's withdrawals of provider members (grants it
    ended itself, which the provider cannot grant again, see ``grant_create``) are lifted, and the count is recorded."""
    for workspace in (provider, tenant):
        if not connection.execute("SELECT 1 FROM workspaces WHERE id = ? AND is_active = 1", (workspace,)).fetchone():
            raise ValueError(f"team {workspace} does not exist or is inactive")
    if provider == tenant:
        raise ValueError("a team cannot serve itself")
    connection.execute(
        "INSERT OR IGNORE INTO mssp_tenants(provider_workspace_id, tenant_workspace_id, linked_at) VALUES (?, ?, ?)", (provider, tenant, iso_now())
    )
    cleared = connection.execute(
        "UPDATE tenant_grants SET withdrawn_by_client = 0 WHERE provider_workspace_id = ? AND tenant_workspace_id = ? AND withdrawn_by_client = 1",
        (provider, tenant),
    ).rowcount
    details: dict[str, Any] = {"provider_workspace_id": provider}
    if cleared:
        details["client_withdrawals_cleared"] = cleared
    for workspace in (provider, tenant):
        record_audit(connection, "link", "mssp_tenant", tenant, details=details, workspace=workspace)


def unlink(provider: int, tenant: int) -> int:
    """Operator action: the provider team stops serving the client team. Every active grant ends as a revoke would
    (linked accounts switched off with their sessions, what they set up retired, the client's managers told about work
    left open), then the link goes; recorded in both teams. Runs inside the caller's transaction, in an application
    context. Raises ValueError when the two teams are not linked; returns how many grants ended."""
    pair = (provider, tenant)
    if not get_db().execute("SELECT 1 FROM mssp_tenants WHERE provider_workspace_id = ? AND tenant_workspace_id = ?", pair).fetchone():
        raise ValueError(f"team {tenant} is not served by team {provider}")
    grants = (
        get_db()
        .execute("SELECT * FROM tenant_grants WHERE provider_workspace_id = ? AND tenant_workspace_id = ? AND revoked_at IS NULL ORDER BY id", pair)
        .fetchall()
    )
    for grant in grants:
        revoke(grant, None, origin="unlink")
    get_db().execute("DELETE FROM mssp_tenants WHERE provider_workspace_id = ? AND tenant_workspace_id = ?", pair)
    details = {"provider_workspace_id": provider, "grants_revoked": len(grants)}
    for workspace in pair:
        record_audit(get_db(), "unlink", "mssp_tenant", tenant, details=details, workspace=workspace)
    return len(grants)


# Sessions ----------------------------------------------------------------------------------------------------------


def grant_active(delegate_user_id: int, owner: int) -> bool:
    """Whether a linked account is backed now: its owner's home account is active, both teams are active, the client is
    still linked to the provider, and a grant from that owner to this account has not been revoked."""
    return (
        get_db()
        .execute(
            "SELECT 1 FROM tenant_grants g JOIN users home ON home.id = g.user_id AND home.is_active = 1 AND home.delegate_of IS NULL "
            "JOIN mssp_tenants t ON t.provider_workspace_id = g.provider_workspace_id AND t.tenant_workspace_id = g.tenant_workspace_id "
            "JOIN workspaces provider ON provider.id = g.provider_workspace_id AND provider.is_active = 1 "
            "JOIN workspaces tenant ON tenant.id = g.tenant_workspace_id AND tenant.is_active = 1 "
            "WHERE g.delegate_user_id = ? AND g.user_id = ? AND g.revoked_at IS NULL",
            (delegate_user_id, owner),
        )
        .fetchone()
        is not None
    )


def delegate_allowed(user_row: Any) -> bool:
    """Whether a linked account may act now: its owner started this session and the grant is still active."""
    owner = user_row["delegate_of"]
    if owner is None:
        return True
    if session.get("mssp_home") != owner:
        return False
    return grant_active(int(user_row["id"]), int(owner))


def affiliations(user_ids: list[int]) -> dict[int, str]:
    """For each linked account among ``user_ids``, the name of the provider team it acts for (its latest grant)."""
    if not user_ids:
        return {}
    marks = ",".join("?" for _ in user_ids)
    rows = get_db().execute(
        f"SELECT g.delegate_user_id, w.name FROM tenant_grants g JOIN workspaces w ON w.id = g.provider_workspace_id "
        f"WHERE g.delegate_user_id IN ({marks}) AND g.id = (SELECT MAX(x.id) FROM tenant_grants x WHERE x.delegate_user_id = g.delegate_user_id)",
        list(user_ids),
    )
    return {int(row["delegate_user_id"]): row["name"] for row in rows}


def _home_id(user: dict[str, Any]) -> int:
    return int(user.get("delegate_of") or user["id"])


def _workspace_of(user_id: int) -> int:
    return int(get_db().execute("SELECT workspace_id FROM users WHERE id = ?", (user_id,)).fetchone()["workspace_id"])


def _switch_session(target_user_id: int, home: int | None) -> None:
    """End this session and start one for ``target_user_id``; ``home`` marks a linked-account session. The request's
    cached principal is dropped with the old session (``_start_session``), so nothing later in this request acts, or is
    recorded, as the account that was left."""
    from .auth import _start_session

    raw = session.get("session_id")
    expires_at: str | None = None
    if isinstance(raw, str):
        digest = hashlib.sha256(raw.encode()).hexdigest()
        current = get_db().execute("SELECT expires_at FROM auth_sessions WHERE session_hash = ? AND revoked_at IS NULL", (digest,)).fetchone()
        expires_at = current["expires_at"] if current else None
        get_db().execute(
            "UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'switched' WHERE session_hash = ? AND revoked_at IS NULL",
            (iso_now(), digest),
        )
    row = (
        get_db()
        .execute(
            "SELECT u.id, u.email, u.name, u.workspace_id, u.role FROM users u JOIN workspaces w ON w.id = u.workspace_id AND w.is_active = 1 WHERE u.id = ? AND u.is_active = 1",
            (target_user_id,),
        )
        .fetchone()
    )
    if row is None:
        raise PermissionError("account unavailable")
    # The new session ends when the one it replaces would have: the absolute lifetime runs from the sign-in.
    _start_session(row, not_after=expires_at)
    if home is not None:
        session["mssp_home"] = home


def _grants_for(home: int) -> list[sqlite3.Row]:
    return (
        get_db()
        .execute(
            "SELECT g.*, w.name AS tenant_name FROM tenant_grants g JOIN workspaces w ON w.id = g.tenant_workspace_id AND w.is_active = 1 "
            "JOIN mssp_tenants t ON t.provider_workspace_id = g.provider_workspace_id AND t.tenant_workspace_id = g.tenant_workspace_id "
            "WHERE g.user_id = ? AND g.revoked_at IS NULL ORDER BY w.name",
            (home,),
        )
        .fetchall()
    )


def _provider_manager(user: dict[str, Any]) -> bool:
    if user.get("delegate_of") or user.get("role") not in MANAGER_ROLES:
        return False
    return get_db().execute("SELECT 1 FROM mssp_tenants WHERE provider_workspace_id = ? LIMIT 1", (user["workspace_id"],)).fetchone() is not None


@mssp_api.get("/api/mssp/context")
@answers(200)
@login_required
def context():
    """Where this person works now, and the client teams they may switch to."""
    user = current_user() or {}
    home = (
        get_db()
        .execute("SELECT u.id, u.workspace_id, w.name FROM users u JOIN workspaces w ON w.id = u.workspace_id WHERE u.id = ?", (_home_id(user),))
        .fetchone()
    )
    acting = None
    if user.get("delegate_of"):
        workspace = get_db().execute("SELECT name FROM workspaces WHERE id = ?", (user["workspace_id"],)).fetchone()
        acting = {"workspace_id": user["workspace_id"], "name": workspace["name"], "role": user["role"]}
    return jsonify(
        {
            "home": {"workspace_id": home["workspace_id"], "name": home["name"]},
            "acting": acting,
            "tenants": [{"workspace_id": row["tenant_workspace_id"], "name": row["tenant_name"], "role": row["role"]} for row in _grants_for(int(home["id"]))],
            "can_manage": _provider_manager(user),
        }
    )


@mssp_api.post("/api/mssp/switch")
@answers(200, 403, 422)
@login_required
@request_body({"workspace_id": integer(description="A client team this person holds an active grant in")}, required=("workspace_id",))
def switch():
    """Act in a client team through this person's linked account there (an active grant is required)."""
    user = current_user() or {}
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "workspace_id" not in data or type(data["workspace_id"]) is not int:
        return error_response("INVALID_TENANT_SWITCH", "حدد الفريق العميل", 422)
    home = _home_id(user)
    home_workspace = _workspace_of(home)
    grant = next((row for row in _grants_for(home) if row["tenant_workspace_id"] == data["workspace_id"]), None)
    if grant is None:
        # A refused switch is the operator's own business: recorded in their home team only, never in the client asked
        # for nor in a client they are acting in now.
        with transaction():
            record_audit(get_db(), "switch", "mssp_tenant", data["workspace_id"], "denied", {"home_user_id": home}, actor=home, workspace=home_workspace)
        return error_response("TENANT_NOT_GRANTED", "لا تملك صلاحية العمل لدى هذا العميل", 403)
    from .account_policy import MFA_ENROLMENT, REFUSALS, mfa_missing_for_role

    if mfa_missing_for_role(grant["role"], home):
        # A manager grant held by someone whose home account has no MFA: the server requires MFA of every manager, and a
        # linked account has no MFA of its own (it is entered from the home session), so the home account must have it.
        code, message = REFUSALS[MFA_ENROLMENT]
        return error_response(code, message, 403, {"restriction": MFA_ENROLMENT})
    left = int(user["workspace_id"]) if user.get("delegate_of") and int(user["workspace_id"]) != int(grant["tenant_workspace_id"]) else None
    with transaction():
        # Read again where the session is written: a grant revoked, or an account or team switched off, a moment ago
        # opens no session in the client.
        if not grant_active(int(grant["delegate_user_id"]), home):
            return error_response("TENANT_NOT_GRANTED", "لا تملك صلاحية العمل لدى هذا العميل", 403)
        try:
            _switch_session(int(grant["delegate_user_id"]), home)
        except PermissionError:
            return error_response("TENANT_NOT_GRANTED", "لا تملك صلاحية العمل لدى هذا العميل", 403)
        if left is not None:
            # Moving straight from one client to another: the client left sees its linked account leave, and nothing
            # about the client it went to.
            record_audit(get_db(), "leave", "mssp_tenant", left, details={"home_user_id": home}, actor=home, workspace=left)
        details = {"home_user_id": home, "grant_id": grant["id"]}
        for workspace in (int(grant["provider_workspace_id"]), int(grant["tenant_workspace_id"])):
            record_audit(get_db(), "switch", "mssp_tenant", grant["tenant_workspace_id"], details=details, actor=home, workspace=workspace)
    return jsonify({"acting": {"workspace_id": grant["tenant_workspace_id"], "name": grant["tenant_name"], "role": grant["role"]}})


@mssp_api.post("/api/mssp/return")
@answers(200, 401, 409)
@login_required
def return_home():
    user = current_user() or {}
    if not user.get("delegate_of"):
        return error_response("NOT_ACTING", "أنت في فريقك", 409)
    home = int(user["delegate_of"])
    client = int(user["workspace_id"])
    with transaction():
        try:
            _switch_session(home, None)
        except PermissionError:
            # The home account was switched off meanwhile: the linked session has ended and nothing new starts.
            session.clear()
            return error_response("AUTHENTICATION_REQUIRED", "يلزم تسجيل الدخول للوصول إلى هذا المورد", 401)
        # Both teams see the session end: the provider its member's return, the client its linked account leaving.
        for workspace in (_workspace_of(home), client):
            record_audit(get_db(), "return", "mssp_tenant", client, details={"home_user_id": home}, actor=home, workspace=workspace)
    return jsonify({"acting": None})


# Command view ------------------------------------------------------------------------------------------------------


def delegate_principal(grant: sqlite3.Row) -> dict[str, Any]:
    """The grant's linked account as the client team sees it: its id, the client team, the granted role and that team's
    policy for the role. Every count shown for the client is computed as this account would see it after switching."""
    principal: dict[str, Any] = {"id": int(grant["delegate_user_id"]), "workspace_id": int(grant["tenant_workspace_id"]), "role": grant["role"]}
    policy = (
        get_db()
        .execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (principal["workspace_id"], principal["role"]))
        .fetchone()
    )
    if policy:
        principal["role_permissions"] = json.loads(policy["permissions"])
    return principal


def tenant_overview(viewer: dict[str, Any]) -> dict[str, Any]:
    """Counts that need attention in one client team, limited to what ``viewer`` (the linked account) may read there:
    nothing without ``cases.read``, and only the cases it is a member of unless its role sees the whole team."""
    from .compliance import AUTO_SEVERITIES, _state, _virtual, deadlines, gate_history, settings
    from .operational import case_scope
    from .security import has_permission

    if not has_permission(viewer, "cases.read"):
        return {"case_access": "none"}
    workspace = int(viewer["workspace_id"])
    scope, scope_args = case_scope(viewer)
    now = iso_now()
    open_cases = (
        get_db()
        .execute(
            "SELECT c.* FROM incident_cases c WHERE c.workspace_id = ? AND c.archived_at IS NULL "
            f"AND c.status NOT IN {SQL_NO_NEW_WORK}{scope} ORDER BY c.id DESC LIMIT 500",  # nosec B608  # scope is fixed SQL with bound values
            (workspace, *scope_args),
        )
        .fetchall()
    )
    team = settings(workspace)
    regulatory = {"overdue": 0, "due_soon": 0}
    for case in open_cases:
        state = _state(case["id"])
        if state is None and (not team["regulators"] or case["severity"] not in AUTO_SEVERITIES):
            continue
        current: Any = state or _virtual(case)
        if current["regulators"] == "[]":
            continue
        for item in deadlines(case, current, gate_history(case["id"])):
            if item["status"] in regulatory:
                regulatory[item["status"]] += 1
    load: dict[str, int] = {}
    for row in get_db().execute(
        "SELECT socify_user_name(u.name,u.name_ar,u.name_en) AS name, COUNT(*) AS total FROM incident_cases c JOIN users u ON u.id = c.assignee "
        f"WHERE c.workspace_id = ? AND c.archived_at IS NULL AND c.status NOT IN {SQL_NO_NEW_WORK}{scope} "  # nosec B608  # fixed SQL
        "GROUP BY u.id ORDER BY total DESC LIMIT 5",
        (workspace, *scope_args),
    ):
        load[row["name"]] = row["total"]
    # The counts are counted in the database, over every open case, not over the newest 500 read above for the
    # regulatory deadlines. A case whose response clock is paused is not overdue (socify.cases._case_view).
    counts = (
        get_db()
        .execute(
            "SELECT COUNT(*) AS open_cases, COALESCE(SUM(c.severity = 'critical'), 0) AS critical_cases, COALESCE(SUM(c.severity = 'high'), 0) AS high_cases, "
            "COALESCE(SUM(c.sla_due_at IS NOT NULL AND c.sla_paused_at IS NULL AND julianday(c.sla_due_at) < julianday(?)), 0) AS response_overdue "
            f"FROM incident_cases c WHERE c.workspace_id = ? AND c.archived_at IS NULL AND c.status NOT IN {SQL_NO_NEW_WORK}{scope}",  # nosec B608  # fixed SQL
            (now, workspace, *scope_args),
        )
        .fetchone()
    )
    critical = [
        {"reference": case["reference"], "title": case["title"], "title_en": case["title_en"], "severity": case["severity"], "status": case["status"]}
        for case in get_db().execute(
            "SELECT c.reference, c.title, c.title_en, c.severity, c.status FROM incident_cases c WHERE c.workspace_id = ? AND c.archived_at IS NULL "
            f"AND c.status NOT IN {SQL_NO_NEW_WORK} AND c.severity IN ('critical', 'high'){scope} ORDER BY c.id DESC LIMIT 5",  # nosec B608  # fixed SQL
            (workspace, *scope_args),
        )
    ]
    return {
        # "team": every open case in the client team; "member": only the cases this account is a member of.
        "case_access": "member" if scope else "team",
        "open_cases": int(counts["open_cases"]),
        "critical_cases": int(counts["critical_cases"]),
        "high_cases": int(counts["high_cases"]),
        "response_overdue": int(counts["response_overdue"]),
        "regulatory": regulatory,
        # The regulatory deadlines are read from the newest 500 open cases; true when the team has more.
        "truncated": int(counts["open_cases"]) > len(open_cases),
        "load": load,
        "top_cases": critical,
    }


# A recent overview record by the same person in a client team; idx_audit_workspace serves it.
RECENT_OVERVIEW = (
    "SELECT 1 FROM security_audit_logs WHERE workspace_id = ? AND action = 'overview' AND resource_type = 'mssp_tenant' AND actor_id = ? "
    "AND created_at >= ? LIMIT 1"
)


def _record_overview(home: int, grants: list[sqlite3.Row]) -> None:
    """Tell each client team that a provider member read its overview (counts, case titles, analyst names), at most once
    per person, client and hour, so a dashboard that refreshes every minute does not flood the client's log. Checked
    first without a write; a client still due is checked again inside the write, where two requests at once queue."""
    since = iso_stamp(utc_now() - timedelta(hours=1))
    due = [row for row in grants if not get_db().execute(RECENT_OVERVIEW, (row["tenant_workspace_id"], home, since)).fetchone()]
    if not due:
        return
    with transaction():
        for row in due:
            tenant = int(row["tenant_workspace_id"])
            if not get_db().execute(RECENT_OVERVIEW, (tenant, home, since)).fetchone():
                record_audit(get_db(), "overview", "mssp_tenant", tenant, details={"home_user_id": home, "grant_id": row["id"]}, actor=home, workspace=tenant)


@mssp_api.get("/api/mssp/overview")
@answers(200)
@login_required
def overview():
    from .account_policy import MFA_ENROLMENT, mfa_missing_for_role

    user = current_user() or {}
    home = _home_id(user)
    grants = _grants_for(home)
    # A manager grant held without the MFA the server requires of managers opens nothing in that client (switch refuses
    # it the same way), so its overview shows no counts, case titles or names either, and the client is not told of a
    # read that did not happen.
    held = {int(row["id"]) for row in grants if mfa_missing_for_role(row["role"], home)}
    _record_overview(home, [row for row in grants if int(row["id"]) not in held])
    return jsonify(
        {
            "items": [
                {
                    "workspace_id": row["tenant_workspace_id"],
                    "name": row["tenant_name"],
                    "role": row["role"],
                    **({"case_access": "none", "restriction": MFA_ENROLMENT} if int(row["id"]) in held else tenant_overview(delegate_principal(row))),
                }
                for row in grants
            ],
            "generated_at": iso_now(),
        }
    )


# Grants (the provider's manager) -------------------------------------------------------------------------------------


@mssp_api.get("/api/mssp/grants")
@answers(200, 403)
@require_permission("users.read")
def grants_view():
    user = current_user() or {}
    if not _provider_manager(user):
        return error_response("PERMISSION_DENIED", "إدارة العملاء لمدير الأمن السيبراني في الفريق المزود", 403)
    tenants = (
        get_db()
        .execute(
            "SELECT t.tenant_workspace_id, w.name FROM mssp_tenants t JOIN workspaces w ON w.id = t.tenant_workspace_id WHERE t.provider_workspace_id = ? ORDER BY w.name",
            (user["workspace_id"],),
        )
        .fetchall()
    )
    grants = (
        get_db()
        .execute(
            "SELECT g.id, g.tenant_workspace_id, g.role, g.granted_at, g.user_id, socify_user_name(u.name,u.name_ar,u.name_en) AS user_name FROM tenant_grants g "
            "JOIN users u ON u.id = g.user_id WHERE g.provider_workspace_id = ? AND g.revoked_at IS NULL ORDER BY g.granted_at",
            (user["workspace_id"],),
        )
        .fetchall()
    )
    members = (
        get_db()
        .execute(
            "SELECT id, socify_user_name(name,name_ar,name_en) AS name FROM users WHERE workspace_id = ? AND is_active = 1 AND delegate_of IS NULL ORDER BY name",
            (user["workspace_id"],),
        )
        .fetchall()
    )
    return jsonify(
        {
            "tenants": [{"workspace_id": row["tenant_workspace_id"], "name": row["name"]} for row in tenants],
            "grants": [dict(row) for row in grants],
            "members": [dict(row) for row in members],
            "roles": list(GRANT_ROLES),
        }
    )


@mssp_api.post("/api/mssp/grants")
@answers(201, 403, 404, 409, 422, 429)
@require_permission("users.read")
@request_body(
    {
        "tenant_workspace_id": integer(description="A client team linked to this provider team"),
        "user_id": integer(description="An active member of the provider team"),
        "role": text(choices=GRANT_ROLES),
        "current_password": text(72, description="The acting manager's own password, needed to grant a manager role"),
    },
    required=("tenant_workspace_id", "user_id", "role"),
)
def grant_create():
    """Give a provider team member a role in a linked client team, through a linked account there."""
    user = current_user() or {}
    if not _provider_manager(user):
        return error_response("PERMISSION_DENIED", "إدارة العملاء لمدير الأمن السيبراني في الفريق المزود", 403)
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or not {"tenant_workspace_id", "user_id", "role"} <= data.keys()
        or type(data["tenant_workspace_id"]) is not int
        or type(data["user_id"]) is not int
        or not isinstance(data["role"], str)
        or data["role"] not in GRANT_ROLES
    ):
        return error_response("INVALID_TENANT_GRANT", "حدد العميل والعضو والدور", 422)
    if data["role"] in MANAGER_ROLES:
        # Management in a client team is handed out as on the team page: confirmed with the acting manager's password,
        # before the write transaction.
        from .auth import step_up_refusal

        refused = step_up_refusal(user, data.get("current_password"), "منح دور مدير لدى العميل: أدخل كلمة مرورك للمتابعة")
        if refused is not None:
            return refused
    provider = int(user["workspace_id"])
    with transaction():
        if (
            not get_db()
            .execute(
                "SELECT 1 FROM mssp_tenants t JOIN workspaces tenant ON tenant.id = t.tenant_workspace_id AND tenant.is_active = 1 "
                "JOIN workspaces provider ON provider.id = t.provider_workspace_id AND provider.is_active = 1 "
                "WHERE t.provider_workspace_id = ? AND t.tenant_workspace_id = ?",
                (provider, data["tenant_workspace_id"]),
            )
            .fetchone()
        ):
            return error_response("TENANT_NOT_LINKED", "هذا الفريق ليس عميلًا لفريقك", 404)
        member = (
            get_db()
            .execute(
                "SELECT id, email, name, name_ar, name_en FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1 AND delegate_of IS NULL",
                (data["user_id"], provider),
            )
            .fetchone()
        )
        if member is None:
            return error_response("MEMBER_NOT_FOUND", "العضو ليس في فريقك", 404)
        if (
            get_db()
            .execute(
                "SELECT 1 FROM tenant_grants WHERE user_id = ? AND tenant_workspace_id = ? AND revoked_at IS NULL", (member["id"], data["tenant_workspace_id"])
            )
            .fetchone()
        ):
            return error_response("TENANT_GRANT_EXISTS", "لهذا العضو صلاحية قائمة لدى العميل؛ ألغها ثم امنح الدور الجديد", 409)
        if (
            get_db()
            .execute(
                "SELECT 1 FROM tenant_grants WHERE user_id = ? AND provider_workspace_id = ? AND tenant_workspace_id = ? AND withdrawn_by_client = 1",
                (member["id"], provider, data["tenant_workspace_id"]),
            )
            .fetchone()
        ):
            # The client team withdrew this person itself; the provider alone cannot undo that. The server administrator
            # lifts it by linking the two teams again (``link``).
            return error_response(
                "GRANT_WITHDRAWN_BY_CLIENT", "سحب الفريق العميل صلاحية هذا العضو؛ لا تُمنح من جديد إلا بعد أن يعيد مسؤول الخادم ربط العميل بفريقك", 409
            )
        delegate = _delegate(member, data["tenant_workspace_id"], data["role"])
        grant_id = inserted_id(
            get_db().execute(
                "INSERT INTO tenant_grants(provider_workspace_id, tenant_workspace_id, user_id, delegate_user_id, role, granted_by, granted_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (provider, data["tenant_workspace_id"], member["id"], delegate, data["role"], actor_id(), iso_now()),
            )
        )
        details = {"grant_id": grant_id, "user_id": member["id"], "role": data["role"], "provider_workspace_id": provider}
        record_audit(get_db(), "grant", "mssp_tenant", data["tenant_workspace_id"], details=details)
        record_audit(get_db(), "grant", "mssp_tenant", data["tenant_workspace_id"], details=details, workspace=data["tenant_workspace_id"])
    return jsonify({"id": grant_id}), 201


def _delegate(member: sqlite3.Row, tenant: int, role: str) -> int:
    """The member's linked account in the client team, reused if they had one, with an unusable password."""
    existing = get_db().execute("SELECT id FROM users WHERE delegate_of = ? AND workspace_id = ?", (member["id"], tenant)).fetchone()
    unusable = bcrypt.hashpw(secrets.token_bytes(48), bcrypt.gensalt(rounds=12)).decode()
    # The person's own name; the provider is shown beside it from the grant (``affiliations``), never appended to it.
    names = (member["name"], member["name_ar"], member["name_en"])
    if existing:
        identifier = int(existing["id"])
        get_db().execute(
            "UPDATE users SET role = ?, is_active = 1, password_hash = ?, name = ?, name_ar = ?, name_en = ? WHERE id = ?",
            (role, unusable, *names, identifier),
        )
    else:
        team = get_db().execute("SELECT name FROM workspaces WHERE id = ?", (tenant,)).fetchone()["name"]
        # Not an address anyone can receive mail at (.invalid is reserved); it only keeps the email column unique.
        email = f"mssp-{member['id']}-{tenant}-{secrets.token_hex(4)}@delegate.invalid"
        identifier = inserted_id(
            get_db().execute(
                "INSERT INTO users(email, password_hash, name, name_ar, name_en, role, team, workspace_id, created_at, password_changed_at, is_active, delegate_of) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (email, unusable, *names, role, team, tenant, iso_now(), iso_now(), member["id"]),
            )
        )
    # The membership carries the same role as the account, also when a reused account is granted a different one.
    get_db().execute(
        "INSERT INTO workspace_memberships(workspace_id, user_id, role, created_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(workspace_id, user_id) DO UPDATE SET role = excluded.role",
        (tenant, identifier, role, iso_now()),
    )
    return identifier


@mssp_api.delete("/api/mssp/grants/<int:grant_id>")
@answers(200, 403, 404)
@require_permission("users.read")
def grant_revoke(grant_id: int):
    user = current_user() or {}
    if not _provider_manager(user):
        return error_response("PERMISSION_DENIED", "إدارة العملاء لمدير الأمن السيبراني في الفريق المزود", 403)
    with transaction():
        grant = (
            get_db()
            .execute("SELECT * FROM tenant_grants WHERE id = ? AND provider_workspace_id = ? AND revoked_at IS NULL", (grant_id, user["workspace_id"]))
            .fetchone()
        )
        if grant is None:
            return error_response("TENANT_GRANT_NOT_FOUND", "الصلاحية غير موجودة", 404)
        open_work = revoke(grant, actor_id())
    return jsonify({"revoked": True, "open_work": open_work})


# The audit entry that issued a log source's ingest key in force (a source made on the Sources page or a case's SIEM
# connector, both rows of event_sources): the last key-issuing entry in the source's audit trail, read within the
# source's own team (idx_audit_workspace), where every such entry is written.
KEY_ISSUING_ENTRY = (
    "SELECT a.id FROM security_audit_logs a WHERE a.workspace_id = event_sources.workspace_id AND a.resource_type = 'source' "
    "AND a.resource_id = CAST(event_sources.id AS TEXT) AND a.action IN ('create', 'rotate_key', 'create_case_connector') ORDER BY a.id DESC LIMIT 1"
)
# The account that issued it.
KEY_ISSUER = f"SELECT k.actor_id FROM security_audit_logs k WHERE k.id = ({KEY_ISSUING_ENTRY})"  # nosec B608  # fixed subquery


def withdraw_case_connector_keys(user_id: int, workspace: int) -> int:
    """Withdraw the ingest keys in force that a member issued through a case's SIEM connector, when the member is
    deactivated: such a key is their own case work and would otherwise go on pushing events into the case after they
    left (the connector stays; a manager issues a new key). A log source's key, or a connector key a manager issued
    again since, is a team asset its managers look after, and stays. Returns how many keys were withdrawn."""
    return int(
        get_db()
        .execute(
            "UPDATE event_sources SET ingest_token_hash = NULL, updated_at = ? WHERE workspace_id = ? AND ingest_token_hash IS NOT NULL AND EXISTS "
            f"(SELECT 1 FROM security_audit_logs k WHERE k.id = ({KEY_ISSUING_ENTRY}) AND k.actor_id = ? AND k.action = 'create_case_connector')",  # nosec B608  # fixed subquery
            (iso_now(), workspace, user_id),
        )
        .rowcount
    )


def retire_delegate_setup(delegate_user_id: int, connection: sqlite3.Connection | None = None) -> dict[str, int]:
    """End what a linked account set up that would otherwise outlive its grant: its unused invitations are withdrawn, the
    alert intake integrations it created are switched off (a signing secret would keep feeding alerts into the client
    team after the grant is gone), and an ingest key it issued that is still in force, on a log source or a case's SIEM
    connector, is withdrawn (the source stays; the team's manager issues a new key). Linked accounts can do none of these
    any more (socify.teams.delegate_persistence_refused); this clears what one did before that rule. A team manager who
    switches such an integration back on takes it over (socify.intake.update_integration), so it is not switched off
    again. Returns the counts that are above zero."""
    from .teams import withdraw_issued_invitations

    database = connection or get_db()
    workspace = database.execute("SELECT workspace_id FROM users WHERE id = ?", (delegate_user_id,)).fetchone()
    counts = {
        "invitations_withdrawn": withdraw_issued_invitations(delegate_user_id, database),
        "integrations_disabled": int(
            database.execute("UPDATE intake_integrations SET enabled = 0 WHERE created_by = ? AND enabled = 1", (delegate_user_id,)).rowcount
        ),
        "ingest_keys_withdrawn": int(
            database.execute(
                f"UPDATE event_sources SET ingest_token_hash = NULL, updated_at = ? WHERE workspace_id = ? AND ingest_token_hash IS NOT NULL AND ({KEY_ISSUER}) = ?",  # nosec B608  # fixed subquery
                (iso_now(), workspace[0] if workspace else None, delegate_user_id),
            ).rowcount
        ),
    }
    return {key: value for key, value in counts.items() if value}


def _record_retired(connection: sqlite3.Connection, delegate_user_id: int, details: dict[str, Any], actor: int | None) -> None:
    """Record what was retired from a linked account in its client team and in its owner's own team."""
    row = connection.execute(
        "SELECT u.workspace_id, o.workspace_id FROM users u LEFT JOIN users o ON o.id = u.delegate_of WHERE u.id = ?", (delegate_user_id,)
    ).fetchone()
    for workspace in dict.fromkeys(value for value in (row or ()) if value is not None):
        record_audit(connection, "withdraw", "user", delegate_user_id, details=details, actor=actor, workspace=int(workspace))


def retire_linked_account_setup(connection: sqlite3.Connection) -> None:
    """Migration 3: linked accounts once could issue log-source and case SIEM connector ingest keys and create alert
    intake integrations, which outlived their grants. They no longer can; this upgrade retires what every linked
    account set up (retire_delegate_setup), recorded in the client team and in the owner's own team."""
    for row in connection.execute("SELECT id FROM users WHERE delegate_of IS NOT NULL ORDER BY id").fetchall():
        delegate = int(row[0])
        details = retire_delegate_setup(delegate, connection)
        if details:
            _record_retired(connection, delegate, {**details, "origin": "upgrade"}, None)


def revoke(grant: sqlite3.Row, actor: int | None, *, origin: str = "provider", reason: str | None = None) -> dict[str, int]:
    """End a grant now: the linked account is deactivated and every session it has is ended, recorded in both teams.

    ``origin`` says who ended it: the provider's manager ("provider"), the provider deactivating the member themselves
    ("member_deactivated"), the server administrator unlinking the two teams ("unlink"), or the client team's own manager
    withdrawing the access ("client"), which the provider cannot simply grant again (``grant_create``). The
    client's manager hands the account's work over before withdrawing it (socify.teams); the provider cannot, since the
    work lives in the client team. So a provider revoke counts what the account still holds there, records it, and tells
    the client team's own managers, so no case, task or escalation is left with nobody. Returns that count."""
    from .teams import member_open_work, native_manager_ids

    now = iso_now()
    tenant, delegate = int(grant["tenant_workspace_id"]), int(grant["delegate_user_id"])
    _, open_work = member_open_work(tenant, delegate)
    get_db().execute(
        "UPDATE tenant_grants SET revoked_at = ?, revoked_by = ?, withdrawn_by_client = ? WHERE id = ?", (now, actor, int(origin == "client"), grant["id"])
    )
    get_db().execute("UPDATE users SET is_active = 0 WHERE id = ?", (delegate,))
    get_db().execute("UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'grant_revoked' WHERE user_id = ? AND revoked_at IS NULL", (now, delegate))
    details: dict[str, Any] = {"grant_id": grant["id"], "user_id": grant["user_id"], "origin": origin}
    details.update(retire_delegate_setup(delegate))
    if reason:
        details["reason"] = reason
    if any(open_work.values()):
        details["open_work"] = open_work
    record_audit(get_db(), "revoke", "mssp_tenant", tenant, details=details, actor=actor, workspace=grant["provider_workspace_id"])
    record_audit(get_db(), "revoke", "mssp_tenant", tenant, details=details, actor=actor, workspace=tenant)
    if origin != "client" and any(open_work.values()):
        from .notifications import notify

        name = get_db().execute("SELECT socify_user_name(name, name_ar, name_en) FROM users WHERE id = ?", (delegate,)).fetchone()[0]
        notify(
            native_manager_ids(tenant),
            "delegate_withdrawn_open_work",
            workspace=tenant,
            dedup_key=f"delegate-withdrawn:{grant['id']}",
            detail={"member": str(name or ""), **{key: str(value) for key, value in open_work.items()}},
        )
    return open_work


def revoke_member_grants(user_id: int, actor: int | None, reason: str | None) -> int:
    """A provider member deactivated in their home team: every grant they hold ends as a provider revoke would (both
    teams' audits, the client's managers told about work left open), and any linked account of theirs still active is
    stopped with its sessions. Runs inside the deactivation's transaction, so it all happens or none of it does."""
    grants = get_db().execute("SELECT * FROM tenant_grants WHERE user_id = ? AND revoked_at IS NULL ORDER BY id", (user_id,)).fetchall()
    for grant in grants:
        revoke(grant, actor, origin="member_deactivated", reason=reason)
    now = iso_now()
    get_db().execute(
        "UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'owner_deactivated' WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE delegate_of = ?)",
        (now, user_id),
    )
    for row in get_db().execute("SELECT id FROM users WHERE delegate_of = ?", (user_id,)).fetchall():
        # A linked account with no grant left still has what it set up retired, recorded in both teams.
        retired = retire_delegate_setup(int(row["id"]))
        if retired:
            _record_retired(get_db(), int(row["id"]), retired, actor)
    get_db().execute("UPDATE users SET is_active = 0 WHERE delegate_of = ? AND is_active = 1", (user_id,))
    return len(grants)


def revoke_delegate(delegate_user_id: int, actor: int | None, reason: str | None) -> int:
    """The client team's manager withdraws a linked account: every active grant behind it ends, as a provider revoke
    would. An account whose grant had already ended still has what it set up retired, recorded in both teams."""
    grants = get_db().execute("SELECT * FROM tenant_grants WHERE delegate_user_id = ? AND revoked_at IS NULL", (delegate_user_id,)).fetchall()
    for grant in grants:
        revoke(grant, actor, origin="client", reason=reason)
    if not grants and (retired := retire_delegate_setup(delegate_user_id)):
        _record_retired(get_db(), delegate_user_id, retired, actor)
    return len(grants)
