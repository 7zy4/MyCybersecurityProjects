"""The administration page follows the team page's role rules, and its permission matrix is complete and current."""

import ast
import re
from pathlib import Path

from socify.roles import ACTIVE_ROLES
from socify.security import ALL_PERMISSIONS, ROLE_PERMISSIONS

ROOT = Path(__file__).resolve().parents[2]
LATIN_WORD = re.compile(r"[A-Za-z_]{2,}")


def _open_sessions(database, user_id):
    return database.execute("SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked_at IS NULL", (user_id,)).fetchone()[0]


def test_the_admin_page_never_gives_the_retired_instructor_role(client, login_as, user_ids, database):
    login_as("admin")
    refused = client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"role": "instructor"})
    assert refused.status_code == 422 and refused.json["error"]["code"] == "INVALID_ROLE"
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == "analyst"
    for role in sorted(ACTIVE_ROLES - {"analyst"}):
        assert role in ROLE_PERMISSIONS
    assert "instructor" not in ACTIVE_ROLES


def test_a_role_change_on_the_admin_page_ends_the_member_sessions(app, client, login_as, user_ids, database):
    """As on the team page: a session opened under the old role must not keep that role's permissions."""
    from tests.conftest import issue_session

    issue_session(app, user_ids["analyst"])
    assert _open_sessions(database, user_ids["analyst"]) == 1
    login_as("admin")
    answer = client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"role": "l2_responder"})
    assert answer.status_code == 200 and answer.json["role"] == "l2_responder"
    assert _open_sessions(database, user_ids["analyst"]) == 0
    membership = database.execute("SELECT role FROM workspace_memberships WHERE workspace_id = 1 AND user_id = ?", (user_ids["analyst"],)).fetchone()[0]
    assert membership == "l2_responder"
    import json

    details = json.loads(
        database.execute("SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'user' ORDER BY id DESC LIMIT 1").fetchone()[0]
    )
    assert details == {"fields": ["role"], "from": "analyst", "to": "l2_responder"}
    # Sending the role a member already has changes nothing and ends nothing.
    issue_session(app, user_ids["analyst"])
    assert client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"role": "l2_responder"}).status_code == 200
    assert _open_sessions(database, user_ids["analyst"]) == 1


def test_admin_page_errors_are_plain_arabic(client, login_as, user_ids):
    login_as("admin")
    answer = client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"is_active": "no"})
    assert answer.status_code == 422 and answer.json["error"]["code"] == "INVALID_USER_STATE"
    assert not LATIN_WORD.search(answer.json["error"]["message"]), answer.json["error"]["message"]


def test_the_role_matrix_lists_active_roles_with_their_framework_code_and_every_admin_permission(client, login_as):
    login_as("admin")
    rows = {row["role"]: row for row in client.get("/api/admin/role-matrix").json["items"]}
    assert set(rows) == set(ACTIVE_ROLES) and "instructor" not in rows
    assert set(rows["admin"]["permissions"]) == set(ALL_PERMISSIONS)
    assert {"users.manage", "team.manage"} <= set(rows["admin"]["permissions"])
    assert all(re.fullmatch(r"[A-Z]{2,4}-[A-Z]{1,3}-[0-9]{3}", row["scywf_code"]) for row in rows.values())
    assert rows["soc_manager"]["scywf_code"] == "LWD-L-002" and rows["l2_responder"]["scywf_code"] == "PD-IR-001"


def _permission_literals() -> set[str]:
    """Every permission string the code checks: require_permission("x") and has_permission(user, "x")."""
    found: set[str] = set()
    for path in (ROOT / "socify").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            arguments = {"require_permission": 0, "has_permission": 1, "permission": 0}.get(str(name))
            if arguments is None or len(node.args) <= arguments:
                continue
            value = node.args[arguments]
            if isinstance(value, ast.Constant) and isinstance(value.value, str) and re.fullmatch(r"[a-z_]+\.[a-z_]+", value.value):
                found.add(value.value)
    return found


def test_every_permission_the_code_checks_is_on_the_matrix_and_labelled():
    used = _permission_literals()
    assert used, "the scan found no permission checks"
    assert used <= ALL_PERMISSIONS, sorted(used - ALL_PERMISSIONS)
    labels = (ROOT / "static" / "autopsy_team.js").read_text(encoding="utf-8")
    catalogue = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    for permission in sorted(ALL_PERMISSIONS):
        match = re.search(rf'"{re.escape(permission)}": "([^"]+)"', labels)
        assert match, f"{permission} has no label in static/autopsy_team.js"
        assert f'"{match.group(1)}":' in catalogue, f"{match.group(1)} has no English translation"


# What each role may do by default, written out in full: a permission added to a role by mistake (a role name slipped
# into one of the shared update loops in socify.security) widens that role silently unless this table changes with it.
_INVESTIGATION = {
    "events.read",
    "events.create",
    "alerts.read",
    "alerts.triage",
    "cases.read",
    "cases.create",
    "cases.update",
    "cases.export",
    "evidence.add",
    "evidence.download",
    "notes.add",
    "hunt.execute",
    "hunt.save",
    "graph.read",
    "playbooks.request",
    "sources.read",
    "rules.read",
    "intake.read",
    "intake.triage",
}
_READ_ONLY = {"events.read", "alerts.read", "cases.read", "graph.read", "audit.read", "rules.read", "sources.read", "intake.read"}
DEFAULT_PERMISSIONS = {
    "admin": {"*"},
    "soc_manager": _INVESTIGATION
    | {
        "cases.close",
        "cases.override",
        "cases.assign",
        "hunt.share",
        "playbooks.manage",
        "sources.manage",
        "rules.manage",
        "audit.read",
        "users.read",
        "reports.approve",
        "intel.manage",
        "samples.download",
        "integrations.manage",
    },
    "analyst": _INVESTIGATION,
    "l1_analyst": _INVESTIGATION,
    "l2_responder": _INVESTIGATION,
    "investigator": _INVESTIGATION,
    "reviewer": _READ_ONLY | {"reports.approve", "notes.add"},
    "auditor": _READ_ONLY,
    # The retired role keeps what its existing accounts had; it cannot be given any more.
    "instructor": {
        "events.read",
        "alerts.read",
        "cases.read",
        "cases.create",
        "cases.update",
        "evidence.add",
        "notes.add",
        "hunt.execute",
        "hunt.save",
        "hunt.share",
        "graph.read",
        "playbooks.request",
        "rules.read",
        "sources.read",
        "intake.read",
        "intake.triage",
    },
}


def test_every_role_holds_exactly_its_default_permissions():
    assert {role: set(permissions) for role, permissions in ROLE_PERMISSIONS.items()} == DEFAULT_PERMISSIONS


def test_read_only_roles_change_nothing_and_manager_powers_belong_to_the_manager_alone():
    writes = re.compile(r"\.(create|update|add|triage|manage|approve|assign|close|override|download|export|share|save|execute|request)$")
    assert not {permission for permission in ROLE_PERMISSIONS["auditor"] if writes.search(permission)}
    # The reviewer approves reports and writes notes; nothing else it holds changes anything.
    assert {permission for permission in ROLE_PERMISSIONS["reviewer"] if writes.search(permission)} == {"reports.approve", "notes.add"}
    manager_only = {
        "sources.manage",
        "integrations.manage",
        "cases.assign",
        "cases.close",
        "cases.override",
        "intel.manage",
        "samples.download",
        "rules.manage",
        "playbooks.manage",
        "users.read",
    }
    for permission in manager_only:
        holders = {role for role, permissions in ROLE_PERMISSIONS.items() if permission in permissions}
        assert holders == {"soc_manager"}, permission
