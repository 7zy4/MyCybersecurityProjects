"""In-app notifications: work that needs a person now, under a bell with an unread count.

A notification names an event, the case or incoming alert it concerns and who caused it; it stores no case text or
evidence. Its words are built when it is read. Recipients are filtered when it is written (active members of the
team who can see the case or the intake queue) and again when it is read, so a person who lost access to a case
stops seeing its notifications. The SLA check runs in the case worker once a minute and notifies each threshold once.
"""

import json
import logging
import sqlite3
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from flask import Blueprint, jsonify, request

from .api_contract import answers, request_body
from .case_states import NO_NEW_WORK, SQL_NO_NEW_WORK
from .db import get_db, transaction
from .operational import case_scope
from .security import current_user, error_response, has_permission, login_required
from .timeutils import iso_now, iso_stamp, parse_timestamp, utc_now

notifications_api = Blueprint("notifications", __name__)
logger = logging.getLogger(__name__)

KINDS = (
    "case_assigned",
    "case_member_added",
    "batch_assigned",
    "handoff",
    "review_requested",
    "case_returned",
    "report_approved",
    "escalated",
    "escalation_decided",
    "sla_warning",
    "sla_breached",
    "intake_alert",
    "containment_requested",
    "containment_decided",
    "containment_completed",
    "regulatory_due_soon",
    "regulatory_overdue",
    "delegate_withdrawn_open_work",
    "mfa_locked",
    # To the account's owner: one of their recovery codes signed in (detail purpose "sign_in", with "remaining") or
    # removed their MFA (purpose "mfa_removal"); socify.auth._note_recovery_code_use.
    "recovery_code_used",
)
MANAGER_ROLES = {"soc_manager", "admin"}
RETENTION_DAYS = 90
LIST_LIMIT = 30
SCAN_LIMIT = 100

SCHEMA = """
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL,
    case_id INTEGER REFERENCES incident_cases(id),
    intake_alert_id INTEGER,
    actor_id INTEGER REFERENCES users(id),
    dedup_key TEXT,
    created_at TEXT NOT NULL,
    read_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notifications_inbox ON notifications(user_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_once ON notifications(user_id, dedup_key) WHERE dedup_key IS NOT NULL
"""


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)
    # What a notification is about beyond its case (the regulator and step of a regulatory deadline), as fixed keys.
    if "detail" not in {row[1] for row in connection.execute("PRAGMA table_info(notifications)")}:
        connection.execute("ALTER TABLE notifications ADD COLUMN detail TEXT CHECK (detail IS NULL OR json_valid(detail))")


# Writing --------------------------------------------------------------------------------------------------------


def _principal(row: sqlite3.Row) -> dict[str, Any]:
    principal = dict(row)
    policy = (
        get_db().execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (row["workspace_id"], row["role"])).fetchone()
    )
    if policy:
        principal["role_permissions"] = json.loads(policy[0])
    return principal


def _members(workspace: int, user_ids: Iterable[int] | None = None) -> list[dict[str, Any]]:
    query = "SELECT id, role, workspace_id FROM users WHERE workspace_id = ? AND is_active = 1"
    values: list[Any] = [workspace]
    if user_ids is not None:
        chosen = sorted({int(item) for item in user_ids})
        if not chosen:
            return []
        query += " AND id IN (" + ",".join("?" for _ in chosen) + ")"
        values.extend(chosen)
    return [_principal(row) for row in get_db().execute(query, values)]


def _sees_case(principal: dict[str, Any], case_id: int) -> bool:
    from .autopsy_pipeline import full_case_scope_sql

    if not has_permission(principal, "cases.read"):
        return False
    scope, args = case_scope(principal)
    restricted, more = full_case_scope_sql(principal)
    return (
        get_db()
        .execute(
            f"SELECT 1 FROM incident_cases c WHERE c.id = ? AND c.workspace_id = ? AND c.archived_at IS NULL{scope}{restricted}",
            (case_id, principal["workspace_id"], *args, *more),
        )
        .fetchone()
        is not None
    )


def notify(
    recipients: Iterable[int | None] | None,
    kind: str,
    *,
    workspace: int,
    case_id: int | None = None,
    intake_alert_id: int | None = None,
    actor: int | None = None,
    dedup_key: str | None = None,
    permission: str | None = None,
    detail: dict[str, str] | None = None,
) -> int:
    """Notify active team members (all of them when recipients is None) who may see the subject; never the actor."""
    if kind not in KINDS:
        raise ValueError(f"unknown notification kind {kind}")
    chosen = None if recipients is None else [item for item in recipients if item is not None]
    sent = 0
    now = iso_now()
    for principal in _members(workspace, chosen):
        if principal["id"] == actor or (permission and not has_permission(principal, permission)):
            continue
        if case_id is not None and not _sees_case(principal, case_id):
            continue
        if intake_alert_id is not None and not has_permission(principal, "intake.read"):
            continue
        sent += (
            get_db()
            .execute(
                "INSERT OR IGNORE INTO notifications(workspace_id, user_id, kind, case_id, intake_alert_id, actor_id, dedup_key, created_at, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (workspace, principal["id"], kind, case_id, intake_alert_id, actor, dedup_key, now, json.dumps(detail, sort_keys=True) if detail else None),
            )
            .rowcount
        )
    return sent


def managers(workspace: int) -> list[int]:
    """The team's active managers and administrators: both decide what managers are asked to (approvals, escalations)."""
    return [
        int(row[0])
        for row in get_db().execute(
            "SELECT id FROM users WHERE workspace_id = ? AND is_active = 1 AND role IN ('soc_manager', 'admin') ORDER BY id", (workspace,)
        )
    ]


def account_administrators(workspace: int) -> list[int]:
    """The team's own active accounts that manage accounts (users.manage, the administrators): the people who can unlock
    or reset another member's sign-in. A linked MSSP account changes none of the team's members, so it is left out."""
    rows = get_db().execute("SELECT id, role FROM users WHERE workspace_id = ? AND is_active = 1 AND delegate_of IS NULL ORDER BY id", (workspace,))
    return [int(row["id"]) for row in rows if has_permission({"role": row["role"]}, "users.manage")]


def case_people(case_id: int) -> list[int]:
    """The case's assignee, or its analysts when nobody is assigned."""
    row = get_db().execute("SELECT assignee FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    if row and row["assignee"]:
        return [int(row["assignee"])]
    return [
        int(item[0])
        for item in get_db().execute("SELECT user_id FROM autopsy_case_members WHERE case_id = ? AND responsibility != 'previous_shift'", (case_id,))
    ]


def case_transition(case: sqlite3.Row, target: str, actor: int | None) -> None:
    """Who must act after a status change: reviewers when a case waits for review, the analyst when it comes back."""
    workspace = int(case["workspace_id"])
    if target == "awaiting_review":
        notify(None, "review_requested", workspace=workspace, case_id=int(case["id"]), actor=actor, permission="reports.approve")
    elif case["status"] == "awaiting_review" and target not in NO_NEW_WORK:
        notify(case_people(int(case["id"])), "case_returned", workspace=workspace, case_id=int(case["id"]), actor=actor)


# SLA thresholds (case worker) -----------------------------------------------------------------------------------


def check_sla_deadlines(now=None) -> int:
    """Notify the case's people at 80% of its response budget and, with the managers, when it runs out; once each."""
    from .autopsy_workspace import approved_cases_sql

    now = now or utc_now()
    sent = 0
    rows = (
        get_db()
        .execute(
            f"""SELECT * FROM incident_cases WHERE archived_at IS NULL AND status NOT IN {SQL_NO_NEW_WORK}
        AND sla_due_at IS NOT NULL AND sla_paused_at IS NULL AND {approved_cases_sql("incident_cases")} ORDER BY id"""
        )
        .fetchall()
    )
    for case in rows:
        try:
            sent += _sla_notify(case, now)
        except Exception as exc:
            # One case whose deadline cannot be computed (its calendar names a time zone the system no longer has, its
            # budget runs past the last date) must not stop the sweep for every other case, nor the worker that runs it
            # before its jobs. Its notification transaction rolled back whole; the next sweep tries the case again.
            deadline_sweep_failed(case["id"], exc)
    from .compliance import check_regulatory_deadlines

    sent += check_regulatory_deadlines(now)
    with transaction():
        cutoff = iso_stamp(now - timedelta(days=RETENTION_DAYS))
        get_db().execute("DELETE FROM notifications WHERE created_at < ?", (cutoff,))
    return sent


def _sla_notify(case: sqlite3.Row, now) -> int:
    """One case's response-deadline notifications, in its own transaction."""
    from .autopsy_workflow import sla_status

    status = sla_status(case, now)
    if status["configured"]:
        if status["status"] == "paused":
            return 0
        budget, elapsed, version = status["policy"]["minutes"] * 60, status["elapsed_work_seconds"], f"p{status['policy']['policy_version']}"
    else:
        # The fixed budget runs from the case's opening, without the time it spent closed before a reopen: that time
        # moved the due date later and is left out of both the budget and the time used, so a long closure never makes
        # the case look nearly due the moment it is reopened.
        start, due = parse_timestamp(case["created_at"]), parse_timestamp(case["sla_due_at"])
        excluded = int(case["sla_excluded_seconds"])
        budget = (due - start).total_seconds() - excluded
        elapsed, version = (now - start).total_seconds() - excluded, f"d{case['sla_due_at']}"
    if budget <= 0:
        return 0
    ratio = elapsed / budget
    workspace, case_id = int(case["workspace_id"]), int(case["id"])
    with transaction():
        if ratio >= 1:
            return notify(
                case_people(case_id) + managers(workspace), "sla_breached", workspace=workspace, case_id=case_id, dedup_key=f"sla100:{case_id}:{version}"
            )
        if ratio >= 0.8:
            return notify(case_people(case_id), "sla_warning", workspace=workspace, case_id=case_id, dedup_key=f"sla80:{case_id}:{version}")
    return 0


def deadline_sweep_failed(case_id: int, error: BaseException) -> None:
    """Log a case a deadline sweep skipped: its id and the error's class only, never the case's content."""
    logger.error("deadline_check_failed case_id=%s error_type=%s", case_id, type(error).__name__)


# Reading --------------------------------------------------------------------------------------------------------


def _visible_rows(user: dict[str, Any], *, unread_only: bool = False, limit: int | None = SCAN_LIMIT) -> list[sqlite3.Row]:
    rows = (
        get_db()
        .execute(
            f"""SELECT n.*, c.reference, socify_case_title(c.title, c.title_en) AS case_title, c.workspace_id AS case_workspace,
            a.title AS alert_title, a.severity AS alert_severity, a.workspace_id AS alert_workspace,
            socify_user_name(u.name, u.name_ar, u.name_en) AS actor_name
            FROM notifications n
            LEFT JOIN incident_cases c ON c.id = n.case_id
            LEFT JOIN intake_alerts a ON a.id = n.intake_alert_id
            LEFT JOIN users u ON u.id = n.actor_id
            WHERE n.user_id = ? AND n.workspace_id = ?{" AND n.read_at IS NULL" if unread_only else ""}
            ORDER BY n.id DESC{f" LIMIT {int(limit)}" if limit is not None else ""}""",
            (int(user["id"]), int(user["workspace_id"])),
        )
        .fetchall()
    )
    seen: dict[int, bool] = {}
    return [row for row in rows if _row_visible(user, row, seen)]


def _row_visible(user: dict[str, Any], row: sqlite3.Row, seen: dict[int, bool] | None = None) -> bool:
    """Whether a notification of the person's still points at something they may see: its case open to them, its alert
    in their team's intake they may read. The list, the unread count and marking as read all apply it."""
    seen = {} if seen is None else seen
    if row["case_id"] is not None:
        if row["case_id"] not in seen:
            seen[row["case_id"]] = _sees_case(user, int(row["case_id"]))
        if not seen[row["case_id"]]:
            return False
    return row["intake_alert_id"] is None or (row["alert_workspace"] == user["workspace_id"] and has_permission(user, "intake.read"))


def _view(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "kind": row["kind"],
        "created_at": row["created_at"],
        "read": row["read_at"] is not None,
        "actor_name": row["actor_name"],
        "case": {"id": row["case_id"], "reference": row["reference"], "title": row["case_title"]} if row["case_id"] else None,
        "alert": {"id": row["intake_alert_id"], "title": row["alert_title"], "severity": row["alert_severity"]} if row["intake_alert_id"] else None,
        "detail": json.loads(row["detail"]) if row["detail"] else None,
    }


@notifications_api.get("/api/notifications")
@answers(200)
@login_required
def list_notifications():
    user = current_user() or {}
    # Filtered first and cut after: rows the person may no longer see must not push older visible ones off the list.
    rows = _visible_rows(user)[:LIST_LIMIT]
    return jsonify({"items": [_view(row) for row in rows], "unread": _unread(user)})


def _unread(user: dict[str, Any]) -> int:
    """The badge count, counted the same way for the list and for the poll: among the latest unread notifications, not
    among the latest notifications whatever their state (the two disagreed once more than SCAN_LIMIT had arrived)."""
    return len(_visible_rows(user, unread_only=True))


@notifications_api.get("/api/notifications/unread")
@answers(200)
@login_required
def unread_count():
    return jsonify({"unread": _unread(current_user() or {})})


@notifications_api.post("/api/notifications/<int:notification_id>/read")
@answers(200, 404)
@login_required
def mark_read(notification_id: int):
    user = current_user() or {}
    with transaction():
        row = (
            get_db()
            .execute(
                "SELECT n.*, a.workspace_id AS alert_workspace FROM notifications n LEFT JOIN intake_alerts a ON a.id = n.intake_alert_id "
                "WHERE n.id = ? AND n.user_id = ? AND n.workspace_id = ?",
                (notification_id, int(user["id"]), int(user["workspace_id"])),
            )
            .fetchone()
        )
        # Only a notification the person can see in their list is theirs to mark: one of another team they were part
        # of, or about a case or alert since closed to them, answers as if it did not exist.
        if row is None or not _row_visible(user, row):
            return error_response("NOTIFICATION_NOT_FOUND", "الإشعار غير موجود", 404)
        get_db().execute("UPDATE notifications SET read_at = COALESCE(read_at, ?) WHERE id = ?", (iso_now(), notification_id))
    return jsonify({"id": notification_id, "read": True})


@notifications_api.post("/api/notifications/read-all")
@answers(200, 422)
@login_required
@request_body({}, optional=True, description="Takes no fields: no body or an empty object")
def mark_all_read():
    user = current_user() or {}
    if request.get_json(silent=True) not in (None, {}):
        return error_response("INVALID_NOTIFICATION_ACTION", "لا يقبل هذا الإجراء حقولًا", 422)
    with transaction():
        # What the bell shows as unread in this team, and nothing else (another team's, or about a case now closed to
        # the person, stays as it was).
        visible = [int(row["id"]) for row in _visible_rows(user, unread_only=True, limit=None)]
        now = iso_now()
        get_db().executemany("UPDATE notifications SET read_at = ? WHERE id = ? AND read_at IS NULL", [(now, identifier) for identifier in visible])
    return jsonify({"marked": len(visible)})
