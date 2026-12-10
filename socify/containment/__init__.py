"""Governed containment: an analyst asks for an action on a case's asset or indicator, a manager approves it, and the
egress service carries it out through an operator-declared connector (or simulates it).

States: pending_approval -> approved (dry run: simulated at once) -> executing -> succeeded | failed | outcome_unknown;
pending_approval -> rejected | cancelled; succeeded | outcome_unknown | rollback_failed -> rolling_back -> rolled_back |
rollback_failed. "outcome_unknown": the order may have run at the vendor or not (the answer was lost, or its result can
no longer be read); a person checks the vendor's console, and may roll it back. A rollback that failed leaves the
action in place at the vendor: it is rolled back again, through the connector or recorded as done by hand.

Rules that hold everywhere:
- The requester never approves their own request. Approving an action on a high or critical target needs the
  manager's password again (the same limited re-check as other sensitive actions). A target's importance is the
  highest recorded for it in any of the team's cases that still take work, matched on a normalised name
  (socify.containment.targets; blocking a domain or URL counts every recorded host name below it), read again inside
  the decision's transaction. Isolating a host or disabling an account whose importance nobody recorded needs the
  password too: an unknown target is treated as important.
- A team runs a connector only after its manager enabled it; each connector starts in dry-run, where nothing leaves
  SOCify and the result records exactly what would have been sent.
- Real execution needs SOCIFY_EGRESS_ENABLED=1: the request goes to the outbox, the egress service (the only one with
  network and connector credentials) executes it, and the result is read back by the case worker (sync_all_teams, on a
  fixed interval) and by the containment panel for its own team. One outbox message per decision, carrying a random
  dispatch token stored on the action first: a result is read only from the message that carries it.
- Every step is in the case custody chain and the audit log with the request hash, response hash, requester, approver
  and time; the requester and approver are notified. What a person asked for is recorded under their name; what SOCify
  read back from the outbox is recorded with no person (the system), whoever's request happened to read it.
"""

import hashlib
import json
import logging
import secrets
import sqlite3
from collections.abc import Iterable
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from ..api_contract import answers, boolean, identifier, request_body, text
from ..audit import record_audit
from ..case_states import NO_NEW_WORK, SQL_NO_NEW_WORK
from ..db import get_db, inserted_id, transaction
from ..security import actor_id, current_user, error_response, has_permission, login_required, require_permission, workspace_id
from ..timeutils import iso_now, parse_timestamp, utc_now
from ..validation import ValidationError
from . import connectors, targets

containment_api = Blueprint("containment", __name__)
logger = logging.getLogger(__name__)

MANAGER_ROLES = {"soc_manager", "admin"}
CRITICAL = {"high", "critical"}
# A case that takes no new work takes no containment step either (socify.case_states).
CLOSED_STATUSES = NO_NEW_WORK
# Cutting a host off or locking an account out: an unknown target is treated as important, so the approver confirms
# with their password unless the target's importance is recorded as low or medium.
STEP_UP_WHEN_UNKNOWN = frozenset({"isolate_host", "disable_user_and_revoke_sessions"})
STEP_UP_MESSAGE = "هدف مهم أو غير مصنف: أدخل كلمة مرورك لاعتماد الإجراء"
ROLLBACK_STEP_UP_MESSAGE = "هدف مهم أو غير مصنف: أدخل كلمة مرورك للتراجع عن الإجراء"
LIVE_STEP_UP_MESSAGE = "تشغيل الموصل فعليًا يرسل الإجراءات المعتمدة إلى المورد: أدخل كلمة مرورك للمتابعة"
DELEGATE_CONNECTOR_MESSAGE = "الحساب المرتبط لا يغيّر إعدادات موصلات الاحتواء؛ يتولى ذلك مدير الأمن السيبراني في الفريق"


def step_up_required(action: str, importance: str) -> bool:
    """Whether approving ``action`` on a target of this importance needs the approver's password again."""
    return importance in CRITICAL or (importance == "unknown" and action in STEP_UP_WHEN_UNKNOWN)


# An approved order (or a rollback) that has no outbox message this long after the decision lost it on the way. The
# same grace applies to an order whose linked message is gone or now carries another token (the outbox volume was
# recreated or restored to an older copy): a linked message never disappears otherwise, so the grace only leaves an
# operator the time to restore the two volumes one after the other before the action becomes an unknown outcome.
DISPATCH_GRACE_SECONDS = 300
STATES = (
    "pending_approval",
    "rejected",
    "cancelled",
    "approved",
    "executing",
    "succeeded",
    "failed",
    "outcome_unknown",
    "rolling_back",
    "rolled_back",
    "rollback_failed",
)
# Codes of an execute order that may have run (socify.containment.connectors.OUTCOME_UNKNOWN, set by the egress service)
# or whose result can no longer be read: the action is then "outcome_unknown", never "failed".
OUTCOME_UNKNOWN = connectors.OUTCOME_UNKNOWN
RESULT_LOST = "CONTAINMENT_RESULT_LOST"
# States from which a rollback may be asked for, through the connector or recorded as done by hand. A failed rollback
# left the action in place at the vendor, so it may be asked for again.
ROLLBACK_FROM = ("succeeded", "outcome_unknown", "rollback_failed")
# States of an action that still needs a decision or is on its way. Together with a real (not simulated) action that is
# or may be in place at the vendor (ROLLBACK_FROM), they keep a case from any move that stops new work on it
# (socify.case_states.NO_NEW_WORK: closure, cancellation, the false-positive verdict), which would leave the action
# undecided or impossible to roll back. A simulation left nothing at the vendor and never holds a case. An action no
# connector can roll back is settled by a manager recording that it was rolled back by hand (manual_rollback).
IN_FLIGHT = ("pending_approval", "approved", "executing", "rolling_back")
UNSETTLED_MESSAGE = (
    "للقضية إجراءات احتواء لم تُحسم؛ قرّر فيها أو ألغها أو تراجع عنها، أو سجّل التراجع اليدوي، قبل إغلاق القضية أو إلغائها أو تغيير حالتها إلى إيجابي كاذب"
)


def has_unsettled_actions(case_id: int) -> bool:
    """Whether the case holds an unsettled containment action (see IN_FLIGHT); read inside the caller's transaction."""
    flight = ",".join("?" for _ in IN_FLIGHT)
    placed = ",".join("?" for _ in ROLLBACK_FROM)
    row = (
        get_db()
        .execute(
            f"SELECT 1 FROM containment_actions WHERE case_id = ? AND (state IN ({flight}) OR (state IN ({placed}) AND dry_run = 0)) LIMIT 1",  # nosec B608  # placeholders only
            (case_id, *IN_FLIGHT, *ROLLBACK_FROM),
        )
        .fetchone()
    )
    return row is not None


def unsettled_refusal(case_id: int, target: str):
    """The refusal of a move of the case into ``target`` while containment on it is unsettled, or None; read inside the
    caller's write transaction."""
    if target in NO_NEW_WORK and has_unsettled_actions(case_id):
        return error_response("CASE_CONTAINMENT_UNSETTLED", UNSETTLED_MESSAGE, 409)
    return None


SCHEMA = """
CREATE TABLE IF NOT EXISTS containment_settings (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    connector TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    dry_run INTEGER NOT NULL DEFAULT 1 CHECK (dry_run IN (0, 1)),
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, connector)
);
CREATE TABLE IF NOT EXISTS containment_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    case_id INTEGER NOT NULL REFERENCES incident_cases(id),
    connector TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('isolate_host', 'disable_user_and_revoke_sessions', 'block_indicator', 'quarantine_artifact')),
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    host TEXT,
    record_id INTEGER,
    criticality TEXT NOT NULL CHECK (criticality IN ('unknown', 'low', 'medium', 'high', 'critical')),
    blast_radius TEXT NOT NULL CHECK (json_valid(blast_radius)),
    reason TEXT NOT NULL,
    rollback_plan TEXT NOT NULL,
    dry_run INTEGER NOT NULL CHECK (dry_run IN (0, 1)),
    state TEXT NOT NULL,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    requested_at TEXT NOT NULL,
    decided_by INTEGER REFERENCES users(id),
    decided_at TEXT,
    decision_reason TEXT,
    outbox_id INTEGER,
    dispatch_id TEXT,
    request_sha256 TEXT,
    response_sha256 TEXT,
    reference TEXT CHECK (reference IS NULL OR json_valid(reference)),
    error_code TEXT,
    executed_at TEXT,
    rollback_by INTEGER REFERENCES users(id),
    rollback_reason TEXT,
    rollback_outbox_id INTEGER,
    rollback_dispatch_id TEXT,
    rolled_back_at TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_containment_case ON containment_actions(case_id, id);
CREATE INDEX IF NOT EXISTS idx_containment_pending ON containment_actions(workspace_id, state)
"""
# One open request per action and target in a case. The request path checks it inside its write transaction; the index
# holds it for any other writer too.
ACTIVE_UNIQUE = """CREATE UNIQUE INDEX IF NOT EXISTS idx_containment_active_unique ON containment_actions(case_id, action, lower(target_value))
WHERE state IN ('pending_approval', 'approved', 'executing')"""
# The rollback plan is stored as the action's key (":manual" when the connector cannot roll it back) and worded in the
# reader's language where it is shown. Earlier versions stored these English sentences.
LEGACY_PLANS = {
    "Release the host from isolation (unisolate) once eradication is verified.": "isolate_host",
    "Re-enable the account after a password reset and MFA re-registration; sessions stay revoked.": "disable_user_and_revoke_sessions",
    "Remove the block indicator once the threat is closed or if it causes false positives.": "block_indicator",
    "Restore the file from quarantine by hand on the endpoint console if it proves benign.": "quarantine_artifact",
}
MANUAL_SUFFIX = " Rollback is manual for this action."


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)
    # Each order's dispatch token (socify.containment._dispatch). Actions stored before them have none.
    columns = {row[1] for row in connection.execute("PRAGMA table_info(containment_actions)")}
    for column in ("dispatch_id", "rollback_dispatch_id"):
        if column not in columns:
            connection.execute(f"ALTER TABLE containment_actions ADD COLUMN {column} TEXT")
    for sentence, key in LEGACY_PLANS.items():
        connection.execute("UPDATE containment_actions SET rollback_plan = ? WHERE rollback_plan = ?", (key, sentence))
        connection.execute("UPDATE containment_actions SET rollback_plan = ? WHERE rollback_plan = ?", (f"{key}:manual", sentence + MANUAL_SUFFIX))
    try:
        connection.execute(ACTIVE_UNIQUE)
    except sqlite3.IntegrityError:
        # Two open requests for one target, filed before requests were checked inside their transaction. Nothing is
        # cancelled behind the team's back: the index is created at a later start, once a manager has decided them.
        logger.warning("containment: duplicate open requests exist; the one-open-request index waits until they are decided")


def _text(value: object, limit: int, minimum: int = 0, message: str = "النص أطول أو أقصر من المسموح") -> str:
    text = str(value).strip() if isinstance(value, str) else ""
    if len(text) < minimum or len(text) > limit:
        raise ValidationError(message)
    return text


def _manager(user: dict[str, Any]) -> bool:
    return user.get("role") in MANAGER_ROLES and has_permission(user, "cases.assign")


# Connectors available to the team -------------------------------------------------------------------------------


def active_team_count() -> int:
    return int(get_db().execute("SELECT COUNT(*) FROM workspaces WHERE is_active = 1").fetchone()[0])


def team_connectors(workspace: int) -> list[dict[str, Any]]:
    """The declared connectors this team may use. A connector holds one customer's credentials, so it is offered only to
    the teams its declaration names (``@team+team``, socify.containment.connectors); one bound to no team is offered
    while the server has a single active team, and to no team once there are more. The request, decision and rollback
    routes and the connector settings all read this list, so a team never reaches another team's connector."""
    settings = {row["connector"]: row for row in get_db().execute("SELECT * FROM containment_settings WHERE workspace_id = ?", (workspace,))}
    declarations = current_app.config.get("CONTAINMENT_CONNECTORS") or {}
    single_team = any(declared.get("teams") is None for declared in declarations.values()) and active_team_count() == 1
    entries = []
    for name, declared in declarations.items():
        bound = declared.get("teams")
        if not (workspace in bound if bound is not None else single_team):
            continue
        row = settings.get(name)
        entries.append(
            {
                "name": name,
                "kind": declared["kind"],
                "actions": list(declared["actions"]),
                # Per action, the target types this connector kind takes (Defender quarantines by SHA-1 only).
                "targets": {action: list(connectors.targets_for(declared["kind"], action)) for action in declared["actions"] if action in connectors.ACTIONS},
                "enabled": bool(row["enabled"]) if row else False,
                "dry_run": bool(row["dry_run"]) if row else True,
            }
        )
    return entries


def _catalog_view(workspace: int) -> dict[str, Any]:
    return {
        "connectors": team_connectors(workspace),
        "actions": {
            name: {"targets": list(spec["targets"]), "d3fend": {"id": spec["d3fend"][0], "name": spec["d3fend"][1]}}
            for name, spec in connectors.ACTIONS.items()
        },
        "egress_enabled": bool(current_app.config.get("EGRESS_ENABLED")),
    }


@containment_api.get("/api/containment/catalog")
@answers(200)
@require_permission("cases.read")
def catalog_view():
    user = current_user() or {}
    return jsonify({**_catalog_view(workspace_id()), "can_manage": _manager(user)})


def _runs_live(workspace: int, name: str) -> bool:
    row = get_db().execute("SELECT enabled, dry_run FROM containment_settings WHERE workspace_id = ? AND connector = ?", (workspace, name)).fetchone()
    return row is not None and bool(row["enabled"]) and not row["dry_run"]


@containment_api.put("/api/containment/connectors/<name>")
@answers(200, 403, 404, 422, 429)
@require_permission("cases.assign")
@request_body(
    {
        "enabled": boolean(),
        "dry_run": boolean(description="True: an approved action is simulated and nothing is sent to the vendor"),
        "current_password": text(72, description="The manager's own password, needed to switch a connector to live runs"),
    },
    required=("enabled", "dry_run"),
)
def configure_connector(name: str):
    """Switch a connector on or off and between simulation and live runs. Going live (enabled, not in simulation) needs the
    manager's password again: from then on an approval acts at the vendor. A linked MSSP account changes none of it, a
    setting that would outlive its grant (socify.teams.delegate_persistence_refused)."""
    from ..auth import step_up_refusal
    from ..teams import delegate_persistence_refused

    user = current_user() or {}
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "تفعيل موصلات الاحتواء لمدير الأمن السيبراني", 403)
    if refusal := delegate_persistence_refused(user, DELEGATE_CONNECTOR_MESSAGE):
        return refusal
    if name not in {entry["name"] for entry in team_connectors(workspace_id())}:
        return error_response("CONNECTOR_NOT_FOUND", "الموصل غير معرّف لهذا الفريق في إعدادات الخادم", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not {"enabled", "dry_run"} <= data.keys() or type(data["enabled"]) is not bool or type(data["dry_run"]) is not bool:
        return error_response("INVALID_CONNECTOR_SETTINGS", "حدد التفعيل ووضع المحاكاة", 422)
    live = data["enabled"] and not data["dry_run"]
    verified = False
    if live and not _runs_live(workspace_id(), name):
        refused = step_up_refusal(user, data.get("current_password"), LIVE_STEP_UP_MESSAGE)
        if refused is not None:
            return refused
        verified = True
    settings = {"enabled": data["enabled"], "dry_run": data["dry_run"]}
    with transaction():
        # Read again where the setting is written: a connector another manager switched back to simulation meanwhile
        # goes live again only with this manager's password.
        if live and not verified and not _runs_live(workspace_id(), name):
            return error_response("REAUTHENTICATION_REQUIRED", LIVE_STEP_UP_MESSAGE, 403)
        get_db().execute(
            """INSERT INTO containment_settings(workspace_id, connector, enabled, dry_run, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(workspace_id, connector) DO UPDATE SET enabled = excluded.enabled, dry_run = excluded.dry_run,
            updated_by = excluded.updated_by, updated_at = excluded.updated_at""",
            (workspace_id(), name, int(data["enabled"]), int(data["dry_run"]), actor_id(), iso_now()),
        )
        record_audit(get_db(), "configure", "containment_connector", name, details=settings)
    # The same shape as reading the catalogue, so the page can redraw from the answer.
    return jsonify({**_catalog_view(workspace_id()), "can_manage": _manager(user)})


# Requests -------------------------------------------------------------------------------------------------------


IMPORTANCE_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# The blast radius is stored with the request: a domain over hundreds of recorded hosts lists the most important ones.
COVERED_ASSETS_SHOWN = 20


def _recorded_importance(payload: dict[str, Any]) -> str:
    # Assets record their importance (socify.autopsy_domain); indicators carry none, so theirs is unknown.
    return str(payload["importance"]) if payload.get("importance") in {"low", "medium", "high", "critical"} else "unknown"


# The team's assets and indicators, each with its parsed payload and whether its case still takes work.
TeamRecords = list[tuple[sqlite3.Row, dict[str, Any], bool]]


def team_records(workspace: int, case_ids: Iterable[int]) -> TeamRecords:
    """The team's asset and indicator records that requests in ``case_ids`` are weighed against: those cases' own, and
    those of every case that still takes work. An archived or finished case lends no importance to another case's
    request, so its records are never read or parsed; read once for a whole list of requests."""
    wanted = sorted({int(case_id) for case_id in case_ids})
    takes_work = f"c.archived_at IS NULL AND c.status NOT IN {SQL_NO_NEW_WORK}"
    listed = ", ".join("?" for _ in wanted) or "NULL"
    rows = (
        get_db()
        .execute(
            f"""SELECT r.id, r.case_id, r.kind, r.payload, r.updated_by, r.updated_at, ({takes_work}) AS takes_work
        FROM autopsy_records r JOIN incident_cases c ON c.id = r.case_id
        WHERE c.workspace_id = ? AND r.kind IN ('asset', 'indicator') AND (r.case_id IN ({listed}) OR ({takes_work})) ORDER BY r.id""",  # nosec B608  # fixed SQL lists and placeholders
            (workspace, *wanted),
        )
        .fetchall()
    )
    return [(row, json.loads(row["payload"]), bool(row["takes_work"])) for row in rows]


def _target_records(
    case_id: int, workspace: int, target_type: str, value: str, reach: bool = False, records: TeamRecords | None = None
) -> list[tuple[sqlite3.Row, dict[str, Any]]]:
    """Every asset and indicator of the team that is this target (socify.containment.targets): in this case, and in each
    other case of the team that still takes work (an archived or finished case lends no importance). With ``reach``,
    also every one the action reaches beyond its literal target: the host names below a blocked domain. ``records``
    are the team's records read once for a list of requests; a decision reads them afresh inside its transaction."""
    target = targets.target_identity(target_type, value)
    found = []
    for row, payload, takes_work in records if records is not None else team_records(workspace, (case_id,)):
        if int(row["case_id"]) != case_id and not takes_work:
            continue
        if targets.reaches(target_type, target, row["kind"], payload) if reach else targets.matches(target, row["kind"], payload):
            found.append((row, payload))
    return found


def _ranked(entries: list[tuple[sqlite3.Row, dict[str, Any]]]) -> tuple[sqlite3.Row, dict[str, Any]] | None:
    return max(entries, key=lambda entry: (IMPORTANCE_RANK.get(_recorded_importance(entry[1]), 0), entry[0]["kind"] == "asset"), default=None)


def _matching_record(case_id: int, workspace: int, target_type: str, value: str) -> sqlite3.Row | None:
    """This case's asset or indicator that is the target; the most important one when several match."""
    best = _ranked([entry for entry in _target_records(case_id, workspace, target_type, value) if int(entry[0]["case_id"]) == case_id])
    return best[0] if best else None


def _blast_radius(case_id: int, workspace: int, target_type: str, value: str, records: TeamRecords | None = None) -> tuple[str, dict[str, Any]]:
    """What the approver should weigh: the target's importance (the highest the team recorded for it in any case that
    still takes work, counting what a block of a domain reaches below it), its role as this case records it, this case's
    assets the action reaches, and how many other open cases name it."""
    found = _target_records(case_id, workspace, target_type, value, reach=True, records=records)
    strongest = _ranked(found)
    criticality = _recorded_importance(strongest[1]) if strongest else "unknown"
    mine = [entry for entry in found if int(entry[0]["case_id"]) == case_id]
    target = targets.target_identity(target_type, value)
    own = _ranked([entry for entry in mine if targets.matches(target, entry[0]["kind"], entry[1])])
    # What the target is (its type, role, assessment and owner) comes only from this case's own record of the target
    # itself: another case may be closed to the requester, so only its importance, never its words, informs the
    # decision; and a host below a blocked domain is not the domain.
    payload = own[1] if own else {}
    reached = _ranked(mine)
    own_rank = IMPORTANCE_RANK.get(_recorded_importance(reached[1]), 0) if reached else 0
    # This case's assets the action reaches, most important first, by the names this case records (another case's names
    # stay out for the same reason as its words).
    covered: list[dict[str, str]] = []
    seen: set[str] = set()
    for _row, item in sorted(
        (entry for entry in mine if entry[0]["kind"] == "asset"), key=lambda entry: IMPORTANCE_RANK.get(_recorded_importance(entry[1]), 0), reverse=True
    ):
        name = item.get("name")
        if isinstance(name, str) and name not in seen and len(covered) < COVERED_ASSETS_SHOWN:
            seen.add(name)
            covered.append({"name": name, "importance": _recorded_importance(item)})
    radius = {
        "target_type": target_type,
        "target": value,
        "asset_type": payload.get("type"),
        "asset_role": payload.get("role"),
        "assessment": payload.get("assessment"),
        "owner": payload.get("owner"),
        "criticality": criticality,
        # The importance came from another of the team's open cases; which one is not named (the requester may not see it).
        "criticality_from_other_case": IMPORTANCE_RANK.get(criticality, 0) > own_rank,
        "other_open_cases": len({int(row["case_id"]) for row, _ in found if int(row["case_id"]) != case_id}),
        "covered_assets": covered,
    }
    return criticality, radius


def _importance(row: sqlite3.Row, records: TeamRecords | None = None) -> str:
    """The higher of the importance recorded with the request and the target's importance across the team now."""
    current = _blast_radius(int(row["case_id"]), int(row["workspace_id"]), row["target_type"], row["target_value"], records)[0]
    return max(row["criticality"], current, key=lambda value: IMPORTANCE_RANK.get(value, 0))


def _vouched_importance(row: sqlite3.Row, records: TeamRecords | None = None, decider: int | None = None) -> str:
    """The importance the password re-check weighs. Whoever wants the action through could otherwise rate the target low
    and skip the re-check, so a low or medium importance counts as unknown on a record written last by the requester or
    by ``decider`` (the manager deciding now), or changed after the request was filed (a high or critical one still
    counts: it only raises the bar). The importance stored with the request counts only when high or critical, for the
    same reason."""
    found = _target_records(int(row["case_id"]), int(row["workspace_id"]), row["target_type"], row["target_value"], reach=True, records=records)
    interested = {row["requested_by"], decider} - {None}
    levels = [row["criticality"] if row["criticality"] in CRITICAL else "unknown"]
    for record, payload in found:
        level = _recorded_importance(payload)
        vouched = record["updated_by"] not in interested and str(record["updated_at"] or "") <= str(row["requested_at"])
        levels.append(level if level in CRITICAL or vouched else "unknown")
    return max(levels, key=lambda value: IMPORTANCE_RANK.get(value, 0))


def _needs_step_up(row: sqlite3.Row, records: TeamRecords | None = None, decider: int | None = None) -> bool:
    return step_up_required(row["action"], _vouched_importance(row, records, decider))


def _rollback_needs_step_up(row: sqlite3.Row, records: TeamRecords | None = None, decider: int | None = None) -> bool:
    """Releasing an isolated host or re-enabling a disabled account hands access back to whoever was contained, so a real
    rollback weighs the target exactly as its approval did; a simulation left nothing at the vendor and needs none."""
    return row["state"] in ROLLBACK_FROM and not row["dry_run"] and _needs_step_up(row, records, decider)


def _rollback_plan(action: str, connector_kind: str) -> str:
    """The plan's key: the action, marked ":manual" when this connector kind cannot roll it back (the interface words it)."""
    return f"{action}:manual" if connectors.rollback_manual(connector_kind, action) else action


def _view(row: sqlite3.Row, records: TeamRecords | None = None) -> dict[str, Any]:
    # Weighed as for the person reading: a rating they wrote themselves would not spare them the password.
    viewer = (current_user() or {}).get("id")
    names = {
        key: get_db().execute("SELECT socify_user_name(name, name_ar, name_en) FROM users WHERE id = ?", (row[key],)).fetchone()[0] if row[key] else None
        for key in ("requested_by", "decided_by", "rollback_by")
    }
    spec = connectors.ACTIONS[row["action"]]
    return {
        # The dispatch tokens stay between SOCify, the outbox and the connector.
        **{key: value for key, value in dict(row).items() if key not in {"blast_radius", "reference", "dispatch_id", "rollback_dispatch_id"}},
        # Whether approving it now asks for the approver's password; the interface shows the field from this alone.
        "step_up_required": row["state"] == "pending_approval" and _needs_step_up(row, records, viewer),
        # Whether a rollback may be asked for now (ROLLBACK_FROM); the interface offers it from this alone.
        "rollback_allowed": row["state"] in ROLLBACK_FROM,
        # Whether asking for that rollback asks for the password (a real action on an important target, as for approving).
        "rollback_step_up_required": _rollback_needs_step_up(row, records, viewer),
        "dry_run": bool(row["dry_run"]),
        "blast_radius": json.loads(row["blast_radius"]),
        "reference": json.loads(row["reference"]) if row["reference"] else None,
        "d3fend": {"id": spec["d3fend"][0], "name": spec["d3fend"][1]},
        "requested_by_name": names["requested_by"],
        "decided_by_name": names["decided_by"],
        "rollback_by_name": names["rollback_by"],
    }


def _case_locked(case_id: int) -> bool:
    """Read inside a write transaction: a closed, cancelled or archived case takes no new containment step."""
    row = get_db().execute("SELECT status, archived_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    return row is None or row["status"] in CLOSED_STATUSES or row["archived_at"] is not None


def _case(case_id: int):
    from ..cases import _case_row
    from ..notifications import _sees_case

    case = _case_row(case_id)
    return case if case is not None and _sees_case(current_user() or {}, case_id) else None


@containment_api.get("/api/cases/<int:case_id>/containment")
@answers(200, 404)
@require_permission("cases.read")
def case_actions(case_id: int):
    if _case(case_id) is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    sync_results()
    rows = get_db().execute("SELECT * FROM containment_actions WHERE case_id = ? ORDER BY id DESC", (case_id,)).fetchall()
    user = current_user() or {}
    weighed = any(row["state"] == "pending_approval" or (row["state"] in ROLLBACK_FROM and not row["dry_run"]) for row in rows)
    records = team_records(workspace_id(), (case_id,)) if weighed else None
    return jsonify(
        {
            "items": [_view(row, records) for row in rows],
            **_catalog_view(workspace_id()),
            "can_request": has_permission(user, "cases.update"),
            "can_approve": _manager(user),
        }
    )


@containment_api.post("/api/cases/<int:case_id>/containment")
@answers(201, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "action": text(choices=connectors.ACTIONS.keys()),
        "connector": text(description="A connector the server declares for this team"),
        "target_type": text(choices=sorted({target for entry in connectors.ACTIONS.values() for target in entry["targets"]})),
        "target_value": text(2000, min_length=1),
        "host": text(253, min_length=1, description="The device holding the file; only for quarantine_artifact, which requires it"),
        "record_id": identifier(description="The case's asset or indicator record that is the target"),
        "reason": text(1000, min_length=10),
    },
    required=("action", "connector", "target_type", "target_value", "reason"),
)
def request_action(case_id: int):
    case = _case(case_id)
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] in CLOSED_STATUSES:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict):
            raise ValidationError("الإجراء أو نوع الهدف غير مدعوم")
        action, connector_name, target_type = data.get("action"), data.get("connector"), data.get("target_type")
        # Types first: a list or object here must be a 422, never an unhashable lookup.
        if not all(isinstance(value, str) for value in (action, connector_name, target_type)):
            raise ValidationError("الإجراء أو نوع الهدف غير مدعوم")
        if action not in connectors.ACTIONS or target_type not in connectors.ACTIONS[action]["targets"]:
            raise ValidationError("الإجراء أو نوع الهدف غير مدعوم")
        target_value = _text(data.get("target_value"), 2000, 1, "اكتب قيمة الهدف (حتى 2000 محرف)")
        if not connectors.valid_target(target_type, target_value):
            raise ValidationError("قيمة الهدف لا تطابق نوعه")
        host = data.get("host")
        if action == "quarantine_artifact":
            host = _text(host, 253, 1, "اسم الجهاز غير صالح")
            if not connectors.valid_target("host", host):
                raise ValidationError("اسم الجهاز غير صالح")
        elif host is not None:
            raise ValidationError("اسم الجهاز لا يُطلب إلا للحجر")
        reason = _text(data.get("reason"), 1000, 10, "اكتب سبب الطلب (10 محارف على الأقل)")
        record_id = data.get("record_id")
        if record_id is not None and (type(record_id) is not int or not 1 <= record_id <= 9223372036854775807):
            raise ValidationError("السجل المختار غير صالح")
    except ValidationError as exc:
        return error_response("INVALID_CONTAINMENT_REQUEST", exc.public_message, 422)
    if record_id is not None:
        # A chosen record must be the target itself, so a low-importance record cannot stand in for a critical asset.
        chosen = (
            get_db()
            .execute("SELECT id, kind, payload FROM autopsy_records WHERE id = ? AND case_id = ? AND kind IN ('asset', 'indicator')", (record_id, case_id))
            .fetchone()
        )
        if chosen is None:
            return error_response("RECORD_NOT_FOUND", "الأصل أو المؤشر غير موجود في القضية", 404)
        payload = json.loads(chosen["payload"])
        if not targets.matches(targets.target_identity(str(target_type), target_value), chosen["kind"], payload):
            return error_response("INVALID_CONTAINMENT_REQUEST", "السجل المختار لا يطابق الهدف", 422)
    now = iso_now()
    # The connector, the open-request check and the insert share one write transaction: two requests sent at once for the
    # same target cannot both pass, and a connector switched off meanwhile is seen.
    with transaction():
        # The case may have been closed between the first read and this write.
        if _case_locked(case_id):
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        connector = next((entry for entry in team_connectors(workspace_id()) if entry["name"] == connector_name), None)
        if connector is None or not connector["enabled"] or action not in connector["actions"]:
            return error_response("CONNECTOR_UNAVAILABLE", "الموصل غير مفعّل للفريق أو لا يدعم هذا الإجراء", 409)
        if target_type not in connectors.targets_for(connector["kind"], action):
            # Checked before anything is queued or simulated: a simulation must never record what the live run refuses.
            return error_response("CONTAINMENT_TARGET_UNSUPPORTED", "هذا الموصل لا ينفذ الإجراء على هذا النوع من الأهداف؛ اختر نوع هدف يدعمه", 422)
        duplicate = (
            get_db()
            .execute(
                "SELECT id FROM containment_actions WHERE case_id = ? AND action = ? AND lower(target_value) = lower(?) AND state IN ('pending_approval', 'approved', 'executing')",
                (case_id, action, target_value),
            )
            .fetchone()
        )
        if duplicate:
            return error_response("CONTAINMENT_DUPLICATE", "يوجد طلب مفتوح للإجراء نفسه على الهدف نفسه", 409, {"action_id": duplicate["id"]})
        record = _matching_record(case_id, workspace_id(), str(target_type), target_value)
        criticality, radius = _blast_radius(case_id, workspace_id(), str(target_type), target_value)
        action_id = inserted_id(
            get_db().execute(
                """INSERT INTO containment_actions(workspace_id, case_id, connector, action, target_type, target_value, host, record_id, criticality,
                blast_radius, reason, rollback_plan, dry_run, state, requested_by, requested_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?, ?)""",
                (
                    workspace_id(),
                    case_id,
                    connector_name,
                    action,
                    target_type,
                    target_value,
                    host,
                    record["id"] if record else None,
                    criticality,
                    json.dumps(radius, ensure_ascii=False),
                    reason,
                    _rollback_plan(action, connector["kind"]),
                    int(connector["dry_run"]),
                    actor_id(),
                    now,
                    now,
                ),
            )
        )
        _trail(
            case_id,
            action_id,
            "containment_requested",
            {"action": action, "target": target_value, "connector": connector_name, "dry_run": connector["dry_run"]},
        )
        from ..notifications import managers, notify

        notify(managers(workspace_id()), "containment_requested", workspace=workspace_id(), case_id=case_id, actor=actor_id())
    return jsonify({"action": _view(_row(action_id))}), 201


def _row(action_id: int) -> sqlite3.Row:
    row = get_db().execute("SELECT * FROM containment_actions WHERE id = ?", (action_id,)).fetchone()
    if row is None:
        raise LookupError(action_id)
    return row


def _trail(case_id: int, action_id: int, event: str, details: dict[str, Any], result: str = "success", *, system: bool = False) -> None:
    """One step in the case's custody chain and the audit log. A person's own request (asking, deciding, cancelling,
    asking for a rollback) is recorded under their name; ``system=True`` records what SOCify itself read back from the
    outbox with no person, whoever's request or worker ran it."""
    from ..autopsy_domain import custody

    workspace = get_db().execute("SELECT workspace_id FROM incident_cases WHERE id = ?", (case_id,)).fetchone()["workspace_id"]
    custody(case_id, event, {"containment_action_id": action_id, **details}, system=system)
    record_audit(get_db(), event, "containment_action", action_id, result, {"case_id": case_id, **details}, workspace=workspace, system=system)


def _owned(action_id: int):
    row = get_db().execute("SELECT * FROM containment_actions WHERE id = ? AND workspace_id = ?", (action_id, workspace_id())).fetchone()
    if row is None or _case(int(row["case_id"])) is None:
        return None
    return row


@containment_api.post("/api/containment/<int:action_id>/cancel")
@answers(200, 403, 404, 409)
@require_permission("cases.update")
def cancel_action(action_id: int):
    row = _owned(action_id)
    if row is None:
        return error_response("CONTAINMENT_NOT_FOUND", "طلب الاحتواء غير موجود", 404)
    if row["requested_by"] != actor_id() and not _manager(current_user() or {}):
        return error_response("PERMISSION_DENIED", "يلغي الطلب صاحبه أو المدير", 403)
    with transaction():
        changed = (
            get_db()
            .execute("UPDATE containment_actions SET state = 'cancelled', updated_at = ? WHERE id = ? AND state = 'pending_approval'", (iso_now(), action_id))
            .rowcount
        )
        if changed != 1:
            return error_response("CONTAINMENT_STATE_CONFLICT", "تغيرت حالة الطلب", 409)
        _trail(int(row["case_id"]), action_id, "containment_cancelled", {})
    return jsonify({"action": _view(_row(action_id))})


@containment_api.post("/api/containment/<int:action_id>/decision")
@answers(200, 403, 404, 409, 422, 429)
@login_required
@request_body(
    {
        "decision": text(choices=("approve", "reject")),
        "reason": text(1000, description="Required, at least 3 characters, to reject"),
        "current_password": text(72, description="The approver's own password, needed for an important or unclassified target"),
    },
    required=("decision",),
)
def decide(action_id: int):
    """Approve (and start) or reject a request. Never by its requester; a password re-check for an important target."""
    from ..auth import step_up_refusal

    user = current_user() or {}
    row = _owned(action_id)
    if row is None:
        return error_response("CONTAINMENT_NOT_FOUND", "طلب الاحتواء غير موجود", 404)
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "اعتماد الاحتواء لمدير الأمن السيبراني", 403)
    if row["requested_by"] == user["id"]:
        return error_response("CONTAINMENT_SELF_APPROVAL", "لا يعتمد صاحب الطلب طلبه؛ يلزم مدير آخر", 403)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("decision"), str) or data["decision"] not in {"approve", "reject"}:
        return error_response("INVALID_CONTAINMENT_DECISION", "اختر الاعتماد أو الرفض", 422)
    try:
        reason = _text(data.get("reason"), 1000, 3 if data["decision"] == "reject" else 0)
    except ValidationError:
        return error_response("INVALID_CONTAINMENT_DECISION", "اكتب سبب الرفض", 422)
    approve = data["decision"] == "approve"
    if _case_locked(int(row["case_id"])):
        # Nothing to confirm on a case that takes no new step; checked again inside the write transaction below.
        return error_response("CASE_CLOSED", "القضية مغلقة؛ لا يُعتمد أو يُرفض طلب فيها. يمكن إلغاء الطلب", 409)
    verified = False
    if approve and _needs_step_up(row, decider=user["id"]):
        # A linked MSSP manager confirms with the password of their own (home) account, while its grant stands.
        refused = step_up_refusal(user, data.get("current_password"), STEP_UP_MESSAGE)
        if refused is not None:
            return refused
        verified = True
    now = iso_now()
    with transaction():
        if _case_locked(int(row["case_id"])):
            return error_response("CASE_CLOSED", "القضية مغلقة؛ لا يُعتمد أو يُرفض طلب فيها. يمكن إلغاء الطلب", 409)
        # Read again inside the write transaction: the target's importance and the team's connector as they stand at
        # the decision, not as they stood before the password check.
        importance = _importance(row)
        if approve and _needs_step_up(row, decider=user["id"]) and not verified:
            return error_response("REAUTHENTICATION_REQUIRED", STEP_UP_MESSAGE, 403)
        # A connector switched off or back to simulation after the request was filed must not run live on an old approval.
        connector = next((item for item in team_connectors(int(row["workspace_id"])) if item["name"] == row["connector"]), None)
        if approve and (connector is None or not connector["enabled"] or row["action"] not in connector["actions"]):
            return error_response("CONTAINMENT_CONNECTOR_DISABLED", "الموصل غير مفعّل للفريق الآن؛ لا يمكن اعتماد الطلب", 409)
        dry_run = int(bool(row["dry_run"]) or bool(connector and connector["dry_run"]))
        if approve and not dry_run and not current_app.config.get("EGRESS_ENABLED"):
            return error_response("EGRESS_DISABLED", "الإرسال الخارجي معطّل؛ لا يمكن تنفيذ إجراء حقيقي. فعّل المحاكاة أو اطلب من مسؤول الخادم تفعيل الإرسال", 409)
        target = "approved" if approve else "rejected"
        changed = (
            get_db()
            .execute(
                "UPDATE containment_actions SET state = ?, decided_by = ?, decided_at = ?, decision_reason = ?, dry_run = ?, criticality = ?, updated_at = ? "
                "WHERE id = ? AND state = 'pending_approval'",
                (target, user["id"], now, reason or None, dry_run, importance, now, action_id),
            )
            .rowcount
        )
        if changed != 1:
            return error_response("CONTAINMENT_STATE_CONFLICT", "تغيرت حالة الطلب", 409)
        _trail(int(row["case_id"]), action_id, f"containment_{target}", {"reason": reason, "criticality": importance})
        from ..notifications import notify

        notify([row["requested_by"]], "containment_decided", workspace=workspace_id(), case_id=int(row["case_id"]), actor=user["id"])
        if target == "approved" and dry_run:
            _simulate(_row(action_id), "execute")
    if target == "approved" and not dry_run:
        # Only after the approval is committed does the order go to the outbox (its own database).
        _dispatch(action_id, "execute")
    return jsonify({"action": _view(_row(action_id))})


@containment_api.post("/api/containment/<int:action_id>/rollback")
@answers(200, 403, 404, 409, 422, 429)
@require_permission("cases.update")
@request_body(
    {
        "reason": text(1000, min_length=5),
        "current_password": text(72, description="The manager's own password, needed for an important or unclassified target"),
    },
    required=("reason",),
)
def rollback(action_id: int):
    """Undo an action through its connector. A real action on an important target asks for the manager's password again,
    weighed exactly as its approval was (_rollback_needs_step_up)."""
    from ..auth import step_up_refusal

    user = current_user() or {}
    row = _owned(action_id)
    if row is None:
        return error_response("CONTAINMENT_NOT_FOUND", "طلب الاحتواء غير موجود", 404)
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "التراجع عن الاحتواء لمدير الأمن السيبراني", 403)
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict) or "reason" not in data:
            raise ValidationError("اكتب سبب التراجع")
        reason = _text(data["reason"], 1000, 5)
    except ValidationError:
        return error_response("INVALID_CONTAINMENT_ROLLBACK", "اكتب سبب التراجع (5 محارف على الأقل)", 422)
    declared = (current_app.config.get("CONTAINMENT_CONNECTORS") or {}).get(row["connector"])
    if declared is None:
        return error_response("CONTAINMENT_CONNECTOR_DISABLED", "الموصل لم يعد معرّفًا في الخادم؛ نفّذ التراجع يدويًا", 409)
    if connectors.rollback_manual(declared["kind"], row["action"]):
        return error_response("CONTAINMENT_ROLLBACK_MANUAL", "لا يتراجع هذا الموصل عن هذا الإجراء؛ نفّذ التراجع يدويًا من منصة المورد", 409)
    verified = False
    if _rollback_needs_step_up(row, decider=user["id"]):
        refused = step_up_refusal(user, data.get("current_password"), ROLLBACK_STEP_UP_MESSAGE)
        if refused is not None:
            return refused
        verified = True
    with transaction():
        if _case_locked(int(row["case_id"])):
            return error_response("CASE_CLOSED", "القضية مغلقة؛ أعد فتحها قبل التراجع عن الإجراء", 409)
        # Weighed again inside the write transaction, as the approval is: the target's importance as it stands now.
        if _rollback_needs_step_up(_row(action_id), decider=user["id"]) and not verified:
            return error_response("REAUTHENTICATION_REQUIRED", ROLLBACK_STEP_UP_MESSAGE, 403)
        # The rollback runs through the connector as the team has it now.
        connector = next((item for item in team_connectors(int(row["workspace_id"])) if item["name"] == row["connector"]), None)
        if connector is None or not connector["enabled"]:
            return error_response("CONTAINMENT_CONNECTOR_DISABLED", "الموصل غير مفعّل للفريق الآن؛ لا يمكن التراجع عبره", 409)
        if not row["dry_run"] and connector["dry_run"]:
            # A real action is never "rolled back" by a simulation that leaves it in place.
            return error_response(
                "CONTAINMENT_CONNECTOR_SIMULATION", "نُفذ الإجراء فعليًا والموصل الآن في وضع المحاكاة؛ أعده إلى التنفيذ الفعلي أو تراجع يدويًا", 409
            )
        if not row["dry_run"] and not current_app.config.get("EGRESS_ENABLED"):
            return error_response("EGRESS_DISABLED", "الإرسال الخارجي معطّل؛ لا يمكن تنفيذ التراجع", 409)
        # An action whose outcome is unknown may have run, so it may be rolled back too; the connector refuses a rollback
        # that needs a reference the action never received (CONTAINMENT_ROLLBACK_MANUAL). A rollback asked for again
        # after one failed is a new order: the failed one's message and token are let go, so it is queued afresh
        # (_dispatch) and its result is never read from the old message.
        changed = (
            get_db()
            .execute(
                "UPDATE containment_actions SET state = 'rolling_back', rollback_by = ?, rollback_reason = ?, rollback_outbox_id = NULL, "
                "rollback_dispatch_id = NULL, updated_at = ? "
                f"WHERE id = ? AND state IN ({', '.join('?' for _ in ROLLBACK_FROM)})",  # nosec B608  # placeholders only
                (user["id"], reason, iso_now(), action_id, *ROLLBACK_FROM),
            )
            .rowcount
        )
        if changed != 1:
            return error_response("CONTAINMENT_STATE_CONFLICT", "التراجع متاح لإجراء نُفذ بنجاح أو مجهول النتيجة أو فشل التراجع عنه فقط", 409)
        _trail(int(row["case_id"]), action_id, "containment_rollback_requested", {"reason": reason})
        if row["dry_run"]:
            _simulate(_row(action_id), "rollback")
    if not row["dry_run"]:
        _dispatch(action_id, "rollback")
    return jsonify({"action": _view(_row(action_id))})


@containment_api.post("/api/containment/<int:action_id>/manual-rollback")
@answers(200, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body({"reason": text(1000, min_length=5)}, required=("reason",))
def manual_rollback(action_id: int):
    """A manager records that a real action was rolled back by hand at the vendor's console: the only way to settle an
    action whose connector cannot roll it back, is no longer declared, or never returned the reference a rollback needs,
    and one way to settle an action whose rollback failed. Nothing is sent; the record carries the manager's name and reason in the custody chain and the audit log."""
    user = current_user() or {}
    row = _owned(action_id)
    if row is None:
        return error_response("CONTAINMENT_NOT_FOUND", "طلب الاحتواء غير موجود", 404)
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "التراجع عن الاحتواء لمدير الأمن السيبراني", 403)
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict) or "reason" not in data:
            raise ValidationError("اكتب سبب التراجع")
        reason = _text(data["reason"], 1000, 5)
    except ValidationError:
        return error_response("INVALID_CONTAINMENT_ROLLBACK", "اكتب سبب التراجع (5 محارف على الأقل)", 422)
    if row["dry_run"]:
        return error_response("CONTAINMENT_SIMULATED", "الإجراء محاكاة لم يُرسل شيئًا إلى المورد؛ لا يلزم تراجع يدوي", 409)
    now = iso_now()
    with transaction():
        if _case_locked(int(row["case_id"])):
            return error_response("CASE_CLOSED", "القضية مغلقة؛ أعد فتحها قبل التراجع عن الإجراء", 409)
        changed = (
            get_db()
            .execute(
                "UPDATE containment_actions SET state = 'rolled_back', rollback_by = ?, rollback_reason = ?, rolled_back_at = ?, updated_at = ? "
                f"WHERE id = ? AND dry_run = 0 AND state IN ({', '.join('?' for _ in ROLLBACK_FROM)})",  # nosec B608  # placeholders only
                (user["id"], reason, now, now, action_id, *ROLLBACK_FROM),
            )
            .rowcount
        )
        if changed != 1:
            return error_response("CONTAINMENT_STATE_CONFLICT", "التراجع متاح لإجراء نُفذ بنجاح أو مجهول النتيجة أو فشل التراجع عنه فقط", 409)
        _trail(int(row["case_id"]), action_id, "containment_rolled_back_manually", {"reason": reason})
    return jsonify({"action": _view(_row(action_id))})


# Execution ------------------------------------------------------------------------------------------------------


def _request_body(row: sqlite3.Row, operation: str) -> dict[str, Any]:
    case = get_db().execute("SELECT reference FROM incident_cases WHERE id = ?", (row["case_id"],)).fetchone()
    token = row[DISPATCH[operation][4]]
    return {
        # Only an order that has its token carries it (a simulation and an order stored before tokens have none), so the
        # request hash of such an order is what it always was.
        # The team rides with the token: the egress service refuses an order for a team the connector is not bound to
        # (socify.containment.connectors.run).
        **({"dispatch_id": token, "workspace_id": row["workspace_id"]} if token else {}),
        "action_id": row["id"],
        "operation": operation,
        "action": row["action"],
        "target_type": row["target_type"],
        "target_value": row["target_value"],
        "host": row["host"],
        "comment": f"SOCify {case['reference']}: {row['reason']}"[:1000],
        "case_reference": case["reference"],
        "reference": json.loads(row["reference"]) if row["reference"] else None,
    }


def _simulate(row: sqlite3.Row, operation: str) -> None:
    """Inside the decision's transaction: a dry run is recorded at once with exactly what would have been sent."""
    body = _request_body(row, operation)
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    now = iso_now()
    done = "rolled_back" if operation == "rollback" else "succeeded"
    reference = json.dumps({"simulated": True, "would_send": {key: body[key] for key in ("operation", "action", "target_type", "target_value", "host")}})
    if operation == "rollback":
        get_db().execute("UPDATE containment_actions SET state = ?, rolled_back_at = ?, updated_at = ? WHERE id = ?", (done, now, now, row["id"]))
    else:
        get_db().execute(
            "UPDATE containment_actions SET state = ?, request_sha256 = ?, reference = ?, executed_at = ?, updated_at = ? WHERE id = ?",
            (done, digest, reference, now, now, row["id"]),
        )
    _trail(int(row["case_id"]), int(row["id"]), f"containment_{done}", {"dry_run": True, "request_sha256": digest})


DISPATCH = {
    # operation: (state while waiting for the outbox message, outbox column, state once queued, state when it cannot be
    # queued, dispatch token column)
    "execute": ("approved", "outbox_id", "executing", "failed", "dispatch_id"),
    "rollback": ("rolling_back", "rollback_outbox_id", "rolling_back", "rollback_failed", "rollback_dispatch_id"),
}


def _dispatch(action_id: int, operation: str) -> None:
    """After the decision is committed: write the order to the outbox, then link it to the action. The outbox is a
    separate database that commits on its own, so it is never written inside SOCify's transaction: a decision rolled
    back can then never leave an order behind it. An order that cannot be queued fails the action at once (recorded
    and notified); one lost between the two writes is found again, or failed, by the sync (sync_team). The order's random
    token is stored on the action before the order is queued, so even an order queued just before a crash is found
    again by its token, and a result is never read from a message that does not carry it."""
    from ..outbox import enqueue

    waiting, column, _, _, token_column = DISPATCH[operation]
    row = _row(action_id)
    if row["state"] != waiting or row[column] is not None or row["dry_run"]:
        return
    with transaction():
        stored = (
            get_db()
            .execute(
                f"UPDATE containment_actions SET {token_column} = ? WHERE id = ? AND state = ? AND {column} IS NULL AND {token_column} IS NULL",  # nosec B608  # fixed column names
                (secrets.token_hex(16), action_id, waiting),
            )
            .rowcount
        )
    if stored != 1:
        return
    row = _row(action_id)
    body = _request_body(row, operation)
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    try:
        message = enqueue(int(row["workspace_id"]), "containment", row["connector"], body)
    except (sqlite3.Error, OSError, ValueError):
        logger.exception("containment: action %s could not be queued", action_id)
        message = None
    with transaction():
        if message is None:
            _fail_dispatch(row, operation, "CONTAINMENT_QUEUE_FAILED")
            return
        _link_dispatch(row, operation, message, digest)


def _link_dispatch(row: sqlite3.Row, operation: str, message: int, digest: str | None, *, system: bool = False) -> bool:
    waiting, column, queued_state, _, _ = DISPATCH[operation]
    now = iso_now()
    linked = (
        get_db()
        .execute(
            f"UPDATE containment_actions SET state = ?, {column} = ?, request_sha256 = COALESCE(?, request_sha256), updated_at = ? "  # nosec B608  # fixed column names
            f"WHERE id = ? AND state = ? AND {column} IS NULL",
            (queued_state, message, digest if operation == "execute" else None, now, row["id"], waiting),
        )
        .rowcount
    )
    if linked == 1:
        _trail(int(row["case_id"]), int(row["id"]), f"containment_{operation}_queued", {"outbox_id": message, "request_sha256": digest}, system=system)
    return linked == 1


def _fail_dispatch(row: sqlite3.Row, operation: str, code: str, *, system: bool = False, state: str | None = None) -> None:
    """End an action whose order has no outbox message linked, in its operation's failed state or in ``state``."""
    waiting, column, _, failed_state, _ = DISPATCH[operation]
    failed_state = state or failed_state
    now = iso_now()
    failed = (
        get_db()
        .execute(
            f"UPDATE containment_actions SET state = ?, error_code = ?, updated_at = ? WHERE id = ? AND state = ? AND {column} IS NULL",  # nosec B608  # fixed column names
            (failed_state, code, now, row["id"], waiting),
        )
        .rowcount
    )
    if failed == 1:
        _trail(int(row["case_id"]), int(row["id"]), f"containment_{failed_state}", {"error_code": code}, "failure", system=system)
        from ..notifications import notify

        notify([row["requested_by"], row["decided_by"]], "containment_completed", workspace=int(row["workspace_id"]), case_id=int(row["case_id"]))


# A live action: an order queued or running (or approved and about to be queued) whose result is still to be read.
LIVE = "(state IN ('executing', 'rolling_back') OR (state = 'approved' AND dry_run = 0))"


def _past_grace(row: sqlite3.Row) -> bool:
    return (utc_now() - parse_timestamp(row["updated_at"])).total_seconds() > DISPATCH_GRACE_SECONDS


def _reconcile_dispatch(connection: sqlite3.Connection, workspace: int) -> int:
    """Live actions approved (or rolling back) with no outbox message linked: link the message if the outbox has it,
    or fail the action once the grace period has passed, so nothing waits for ever on an order that was never sent."""
    rows = (
        get_db()
        .execute(
            "SELECT * FROM containment_actions WHERE workspace_id = ? AND dry_run = 0 AND ((state = 'approved' AND outbox_id IS NULL) "
            "OR (state = 'rolling_back' AND rollback_outbox_id IS NULL))",
            (workspace,),
        )
        .fetchall()
    )
    changed = 0
    for row in rows:
        operation = "execute" if row["state"] == "approved" else "rollback"
        token = row[DISPATCH[operation][4]]
        if token:
            found = connection.execute(
                "SELECT id FROM outbox_messages WHERE workspace_id = ? AND kind = 'containment' AND json_extract(payload, '$.dispatch_id') = ? "
                "ORDER BY id DESC LIMIT 1",
                (workspace, token),
            ).fetchone()
        else:
            # An order stored before dispatch tokens is found by its action and operation, as it always was.
            found = connection.execute(
                "SELECT id FROM outbox_messages WHERE workspace_id = ? AND kind = 'containment' AND json_extract(payload, '$.action_id') = ? "
                "AND json_extract(payload, '$.operation') = ? ORDER BY id DESC LIMIT 1",
                (workspace, row["id"], operation),
            ).fetchone()
        with transaction():
            if found is not None:
                # The same request hash the normal path records: the body (its token included) is rebuilt from the same row.
                digest = hashlib.sha256(json.dumps(_request_body(row, operation), sort_keys=True).encode()).hexdigest()
                changed += int(_link_dispatch(row, operation, int(found["id"]), digest, system=True))
            elif _past_grace(row):
                # An action with a token may have had its order queued just before a crash, and the outbox replaced since:
                # nothing left tells that apart from an order never queued, so it may have run and its outcome is
                # unknown. Only an order stored before tokens keeps failing as lost on the way, as it always did.
                if token:
                    _fail_dispatch(row, operation, RESULT_LOST, system=True, state="outcome_unknown" if operation == "execute" else None)
                else:
                    _fail_dispatch(row, operation, "CONTAINMENT_QUEUE_LOST", system=True)
                changed += 1
    return changed


def _record_result(row: sqlite3.Row, ok: bool, code: str | None, detail: dict[str, Any]) -> int:
    """Record one order's result on its action, recorded with no person; 1 when this call moved the action on. The
    state-conditional update is the only writer of a result: the case worker and a reader's request may read the same
    result at once, and only the one whose update changes the row records and notifies it."""
    now = iso_now()
    unknown = code in {OUTCOME_UNKNOWN, RESULT_LOST}
    with transaction():
        if row["state"] == "executing":
            # An order that may have run is never recorded as failed: rolling back stays possible.
            state = "succeeded" if ok else "outcome_unknown" if unknown else "failed"
            updated = (
                get_db()
                .execute(
                    """UPDATE containment_actions SET state = ?, response_sha256 = ?, reference = ?, error_code = ?, executed_at = ?, updated_at = ?
                WHERE id = ? AND state = 'executing'""",
                    (state, detail.get("response_sha256"), json.dumps(detail.get("reference") or {}), code, now, now, row["id"]),
                )
                .rowcount
            )
        else:
            state = "rolled_back" if ok else "rollback_failed"
            updated = (
                get_db()
                .execute(
                    "UPDATE containment_actions SET state = ?, error_code = ?, rolled_back_at = ?, updated_at = ? WHERE id = ? AND state = 'rolling_back'",
                    (state, code, now if ok else None, now, row["id"]),
                )
                .rowcount
            )
        if updated != 1:
            # Another reader recorded this result first; recording it again would duplicate the custody entry, the audit
            # entry and the notifications.
            return 0
        _trail(
            int(row["case_id"]),
            int(row["id"]),
            f"containment_{state}",
            {"response_sha256": detail.get("response_sha256"), **({"error_code": code} if unknown else {})},
            "success" if ok else "failure",
            system=True,
        )
        from ..notifications import notify

        notify([row["requested_by"], row["decided_by"]], "containment_completed", workspace=int(row["workspace_id"]), case_id=int(row["case_id"]))
    return 1


def sync_team(workspace: int) -> int:
    """Read one team's finished containment orders back from the outbox; returns how many actions changed. Needs only an
    app context (no request, no signed-in user): every entry it writes is recorded with no person."""
    if not current_app.config.get("EGRESS_ENABLED"):
        return 0
    from ..outbox import connect_outbox

    rows = get_db().execute(f"SELECT * FROM containment_actions WHERE workspace_id = ? AND {LIVE}", (workspace,)).fetchall()  # nosec B608  # fixed SQL
    if not rows:
        return 0
    connection = connect_outbox(str(current_app.config["OUTBOX_DATABASE"]))
    changed = 0
    try:
        unlinked = any(
            (row["state"] == "approved" and row["outbox_id"] is None) or (row["state"] == "rolling_back" and row["rollback_outbox_id"] is None) for row in rows
        )
        if unlinked:
            changed += _reconcile_dispatch(connection, workspace)
        pending = [row for row in rows if (row["state"] == "executing" and row["outbox_id"]) or (row["state"] == "rolling_back" and row["rollback_outbox_id"])]
        for row in pending:
            operation = "rollback" if row["state"] == "rolling_back" else "execute"
            message_id = row["rollback_outbox_id"] if operation == "rollback" else row["outbox_id"]
            token = row[DISPATCH[operation][4]]
            message = connection.execute(
                "SELECT status, last_error, json_extract(payload, '$.dispatch_id') AS dispatch_id FROM outbox_messages WHERE id = ? AND workspace_id = ?",
                (message_id, workspace),
            ).fetchone()
            if token and (message is None or message["dispatch_id"] != token):
                # The linked id names no message now, or another one (the outbox was recreated or restored to an older
                # copy, and ids started again): that message's result is never this order's. The order may have run
                # before the outbox was replaced, so once the grace has passed its outcome is unknown.
                if _past_grace(row):
                    changed += _record_result(row, False, RESULT_LOST, {})
                continue
            # An order stored before dispatch tokens has no token to compare: its message is read by id and team alone,
            # as it always was.
            if message is None or message["status"] not in {"sent", "failed"}:
                continue
            result = connection.execute("SELECT detail FROM outbox_results WHERE message_id = ? ORDER BY id DESC LIMIT 1", (message_id,)).fetchone()
            detail = json.loads(result["detail"]) if result and result["detail"] else {}
            ok = message["status"] == "sent"
            changed += _record_result(row, ok, None if ok else (message["last_error"] or "CONTAINMENT_FAILED")[:80], detail)
    finally:
        connection.close()
    return changed


def sync_results() -> int:
    """The containment panel's read path: its own team's results at once, without waiting for the case worker."""
    return sync_team(workspace_id())


def sync_all_teams() -> int:
    """Every team that has a live order (the case worker runs this on a fixed interval, so a result is recorded and
    notified without anyone opening a containment panel); returns how many actions changed."""
    if not current_app.config.get("EGRESS_ENABLED"):
        return 0
    teams = [int(row[0]) for row in get_db().execute(f"SELECT DISTINCT workspace_id FROM containment_actions WHERE {LIVE} ORDER BY workspace_id")]  # nosec B608  # fixed SQL
    changed = 0
    for team in teams:
        try:
            changed += sync_team(team)
        except Exception as exc:  # One team's failure must not hold back the results of the teams after it.
            # The team and the error class only: the exception text may carry case content.
            logger.error("containment_sync_team_failed workspace_id=%s error_type=%s", team, type(exc).__name__)
    return changed


@containment_api.get("/api/containment/pending")
@answers(200, 403)
@require_permission("cases.assign")
def pending_inbox():
    """Requests waiting for this manager across the team's cases they can see, oldest first."""
    user = current_user() or {}
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "قائمة الاعتماد لمدير الأمن السيبراني", 403)
    from ..autopsy_pipeline import full_case_scope_sql
    from ..operational import case_scope

    # Which cases the manager sees is part of the query, so the first hundred are the first hundred they can open.
    scope, arguments = case_scope(user)
    restricted, more = full_case_scope_sql(user)
    rows = (
        get_db()
        .execute(
            f"""SELECT a.*, c.reference AS case_reference, socify_case_title(c.title, c.title_en) AS case_title FROM containment_actions a
        JOIN incident_cases c ON c.id = a.case_id WHERE a.workspace_id = ? AND a.state = 'pending_approval'
        AND c.archived_at IS NULL{scope}{restricted} ORDER BY a.id LIMIT 100""",  # nosec B608  # fixed SQL from the scope helpers
            (workspace_id(), *arguments, *more),
        )
        .fetchall()
    )
    # The team's records are read and parsed once for the whole list, not once per request.
    records = team_records(workspace_id(), {int(row["case_id"]) for row in rows}) if rows else None
    items = [{**_view(row, records), "case_reference": row["case_reference"], "case_title": row["case_title"]} for row in rows]
    return jsonify({"items": items})
