"""The outbox: the only way anything leaves SOCify.

The app and workers have no route to the internet. They write a message to a separate SQLite database (its own volume,
SOCIFY_OUTBOX_DATABASE), and the egress service, which has network access but no case data, delivers it. A message
names a destination (a webhook name, or an email address) and carries the content to send; destination URLs, webhook
secrets and SMTP credentials exist only in the egress service's environment and never in the outbox.

Delivery is retried with exponential backoff up to SOCIFY_EGRESS_MAX_ATTEMPTS; a message that runs out of attempts is
kept as failed so the team's managers can see it and send it again.
"""

import json
import re
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify

from .api_contract import answers
from .audit import record_audit
from .db import database_is_busy
from .security import current_user, error_response, login_required
from .timeutils import iso_now, iso_stamp, utc_now

outbox_api = Blueprint("outbox", __name__)

KINDS = ("webhook", "email", "containment", "enrichment")
MANAGER_ROLES = {"soc_manager", "admin"}
MAX_PAYLOAD_BYTES = 256 * 1024
# The random token each containment order carries (socify.containment._dispatch): the action stores it before the order
# is queued and reads a result only from the message that carries it.
DISPATCH_ID = re.compile(r"[0-9a-f]{32}")
# What a containment order is failed with when it may have run at the vendor and must not be sent again
# (socify.containment.connectors.OUTCOME_UNKNOWN; the outbox stays free of the connectors' imports).
CONTAINMENT_OUTCOME_UNKNOWN = "CONTAINMENT_OUTCOME_UNKNOWN"
# SOCIFY_EGRESS_MAX_ATTEMPTS' default (socify.config.egress_settings), for a caller that does not pass the setting.
DEFAULT_MAX_ATTEMPTS = 8
WEBHOOK_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
EMAIL_ADDRESS = re.compile(r"[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}")

SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('webhook', 'email', 'containment', 'enrichment')),
    target TEXT NOT NULL,
    payload TEXT NOT NULL CHECK (json_valid(payload)),
    status TEXT NOT NULL CHECK (status IN ('pending', 'sending', 'sent', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    lease_expires_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox_messages(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_outbox_workspace ON outbox_messages(workspace_id, id);
CREATE TABLE IF NOT EXISTS outbox_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL REFERENCES outbox_messages(id),
    attempted_at TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('sent', 'retry', 'failed')),
    status_code INTEGER,
    error TEXT,
    detail TEXT CHECK (detail IS NULL OR json_valid(detail))
);
CREATE TABLE IF NOT EXISTS worker_heartbeats (
    name TEXT PRIMARY KEY,
    instance TEXT,
    pid INTEGER,
    version TEXT,
    started_at TEXT,
    last_beat_at TEXT,
    state TEXT
);
"""


def _stamp(moment) -> str:
    return iso_stamp(moment)


def connect_outbox(path: str) -> sqlite3.Connection:
    """Open the outbox database, creating its tables; WAL lets the app write while the egress service delivers."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=15, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 15000")
    try:
        connection.execute("PRAGMA journal_mode = WAL")
    except sqlite3.OperationalError as error:
        if not database_is_busy(error):
            raise
    connection.executescript(SCHEMA)
    _upgrade(connection)
    return connection


def _upgrade(connection: sqlite3.Connection) -> None:
    """Older outbox databases: widen the kind check to every current kind (a table rebuild in SQLite) and add result detail."""
    table = connection.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'outbox_messages'").fetchone()[0]
    if any(f"'{kind}'" not in table for kind in KINDS):
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("ALTER TABLE outbox_messages RENAME TO outbox_messages_before_upgrade")
            # The indexes moved with the renamed table; they are dropped with it and created again on the new one.
            for statement in SCHEMA.split(";"):
                if "CREATE TABLE IF NOT EXISTS outbox_messages" in statement:
                    connection.execute(statement)
            connection.execute(
                "INSERT INTO outbox_messages (id, workspace_id, kind, target, payload, status, attempts, next_attempt_at, lease_expires_at, last_error, created_at, updated_at) "
                "SELECT id, workspace_id, kind, target, payload, status, attempts, next_attempt_at, lease_expires_at, last_error, created_at, updated_at "
                "FROM outbox_messages_before_upgrade"
            )
            connection.execute("DROP TABLE outbox_messages_before_upgrade")
            connection.execute("COMMIT")
        except BaseException:
            connection.execute("ROLLBACK")
            raise
        connection.executescript(SCHEMA)
    if "detail" not in {row[1] for row in connection.execute("PRAGMA table_info(outbox_results)")}:
        connection.execute("ALTER TABLE outbox_results ADD COLUMN detail TEXT CHECK (detail IS NULL OR json_valid(detail))")


def validate_message(kind: str, target: str, payload: dict[str, Any]) -> str:
    """Check a message before it is queued and return its JSON; raises ValueError when it cannot be sent."""
    if kind not in KINDS:
        raise ValueError("unknown outbox message kind")
    if kind == "webhook" and not (isinstance(target, str) and WEBHOOK_NAME.fullmatch(target)):
        raise ValueError("a webhook message names a configured destination")
    if kind == "email" and not (isinstance(target, str) and EMAIL_ADDRESS.fullmatch(target)):
        raise ValueError("an email message needs one valid recipient address")
    if kind == "email" and not (isinstance(payload.get("subject"), str) and isinstance(payload.get("text"), str)):
        raise ValueError("an email message needs a subject and a text body")
    if kind == "email" and (any(char in payload["subject"] for char in "\r\n") or not 1 <= len(payload["subject"]) <= 200):
        raise ValueError("an email subject is one line of at most 200 characters")
    if kind == "containment":
        from .containment.connectors import ACTIONS, valid_target

        if not (isinstance(target, str) and WEBHOOK_NAME.fullmatch(target)):
            raise ValueError("a containment message names a configured connector")
        if (
            payload.get("operation") not in {"execute", "rollback"}
            or payload.get("action") not in ACTIONS
            or payload.get("target_type") not in ACTIONS[payload["action"]]["targets"]
            or not valid_target(payload["target_type"], payload.get("target_value"))
            or not isinstance(payload.get("comment"), str)
            or type(payload.get("action_id")) is not int
        ):
            raise ValueError("a containment message needs a valid operation, action, target and comment")
        if not (isinstance(payload.get("dispatch_id"), str) and DISPATCH_ID.fullmatch(payload["dispatch_id"])):
            raise ValueError("a containment message carries the dispatch token of its action")
    if kind == "enrichment":
        from .enrichment.providers import PROVIDERS, sendable

        if target == "cisa_kev":
            if payload != {"operation": "kev_sync"}:
                raise ValueError("a KEV message asks for a sync and nothing else")
        elif (
            target not in PROVIDERS
            or set(payload) != {"provider", "indicator_type", "indicator_value"}
            or payload["provider"] != target
            or payload["indicator_type"] not in PROVIDERS[target]["types"]
            or not isinstance(payload["indicator_value"], str)
            or not sendable(payload["indicator_type"], payload["indicator_value"])
        ):
            raise ValueError("an enrichment message names a provider and one public indicator it answers")
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode()) > MAX_PAYLOAD_BYTES:
        raise ValueError("outbox message is too large")
    return encoded


def enqueue(workspace_id: int, kind: str, target: str, payload: dict[str, Any]) -> int | None:
    """Queue a message for the egress service; returns its id, or None when outbound delivery is turned off."""
    if not current_app.config.get("EGRESS_ENABLED"):
        return None
    encoded = validate_message(kind, target, payload)
    connection = connect_outbox(str(current_app.config["OUTBOX_DATABASE"]))
    try:
        now = iso_now()
        cursor = connection.execute(
            "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
            (workspace_id, kind, target, encoded, now, now, now),
        )
        return int(cursor.lastrowid or 0)
    finally:
        connection.close()


def claim(connection: sqlite3.Connection, lease_seconds: int = 120, max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> sqlite3.Row | None:
    """Take the next due message for delivery: containment first, then the oldest; an expired lease (a worker that
    stopped) makes a message due again, unless it has used ``max_attempts`` (the egress service's
    SOCIFY_EGRESS_MAX_ATTEMPTS) or is a containment order."""
    now = iso_now()
    connection.execute("BEGIN IMMEDIATE")
    try:
        # A containment order whose worker stopped mid-delivery may have reached the vendor before it stopped: sending it
        # again could run it twice, so it fails at once as an unknown outcome for a person to check, recorded as an attempt.
        connection.execute(
            "INSERT INTO outbox_results (message_id, attempted_at, outcome, error) "
            "SELECT id, ?, 'failed', ? FROM outbox_messages WHERE status = 'sending' AND lease_expires_at <= ? AND kind = 'containment'",
            (now, CONTAINMENT_OUTCOME_UNKNOWN, now),
        )
        connection.execute(
            "UPDATE outbox_messages SET status = 'failed', lease_expires_at = NULL, next_attempt_at = ?, last_error = ?, updated_at = ? "
            "WHERE status = 'sending' AND lease_expires_at <= ? AND kind = 'containment'",
            (now, CONTAINMENT_OUTCOME_UNKNOWN, now, now),
        )
        # Each claim counts an attempt, but only finish() fails a message for it, and a worker that stops mid-delivery
        # (killed by the message itself, or by the host) never reaches finish(): without this, a message that stops
        # every worker taking it would be leased again for ever. It fails with a fixed text, recorded as an attempt.
        connection.execute(
            "INSERT INTO outbox_results (message_id, attempted_at, outcome, error) "
            "SELECT id, ?, 'failed', 'stopped after ' || attempts || ' attempts' FROM outbox_messages "
            "WHERE status = 'sending' AND lease_expires_at <= ? AND attempts >= ?",
            (now, now, max_attempts),
        )
        connection.execute(
            "UPDATE outbox_messages SET status = 'failed', lease_expires_at = NULL, next_attempt_at = ?, "
            "last_error = 'stopped after ' || attempts || ' attempts', updated_at = ? "
            "WHERE status = 'sending' AND lease_expires_at <= ? AND attempts >= ?",
            (now, now, now, max_attempts),
        )
        connection.execute("UPDATE outbox_messages SET status = 'pending', lease_expires_at = NULL WHERE status = 'sending' AND lease_expires_at <= ?", (now,))
        # One egress worker delivers for every team, so a due containment action never waits behind another team's
        # backlog of enrichment lookups, webhooks or mail.
        row = connection.execute(
            "SELECT * FROM outbox_messages WHERE status = 'pending' AND next_attempt_at <= ? "
            "ORDER BY CASE kind WHEN 'containment' THEN 0 ELSE 1 END, next_attempt_at, id LIMIT 1",
            (now,),
        ).fetchone()
        if row is not None:
            connection.execute(
                "UPDATE outbox_messages SET status = 'sending', attempts = attempts + 1, lease_expires_at = ?, updated_at = ? WHERE id = ?",
                (_stamp(utc_now() + timedelta(seconds=lease_seconds)), now, row["id"]),
            )
            row = connection.execute("SELECT * FROM outbox_messages WHERE id = ?", (row["id"],)).fetchone()
        connection.execute("COMMIT")
        return row
    except BaseException:
        connection.execute("ROLLBACK")
        raise


def fail_unsent_containment(connection: sqlite3.Connection) -> int:
    """For an outbox restored from a copy: fail every containment order the copy holds as pending or sending, as an
    unknown outcome recorded as an attempt, and return how many. The copy was taken before such an order was sent, and
    egress may have sent it after the copy, so delivering it again could run it twice at the vendor (a second indicator
    a rollback removes only once). The action then becomes an unknown outcome for a person to check. Other kinds keep
    their state: sending a webhook, mail or lookup again is harmless."""
    now = iso_now()
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO outbox_results (message_id, attempted_at, outcome, error) "
            "SELECT id, ?, 'failed', ? FROM outbox_messages WHERE kind = 'containment' AND status IN ('pending', 'sending')",
            (now, CONTAINMENT_OUTCOME_UNKNOWN),
        )
        failed = connection.execute(
            "UPDATE outbox_messages SET status = 'failed', lease_expires_at = NULL, next_attempt_at = ?, last_error = ?, updated_at = ? "
            "WHERE kind = 'containment' AND status IN ('pending', 'sending')",
            (now, CONTAINMENT_OUTCOME_UNKNOWN, now),
        ).rowcount
        connection.execute("COMMIT")
        return int(failed)
    except BaseException:
        connection.execute("ROLLBACK")
        raise


# Sent and failed messages are kept this long after their last change, for the managers' outbox view and its retry,
# then deleted with their delivery results by the case worker (scripts/run_autopsy_worker.py).
RETENTION_DAYS = 30
# Case-side rows that still read a result from their message: a containment order or rollback on its way, and an
# enrichment lookup or KEV sync still pending. Their messages are kept whatever their age: a containment action whose
# linked message disappears is recorded as an unknown outcome (socify.containment).
MESSAGES_IN_USE = """SELECT outbox_id FROM containment_actions WHERE state IN ('approved', 'executing') AND outbox_id IS NOT NULL
UNION SELECT rollback_outbox_id FROM containment_actions WHERE state = 'rolling_back' AND rollback_outbox_id IS NOT NULL
UNION SELECT outbox_id FROM enrichment_results WHERE state = 'pending' AND outbox_id IS NOT NULL
UNION SELECT outbox_id FROM kev_catalogs WHERE state = 'pending' AND outbox_id IS NOT NULL"""


def prune_finished(connection: sqlite3.Connection, keep: list[int], now=None) -> int:
    """Delete sent and failed messages last changed more than RETENTION_DAYS ago, with their results, except those in
    ``keep``; returns how many messages were deleted. Pending and sending messages are never touched."""
    cutoff = _stamp((now or utc_now()) - timedelta(days=RETENTION_DAYS))
    kept = json.dumps(sorted(set(keep)))
    connection.execute("BEGIN IMMEDIATE")
    try:
        doomed = "SELECT id FROM outbox_messages WHERE status IN ('sent', 'failed') AND updated_at < ? AND id NOT IN (SELECT value FROM json_each(?))"
        connection.execute(f"DELETE FROM outbox_results WHERE message_id IN ({doomed})", (cutoff, kept))  # nosec B608  # fixed SQL
        removed = connection.execute(f"DELETE FROM outbox_messages WHERE id IN ({doomed})", (cutoff, kept)).rowcount  # nosec B608  # fixed SQL
        connection.execute("COMMIT")
    except BaseException:
        connection.execute("ROLLBACK")
        raise
    return int(removed)


def prune_outbox(now=None) -> int:
    """Retention for the outbox database, run by the case worker, the one service that reads both databases: the
    messages the case database still waits on are read there first and kept."""
    from .db import get_db

    path = current_app.config.get("OUTBOX_DATABASE")
    if not path or not Path(path).is_file():
        return 0
    keep = [int(row[0]) for row in get_db().execute(MESSAGES_IN_USE)]
    connection = connect_outbox(str(path))
    try:
        return prune_finished(connection, keep, now)
    finally:
        connection.close()


def backoff_seconds(attempts: int) -> int:
    """30 s after the first failure, doubling each time, at most an hour."""
    return min(30 * 2 ** max(attempts - 1, 0), 3600)


def finish(
    connection: sqlite3.Connection,
    message: sqlite3.Row,
    *,
    sent: bool,
    max_attempts: int,
    status_code: int | None = None,
    error: str | None = None,
    detail: dict[str, Any] | None = None,
) -> str:
    """Record one delivery attempt and decide what happens next; returns the outcome ("superseded" when the lease
    expired and a later attempt owns the message)."""
    now = utc_now()
    if sent:
        outcome, status, next_at = "sent", "sent", _stamp(now)
    elif int(message["attempts"]) >= max_attempts:
        outcome, status, next_at = "failed", "failed", _stamp(now)
    else:
        outcome, status, next_at = "retry", "pending", _stamp(now + timedelta(seconds=backoff_seconds(int(message["attempts"]))))
    connection.execute("BEGIN IMMEDIATE")
    try:
        # Only the attempt that still holds the lease records its result: when this worker took longer than its lease,
        # the message went back to the queue and another attempt owns it now.
        updated = connection.execute(
            "UPDATE outbox_messages SET status = ?, next_attempt_at = ?, lease_expires_at = NULL, last_error = ?, updated_at = ? "
            "WHERE id = ? AND status = 'sending' AND attempts = ? AND lease_expires_at = ?",
            (
                status,
                next_at,
                None if sent else (error or "delivery failed")[:300],
                _stamp(now),
                message["id"],
                int(message["attempts"]),
                # The lease too: a manual retry resets attempts to 0, so a later claim can reach the same count.
                message["lease_expires_at"],
            ),
        ).rowcount
        if not updated:
            connection.execute("COMMIT")
            return "superseded"
        connection.execute(
            "INSERT INTO outbox_results (message_id, attempted_at, outcome, status_code, error, detail) VALUES (?, ?, ?, ?, ?, ?)",
            (
                message["id"],
                _stamp(now),
                outcome,
                status_code,
                None if sent else (error or "delivery failed")[:300],
                json.dumps(detail) if detail is not None else None,
            ),
        )
        connection.execute("COMMIT")
    except BaseException:
        connection.execute("ROLLBACK")
        raise
    return outcome


def _manager() -> dict[str, Any] | None:
    user = current_user()
    return user if user is not None and user.get("role") in MANAGER_ROLES else None


@outbox_api.get("/api/outbox")
@answers(200, 403)
@login_required
def outbox_list():
    user = _manager()
    if user is None:
        return error_response("PERMISSION_DENIED", "متابعة الرسائل الصادرة لمدير الأمن السيبراني", 403)
    if not current_app.config.get("EGRESS_ENABLED"):
        return jsonify({"enabled": False, "items": []})
    connection = connect_outbox(str(current_app.config["OUTBOX_DATABASE"]))
    try:
        rows = connection.execute(
            "SELECT id, kind, target, status, attempts, next_attempt_at, last_error, created_at, updated_at FROM outbox_messages WHERE workspace_id = ? ORDER BY id DESC LIMIT 100",
            (int(user["workspace_id"]),),
        ).fetchall()
    finally:
        connection.close()
    return jsonify({"enabled": True, "items": [dict(row) for row in rows]})


@outbox_api.post("/api/outbox/<int:message_id>/retry")
@answers(200, 403, 404, 409)
@login_required
def outbox_retry(message_id: int):
    user = _manager()
    if user is None:
        return error_response("PERMISSION_DENIED", "متابعة الرسائل الصادرة لمدير الأمن السيبراني", 403)
    if not current_app.config.get("EGRESS_ENABLED"):
        return error_response("EGRESS_DISABLED", "الإرسال الخارجي غير مفعّل", 409)
    connection = connect_outbox(str(current_app.config["OUTBOX_DATABASE"]))
    try:
        message = connection.execute("SELECT kind FROM outbox_messages WHERE id = ? AND workspace_id = ?", (message_id, int(user["workspace_id"]))).fetchone()
        # A containment order is executed only through its governed request (approval, step-up, connector and case
        # checks); re-sending a failed one here would skip all of them, so it is refused and a new request is needed.
        if message is not None and message["kind"] == "containment":
            return error_response(
                "CONTAINMENT_RETRY_FORBIDDEN",
                "لا يُعاد إرسال أمر احتواء من الرسائل الصادرة؛ قدّم طلب احتواء جديدًا من صفحة الاستجابة في القضية ليمر بالموافقة",
                409,
            )
        changed = connection.execute(
            "UPDATE outbox_messages SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error = NULL, updated_at = ? "
            "WHERE id = ? AND workspace_id = ? AND status = 'failed' AND kind != 'containment'",
            (iso_now(), iso_now(), message_id, int(user["workspace_id"])),
        )
    finally:
        connection.close()
    if changed.rowcount != 1:
        return error_response("OUTBOX_MESSAGE_NOT_RETRYABLE", "الرسالة غير موجودة أو ليست فاشلة", 404)
    from .db import get_db

    record_audit(get_db(), "retry", "outbox_message", message_id)
    return jsonify({"id": message_id, "status": "pending"})
