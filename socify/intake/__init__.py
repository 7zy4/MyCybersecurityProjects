"""Alert intake: alerts from a SIEM or EDR arrive in a triage queue before they become cases.

An integration (Wazuh, Elastic, Splunk, Microsoft Sentinel or the generic schema) has its own endpoint,
POST /api/intake/<id>/alerts, authenticated by an API token with the intake:write scope or by an HMAC signature over
"<timestamp>.<body>". Each alert is normalised by its adapter, de-duplicated (the same source id, or the same content,
within SOCIFY_INTAKE_GROUP_SECONDS counts as another occurrence of one alert) and stored with its raw payload encrypted.
Analysts with intake.read see the queue; intake.triage lets them create a case from an alert (the raw alert becomes
evidence with its hash and custody entry, its entities become assets and indicators, and the case's detection time is
the alert's first-seen time), link it to an existing case, or dismiss it with a reason.
"""

import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import time
from datetime import timedelta
from typing import Any

from flask import Blueprint, current_app, g, jsonify, request

from .. import api_contract as contract
from ..api_contract import answers, query, request_body
from ..api_tokens import accepts_token
from ..audit import record_audit
from ..case_policy import case_policy
from ..case_states import EVIDENCE_LOCKED
from ..db import contains, get_db, inserted_id, transaction
from ..security import actor_id, current_user, decrypt_secret, encrypt_secret, error_response, has_permission, load_principal, require_permission
from ..timeutils import iso_now, iso_stamp, parse_timestamp, utc_now
from ..validation import ValidationError, ascii_integer, public_error_message, replace_unpaired_surrogates
from . import elastic, generic, sentinel, splunk, wazuh
from .common import SEVERITIES, text

intake_api = Blueprint("intake", __name__)
logger = logging.getLogger(__name__)

ADAPTERS = {"wazuh": wazuh, "elastic": elastic, "splunk": splunk, "sentinel": sentinel, "generic": generic}
STATUSES = ("new", "triaging", "linked", "dismissed")
MAX_BODY = 1024 * 1024
MAX_BATCH = 100
SIGNATURE_SKEW_SECONDS = 300
SIGNATURE = re.compile(r"sha256=[0-9a-f]{64}")
MANAGER_ROLES = {"soc_manager", "admin"}
CASE_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low"}
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS intake_integrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    kind TEXT NOT NULL CHECK (kind IN ('wazuh', 'elastic', 'splunk', 'sentinel', 'generic')),
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    auth_mode TEXT NOT NULL CHECK (auth_mode IN ('token', 'hmac')),
    hmac_secret_ciphertext TEXT,
    auto_case_rules TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(auto_case_rules)),
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intake_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    integration_id INTEGER NOT NULL REFERENCES intake_integrations(id),
    external_id TEXT,
    dedup_key TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status TEXT NOT NULL CHECK (status IN ('new', 'triaging', 'linked', 'dismissed')),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    normalized TEXT NOT NULL CHECK (json_valid(normalized)),
    raw_ciphertext TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    case_id INTEGER REFERENCES incident_cases(id),
    dismissed_reason TEXT,
    claimed_by INTEGER REFERENCES users(id),
    claimed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_intake_alerts_queue ON intake_alerts(workspace_id, status, id);
CREATE INDEX IF NOT EXISTS idx_intake_alerts_dedup ON intake_alerts(integration_id, dedup_key, last_seen);
CREATE TABLE IF NOT EXISTS intake_replay (
    integration_id INTEGER NOT NULL,
    digest TEXT NOT NULL,
    seen_at TEXT NOT NULL,
    PRIMARY KEY (integration_id, digest)
);
"""


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)
    # Added after the first 1.1 build: who claimed an alert for triage.
    columns = {row[1] for row in connection.execute("PRAGMA table_info(intake_alerts)")}
    for name, definition in (("claimed_by", "INTEGER REFERENCES users(id)"), ("claimed_at", "TEXT")):
        if name not in columns:
            connection.execute(f"ALTER TABLE intake_alerts ADD COLUMN {name} {definition}")


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _original(item: object) -> str:
    """The alert as it was sent, for its stored original and digest. An unpaired surrogate (a JSON escape such as
    D800 written alone) cannot be encoded as UTF-8, so such an alert is written with its escapes kept as sent; every
    other alert is written as before, so the digests of ordinary payloads do not change."""
    raw = _canonical(item)
    try:
        raw.encode()
    except UnicodeEncodeError:
        raw = json.dumps(item, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return raw


def _refuse_constant(token: str) -> object:
    """NaN, Infinity and -Infinity are not JSON: Python reads them, a browser's reader refuses the alert they reach."""
    raise ValueError(f"{token} is not a JSON value")


def _rank(severity: str) -> int:
    return len(SEVERITIES) - SEVERITIES.index(severity) if severity in SEVERITIES else 0


# Integrations -----------------------------------------------------------------------------------------------------


def _manager() -> dict[str, Any] | None:
    user = current_user()
    if user is None or user.get("role") not in MANAGER_ROLES or getattr(g, "api_token_id", None) is not None:
        return None
    return user


def _linked_account_refused(user: dict[str, Any]):
    """An integration and its signing secret outlive whoever set them up, so a linked MSSP account neither creates nor
    changes one (socify.teams); revoking its grant switches off any it created before that rule (socify.mssp)."""
    from ..teams import DELEGATE_CREDENTIAL_MESSAGE, delegate_persistence_refused

    return delegate_persistence_refused(user, DELEGATE_CREDENTIAL_MESSAGE)


def _rules(value: object, workspace: int) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict) or set(value) - {"min_severity", "assignee"}:
        raise ValidationError("قواعد الإنشاء التلقائي تقبل الحد الأدنى للخطورة والمسؤول فقط")
    rules: dict[str, Any] = {}
    if value.get("min_severity") is not None:
        if not isinstance(value["min_severity"], str) or value["min_severity"] not in SEVERITIES:
            raise ValidationError("درجة الخطورة غير معروفة")
        rules["min_severity"] = value["min_severity"]
    if value.get("assignee") is not None:
        # The type is checked before the value reaches SQL: a list or object here is a 422, never a binding error.
        assignee = value["assignee"]
        if type(assignee) is not int or not 1 <= assignee <= 9223372036854775807:
            raise ValidationError("المسؤول ليس عضوًا نشطًا في هذا الفريق")
        member = get_db().execute("SELECT 1 FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1", (assignee, workspace)).fetchone()
        if not member:
            raise ValidationError("المسؤول ليس عضوًا نشطًا في هذا الفريق")
        rules["assignee"] = assignee
    return rules


# The rules _rules() takes: null or an object with either key.
AUTO_CASE = contract.structure(
    {
        "min_severity": contract.text(choices=SEVERITIES, nullable=True),
        "assignee": contract.identifier(nullable=True, description="An active member of the team"),
    },
    nullable=True,
    description="Create a case on arrival for alerts at or above min_severity, assigned to assignee",
)


def _integration_view(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "kind": row["kind"],
        "name": row["name"],
        "enabled": bool(row["enabled"]),
        "auth_mode": row["auth_mode"],
        "auto_case": json.loads(row["auto_case_rules"]),
        "endpoint": f"/api/intake/{row['id']}/alerts",
        "created_at": row["created_at"],
        "retired_at": row["retired_at"],
    }


INTEGRATION_RETIRED_MESSAGE = "أُنهي هذا التكامل نهائيًا وحُذف سرّه؛ تبقى تنبيهاته السابقة، ولاستقبال التنبيهات من جديد أنشئ تكاملًا آخر"


def _integration_retired():
    return error_response("INTEGRATION_RETIRED", INTEGRATION_RETIRED_MESSAGE, 409)


@intake_api.get("/api/intake/integrations")
@answers(200)
@require_permission("intake.read")
def list_integrations():
    user = current_user() or {}
    rows = get_db().execute("SELECT * FROM intake_integrations WHERE workspace_id = ? ORDER BY id", (int(user["workspace_id"]),)).fetchall()
    manager = _manager()
    # A linked MSSP account manages no integration (_linked_account_refused), so it is not offered the controls either.
    can_manage = manager is not None and not manager.get("delegate_of")
    return jsonify({"items": [_integration_view(row) for row in rows], "kinds": list(ADAPTERS), "can_manage": can_manage})


@intake_api.post("/api/intake/integrations")
@answers(201, 403, 422)
@require_permission("intake.read")
@request_body(
    {
        "kind": contract.text(choices=ADAPTERS.keys()),
        "name": contract.text(min_length=3, description="One line; longer names are cut to 120 characters"),
        "auth_mode": contract.text(choices=("token", "hmac")),
        "auto_case": AUTO_CASE,
    },
    required=("kind", "name", "auth_mode"),
)
def create_integration():
    user = _manager()
    if user is None:
        return error_response("PERMISSION_DENIED", "إدارة تكاملات الاستقبال لمدير الأمن السيبراني", 403)
    if refusal := _linked_account_refused(user):
        return refusal
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("INVALID_INTEGRATION", "أرسل النوع والاسم وطريقة المصادقة وقواعد الإنشاء التلقائي فقط", 422)
    name = text(data.get("name"), 120)
    if (
        not isinstance(data.get("kind"), str)
        or data["kind"] not in ADAPTERS
        or not isinstance(data.get("auth_mode"), str)
        or data["auth_mode"] not in {"token", "hmac"}
        or not name
        or len(name) < 3
    ):
        return error_response("INVALID_INTEGRATION", "اختر نوع التكامل وطريقة المصادقة واسمًا من 3 محارف على الأقل", 422)
    try:
        rules = _rules(data.get("auto_case"), int(user["workspace_id"]))
    except ValueError as error:
        return error_response("INVALID_INTEGRATION", public_error_message(error, "قواعد الإنشاء التلقائي غير صالحة"), 422)
    secret = secrets.token_urlsafe(32) if data["auth_mode"] == "hmac" else None
    with transaction():
        integration_id = inserted_id(
            get_db().execute(
                "INSERT INTO intake_integrations (workspace_id, kind, name, auth_mode, hmac_secret_ciphertext, auto_case_rules, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    int(user["workspace_id"]),
                    data["kind"],
                    name,
                    data["auth_mode"],
                    encrypt_secret(secret) if secret else None,
                    _canonical(rules),
                    user["id"],
                    iso_now(),
                ),
            )
        )
        record_audit(get_db(), "create", "intake_integration", integration_id, details={"kind": data["kind"], "auth_mode": data["auth_mode"]})
    row = get_db().execute("SELECT * FROM intake_integrations WHERE id = ?", (integration_id,)).fetchone()
    body: dict[str, Any] = {"item": _integration_view(row)}
    if secret:
        body["hmac_secret"] = secret  # shown once
    return jsonify(body), 201


@intake_api.patch("/api/intake/integrations/<int:integration_id>")
@answers(200, 403, 404, 409, 422)
@require_permission("intake.read")
@request_body({"enabled": contract.boolean(), "auto_case": AUTO_CASE}, description="At least one of the two fields")
def update_integration(integration_id: int):
    user = _manager()
    if user is None:
        return error_response("PERMISSION_DENIED", "إدارة تكاملات الاستقبال لمدير الأمن السيبراني", 403)
    if refusal := _linked_account_refused(user):
        return refusal
    data = request.get_json(silent=True)
    row = get_db().execute("SELECT * FROM intake_integrations WHERE id = ? AND workspace_id = ?", (integration_id, int(user["workspace_id"]))).fetchone()
    if row is None:
        return error_response("INTEGRATION_NOT_FOUND", "التكامل غير موجود", 404)
    if row["retired_at"]:
        return _integration_retired()
    if not isinstance(data, dict) or not data or ("enabled" in data and not isinstance(data["enabled"], bool)):
        return error_response("INVALID_INTEGRATION", "أرسل حالة التفعيل أو قواعد الإنشاء التلقائي", 422)
    try:
        requested_rules = _rules(data["auto_case"], int(user["workspace_id"])) if "auto_case" in data else None
    except ValueError as error:
        return error_response("INVALID_INTEGRATION", public_error_message(error, "قواعد الإنشاء التلقائي غير صالحة"), 422)
    with transaction():
        # Read again where the change is written: what the request does not change keeps its current value, so an
        # integration switched off meanwhile (its linked creator lost the grant, or another manager stopped it) is never
        # switched back on, nor its creator restored, by a change that only touched its rules.
        row = get_db().execute("SELECT * FROM intake_integrations WHERE id = ? AND workspace_id = ?", (integration_id, int(user["workspace_id"]))).fetchone()
        if row is None:
            return error_response("INTEGRATION_NOT_FOUND", "التكامل غير موجود", 404)
        if row["retired_at"]:
            return _integration_retired()
        rules = requested_rules if requested_rules is not None else json.loads(row["auto_case_rules"])
        enabled = data.get("enabled", bool(row["enabled"]))
        details: dict[str, Any] = {"fields": sorted(data)}
        creator = int(row["created_by"])
        if enabled and not row["enabled"] and get_db().execute("SELECT 1 FROM users WHERE id = ? AND delegate_of IS NOT NULL", (creator,)).fetchone():
            # Switched off when the linked account that created it lost its grant (socify.mssp.retire_delegate_setup): the
            # manager who switches it back on takes it over, so its rules open cases as them and no later revoke stops it.
            creator = int(user["id"])
            details["creator"] = creator
        get_db().execute(
            "UPDATE intake_integrations SET enabled = ?, auto_case_rules = ?, created_by = ? WHERE id = ?",
            (1 if enabled else 0, _canonical(rules), creator, integration_id),
        )
        record_audit(get_db(), "update", "intake_integration", integration_id, details=details)
    return jsonify(_integration_view(get_db().execute("SELECT * FROM intake_integrations WHERE id = ?", (integration_id,)).fetchone()))


def _managed_integration(integration_id: int) -> tuple[dict[str, Any] | None, Any]:
    """The integration of the signed-in manager's team, for a change only the team's own managers make, or the refusal."""
    user = _manager()
    if user is None:
        return None, error_response("PERMISSION_DENIED", "إدارة تكاملات الاستقبال لمدير الأمن السيبراني", 403)
    if refusal := _linked_account_refused(user):
        return None, refusal
    row = get_db().execute("SELECT * FROM intake_integrations WHERE id = ? AND workspace_id = ?", (integration_id, int(user["workspace_id"]))).fetchone()
    if row is None:
        return None, error_response("INTEGRATION_NOT_FOUND", "التكامل غير موجود", 404)
    if row["retired_at"]:
        return None, _integration_retired()
    return dict(row), None


@intake_api.post("/api/intake/integrations/<int:integration_id>/rotate-secret")
@answers(200, 403, 404, 409)
@require_permission("intake.read")
def rotate_integration_secret(integration_id: int):
    """Issue a new signing secret for an HMAC integration, shown once; the old one stops working at once. The way out when
    a secret may have leaked, without losing the integration's alerts and rules."""
    row, refusal = _managed_integration(integration_id)
    if refusal is not None or row is None:
        return refusal
    if row["auth_mode"] != "hmac":
        return error_response("INTEGRATION_NOT_SIGNED", "هذا التكامل يستقبل برمز واجهة برمجية لا بسرّ توقيع؛ ألغِ الرمز وأصدر غيره من صفحة التكاملات", 409)
    secret = secrets.token_urlsafe(32)
    with transaction():
        rotated = get_db().execute(
            "UPDATE intake_integrations SET hmac_secret_ciphertext = ? WHERE id = ? AND retired_at IS NULL", (encrypt_secret(secret), integration_id)
        )
        if rotated.rowcount != 1:
            return _integration_retired()
        record_audit(get_db(), "rotate_secret", "intake_integration", integration_id)
    item = _integration_view(get_db().execute("SELECT * FROM intake_integrations WHERE id = ?", (integration_id,)).fetchone())
    return jsonify({"item": item, "hmac_secret": secret})  # shown once


@intake_api.post("/api/intake/integrations/<int:integration_id>/retire")
@answers(200, 403, 404, 409)
@require_permission("intake.read")
def retire_integration(integration_id: int):
    """End an integration for good: it is switched off and its signing secret erased, so nothing can send to it again and
    it cannot be switched back on. The row stays, because its alerts point to it (intake_alerts.integration_id)."""
    row, refusal = _managed_integration(integration_id)
    if refusal is not None or row is None:
        return refusal
    with transaction():
        retired = get_db().execute(
            "UPDATE intake_integrations SET retired_at = ?, enabled = 0, hmac_secret_ciphertext = NULL WHERE id = ? AND retired_at IS NULL",
            (iso_now(), integration_id),
        )
        if retired.rowcount != 1:
            return _integration_retired()
        record_audit(get_db(), "retire", "intake_integration", integration_id, details={"signing_key_erased": row["auth_mode"] == "hmac"})
    return jsonify(_integration_view(get_db().execute("SELECT * FROM intake_integrations WHERE id = ?", (integration_id,)).fetchone()))


# Receiving alerts -------------------------------------------------------------------------------------------------


# An enabled integration whose team is active; anything else receives nothing.
ACTIVE_INTEGRATION = "SELECT i.* FROM intake_integrations i JOIN workspaces w ON w.id = i.workspace_id WHERE i.id = ? AND i.enabled = 1 AND w.is_active = 1"
# Any integration of an active team, whatever its own state: where a refused credential is reported.
KNOWN_INTEGRATION = (
    "SELECT i.workspace_id, i.retired_at FROM intake_integrations i JOIN workspaces w ON w.id = i.workspace_id WHERE i.id = ? AND w.is_active = 1"
)


def _signature_refusal(integration: sqlite3.Row, raw: bytes):
    """Check X-SOCify-Timestamp and X-SOCify-Signature; None when valid, else the refusal (the caller counts a 401 toward
    the integration's failed-attempt limit, never the 503 a server-side key fault gives). Both headers are read as strict
    ASCII before anything else: the timestamp as 1 to 12 digits, the signature as "sha256=" and 64 lowercase hex digits,
    compared as bytes. Whether the signature was seen before is decided where the batch is stored (_first_use)."""
    supplied_time = request.headers.get("X-SOCify-Timestamp", "")
    supplied = request.headers.get("X-SOCify-Signature", "")
    moment = ascii_integer(supplied_time, 12)
    if integration["auth_mode"] != "hmac" or moment is None or not SIGNATURE.fullmatch(supplied):
        return error_response("INTAKE_AUTHENTICATION_FAILED", "مصادقة التكامل غير صالحة", 401)
    if abs(time.time() - moment) > SIGNATURE_SKEW_SECONDS:
        return error_response("INTAKE_SIGNATURE_EXPIRED", "توقيت التوقيع خارج النافذة المسموحة (5 دقائق)", 401)
    try:
        secret = decrypt_secret(integration["hmac_secret_ciphertext"])
    except ValueError:
        # The stored secret was written with another key (a rotation left unfinished): the operator must fix the key.
        logger.error("intake integration %s: its HMAC secret cannot be decrypted with the configured credential key", integration["id"])
        return error_response("INTAKE_SECRET_UNAVAILABLE", "تعذر التحقق من توقيع التكامل الآن؛ أبلغ مسؤول الخادم", 503)
    expected = hmac.new(secret.encode(), supplied_time.encode("ascii") + b"." + raw, hashlib.sha256).hexdigest().encode("ascii")
    if not hmac.compare_digest(supplied[len("sha256=") :].encode("ascii"), expected):
        return error_response("INTAKE_AUTHENTICATION_FAILED", "مصادقة التكامل غير صالحة", 401)
    return None


def _first_use(integration: sqlite3.Row) -> bool:
    """Record the request's signature as seen; False when it was seen before (a replay). Runs inside the transaction that
    stores the batch, so a batch refused as invalid or one whose storing fails leaves its signature unused for the
    sender's retry, and of two copies arriving together exactly one is stored and the other is told it is a replay."""
    digest = hashlib.sha256(request.headers.get("X-SOCify-Signature", "").encode()).hexdigest()
    cutoff = iso_stamp(utc_now() - timedelta(seconds=2 * SIGNATURE_SKEW_SECONDS))
    get_db().execute("DELETE FROM intake_replay WHERE seen_at < ?", (cutoff,))
    seen = get_db().execute(
        "INSERT INTO intake_replay (integration_id, digest, seen_at) VALUES (?, ?, ?) ON CONFLICT (integration_id, digest) DO NOTHING",
        (integration["id"], digest, iso_now()),
    )
    return seen.rowcount == 1


def _dedup_key(integration_id: int, normalized: dict[str, Any]) -> str:
    if normalized["external_id"]:
        basis = f"{integration_id}:id:{normalized['external_id']}"
    else:
        subset = {key: normalized[key] for key in ("title", "rule_id", "severity", "entities", "time")}
        basis = f"{integration_id}:content:{_canonical(subset)}"
    return hashlib.sha256(basis.encode()).hexdigest()


def _store(integration: sqlite3.Row, item: dict[str, Any]) -> tuple[int, str, int]:
    """Store one alert of a batch, or count it on an alert it repeats; returns its id, which of the two happened, and
    how many unpaired surrogates were replaced with U+FFFD in the fields the queue shows. One broken string never
    refuses the batch: a SIEM retries a refused batch for ever, and the other alerts in it would never reach anyone."""
    readable, replaced = replace_unpaired_surrogates(item)
    normalized = ADAPTERS[integration["kind"]].normalize(readable)
    now = utc_now()
    seen = normalized["time"]
    if seen is None or parse_timestamp(seen) > now + timedelta(minutes=5):
        seen = iso_stamp(now)
    key = _dedup_key(integration["id"], normalized)
    window = iso_stamp(now - timedelta(seconds=int(current_app.config.get("INTAKE_GROUP_SECONDS", 3600))))
    existing = (
        get_db()
        # Only an alert still waiting for triage absorbs repeats; after a dismissal or a case, a repeat is a new alert to look at.
        .execute(
            "SELECT id FROM intake_alerts WHERE integration_id = ? AND dedup_key = ? AND last_seen >= ? AND status IN ('new', 'triaging') ORDER BY id DESC LIMIT 1",
            (integration["id"], key, window),
        )
        .fetchone()
    )
    if existing:
        get_db().execute(
            "UPDATE intake_alerts SET occurrence_count = occurrence_count + 1, last_seen = ?, updated_at = ? WHERE id = ?",
            (iso_stamp(now), iso_stamp(now), existing["id"]),
        )
        return int(existing["id"]), "grouped", replaced
    raw = _original(item)
    alert_id = inserted_id(
        get_db().execute(
            """INSERT INTO intake_alerts (workspace_id, integration_id, external_id, dedup_key, title, severity, status, first_seen, last_seen,
            normalized, raw_ciphertext, raw_sha256, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?)""",
            (
                integration["workspace_id"],
                integration["id"],
                normalized["external_id"],
                key,
                normalized["title"],
                normalized["severity"],
                seen,
                iso_stamp(now),
                _canonical(normalized),
                encrypt_secret(raw),
                hashlib.sha256(raw.encode()).hexdigest(),
                iso_stamp(now),
                iso_stamp(now),
            ),
        )
    )
    return alert_id, "created", replaced


@intake_api.post("/api/intake/<int:integration_id>/alerts")
@answers(202, 400, 401, 404, 409, 413, 422, 429, 503)
@accepts_token("intake:write", session=False)
@request_body(
    whole={
        "type": ["array", "object"],
        "description": "The vendor's own alert document: one alert, a list of up to 100, or the vendor's envelope around them "
        "(alerts for Wazuh, Elastic and the generic schema, value for Microsoft Sentinel). The raw body is what an HMAC signature covers.",
    }
)
def receive_alerts(integration_id: int):
    from ..auth import attempts_exhausted, record_failed_attempt, record_rejected_credential

    limiter = f"intake:{integration_id}"
    if attempts_exhausted(limiter, "RATE_LIMIT_SOURCE_KEY_ATTEMPTS"):
        return error_response("INTAKE_RATE_LIMITED", "محاولات مصادقة خاطئة كثيرة لهذا التكامل. حاول لاحقًا", 429)
    # An integration of a deactivated team is as unknown as a disabled one: nothing reaches a team switched off.
    integration = get_db().execute(ACTIVE_INTEGRATION, (integration_id,)).fetchone()
    raw = request.get_data(cache=True)
    if len(raw) > MAX_BODY:
        return error_response("INTAKE_TOO_LARGE", "حجم دفعة التنبيهات يتجاوز 1 MiB", 413)
    principal = getattr(g, "current_user", None) if getattr(g, "api_token_id", None) is not None else None
    if principal is not None:
        refusal = (
            None
            if integration and integration["auth_mode"] == "token" and integration["workspace_id"] == principal["workspace_id"]
            else error_response("INTEGRATION_NOT_FOUND", "التكامل غير موجود", 404)
        )
    elif integration is None:
        refusal = error_response("INTAKE_AUTHENTICATION_FAILED", "مصادقة التكامل غير صالحة", 401)
    else:
        refusal = _signature_refusal(integration, raw)
    if refusal is not None:
        # A wrong token, signature or stamp is a guess; a server-side fault (503) or another team's integration is not.
        if refusal[1] == 401:
            record_failed_attempt(limiter, "intake_signature")
            if integration is not None:
                record_rejected_credential("intake_integration", integration_id, int(integration["workspace_id"]))
            elif (switched_off := get_db().execute(KNOWN_INTEGRATION, (integration_id,)).fetchone()) is not None:
                # A disabled or retired integration receives nothing, but its team still learns that something sends to
                # it (a forgotten collector with a revoked secret); a deactivated team hears nothing.
                state = "retired" if switched_off["retired_at"] else "disabled"
                record_rejected_credential("intake_integration", integration_id, int(switched_off["workspace_id"]), {"state": state})
        return refusal
    try:
        payload = json.loads(raw, parse_constant=_refuse_constant)
    except (ValueError, UnicodeDecodeError):
        return error_response("INVALID_INTAKE_PAYLOAD", "جسم الطلب ليس JSON صالحًا", 400)
    items = ADAPTERS[integration["kind"]].items(payload)
    if not items or len(items) > MAX_BATCH or not all(isinstance(item, dict) for item in items):
        return error_response("INVALID_INTAKE_PAYLOAD", "أرسل من 1 إلى 100 تنبيه، كل تنبيه كائن JSON", 422)
    results: list[dict[str, Any]] = []
    with transaction():
        # Read again where the batch is written: an integration or team switched off meanwhile stores nothing.
        if get_db().execute(ACTIVE_INTEGRATION, (integration_id,)).fetchone() is None:
            if principal is not None:
                return error_response("INTEGRATION_NOT_FOUND", "التكامل غير موجود", 404)
            return error_response("INTAKE_AUTHENTICATION_FAILED", "مصادقة التكامل غير صالحة", 401)
        if principal is None and not _first_use(integration):
            return error_response("INTAKE_REPLAYED", "هذا الطلب الموقّع وصل من قبل", 409)
        replaced = 0
        for item in items:
            alert_id, outcome, count = _store(integration, item)
            results.append({"id": alert_id, "status": outcome})
            replaced += count
        details = {"created": sum(item["status"] == "created" for item in results), "grouped": sum(item["status"] == "grouped" for item in results)}
        if replaced:
            details["characters_replaced"] = replaced
        record_audit(
            get_db(),
            "ingest",
            "intake_integration",
            integration_id,
            details=details,
            actor=principal["id"] if principal else None,
            workspace=int(integration["workspace_id"]),
        )
    from ..ai_triage import auto_queue

    created = [item["id"] for item in results if item["status"] == "created"]
    # The batch is stored and will be acknowledged: what follows (cases from rules, notifications, AI triage) may fail
    # alone, recorded for the team's managers, but never turns an accepted batch into an error the sender would retry.
    for step in (_apply_auto_case, _notify_severe, auto_queue):
        _after_storing(step, integration, created)
    return jsonify({"accepted": len(results), "items": results}), 202


def _after_storing(step, integration: sqlite3.Row, alert_ids: list[int]) -> None:
    try:
        step(integration, alert_ids)
    except Exception:  # noqa: BLE001 - one failed follow-up step must not fail an accepted batch
        logger.exception("intake integration %s: %s failed after the batch was stored", integration["id"], step.__name__)
        with transaction():
            record_audit(
                get_db(),
                "intake_follow_up_failed",
                "intake_integration",
                integration["id"],
                "failure",
                {"step": step.__name__.strip("_"), "alerts": len(alert_ids)},
                workspace=int(integration["workspace_id"]),
            )


def _notify_severe(integration: sqlite3.Row, alert_ids: list[int]) -> None:
    """New high and critical alerts still in the queue reach everyone who triages incoming alerts, once each."""
    from ..notifications import notify

    if not alert_ids:
        return
    marks = ",".join("?" for _ in alert_ids)
    severe = (
        get_db()
        .execute(f"SELECT id FROM intake_alerts WHERE id IN ({marks}) AND status = 'new' AND severity IN ('critical', 'high') ORDER BY id", alert_ids)
        .fetchall()
    )
    with transaction():
        for row in severe:
            notify(
                None,
                "intake_alert",
                workspace=int(integration["workspace_id"]),
                intake_alert_id=int(row["id"]),
                permission="intake.triage",
                dedup_key=f"intake:{row['id']}",
            )


def auto_case_actor(integration: sqlite3.Row) -> dict[str, Any] | None:
    """The member an integration's rules open cases as: its creator, loaded as any request loads a principal, and only
    while still an active manager of the integration's team whose permissions include cases.create (a linked MSSP
    account also needs its grant to stand). Anyone else, a demoted or deactivated creator say, opens nothing."""
    from ..mssp import grant_active

    principal = load_principal(int(integration["created_by"]))
    if principal is None or int(principal["workspace_id"]) != int(integration["workspace_id"]):
        return None
    if principal["role"] not in MANAGER_ROLES or not has_permission(principal, "cases.create"):
        return None
    if principal.get("delegate_of") is not None and not grant_active(int(principal["id"]), int(principal["delegate_of"])):
        return None
    return principal


def _apply_auto_case(integration: sqlite3.Row, alert_ids: list[int]) -> None:
    rules = json.loads(integration["auto_case_rules"])
    if not rules.get("min_severity") or not alert_ids:
        return
    eligible = [
        row
        for row in (get_db().execute("SELECT * FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone() for alert_id in alert_ids)
        if _rank(row["severity"]) >= _rank(rules["min_severity"])
    ]
    if not eligible:
        return
    actor = auto_case_actor(integration)
    if actor is None:
        # The alerts stay in the queue for a person to triage; the team's managers see why no case was opened.
        with transaction():
            record_audit(
                get_db(),
                "auto_case_actor_invalid",
                "intake_integration",
                integration["id"],
                "denied",
                {"creator": int(integration["created_by"]), "alerts": len(eligible)},
                workspace=int(integration["workspace_id"]),
            )
        return
    for row in eligible:
        # The alerts are already stored and acknowledged; a rule that cannot open a case leaves the alert in the queue.
        try:
            with acting_as(actor):
                created = create_case_from_alert(row, assignee=rules.get("assignee"))
            failed = (created[1] if isinstance(created, tuple) else created.status_code) != 201
        except Exception:  # noqa: BLE001 - one alert's failure must not stop the others or the accepted batch
            logger.exception("intake integration %s: no case for alert %s", integration["id"], row["id"])
            failed = True
        if failed:
            with transaction():
                record_audit(
                    get_db(),
                    "auto_case_failed",
                    "intake_alert",
                    row["id"],
                    "failure",
                    {"integration_id": integration["id"]},
                    workspace=int(integration["workspace_id"]),
                )


class acting_as:  # noqa: N801 - used as a context manager like a function
    """Run case creation as a checked member (auto_case_actor) when no one is signed in: an integration on its rules."""

    def __init__(self, principal: dict[str, Any]):
        self.principal = principal

    def __enter__(self):
        self.saved = getattr(g, "current_user", None)
        g.current_user = self.principal
        return self

    def __exit__(self, *_):
        if self.saved is None:
            g.pop("current_user", None)
        else:
            g.current_user = self.saved
        return False


# Triage ------------------------------------------------------------------------------------------------------------


def _alert_view(row: sqlite3.Row, *, raw: bool = False) -> dict[str, Any]:
    view = {
        "id": row["id"],
        "integration_id": row["integration_id"],
        "integration_name": row["integration_name"],
        "integration_kind": row["integration_kind"],
        "external_id": row["external_id"],
        "title": row["title"],
        "severity": row["severity"],
        "status": row["status"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "occurrence_count": row["occurrence_count"],
        "normalized": json.loads(row["normalized"]),
        "raw_sha256": row["raw_sha256"],
        "case_id": row["case_id"],
        "dismissed_reason": row["dismissed_reason"],
        "claimed_by": row["claimed_by"],
        "claimed_by_name": row["claimed_by_name"],
        "claimed_at": row["claimed_at"],
    }
    if raw:
        try:
            # An alert stored before NaN and Infinity were refused keeps them as the text it was sent with: as numbers they
            # would be written as tokens no browser's JSON reader accepts, and the alert would not open.
            view["raw"] = json.loads(decrypt_secret(row["raw_ciphertext"]), parse_constant=str)
        except ValueError:  # a payload no configured key opens: the rest of the alert still shows
            logger.warning("intake alert %s: the original payload cannot be read", row["id"])
            view["raw_unreadable"] = True
    return view


ALERT_SELECT = """SELECT a.*, i.name AS integration_name, i.kind AS integration_kind,
    socify_user_name(u.name, u.name_ar, u.name_en) AS claimed_by_name
    FROM intake_alerts a JOIN intake_integrations i ON i.id = a.integration_id LEFT JOIN users u ON u.id = a.claimed_by"""


def _alert(alert_id: int) -> sqlite3.Row | None:
    user = current_user() or {}
    return get_db().execute(f"{ALERT_SELECT} WHERE a.id = ? AND a.workspace_id = ?", (alert_id, int(user.get("workspace_id") or 0))).fetchone()


def open_count(workspace: int) -> int:
    return int(get_db().execute("SELECT COUNT(*) FROM intake_alerts WHERE workspace_id = ? AND status IN ('new', 'triaging')", (workspace,)).fetchone()[0])


@intake_api.get("/api/intake/alerts")
@answers(200, 422)
@query(
    {
        "status": contract.text(choices=("open", "all", *STATUSES), default="open", description="open is new and triaging"),
        "severity": contract.text(choices=SEVERITIES),
        "integration_id": contract.identifier(),
        "q": contract.text(200, description="Text in the title, the rule, the source ID or an entity value"),
        "mine": contract.text(choices=("0", "1"), default="0", description="1 lists the alerts the caller claimed"),
        "since": contract.text(description="Alerts last seen at or after this time"),
        "page": contract.integer(1, 100000, default=1, description="50 alerts per page; a value out of range reads as 1"),
    }
)
@require_permission("intake.read")
def list_alerts():
    user = current_user() or {}
    clauses: list[str] = ["a.workspace_id = ?"]
    values: list[Any] = [int(user["workspace_id"])]
    status = request.args.get("status", "open")
    if status == "open":
        clauses.append("a.status IN ('new', 'triaging')")
    elif status in STATUSES:
        clauses.append("a.status = ?")
        values.append(status)
    elif status != "all":
        return error_response("INVALID_INTAKE_FILTER", "مرشح الحالة غير صالح", 422)
    severity = request.args.get("severity", "")
    if severity:
        if severity not in SEVERITIES:
            return error_response("INVALID_INTAKE_FILTER", "مرشح الخطورة غير صالح", 422)
        clauses.append("a.severity = ?")
        values.append(severity)
    integration = request.args.get("integration_id", "")
    if integration:
        integration_id = ascii_integer(integration)
        if integration_id is None:
            return error_response("INVALID_INTAKE_FILTER", "مرشح التكامل غير صالح", 422)
        clauses.append("a.integration_id = ?")
        values.append(integration_id)
    query = (request.args.get("q") or "").strip()
    if len(query) > 200:
        return error_response("INVALID_INTAKE_FILTER", "نص البحث أطول من 200 محرف", 422)
    if query:
        # Title, rule, source id and entity values, matched as plain text (LIKE wildcards in the query are escaped).
        pattern = contains(query)
        clauses.append("(a.title LIKE ? ESCAPE '\\' OR a.external_id LIKE ? ESCAPE '\\' OR a.normalized LIKE ? ESCAPE '\\')")
        values.extend([pattern, pattern, pattern])
    mine = request.args.get("mine", "0")
    if mine not in {"0", "1"}:
        return error_response("INVALID_INTAKE_FILTER", "مرشح المسؤول غير صالح", 422)
    if mine == "1":
        clauses.append("a.claimed_by = ?")
        values.append(int(user["id"]))
    since = request.args.get("since", "")
    if since:
        try:
            values.append(iso_stamp(parse_timestamp(since)))
        except ValueError:
            return error_response("INVALID_INTAKE_FILTER", "مرشح الوقت غير صالح", 422)
        clauses.append("a.last_seen >= ?")
    page = ascii_integer(request.args.get("page", "1"), 6)
    number = page if page is not None and 1 <= page <= 100000 else 1
    where = " AND ".join(clauses)
    total = get_db().execute(f"SELECT COUNT(*) FROM intake_alerts a WHERE {where}", values).fetchone()[0]
    rows = (
        get_db()
        .execute(
            f"{ALERT_SELECT} WHERE {where} ORDER BY a.last_seen DESC, a.id DESC LIMIT 50 OFFSET ?",
            (*values, (number - 1) * 50),
        )
        .fetchall()
    )
    return jsonify(
        {
            "items": [_alert_view(row) for row in rows],
            "total": total,
            "page": number,
            "page_size": 50,
            "open": open_count(int(user["workspace_id"])),
            "fetched_at": iso_now(),
            "can_triage": has_permission(user, "intake.triage"),
        }
    )


@intake_api.get("/api/intake/alerts/<int:alert_id>")
@answers(200, 404)
@require_permission("intake.read")
def alert_detail(alert_id: int):
    row = _alert(alert_id)
    if row is None:
        return error_response("INTAKE_ALERT_NOT_FOUND", "التنبيه الوارد غير موجود", 404)
    from ..playbook_pack import alert_signals, recommend

    # Published playbooks whose match rules fit the alert, to follow once it becomes a case.
    texts, techniques = alert_signals(row["title"], row["normalized"])
    playbooks = recommend(get_db(), int(row["workspace_id"]), texts, techniques)
    return jsonify({**_alert_view(row, raw=has_permission(current_user(), "intake.triage")), "playbooks": playbooks})


def _attach(case_id: int, row: sqlite3.Row, *, detection: bool) -> int:
    """Attach the raw alert to a case as evidence with its hash and custody entry; optionally record the detection moment."""
    from ..autopsy_api import duplicate_record, insert_record
    from ..autopsy_domain import custody, validate_record

    try:
        raw = decrypt_secret(row["raw_ciphertext"])
    except ValueError as exc:
        raise AlertUnreadable from exc
    provenance = {
        "source": "intake",
        "integration_id": row["integration_id"],
        "integration_kind": row["integration_kind"],
        "intake_alert_id": row["id"],
        "content_length": len(raw.encode()),
    }
    evidence_id = inserted_id(
        get_db().execute(
            "INSERT INTO case_evidence (case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'raw_log', ?, ?, ?, ?, ?, ?)",
            (
                case_id,
                f"intake-alert:{row['id']}",
                f"{row['integration_name']}: {row['title']}"[:255],
                row["raw_sha256"],
                _canonical(provenance),
                (current_user() or {})["id"],
                iso_now(),
            ),
        )
    )
    get_db().execute("INSERT INTO case_evidence_content (evidence_id, ciphertext) VALUES (?, ?)", (evidence_id, encrypt_secret(raw)))
    custody(case_id, "intake_alert_attached", {"evidence_id": evidence_id, "intake_alert_id": row["id"], "sha256": row["raw_sha256"]})
    if detection:
        normalized = json.loads(row["normalized"])
        records: list[tuple[str, dict[str, Any]]] = [
            (
                "response",
                {
                    "title": f"رصد التنبيه في {row['integration_name']}"[:255],
                    "phase": "detection",
                    "status": "succeeded",
                    "performed_by": int((current_user() or {})["id"]),
                    "performed_at": row["first_seen"],
                    "details": (normalized.get("rule_name") or row["title"])[:4000],
                    "evidence_id": evidence_id,
                },
            )
        ]
        for host in normalized["entities"]["hosts"][:20]:
            records.append(("asset", {"name": host, "type": "unknown", "role": "affected", "evidence_id": evidence_id}))
        indicators = [("ip", value) for value in normalized["entities"]["ips"]]
        indicators += [("domain", value) for value in normalized["entities"]["domains"]]
        indicators += [("url", value) for value in normalized["entities"]["urls"]]
        indicators += [(HASH_TYPES[len(value)], value) for value in normalized["entities"]["hashes"]]
        for kind, value in indicators[:50]:
            records.append(
                (
                    "indicator",
                    {"type": kind, "value": value, "classification": "observable", "source": f"intake:{row['integration_kind']}", "evidence_id": evidence_id},
                )
            )
        skipped = 0
        for kind, payload in records:
            try:
                validated = validate_record(case_id, kind, payload)
            except ValidationError:
                if kind == "response":
                    raise
                # One entity the case model refuses (an unusual host name, say) must not cost the analyst the whole case.
                skipped += 1
                continue
            # A host or value the case already holds (from an earlier alert, say) is not added a second time.
            if duplicate_record(case_id, kind, validated) is None:
                insert_record(case_id, kind, validated)
        if skipped:
            custody(case_id, "intake_entities_skipped", {"intake_alert_id": row["id"], "skipped": skipped})
    return evidence_id


def create_case_from_alert(row: sqlite3.Row, *, title: str | None = None, assignee: int | None = None, claimant: int | None = None):
    from ..cases import _create_case

    integration = get_db().execute("SELECT name, kind FROM intake_integrations WHERE id = ?", (row["integration_id"],)).fetchone()
    data: dict[str, Any] = {
        "title": (title or row["title"])[:255],
        "reason": "alert_review",
        "objective": f"فرز التنبيه الوارد من {integration['name']} وتحديد أثره والإجراء المناسب"[:2000],
        "severity": CASE_SEVERITY[row["severity"]],
    }
    if assignee is not None:
        data["assignee"] = assignee
    detailed = get_db().execute(f"{ALERT_SELECT} WHERE a.id = ?", (row["id"],)).fetchone()

    def link(case_id: int) -> None:
        _close_alert(
            row["id"], "UPDATE intake_alerts SET status = 'linked', case_id = ?, updated_at = ? WHERE id = ?", (case_id, iso_now(), row["id"]), claimant
        )
        _attach(case_id, detailed, detection=True)
        from ..ai_triage import carry_to_case

        carry_to_case(row["id"], case_id, actor_id())
        record_audit(get_db(), "case_from_intake", "case", case_id, details={"intake_alert_id": row["id"], "integration_id": row["integration_id"]})

    try:
        response = _create_case(data, then=link)
    except AlertClosed:
        return _closed()
    except AlertClaimed:
        return _claimed()
    except AlertUnreadable:
        return _unreadable()
    body, status = (response[0], response[1]) if isinstance(response, tuple) else (response, response.status_code)
    if status != 201:
        return response
    return jsonify({"case_id": int(body.get_json()["id"]), "alert_id": row["id"]}), 201


class AlertClosed(Exception):
    """The alert was linked or dismissed by someone else after it was read; the surrounding transaction rolls back."""


class AlertClaimed(Exception):
    """A colleague took the alert for triage after it was read; the surrounding transaction rolls back."""


class AlertUnreadable(Exception):
    """No configured key opens the alert's original payload, so it cannot become evidence; the transaction rolls back."""


def _close_alert(alert_id: int, statement: str, values: tuple[Any, ...], claimant: int | None = None) -> None:
    """Write the alert's outcome only while it is still open and, when ``claimant`` is given (anyone but a manager),
    only while nobody else holds it: the check and the write are one statement inside the caller's transaction."""
    guard, parameters = " AND status IN ('new', 'triaging')", values
    if claimant is not None:
        guard, parameters = guard + " AND (claimed_by IS NULL OR claimed_by = ?)", (*values, claimant)
    if get_db().execute(statement + guard, parameters).rowcount != 1:
        current = get_db().execute("SELECT status FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()
        if claimant is not None and current is not None and current["status"] in {"new", "triaging"}:
            raise AlertClaimed
        raise AlertClosed


def _closed():
    return error_response("INTAKE_ALERT_CLOSED", "التنبيه مربوط بقضية أو مستبعد مسبقًا", 409)


def _claimed():
    return error_response("INTAKE_ALERT_CLAIMED", "يتولى زميل فرز هذا التنبيه", 409)


def _unreadable():
    return error_response("INTAKE_PAYLOAD_UNREADABLE", "تعذر قراءة الحمولة الأصلية بالمفتاح الحالي", 409)


def _claimant(row: sqlite3.Row | None = None):
    """Who must hold the alert for this person to act on it (case, link, dismiss, release): None for a manager, who may
    act on any alert, else the person's own id. With ``row``, also the refusal when a colleague holds it already."""
    user = current_user() or {}
    if user.get("role") in MANAGER_ROLES:
        return None, None
    if row is not None and row["claimed_by"] not in {None, user["id"]}:
        return int(user["id"]), _claimed()
    return int(user["id"]), None


def _open(alert_id: int):
    row = _alert(alert_id)
    if row is None:
        return None, error_response("INTAKE_ALERT_NOT_FOUND", "التنبيه الوارد غير موجود", 404)
    if row["status"] in {"linked", "dismissed"}:
        return None, _closed()
    return row, None


@intake_api.post("/api/intake/alerts/<int:alert_id>/case")
@answers(201, 403, 404, 409, 422)
@require_permission("intake.triage")
@request_body({"title": contract.text(255, min_length=3, description="The new case's title; the alert's title when absent")}, optional=True)
def alert_to_case(alert_id: int):
    if not has_permission(current_user(), "cases.create"):
        return error_response("PERMISSION_DENIED", "ليست لديك صلاحية إنشاء قضية", 403)
    row, refusal = _open(alert_id)
    if refusal is not None:
        return refusal
    claimant, refusal = _claimant(row)
    if refusal is not None:
        return refusal
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict) or ("title" in data and not (isinstance(data["title"], str) and 3 <= len(data["title"].strip()) <= 255)):
        return error_response("INVALID_INTAKE_ACTION", "عنوان القضية من 3 إلى 255 محرفًا", 422)
    return create_case_from_alert(row, title=data.get("title"), claimant=claimant)


@intake_api.post("/api/intake/alerts/<int:alert_id>/link")
# The case is named in the body: the case guards check its approval and batch scope as for any case route. Linking is
# done from the intake queue, which offers every case the analyst may add evidence to, not from inside a case: the case
# need not be chosen into the investigation workspace first.
@case_policy(case_from="body", outside_selection=True)
@answers(200, 403, 404, 409)
@require_permission("intake.triage")
@request_body({"case_id": contract.identifier(description="The case that takes the alert as evidence")}, required=("case_id",))
def alert_to_existing_case(alert_id: int):
    from ..cases import _case_row

    if not has_permission(current_user(), "evidence.add"):
        return error_response("PERMISSION_DENIED", "ليست لديك صلاحية إضافة دليل", 403)
    row, refusal = _open(alert_id)
    if refusal is not None:
        return refusal
    claimant, refusal = _claimant(row)
    if refusal is not None:
        return refusal
    data = request.get_json(silent=True)
    case_id = data.get("case_id") if isinstance(data, dict) else None
    case = _case_row(case_id) if type(case_id) is int and 1 <= case_id <= 9223372036854775807 else None
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    # Linking adds evidence, so the evidence rule decides (socify.case_states): a false positive may still take it.
    if case["status"] in EVIDENCE_LOCKED:
        return error_response("CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق القضية", 409)
    try:
        with transaction():
            # Read again where the link is written: a case closed or archived a moment ago takes no new evidence.
            current = _case_row(int(case["id"]))
            if current is None:
                return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
            if current["status"] in EVIDENCE_LOCKED:
                return error_response("CASE_EVIDENCE_LOCKED", "الأدلة مقفلة بعد إغلاق القضية", 409)
            _close_alert(
                alert_id, "UPDATE intake_alerts SET status = 'linked', case_id = ?, updated_at = ? WHERE id = ?", (case_id, iso_now(), alert_id), claimant
            )
            evidence_id = _attach(int(case["id"]), row, detection=False)
            record_audit(get_db(), "link_intake_alert", "case", case_id, details={"intake_alert_id": alert_id, "evidence_id": evidence_id})
    except AlertClosed:
        return _closed()
    except AlertClaimed:
        return _claimed()
    except AlertUnreadable:
        return _unreadable()
    return jsonify({"case_id": case_id, "alert_id": alert_id, "evidence_id": evidence_id})


@intake_api.post("/api/intake/alerts/<int:alert_id>/dismiss")
@answers(200, 404, 409, 422)
@require_permission("intake.triage")
@request_body({"reason": contract.text(min_length=5, description="One line; longer reasons are cut to 500 characters")}, required=("reason",))
def dismiss_alert(alert_id: int):
    row, refusal = _open(alert_id)
    if refusal is not None:
        return refusal
    claimant, refusal = _claimant(row)
    if refusal is not None:
        return refusal
    data = request.get_json(silent=True)
    reason = text(data.get("reason"), 500) if isinstance(data, dict) else None
    if not reason or len(reason) < 5:
        return error_response("INVALID_INTAKE_ACTION", "اكتب سبب الاستبعاد (5 محارف على الأقل)", 422)
    try:
        with transaction():
            _close_alert(
                alert_id,
                "UPDATE intake_alerts SET status = 'dismissed', dismissed_reason = ?, updated_at = ? WHERE id = ?",
                (reason, iso_now(), alert_id),
                claimant,
            )
            record_audit(get_db(), "dismiss", "intake_alert", alert_id, details={"reason": reason})
    except AlertClosed:
        return _closed()
    except AlertClaimed:
        return _claimed()
    return jsonify({"alert_id": alert_id, "status": "dismissed"})


@intake_api.post("/api/intake/alerts/<int:alert_id>/claim")
@answers(200, 404, 409)
@require_permission("intake.triage")
def claim_alert(alert_id: int):
    """Take an open alert for triage so colleagues see who is on it; a manager may take it from someone else."""
    row, refusal = _open(alert_id)
    if refusal is not None:
        return refusal
    user = current_user() or {}
    if row["claimed_by"] not in {None, user["id"]} and user.get("role") not in MANAGER_ROLES:
        return error_response("INTAKE_ALERT_CLAIMED", "يتولى زميل فرز هذا التنبيه", 409)
    now = iso_now()
    manager = user.get("role") in MANAGER_ROLES
    with transaction():
        # Read and written in one write transaction, and written only if the claim is still what was read: two analysts
        # pressing at once cannot both take the alert, and the second never silently replaces the first. A manager's
        # deliberate takeover still records whom it was taken from.
        current = (
            get_db().execute("SELECT status, claimed_by FROM intake_alerts WHERE id = ? AND workspace_id = ?", (alert_id, int(user["workspace_id"]))).fetchone()
        )
        if current is None or current["status"] not in {"new", "triaging"}:
            return _closed()
        previous = current["claimed_by"]
        if previous not in {None, user["id"]} and not manager:
            return error_response("INTAKE_ALERT_CLAIMED", "يتولى زميل فرز هذا التنبيه", 409)
        changed = (
            get_db()
            .execute(
                "UPDATE intake_alerts SET status = 'triaging', claimed_by = ?, claimed_at = ?, updated_at = ? "
                "WHERE id = ? AND workspace_id = ? AND status IN ('new', 'triaging') AND claimed_by IS ?",
                (user["id"], now, now, alert_id, int(user["workspace_id"]), previous),
            )
            .rowcount
        )
        if changed != 1:
            return error_response("INTAKE_ALERT_CLAIMED", "يتولى زميل فرز هذا التنبيه", 409)
        record_audit(get_db(), "claim", "intake_alert", alert_id, details={"previous": previous})
    return jsonify(_alert_view(_alert(alert_id) or row))


@intake_api.post("/api/intake/alerts/<int:alert_id>/release")
@answers(200, 404, 409)
@require_permission("intake.triage")
def release_alert(alert_id: int):
    """Hand an alert back to the queue; the member triaging it or a manager can do this."""
    row, refusal = _open(alert_id)
    if refusal is not None:
        return refusal
    user = current_user() or {}
    manager = user.get("role") in MANAGER_ROLES
    if row["claimed_by"] != user["id"] and not manager:
        return _claimed()
    with transaction():
        # Read and written in one write transaction, written only if the holder is still the one read (as in claiming):
        # a release can never wipe a manager's takeover made a moment earlier.
        current = (
            get_db().execute("SELECT status, claimed_by FROM intake_alerts WHERE id = ? AND workspace_id = ?", (alert_id, int(user["workspace_id"]))).fetchone()
        )
        if current is None or current["status"] not in {"new", "triaging"}:
            return _closed()
        previous = current["claimed_by"]
        if previous != user["id"] and not manager:
            return _claimed()
        changed = (
            get_db()
            .execute(
                "UPDATE intake_alerts SET status = 'new', claimed_by = NULL, claimed_at = NULL, updated_at = ? "
                "WHERE id = ? AND workspace_id = ? AND status IN ('new', 'triaging') AND claimed_by IS ?",
                (iso_now(), alert_id, int(user["workspace_id"]), previous),
            )
            .rowcount
        )
        if changed != 1:
            return _claimed()
        record_audit(get_db(), "release", "intake_alert", alert_id, details={"previous": previous})
    return jsonify(_alert_view(_alert(alert_id) or row))
