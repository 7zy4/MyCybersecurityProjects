"""Indicator enrichment: optional lookups of a case's indicators at VirusTotal, AbuseIPDB and abuse.ch, a cache with a
lifetime, and the CISA Known Exploited Vulnerabilities catalogue for CVEs.

Nothing leaves unless the server has outbound delivery on (``SOCIFY_EGRESS_ENABLED=1``), the operator offers the
provider (``SOCIFY_ENRICHMENT_PROVIDERS``) and the team manager switched it on. Only public IP addresses, domains and
SHA-256 hashes are sent; private, reserved and internal values (the team lists its own internal domains) are skipped
with the reason shown. CVEs are matched against the team's local copy of the KEV catalogue, never sent. Lookups go
through the outbox to the egress service, which holds the API keys; answers come back as provider claims with a time,
are cached per team for ``SOCIFY_ENRICHMENT_TTL_HOURS`` and never change an indicator's own assessment.
"""

import hashlib
import ipaddress
import json
import logging
import re
import sqlite3
from datetime import timedelta
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from ..api_contract import answers, array, boolean, form, request_body, structure, text, upload
from ..audit import record_audit
from ..case_states import NO_NEW_WORK
from ..db import get_db, transaction
from ..outbound import policy_address
from ..security import actor_id, current_user, error_response, has_permission, require_permission, workspace_id
from ..timeutils import iso_now, iso_stamp, parse_timestamp, utc_now
from .providers import CVE, PROVIDERS, RESERVED_SUFFIXES, parse_kev, sendable

enrichment_api = Blueprint("enrichment", __name__)
logger = logging.getLogger(__name__)

MANAGER_ROLES = {"soc_manager", "admin"}
MAX_VALUES_PER_REQUEST = 25
# Lookups one team may have waiting for the egress service, which delivers for every team: every indicator of one case
# (case_values keeps at most 200) at every provider that answers its type (four for an IP address). A request that would
# go past it is refused whole, so one team's lookups cannot pile up in front of everyone's outbound messages.
MAX_PENDING_LOOKUPS = 800
PENDING_RETRY_AFTER = timedelta(hours=1)
# A KEV sync still pending after this long is treated as lost (the egress service retries for well under an hour).
KEV_PENDING_TIMEOUT = timedelta(hours=1)
# A case that takes no new work takes no enrichment request either (socify.case_states).
CLOSED_STATUSES = NO_NEW_WORK
KEV_UPLOAD_LIMIT = 16 * 1024 * 1024
DOMAIN_SUFFIX = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")

SCHEMA = """
CREATE TABLE IF NOT EXISTS enrichment_settings (
    workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id),
    providers TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(providers)),
    internal_domains TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(internal_domains)),
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enrichment_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    provider TEXT NOT NULL,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip', 'domain', 'sha256')),
    indicator_value TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'found', 'not_found', 'failed')),
    summary TEXT CHECK (summary IS NULL OR json_valid(summary)),
    outbox_id INTEGER,
    error_code TEXT,
    requested_by INTEGER REFERENCES users(id),
    requested_at TEXT NOT NULL,
    completed_at TEXT,
    expires_at TEXT,
    UNIQUE (workspace_id, provider, indicator_type, indicator_value)
);
CREATE INDEX IF NOT EXISTS idx_enrichment_pending ON enrichment_results(workspace_id, state);
CREATE TABLE IF NOT EXISTS kev_catalogs (
    workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id),
    state TEXT NOT NULL CHECK (state IN ('pending', 'ready', 'failed')),
    source TEXT CHECK (source IS NULL OR source IN ('egress', 'upload')),
    catalog_version TEXT,
    date_released TEXT,
    entry_count INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT,
    outbox_id INTEGER,
    error_code TEXT,
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kev_entries (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    cve_id TEXT NOT NULL,
    entry TEXT NOT NULL CHECK (json_valid(entry)),
    PRIMARY KEY (workspace_id, cve_id)
)
"""


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)


def _manager(user: dict[str, Any]) -> bool:
    return user.get("role") in MANAGER_ROLES and has_permission(user, "cases.assign")


def _declared() -> list[str]:
    return list(current_app.config.get("ENRICHMENT_PROVIDERS") or [])


def _settings(workspace: int) -> dict[str, Any]:
    row = get_db().execute("SELECT providers, internal_domains FROM enrichment_settings WHERE workspace_id = ?", (workspace,)).fetchone()
    enabled = [name for name in json.loads(row["providers"]) if name in _declared()] if row else []
    return {"providers": enabled, "internal_domains": json.loads(row["internal_domains"]) if row else []}


# What may leave ---------------------------------------------------------------------------------------------------


def normalize(indicator_type: str, value: str) -> tuple[str, str] | None:
    """The (type, value) SOCify would look up for a case indicator, or None for types it never sends or matches."""
    value = value.strip()
    if indicator_type in {"domain", "hostname"}:
        try:
            return "domain", value.rstrip(".").encode("idna").decode().lower()
        except UnicodeError:
            return None
    if indicator_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        # An address with a zone (fe80::1%eth0) is never looked up: the zone is text of the case's, not part of an address.
        return None if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None else ("ip", str(address))
    if indicator_type == "sha256":
        return "sha256", value.lower()
    if indicator_type == "cve":
        return "cve", value.upper()
    return None


def skip_reason(indicator_type: str, value: str, internal_domains: list[str]) -> str | None:
    """Why a value is not sent, or None when it may be: private addresses and internal names never leave."""
    if indicator_type == "cve":
        return None if CVE.fullmatch(value) else "invalid_value"
    if indicator_type == "ip":
        if "%" in value:
            # policy_address drops a zone; what would leave is the whole value, zone and all.
            return "invalid_value"
        try:
            address = policy_address(value)
        except ValueError:
            return "invalid_value"
        return None if address.is_global and not address.is_multicast else "private_address"
    if indicator_type == "domain" and (
        "." not in value or any(value == suffix or value.endswith("." + suffix) for suffix in (*RESERVED_SUFFIXES, *internal_domains))
    ):
        return "internal_domain"
    return None if sendable(indicator_type, value) else "invalid_value"


def _case(case_id: int):
    from ..autopsy_pipeline import case_full_access
    from ..cases import _case_row

    case = _case_row(case_id)
    return case if case is not None and case_full_access(case_id) else None


def case_values(case_id: int) -> list[tuple[str, str]]:
    """The case's indicators and extracted observables a lookup could use, without duplicates (at most 200)."""
    found: dict[tuple[str, str], None] = {}
    rows = (
        get_db()
        .execute(
            "SELECT json_extract(payload, '$.type'), json_extract(payload, '$.value') FROM autopsy_records WHERE case_id = ? AND kind = 'indicator' ORDER BY id",
            (case_id,),
        )
        .fetchall()
    )
    rows += get_db().execute("SELECT type, value FROM autopsy_observables WHERE case_id = ? ORDER BY id LIMIT 400", (case_id,)).fetchall()
    for kind, value in rows:
        normalized = normalize(str(kind), str(value)) if kind and value else None
        if normalized:
            found.setdefault(normalized)
        if len(found) >= 200:
            break
    return list(found)


# Results from the egress service ------------------------------------------------------------------------------------


def _expire_stale_claims(workspace: int) -> int:
    """Claims that never got (or lost) their outbox message: a lookup claimed but not linked within the retry window,
    and a KEV sync pending past its timeout, end as failed instead of showing "pending" for ever."""
    lookup_cutoff = iso_stamp(utc_now() - PENDING_RETRY_AFTER)
    kev_cutoff = iso_stamp(utc_now() - KEV_PENDING_TIMEOUT)
    stale = (
        get_db()
        .execute(
            "SELECT EXISTS (SELECT 1 FROM enrichment_results WHERE workspace_id = ? AND state = 'pending' AND outbox_id IS NULL AND requested_at < ?) "
            "OR EXISTS (SELECT 1 FROM kev_catalogs WHERE workspace_id = ? AND state = 'pending' AND updated_at < ?)",
            (workspace, lookup_cutoff, workspace, kev_cutoff),
        )
        .fetchone()[0]
    )
    if not stale:
        # Reading a page takes no write lock unless there is something to close.
        return 0
    with transaction():
        lookups = (
            get_db()
            .execute(
                "UPDATE enrichment_results SET state = 'failed', error_code = 'ENRICHMENT_QUEUE_LOST', completed_at = ? "
                "WHERE workspace_id = ? AND state = 'pending' AND outbox_id IS NULL AND requested_at < ?",
                (iso_now(), workspace, lookup_cutoff),
            )
            .rowcount
        )
        catalog = (
            get_db()
            .execute(
                "UPDATE kev_catalogs SET state = 'failed', error_code = 'KEV_SYNC_EXPIRED', outbox_id = NULL, updated_at = ? "
                "WHERE workspace_id = ? AND state = 'pending' AND updated_at < ?",
                (iso_now(), workspace, kev_cutoff),
            )
            .rowcount
        )
    return lookups + catalog


def sync_results(workspace: int) -> int:
    """Read finished enrichment messages back from the outbox for one team; returns how many lookups changed."""
    expired = _expire_stale_claims(workspace)
    pending = (
        get_db().execute("SELECT * FROM enrichment_results WHERE workspace_id = ? AND state = 'pending' AND outbox_id IS NOT NULL", (workspace,)).fetchall()
    )
    catalog = get_db().execute("SELECT * FROM kev_catalogs WHERE workspace_id = ? AND state = 'pending' AND outbox_id IS NOT NULL", (workspace,)).fetchone()
    if not pending and catalog is None:
        return expired
    from ..outbox import connect_outbox

    connection = connect_outbox(str(current_app.config["OUTBOX_DATABASE"]))
    changed = 0
    try:
        for row in pending:
            message = _finished(connection, int(row["outbox_id"]), workspace)
            if message is None:
                continue
            status, detail, error = message
            now = iso_now()
            with transaction():
                if status == "sent" and isinstance(detail, dict) and detail.get("state") in {"found", "not_found"}:
                    expires = iso_stamp(utc_now() + timedelta(hours=int(current_app.config.get("ENRICHMENT_TTL_HOURS", 24))))
                    updated = get_db().execute(
                        "UPDATE enrichment_results SET state = ?, summary = ?, error_code = NULL, completed_at = ?, expires_at = ? WHERE id = ? AND state = 'pending'",
                        (detail["state"], json.dumps(detail.get("summary") or {}), now, expires, row["id"]),
                    )
                else:
                    updated = get_db().execute(
                        "UPDATE enrichment_results SET state = 'failed', error_code = ?, completed_at = ? WHERE id = ? AND state = 'pending'",
                        (_code(error), now, row["id"]),
                    )
                changed += updated.rowcount
        if catalog is not None:
            if connection.execute("SELECT 1 FROM outbox_messages WHERE id = ? AND workspace_id = ?", (catalog["outbox_id"], workspace)).fetchone() is None:
                # The message is gone (an outbox reset or prune): nothing will ever answer this sync.
                with transaction():
                    changed += (
                        get_db()
                        .execute(
                            "UPDATE kev_catalogs SET state = 'failed', error_code = 'KEV_SYNC_LOST', outbox_id = NULL, updated_at = ? "
                            "WHERE workspace_id = ? AND state = 'pending' AND outbox_id = ?",
                            (iso_now(), workspace, catalog["outbox_id"]),
                        )
                        .rowcount
                    )
            message = _finished(connection, int(catalog["outbox_id"]), workspace)
            if message is not None:
                status, detail, error = message
                with transaction():
                    # Claim the pending catalogue first: of two requests that read the same finished message, only the
                    # one that claims it stores the entries and writes the audit entry.
                    claimed = (
                        get_db()
                        .execute(
                            "UPDATE kev_catalogs SET updated_at = ? WHERE workspace_id = ? AND state = 'pending' AND outbox_id = ?",
                            (iso_now(), workspace, catalog["outbox_id"]),
                        )
                        .rowcount
                    )
                    if claimed == 1:
                        if status == "sent" and isinstance(detail, dict):
                            try:
                                _store_kev(workspace, parse_kev_detail(detail), "egress", int(catalog["updated_by"] or 0) or None)
                            except ValueError:
                                _kev_failed(workspace, "KEV_INVALID")
                        else:
                            _kev_failed(workspace, _code(error))
                        changed += 1
    finally:
        connection.close()
    return changed + expired


def _finished(connection: sqlite3.Connection, message_id: int, workspace: int) -> tuple[str, Any, str | None] | None:
    message = connection.execute("SELECT status, last_error FROM outbox_messages WHERE id = ? AND workspace_id = ?", (message_id, workspace)).fetchone()
    if message is None or message["status"] not in {"sent", "failed"}:
        return None
    result = connection.execute(
        "SELECT detail FROM outbox_results WHERE message_id = ? AND outcome = 'sent' ORDER BY id DESC LIMIT 1", (message_id,)
    ).fetchone()
    detail = json.loads(result["detail"]) if result is not None and result["detail"] else None
    return message["status"], detail, message["last_error"]


def _code(error: str | None) -> str:
    match = re.search(r"(ENRICHMENT|KEV)_[A-Z_]+", error or "")
    return match.group(0)[:60] if match else "ENRICHMENT_FAILED"


def parse_kev_detail(detail: dict[str, Any]) -> dict[str, Any]:
    """The egress answer for a KEV sync is the parsed catalogue; check it again before it replaces the team's copy."""
    entries = detail.get("entries")
    if not isinstance(entries, list) or not entries or not all(isinstance(item, dict) and CVE.fullmatch(str(item.get("cve", ""))) for item in entries):
        raise ValueError("invalid KEV detail")
    return detail


def _store_kev(workspace: int, catalog: dict[str, Any], source: str, actor: int | None) -> None:
    digest = hashlib.sha256(json.dumps(catalog["entries"], sort_keys=True).encode()).hexdigest()
    rows = [(workspace, item["cve"], json.dumps(item, ensure_ascii=False)) for item in catalog["entries"]]
    for row in rows:
        # Text a column cannot take (half of a surrogate pair) fails here, before the team's copy is deleted: the sync's
        # caller records the failure and commits, so a failure inside the insert below would leave no catalogue at all.
        row[2].encode()
    get_db().execute("DELETE FROM kev_entries WHERE workspace_id = ?", (workspace,))
    get_db().executemany("INSERT OR REPLACE INTO kev_entries(workspace_id, cve_id, entry) VALUES (?, ?, ?)", rows)
    get_db().execute(
        "INSERT INTO kev_catalogs(workspace_id, state, source, catalog_version, date_released, entry_count, sha256, outbox_id, error_code, updated_by, updated_at) "
        "VALUES (?, 'ready', ?, ?, ?, ?, ?, NULL, NULL, ?, ?) ON CONFLICT(workspace_id) DO UPDATE SET state = 'ready', source = excluded.source, "
        "catalog_version = excluded.catalog_version, date_released = excluded.date_released, entry_count = excluded.entry_count, sha256 = excluded.sha256, "
        "outbox_id = NULL, error_code = NULL, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        (workspace, source, catalog.get("catalog_version"), catalog.get("date_released"), len(catalog["entries"]), digest, actor, iso_now()),
    )
    record_audit(get_db(), "kev_updated", "kev_catalog", workspace, details={"source": source, "count": len(catalog["entries"]), "sha256": digest})


def _kev_failed(workspace: int, code: str) -> None:
    get_db().execute(
        "UPDATE kev_catalogs SET state = 'failed', error_code = ?, outbox_id = NULL, updated_at = ? WHERE workspace_id = ?", (code, iso_now(), workspace)
    )


def kev_status(workspace: int) -> dict[str, Any] | None:
    row = get_db().execute("SELECT * FROM kev_catalogs WHERE workspace_id = ?", (workspace,)).fetchone()
    if row is None:
        return None
    return {key: row[key] for key in ("state", "source", "catalog_version", "date_released", "entry_count", "sha256", "error_code", "updated_at")}


# Case view and requests --------------------------------------------------------------------------------------------


def _result_view(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "provider": row["provider"],
        "state": row["state"],
        "summary": json.loads(row["summary"]) if row["summary"] else None,
        "error_code": row["error_code"],
        "requested_at": row["requested_at"],
        "completed_at": row["completed_at"],
        "expires_at": row["expires_at"],
        "fresh": _fresh(row),
    }


def _fresh(row: sqlite3.Row | None) -> bool:
    if row is None:
        return False
    if row["state"] in {"found", "not_found"}:
        return bool(row["expires_at"]) and parse_timestamp(row["expires_at"]) > utc_now()
    if row["state"] == "pending":
        return parse_timestamp(row["requested_at"]) > utc_now() - PENDING_RETRY_AFTER
    return False


@enrichment_api.get("/api/cases/<int:case_id>/enrichment")
@answers(200, 404)
@require_permission("cases.read")
def case_enrichment(case_id: int):
    """Every indicator of the case with what may be sent, the cached provider claims, local intelligence and KEV."""
    if _case(case_id) is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    workspace = workspace_id()
    if current_app.config.get("EGRESS_ENABLED"):
        sync_results(workspace)
    settings = _settings(workspace)
    from ..autopsy_intel import lookup_local

    items = []
    for indicator_type, value in case_values(case_id):
        reason = skip_reason(indicator_type, value, settings["internal_domains"])
        entry: dict[str, Any] = {"type": indicator_type, "value": value, "skip_reason": reason, "results": [], "local": None, "kev": None}
        if indicator_type == "cve":
            row = get_db().execute("SELECT entry FROM kev_entries WHERE workspace_id = ? AND cve_id = ?", (workspace, value)).fetchone()
            entry["kev"] = json.loads(row["entry"]) if row else None
        else:
            entry["results"] = [
                _result_view(row)
                for row in get_db().execute(
                    "SELECT * FROM enrichment_results WHERE workspace_id = ? AND indicator_type = ? AND indicator_value = ? ORDER BY provider",
                    (workspace, indicator_type, value),
                )
            ]
            try:
                local = lookup_local(workspace, indicator_type, value)
                entry["local"] = {
                    "status": local["status"],
                    "verdict": local["verdict"],
                    "matches": len(local["matches"]),
                    "sources": sorted({item["name"] for item in local["matches"]})[:5],
                }
            except (ValueError, UnicodeError):
                entry["local"] = None
        items.append(entry)
    case = get_db().execute("SELECT status FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    return jsonify(
        {
            "egress_enabled": bool(current_app.config.get("EGRESS_ENABLED")),
            "providers": [{"name": name, "types": list(PROVIDERS[name]["types"])} for name in settings["providers"]],
            "ttl_hours": int(current_app.config.get("ENRICHMENT_TTL_HOURS", 24)),
            "kev": kev_status(workspace),
            "can_request": has_permission(current_user() or {}, "cases.update") and case["status"] not in CLOSED_STATUSES,
            "items": items,
        }
    )


@enrichment_api.post("/api/cases/<int:case_id>/enrichment")
@answers(202, 404, 409, 422, 429)
@require_permission("cases.update")
@request_body(
    variants={
        "every indicator": structure({"all": boolean(description="Must be true")}, required=("all",)),
        "one indicator": structure(
            {"type": text(description="domain, hostname, ip, sha256 or cve; any other type matches no indicator of the case"), "value": text()},
            required=("type", "value"),
        ),
    }
)
def request_enrichment(case_id: int):
    """Look up one indicator of the case ({"type", "value"}) or all of them ({"all": true}) at the team's providers."""
    case = _case(case_id)
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] in CLOSED_STATUSES:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)
    if not current_app.config.get("EGRESS_ENABLED"):
        return error_response("EGRESS_DISABLED", "الإرسال الخارجي معطّل؛ الإثراء الخارجي غير متاح", 409)
    workspace = workspace_id()
    settings = _settings(workspace)
    if not settings["providers"]:
        return error_response("ENRICHMENT_DISABLED", "لم يفعّل مدير الأمن السيبراني مزود إثراء بعد", 409)
    data = request.get_json(silent=True)
    values = case_values(case_id)
    if isinstance(data, dict) and set(data) == {"all"} and data["all"] is True:
        chosen = values
    elif isinstance(data, dict) and set(data) == {"type", "value"} and isinstance(data["type"], str) and isinstance(data["value"], str):
        normalized = normalize(data["type"], data["value"])
        if normalized is None or normalized not in values:
            return error_response("INDICATOR_NOT_IN_CASE", "المؤشر غير موجود في القضية", 404)
        chosen = [normalized]
    else:
        return error_response("INVALID_ENRICHMENT_REQUEST", "حدد مؤشرًا من القضية أو كل المؤشرات", 422)
    sendable_values = [(kind, value) for kind, value in chosen if kind != "cve" and skip_reason(kind, value, settings["internal_domains"]) is None]
    # Lookups that have answered since the last read no longer count as waiting (MAX_PENDING_LOOKUPS).
    sync_results(workspace)
    fresh = 0
    wanted: list[tuple[str, str, str]] = []
    newly_pending = 0
    claimed: list[tuple[int, str, str, str]] = []
    now = iso_now()
    # The lookups are claimed in SOCify's database first and committed; only then do they go to the outbox (a separate
    # database that commits on its own). A failure between the two leaves a claim without a message, which is marked
    # failed (here, or by sync_results once it is stale), never a message SOCify has no record of.
    with transaction():
        case = get_db().execute("SELECT status, archived_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
        if case is None or case["status"] in CLOSED_STATUSES or case["archived_at"] is not None:
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        for kind, value in sendable_values[:MAX_VALUES_PER_REQUEST]:
            for provider in settings["providers"]:
                if kind not in PROVIDERS[provider]["types"]:
                    continue
                existing = (
                    get_db()
                    .execute(
                        "SELECT * FROM enrichment_results WHERE workspace_id = ? AND provider = ? AND indicator_type = ? AND indicator_value = ?",
                        (workspace, provider, kind, value),
                    )
                    .fetchone()
                )
                if _fresh(existing):
                    fresh += 1
                    continue
                wanted.append((provider, kind, value))
                if existing is None or existing["state"] != "pending":
                    # A stale claim asked again is already counted among the pending ones.
                    newly_pending += 1
        # Counted where the claims are written, so two requests at once cannot both slip under the cap.
        pending = get_db().execute("SELECT COUNT(*) FROM enrichment_results WHERE workspace_id = ? AND state = 'pending'", (workspace,)).fetchone()[0]
        if pending + newly_pending > MAX_PENDING_LOOKUPS:
            return error_response("ENRICHMENT_QUEUE_FULL", "طابور الإثراء ممتلئ؛ أعد المحاولة بعد انتهاء عمليات البحث الحالية", 429)
        for provider, kind, value in wanted:
            get_db().execute(
                "INSERT INTO enrichment_results(workspace_id, provider, indicator_type, indicator_value, state, outbox_id, requested_by, requested_at) "
                "VALUES (?, ?, ?, ?, 'pending', NULL, ?, ?) ON CONFLICT(workspace_id, provider, indicator_type, indicator_value) DO UPDATE SET "
                "state = 'pending', summary = NULL, error_code = NULL, outbox_id = NULL, requested_by = excluded.requested_by, "
                "requested_at = excluded.requested_at, completed_at = NULL, expires_at = NULL",
                (workspace, provider, kind, value, actor_id(), now),
            )
            row = (
                get_db()
                .execute(
                    "SELECT id FROM enrichment_results WHERE workspace_id = ? AND provider = ? AND indicator_type = ? AND indicator_value = ?",
                    (workspace, provider, kind, value),
                )
                .fetchone()
            )
            claimed.append((int(row["id"]), provider, kind, value))
        if claimed:
            from ..autopsy_domain import custody

            details = {"values": len(sendable_values[:MAX_VALUES_PER_REQUEST]), "lookups": len(claimed), "providers": settings["providers"]}
            custody(case_id, "indicators_enrichment_requested", details)
    queued = _queue_lookups(workspace, claimed, now)
    return jsonify(
        {
            "queued": queued,
            "fresh": fresh,
            "skipped": len(chosen) - len(sendable_values),
            "truncated": max(len(sendable_values) - MAX_VALUES_PER_REQUEST, 0),
        }
    ), 202


def _queue_lookups(workspace: int, claimed: list[tuple[int, str, str, str]], claimed_at: str) -> int:
    """After the claims are committed: one outbox message per claim, then the claim is linked to it. A claim whose message
    could not be written is marked failed at once, so it can be asked again."""
    from ..outbox import enqueue

    queued = 0
    for result_id, provider, kind, value in claimed:
        try:
            message = enqueue(workspace, "enrichment", provider, {"provider": provider, "indicator_type": kind, "indicator_value": value})
        except (sqlite3.Error, OSError, ValueError):
            logger.exception("enrichment: lookup %s could not be queued", result_id)
            message = None
        with transaction():
            if message is None:
                get_db().execute(
                    "UPDATE enrichment_results SET state = 'failed', error_code = 'ENRICHMENT_QUEUE_FAILED', completed_at = ? "
                    "WHERE id = ? AND state = 'pending' AND outbox_id IS NULL AND requested_at = ?",
                    (iso_now(), result_id, claimed_at),
                )
                continue
            linked = get_db().execute(
                "UPDATE enrichment_results SET outbox_id = ? WHERE id = ? AND state = 'pending' AND outbox_id IS NULL AND requested_at = ?",
                (message, result_id, claimed_at),
            )
            queued += linked.rowcount
    return queued


# Team settings and the KEV catalogue -----------------------------------------------------------------------------------


@enrichment_api.get("/api/enrichment/settings")
@answers(200)
@require_permission("cases.read")
def settings_view():
    workspace = workspace_id()
    if current_app.config.get("EGRESS_ENABLED"):
        sync_results(workspace)
    settings = _settings(workspace)
    return jsonify(
        {
            "providers": [{"name": name, "types": list(PROVIDERS[name]["types"]), "enabled": name in settings["providers"]} for name in _declared()],
            "internal_domains": settings["internal_domains"],
            "egress_enabled": bool(current_app.config.get("EGRESS_ENABLED")),
            "ttl_hours": int(current_app.config.get("ENRICHMENT_TTL_HOURS", 24)),
            "kev": kev_status(workspace),
            "can_manage": _manager(current_user() or {}),
        }
    )


@enrichment_api.put("/api/enrichment/settings")
@answers(200, 403, 409, 422)
@require_permission("cases.assign")
@request_body(
    {
        "providers": array(text(description="A provider the server declares"), description="The providers to turn on; empty turns enrichment off"),
        "internal_domains": array(text(description="A domain suffix that is never sent out"), max_items=50),
    },
    required=("providers", "internal_domains"),
)
def settings_update():
    if not _manager(current_user() or {}):
        return error_response("PERMISSION_DENIED", "إعدادات الإثراء لمدير الأمن السيبراني", 403)
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or not {"providers", "internal_domains"} <= data.keys()
        or not isinstance(data["providers"], list)
        or not all(isinstance(name, str) and name in _declared() for name in data["providers"])
        or not isinstance(data["internal_domains"], list)
        or len(data["internal_domains"]) > 50
    ):
        return error_response("INVALID_ENRICHMENT_SETTINGS", "اختر من المزودين المعرّفين، واكتب حتى 50 نطاقًا داخليًا", 422)
    domains = []
    for item in data["internal_domains"]:
        value = item.strip().strip(".").lower() if isinstance(item, str) else ""
        if not DOMAIN_SUFFIX.fullmatch(value):
            return error_response("INVALID_ENRICHMENT_SETTINGS", "نطاق داخلي غير صالح", 422)
        domains.append(value)
    providers = sorted(set(data["providers"]))
    if providers and not current_app.config.get("EGRESS_ENABLED"):
        return error_response("EGRESS_DISABLED", "الإرسال الخارجي معطّل؛ لا يمكن تفعيل مزود إثراء", 409)
    with transaction():
        get_db().execute(
            "INSERT INTO enrichment_settings(workspace_id, providers, internal_domains, updated_by, updated_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(workspace_id) DO UPDATE SET providers = excluded.providers, internal_domains = excluded.internal_domains, "
            "updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            (workspace_id(), json.dumps(providers), json.dumps(sorted(set(domains))), actor_id(), iso_now()),
        )
        record_audit(get_db(), "update", "enrichment_settings", workspace_id(), details={"providers": providers, "internal_domains": len(set(domains))})
    return settings_view()


@enrichment_api.post("/api/enrichment/kev/sync")
@answers(202, 403, 409, 503)
@require_permission("cases.assign")
def kev_sync():
    """Fetch the current KEV catalogue from CISA through the egress service."""
    if not _manager(current_user() or {}):
        return error_response("PERMISSION_DENIED", "تحديث كتالوج الثغرات لمدير الأمن السيبراني", 403)
    if not current_app.config.get("EGRESS_ENABLED"):
        return error_response("EGRESS_DISABLED", "الإرسال الخارجي معطّل؛ ارفع ملف الكتالوج بدل المزامنة", 409)
    workspace = workspace_id()
    claimed_at = iso_now()
    # Check and claim in one write transaction, so two managers pressing at once start one sync. A pending sync that is
    # stale or whose message failed or vanished is closed as failed first, so it can never block the next one.
    with transaction():
        current = get_db().execute("SELECT state, outbox_id, updated_at FROM kev_catalogs WHERE workspace_id = ?", (workspace,)).fetchone()
        if current is not None and current["state"] == "pending":
            if _kev_pending_alive(workspace, current):
                return error_response("KEV_SYNC_RUNNING", "تجري مزامنة الكتالوج الآن", 409)
            _kev_failed(workspace, "KEV_SYNC_EXPIRED")
        get_db().execute(
            "INSERT INTO kev_catalogs(workspace_id, state, outbox_id, updated_by, updated_at) VALUES (?, 'pending', NULL, ?, ?) "
            "ON CONFLICT(workspace_id) DO UPDATE SET state = 'pending', outbox_id = NULL, error_code = NULL, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            (workspace, actor_id(), claimed_at),
        )
    # The claim is committed before the message is written to the outbox (its own database).
    from ..outbox import enqueue

    try:
        message = enqueue(workspace, "enrichment", "cisa_kev", {"operation": "kev_sync"})
    except (sqlite3.Error, OSError, ValueError):
        logger.exception("enrichment: the KEV sync could not be queued")
        message = None
    with transaction():
        if message is None:
            get_db().execute(
                "UPDATE kev_catalogs SET state = 'failed', error_code = 'KEV_QUEUE_FAILED', updated_at = ? WHERE workspace_id = ? AND state = 'pending' AND outbox_id IS NULL AND updated_at = ?",
                (iso_now(), workspace, claimed_at),
            )
            record_audit(get_db(), "kev_sync_requested", "kev_catalog", workspace, "failure", {"error_code": "KEV_QUEUE_FAILED"})
        else:
            get_db().execute(
                "UPDATE kev_catalogs SET outbox_id = ? WHERE workspace_id = ? AND state = 'pending' AND outbox_id IS NULL AND updated_at = ?",
                (message, workspace, claimed_at),
            )
            record_audit(get_db(), "kev_sync_requested", "kev_catalog", workspace, details={"outbox_id": message})
    status = kev_status(workspace)
    if message is None:
        return error_response("KEV_QUEUE_FAILED", "تعذر إرسال طلب المزامنة إلى صندوق الإرسال؛ أعد المحاولة", 503, {"kev": status})
    return jsonify({"kev": status}), 202


def _kev_pending_alive(workspace: int, row: sqlite3.Row) -> bool:
    """A pending KEV sync still in progress: recent, and its outbox message (once linked) neither failed nor missing."""
    if parse_timestamp(row["updated_at"]) <= utc_now() - KEV_PENDING_TIMEOUT:
        return False
    if row["outbox_id"] is None:
        return True
    from ..outbox import connect_outbox

    connection = connect_outbox(str(current_app.config["OUTBOX_DATABASE"]))
    try:
        message = connection.execute("SELECT status FROM outbox_messages WHERE id = ? AND workspace_id = ?", (row["outbox_id"], workspace)).fetchone()
    finally:
        connection.close()
    return message is not None and message["status"] != "failed"


@enrichment_api.post("/api/enrichment/kev")
@answers(201, 403, 413, 422)
@require_permission("cases.assign")
@request_body(form({"file": upload("CISA's Known Exploited Vulnerabilities catalog as published (JSON), up to 16 MiB")}, required=("file",)))
def kev_upload():
    """Replace the team's KEV catalogue with an uploaded copy of CISA's JSON file (for teams without outbound access)."""
    if not _manager(current_user() or {}):
        return error_response("PERMISSION_DENIED", "تحديث كتالوج الثغرات لمدير الأمن السيبراني", 403)
    upload = request.files.get("file")
    if upload is None:
        return error_response("INVALID_KEV_FILE", "اختر ملف الكتالوج بصيغة JSON", 422)
    content = upload.stream.read(KEV_UPLOAD_LIMIT + 1)
    if len(content) > KEV_UPLOAD_LIMIT:
        return error_response("INVALID_KEV_FILE", "ملف الكتالوج أكبر من 16 MiB", 413)
    try:
        catalog = parse_kev(json.loads(content.decode("utf-8")))
    except (ValueError, UnicodeDecodeError):
        return error_response("INVALID_KEV_FILE", "الملف ليس كتالوج CISA للثغرات المستغلة بصيغته المنشورة", 422)
    with transaction():
        _store_kev(workspace_id(), catalog, "upload", actor_id())
    return jsonify({"kev": kev_status(workspace_id())}), 201
