import hashlib
import ipaddress
import json
import re
import sqlite3
from typing import Any
from urllib.parse import urlparse

from flask import Blueprint, jsonify, request

from .api_contract import LARGEST_ID, answers, boolean, integer, query, request_body, text
from .api_tokens import accepts_token
from .audit import record_audit
from .case_states import EVIDENCE_LOCKED
from .db import contains, get_db, inserted_id, transaction
from .detection import SEVERITIES
from .schema import public_id
from .security import actor_id, current_user, error_response, has_permission, require_permission, workspace_id
from .timeutils import iso_now
from .validation import ValidationError, public_error_message

# How a watchlist alert's reason starts: the quick report counts the case's watchlist alerts by it.
WATCHLIST_MARKER = "[Watchlist Match]"

watchlist_api = Blueprint("watchlist", __name__)

INDICATOR_TYPES = {"email", "ip", "cidr", "domain", "url", "sha256"}
# Active indicators a team may hold. Every active indicator is checked against every new event, so the list is bounded
# where entries are added or switched on, never by leaving some out of the check.
MAX_ACTIVE_ENTRIES = 1000
ACTIVE_LIMIT_MESSAGE = "بلغت قائمة المراقبة الحد الأقصى للمؤشرات المفعّلة؛ أوقف مؤشرًا لم يعد مطلوبًا ثم أعد المحاولة"
# Events one retroactive scan reads; the answer says where the next scan starts when the case holds more.
SCAN_PAGE = 5000
EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
DOMAIN_PATTERN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
IPV4_IN_TEXT = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
WATCHLIST_RULE_NAME = "[SOCify Watchlist] Indicator Match"
# Notes the interface adds itself when a person watches a value from a case view are stored as codes and put in words
# where they are shown (static/soc-workbench.js), so each reader sees them in their own language. "email_attachment:"
# carries the attachment's file name after the colon. The alert reason below is English text, so it reads them in English.
NOTE_CODES = {
    "retained_email_address": "Retained email address",
    "retained_email_url": "Retained email URL",
    "case_observable": "Case observable",
}
ATTACHMENT_NOTE = "email_attachment:"


def note_text(note: str) -> str:
    """A stored note as English words for the alert reason: a code in words, anything a person typed as written."""
    if note in NOTE_CODES:
        return NOTE_CODES[note]
    if note.startswith(ATTACHMENT_NOTE):
        return f"Attachment {note[len(ATTACHMENT_NOTE) :]}"
    return note


def note_code(note: str) -> str:
    """A stored note with the English words the interface stored before the codes read as the code they became."""
    legacy = {text: code for code, text in NOTE_CODES.items()}
    if note in legacy:
        return legacy[note]
    if note.startswith("Attachment ") and len(note) > len("Attachment "):
        return ATTACHMENT_NOTE + note[len("Attachment ") :]
    return note


# The words of each note code in the interface's source language, for the printed quick report (its English catalogue
# reads them in English). The interface has the same words (static/soc-workbench.js).
NOTE_WORDS = {
    "retained_email_address": "عنوان بريد من رسالة محفوظة",
    "retained_email_url": "رابط من رسالة محفوظة",
    "case_observable": "مؤشر مرصود في القضية",
}
ATTACHMENT_WORDS = "مرفق رسالة"
INDICATOR_WORDS = {"email": "بريد إلكتروني", "ip": "عنوان IP", "cidr": "نطاق شبكة CIDR", "domain": "نطاق", "url": "رابط URL", "sha256": "بصمة SHA-256"}


def match_view(trace: object) -> dict[str, Any] | None:
    """What a watchlist alert matched, read from its stored trace: the indicator's type and value, the note its entry
    carried (as a code where it was one) and the matched event. Its reason is a fixed English sentence; the interface and
    the printed quick report put this in words in the reader's language instead. None for any other alert."""
    try:
        data = json.loads(trace) if isinstance(trace, str) else trace
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("policy") != "watchlist_match":
        return None
    events = data.get("matched_event_ids") or []
    note = data.get("note")
    return {
        "indicator_type": str(data.get("indicator_type") or ""),
        "indicator_value": str(data.get("indicator_value") or ""),
        "note": note_code(note) if isinstance(note, str) and note else None,
        "event_id": events[0] if events and isinstance(events[0], int) else None,
    }


def migrate(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS watchlist_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
            indicator_type TEXT NOT NULL CHECK(indicator_type IN ('email', 'ip', 'cidr', 'domain', 'url', 'sha256')),
            value TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'high',
            note TEXT NOT NULL DEFAULT '',
            source_case_id INTEGER REFERENCES incident_cases(id),
            is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
            hits_count INTEGER NOT NULL DEFAULT 0,
            last_hit_at TEXT,
            last_hit_case_id INTEGER REFERENCES incident_cases(id),
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(workspace_id, indicator_type, value)
        )"""
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_watchlist_ws_active ON watchlist_entries(workspace_id, is_active, indicator_type)")


def _normalize_ip_obj(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    cleaned = raw.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    addr = ipaddress.ip_address(cleaned)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def normalize_watchlist_indicator(indicator_type: str, raw_value: str) -> str:
    kind = (indicator_type or "").strip().lower()
    val = (raw_value or "").strip()
    if kind not in INDICATOR_TYPES:
        raise ValidationError("نوع المؤشر غير مدعوم؛ استخدم email أو ip أو cidr أو domain أو url أو sha256")
    if not val or len(val) > 512:
        raise ValidationError("قيمة المؤشر مطلوبة وبحد أقصى 512 محرفًا")
    if kind == "email":
        lowered = val.lower()
        if not EMAIL_PATTERN.match(lowered):
            raise ValidationError("صيغة البريد الإلكتروني غير صالحة")
        return lowered
    # A zone (fe80::1%eth0) names an interface of one machine, not an address anyone can watch for. ipaddress keeps the
    # text after "%" on some forms and silently drops it on others (an IPv4-mapped address, a range with host bits), so
    # any value with a zone is refused as an invalid address or range is, as a case indicator is
    # (socify.autopsy_domain.normalize_indicator). Events keep their zones; only the watched value may not have one.
    if kind == "ip":
        try:
            if "%" in val:
                raise ValueError("an address with a zone is not an indicator")
            return str(_normalize_ip_obj(val))
        except ValueError as exc:
            raise ValidationError("عنوان IP غير صالح") from exc
    if kind == "cidr":
        try:
            if "%" in val:
                raise ValueError("a range with a zone is not an indicator")
            net = ipaddress.ip_network(val, strict=False)
            return str(net)
        except ValueError as exc:
            raise ValidationError("نطاق CIDR غير صالح") from exc
    if kind == "domain":
        lowered = val.lower().rstrip(".")
        if not DOMAIN_PATTERN.match(lowered):
            raise ValidationError("اسم النطاق غير صالح")
        return lowered
    if kind == "url":
        parsed = urlparse(val)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValidationError("الرابط يجب أن يبدأ بـ http:// أو https://")
        return val
    if kind == "sha256":
        lowered = val.lower()
        if not SHA256_PATTERN.match(lowered):
            raise ValidationError("بصمة SHA-256 يجب أن تتكون من 64 محرفًا سداسيًا عشريًا")
        return lowered
    raise ValidationError("نوع المؤشر غير صالح")


def _entry_view(row: sqlite3.Row) -> dict[str, Any]:
    """An entry as the signed-in person sees it: the team's indicator, with the case it came from and the case it last
    matched only when they can open that case."""
    from .operational import case_visible

    data = dict(row)
    data["is_active"] = bool(data["is_active"])
    user = current_user() or {}
    for key in ("source_case_id", "last_hit_case_id"):
        if data.get(key) is not None and not case_visible(int(data[key]), user):
            data[key] = None
    return data


WATCHED_SEVERITY = text(nullable=True, description="critical, high, medium or low, read case-insensitively; high when a new entry leaves it out")
WATCHED_NOTE = text(nullable=True, description="Up to 500 characters once surrounding spaces are removed")


def _text(body: dict[str, Any], key: str, default: str = "") -> str:
    """A text field of the request: absent is ``default``; anything but text is refused."""
    value = body.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ValidationError("حقول المؤشر يجب أن تكون نصًا")
    return value


def _ensure_watchlist_rule_id(connection: sqlite3.Connection, ws_id: int, fallback_actor: int | None) -> int | None:
    existing = connection.execute(
        "SELECT id FROM rules WHERE workspace_id = ? AND name = ? LIMIT 1",
        (ws_id, WATCHLIST_RULE_NAME),
    ).fetchone()
    if existing:
        return int(existing["id"])
    creator = fallback_actor
    if creator is None:
        # The rule belongs to the team: a member of that team creates it, never an account of another team.
        user_row = connection.execute("SELECT id FROM users WHERE workspace_id = ? ORDER BY id LIMIT 1", (ws_id,)).fetchone()
        if not user_row:
            return None
        creator = int(user_row["id"])
    now = iso_now()
    dsl = {"condition": {"field": "event_type", "operator": "equals", "value": "__watchlist_sentinel__"}, "mitre_ids": []}
    action = {"type": "alert", "severity": "high", "confidence": 0.95}
    cursor = connection.execute(
        """INSERT INTO rules
           (workspace_id, name, description, condition_type, condition_value, dsl_json, action_type, action_value,
            version, is_active, deployment_state, match_count, false_positive_count, suppressions,
            average_evaluation_ms, created_by, created_at, updated_at)
           VALUES (?, ?, 'Automatic correlation against workspace Suspicious Emails & IPs Watchlist.',
                   'dsl', ?, ?, 'create_alert', ?, 1, 0, 'published', 0, 0, 0, 0, ?, ?, ?)""",
        (ws_id, WATCHLIST_RULE_NAME, json.dumps(dsl), json.dumps(dsl), json.dumps(action), creator, now, now),
    )
    rule_id = inserted_id(cursor)
    connection.execute(
        """INSERT INTO rule_versions (rule_id, version, dsl_json, action_json, change_summary, created_by, created_at)
           VALUES (?, 1, ?, ?, 'Seed SOCify Watchlist correlation sentinel rule', ?, ?)""",
        (rule_id, json.dumps(dsl), json.dumps(action), creator, now),
    )
    return rule_id


# Letters that continue a host name, and those that continue the local part of an address: a watched value matches
# only where neither continues it, so evil.com does not match notevil.com or evil.com.example, and a@b.example does not
# match aa@b.example. A subdomain (mail.evil.com) and an address at the domain (x@evil.com) still match the domain.
HOST_LETTERS = "a-z0-9_-"
LOCAL_LETTERS = "a-z0-9._%+-"


def _mentions(blob: str, value: str, before: str) -> bool:
    """``value`` appears in ``blob`` as a whole indicator, not as part of a longer name or address."""
    pattern = rf"(?<![{before}]){re.escape(value)}(?![{HOST_LETTERS}]|\.[{HOST_LETTERS}])"
    return re.search(pattern, blob) is not None


def _event_matches_watchlist_entry(
    event_row: sqlite3.Row, entry: sqlite3.Row, parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address], blob_lower: str
) -> tuple[bool, str]:
    kind = str(entry["indicator_type"])
    target = str(entry["value"])
    if kind == "ip":
        try:
            target_ip = _normalize_ip_obj(target)
        except ValueError:
            return False, ""
        if any(ip_obj == target_ip for ip_obj in parsed_ips):
            return True, f"ip={target}"
        return False, ""
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False, ""
        for ip_obj in parsed_ips:
            if ip_obj.version == net.version and ip_obj in net:
                return True, f"ip={ip_obj} in cidr={target}"
        return False, ""
    if kind == "email":
        t_low = target.lower()
        uname = str(event_row["username"] or "").strip().lower()
        if uname == t_low or _mentions(blob_lower, t_low, LOCAL_LETTERS):
            return True, f"email={t_low}"
        return False, ""
    if kind == "domain":
        t_low = target.lower()
        host = str(event_row["hostname"] or "").strip().lower()
        if host == t_low or host.endswith(f".{t_low}") or _mentions(blob_lower, t_low, HOST_LETTERS):
            return True, f"domain={t_low}"
        return False, ""
    if kind == "url":
        if target.lower() in blob_lower:
            return True, f"url={target}"
        return False, ""
    if kind == "sha256":
        t_low = target.lower()
        fhash = str(event_row["file_hash"] or "").strip().lower()
        if fhash == t_low or t_low in blob_lower:
            return True, f"sha256={t_low}"
        return False, ""
    return False, ""


def evaluate_watchlist_for_event(connection: sqlite3.Connection, event_id: int, existing: list[int] | None = None) -> list[int]:
    """Raise an alert for each active entry the event matches, once per entry and event, and return the new alerts' ids.
    A match whose alert was raised earlier (when the event was stored, or by a scan of another case) raises nothing; when
    ``existing`` is given, that earlier alert's id is added to it."""
    row = connection.execute("SELECT * FROM security_events WHERE id = ?", (event_id,)).fetchone()
    if not row or row["source"] == "rules_engine" or not row["autopsy_active"] or row["source_type"] == "synthetic":
        return []
    ws_id = int(row["workspace_id"])
    entries = connection.execute("SELECT * FROM watchlist_entries WHERE workspace_id = ? AND is_active = 1 ORDER BY id", (ws_id,)).fetchall()
    if not entries:
        return []

    candidate_ip_strs: list[str] = []
    for col in ("source_ip", "destination_ip"):
        if row[col]:
            candidate_ip_strs.append(str(row[col]))
    blob_lower = " \n ".join(str(row[col] or "") for col in ("title", "description", "username", "hostname", "file_hash", "raw_data")).lower()
    candidate_ip_strs.extend(IPV4_IN_TEXT.findall(blob_lower))

    parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen_ips: set[str] = set()
    for raw_ip in candidate_ip_strs:
        try:
            ip_obj = _normalize_ip_obj(raw_ip)
            key = str(ip_obj)
            if key not in seen_ips:
                seen_ips.add(key)
                parsed_ips.append(ip_obj)
        except ValueError:
            continue

    rule_id: int | None = None
    created_alert_ids: list[int] = []
    now = iso_now()
    owner_case_id = row["owner_case_id"]

    for entry in entries:
        matched, match_detail = _event_matches_watchlist_entry(row, entry, parsed_ips, blob_lower)
        if not matched:
            continue
        # The trailing separator is part of the key format; dropping it would re-raise alerts that already exist.
        dedup_material = f"watchlist|{entry['id']}|event|{event_id}|"
        dedup_key = hashlib.sha256(dedup_material.encode()).hexdigest()
        earlier = connection.execute("SELECT id, workspace_id FROM alerts WHERE dedup_key = ?", (dedup_key,)).fetchone()
        if earlier is not None:
            if existing is not None and earlier["workspace_id"] == ws_id:
                existing.append(int(earlier["id"]))
            continue
        if rule_id is None:
            rule_id = _ensure_watchlist_rule_id(connection, ws_id, row["created_by"])
            if rule_id is None:
                return created_alert_ids
        sev = str(entry["severity"] or "high").lower()
        if sev not in SEVERITIES:
            sev = "high"
        note_suffix = f" ({note_text(entry['note'])})" if entry["note"] else ""
        reason = f"{WATCHLIST_MARKER} {entry['indicator_type'].upper()} {entry['value']}{note_suffix} matched event #{event_id}"
        alert_pub_id = public_id("ALT")
        trace = {
            "policy": "watchlist_match",
            "watchlist_id": entry["id"],
            "indicator_type": entry["indicator_type"],
            "indicator_value": entry["value"],
            "detail": match_detail,
            "matched_event_ids": [event_id],
            # The entry's note as stored (a code or a person's words), for match_view().
            "note": entry["note"] or None,
        }
        cursor = connection.execute(
            """INSERT INTO alerts
               (alert_id, workspace_id, rule_id, rule_version, reason, evidence, severity,
                confidence, detected_at, status, mitre_technique_ids, dedup_key, trace)
               VALUES (?, ?, ?, 1, ?, ?, ?, 0.95, ?, 'untriaged', '[]', ?, ?)""",
            (
                alert_pub_id,
                ws_id,
                rule_id,
                reason[:500],
                json.dumps({"event_ids": [event_id], "watchlist_id": entry["id"]}, separators=(",", ":")),
                sev,
                now,
                dedup_key,
                json.dumps(trace, ensure_ascii=False, separators=(",", ":")),
            ),
        )
        alert_id = inserted_id(cursor)
        if owner_case_id is not None:
            connection.execute("UPDATE alerts SET owner_case_id = ? WHERE id = ?", (owner_case_id, alert_id))
        connection.execute("INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?, ?)", (alert_id, event_id))
        connection.execute(
            "UPDATE watchlist_entries SET hits_count = hits_count + 1, last_hit_at = ?, last_hit_case_id = COALESCE(?, last_hit_case_id), updated_at = ? WHERE id = ?",
            (now, owner_case_id, now, entry["id"]),
        )
        created_alert_ids.append(alert_id)

    return created_alert_ids


@watchlist_api.get("/api/watchlist")
@answers(200, 422)
@query(
    {
        "type": text(choices=INDICATOR_TYPES, description="An indicator type, in any letter case"),
        "q": text(description="Text in the value or its description, in any letter case"),
        "active_only": text(description="1 lists only active entries"),
        "page": integer(1, 1000000, default=1),
        "page_size": integer(1, 500, default=500),
    }
)
@accepts_token("search:read")
@require_permission("cases.read")
def list_watchlist():
    kind_filter = (request.args.get("type") or "").strip().lower()
    query = (request.args.get("q") or "").strip().lower()
    active_only = request.args.get("active_only") == "1"
    try:
        page = int(request.args.get("page", 1))
        page_size = int(request.args.get("page_size", 500))
        if not 1 <= page <= 1000000 or not 1 <= page_size <= 500:
            raise ValueError
    except ValueError:
        return error_response("INVALID_PAGINATION", "قيم الترقيم غير صالحة", 422)

    sql = "SELECT * FROM watchlist_entries WHERE workspace_id = ?"
    params: list[Any] = [workspace_id()]
    if kind_filter:
        if kind_filter not in INDICATOR_TYPES:
            return error_response("INVALID_INDICATOR_TYPE", "نوع المؤشر غير مدعوم", 422)
        sql += " AND indicator_type = ?"
        params.append(kind_filter)
    if active_only:
        sql += " AND is_active = 1"
    if query:
        sql += " AND (LOWER(value) LIKE ? ESCAPE '\\' OR LOWER(note) LIKE ? ESCAPE '\\')"
        params.extend([contains(query), contains(query)])
    total = int(get_db().execute(f"SELECT COUNT(*) FROM ({sql})", params).fetchone()[0])
    sql += " ORDER BY is_active DESC, hits_count DESC, id DESC LIMIT ? OFFSET ?"
    rows = get_db().execute(sql, (*params, page_size, (page - 1) * page_size)).fetchall()
    return jsonify(
        {
            "items": [_entry_view(row) for row in rows],
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": page * page_size < total,
            "active_limit": MAX_ACTIVE_ENTRIES,
        }
    )


def _active_limit_reached(ws_id: int) -> bool:
    """Inside the write transaction: True when switching one more indicator on would pass the team's limit."""
    active = get_db().execute("SELECT COUNT(*) FROM watchlist_entries WHERE workspace_id = ? AND is_active = 1", (ws_id,)).fetchone()[0]
    return int(active) >= MAX_ACTIVE_ENTRIES


@watchlist_api.post("/api/watchlist")
@answers(200, 201, 400, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "indicator_type": text(choices=INDICATOR_TYPES, nullable=True, description="The kind of indicator, read case-insensitively"),
        "type": text(choices=INDICATOR_TYPES, nullable=True, description="An older name for indicator_type, read when indicator_type is absent or null"),
        "value": text(512, min_length=1, description="The indicator, normalized for its type; surrounding spaces are ignored"),
        "severity": WATCHED_SEVERITY,
        "note": WATCHED_NOTE,
        "source_case_id": integer(nullable=True, description="The case the indicator was found in"),
    },
    required=("value",),
    # The kind is required under either name: without one the indicator is refused (INVALID_WATCHLIST_INDICATOR).
    required_any=(("indicator_type", "type"),),
)
def create_watchlist_entry():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    try:
        kind = (_text(body, "indicator_type") or _text(body, "type")).strip().lower()
        normalized_val = normalize_watchlist_indicator(kind, _text(body, "value"))
        severity = (_text(body, "severity") or "high").strip().lower()
        note = _text(body, "note").strip()
    except ValueError as exc:
        return error_response("INVALID_WATCHLIST_INDICATOR", public_error_message(exc, "قيمة المؤشر غير صالحة"), 422)

    if severity not in SEVERITIES:
        return error_response("INVALID_SEVERITY", "درجة الخطورة غير صالحة", 422)
    if len(note) > 500:
        return error_response("INVALID_NOTE", "الملاحظة تتجاوز 500 محرف", 422)
    source_case_id = body.get("source_case_id")
    if source_case_id is not None:
        from .cases import _case_row

        if type(source_case_id) is not int or not _case_row(source_case_id):
            return error_response("CASE_NOT_FOUND", "القضية المرجعية غير متاحة", 404)

    now = iso_now()
    ws_id = workspace_id()
    with transaction():
        existing = (
            get_db()
            .execute(
                "SELECT * FROM watchlist_entries WHERE workspace_id = ? AND indicator_type = ? AND value = ?",
                (ws_id, kind, normalized_val),
            )
            .fetchone()
        )
        if existing:
            if not existing["is_active"] and not has_permission(current_user(), "intel.manage"):
                # Adding a switched-off value again would switch it back on: the intelligence owner's call, as on the list.
                return error_response("PERMISSION_DENIED", "إيقاف مؤشرات قائمة المراقبة وتفعيلها لمدير الاستخبارات", 403)
            if not existing["is_active"] and _active_limit_reached(ws_id):
                return error_response("WATCHLIST_LIMIT_REACHED", ACTIVE_LIMIT_MESSAGE, 409, {"limit": MAX_ACTIVE_ENTRIES})
            stored_note = existing["note"] or ""
            if not has_permission(current_user(), "intel.manage"):
                # Adding a value again may only make it louder: without the intelligence owner's permission it never lowers
                # the severity nor replaces the note of an entry someone else added (as PATCH, see _weakening_refusal).
                severity = max(severity, existing["severity"], key=SEVERITY_RANK.__getitem__)
                if existing["created_by"] != actor_id():
                    note = ""
            note = note or stored_note
            get_db().execute(
                "UPDATE watchlist_entries SET is_active = 1, severity = ?, note = ?, updated_at = ? WHERE id = ?",
                (severity, note, now, existing["id"]),
            )
            # Adding a watched value again can switch it back on and change its severity: recorded like any other change.
            record_audit(
                get_db(),
                "update",
                "watchlist",
                existing["id"],
                details={
                    "type": kind,
                    "value": normalized_val,
                    "severity": severity,
                    "previous_severity": existing["severity"],
                    "note": note,
                    "previous_note": stored_note,
                    "reactivated": not existing["is_active"],
                },
            )
            updated = get_db().execute("SELECT * FROM watchlist_entries WHERE id = ?", (existing["id"],)).fetchone()
            return jsonify({**_entry_view(updated), "duplicate": True}), 200
        if _active_limit_reached(ws_id):
            return error_response("WATCHLIST_LIMIT_REACHED", ACTIVE_LIMIT_MESSAGE, 409, {"limit": MAX_ACTIVE_ENTRIES})
        cursor = get_db().execute(
            """INSERT INTO watchlist_entries
               (workspace_id, indicator_type, value, severity, note, source_case_id, is_active, hits_count, created_by, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?)""",
            (ws_id, kind, normalized_val, severity, note, source_case_id, actor_id(), now, now),
        )
        entry_id = inserted_id(cursor)
        record_audit(get_db(), "create", "watchlist", entry_id, details={"type": kind, "value": normalized_val, "severity": severity})
    row = get_db().execute("SELECT * FROM watchlist_entries WHERE id = ?", (entry_id,)).fetchone()
    return jsonify(_entry_view(row)), 201


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _weakening_refusal(row: sqlite3.Row, severity: str, note: str):
    """Lowering an entry's severity, or changing or emptying the note of an entry someone else added, weakens what the
    whole team's matching says, like switching the entry off: the intelligence owner's call (intel.manage). Raising the
    severity, and editing the note of one's own entry, stay open to whoever may update cases."""
    if has_permission(current_user(), "intel.manage"):
        return None
    if SEVERITY_RANK[severity] < SEVERITY_RANK[row["severity"]]:
        return error_response("PERMISSION_DENIED", "خفض خطورة مؤشر في قائمة المراقبة لمدير الاستخبارات", 403)
    if note != (row["note"] or "") and row["created_by"] != actor_id():
        return error_response("PERMISSION_DENIED", "تعديل ملاحظة مؤشر أضافه غيرك أو حذفها لمدير الاستخبارات", 403)
    return None


@watchlist_api.patch("/api/watchlist/<int:entry_id>")
@answers(200, 400, 403, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {"is_active": boolean(description="Switching an indicator off or on needs intel.manage"), "severity": WATCHED_SEVERITY, "note": WATCHED_NOTE},
    description="Only the fields sent change",
)
def update_watchlist_entry(entry_id: int):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return error_response("INVALID_JSON", "يلزم إرسال كائن JSON صالح", 400)
    if "is_active" in body and not isinstance(body["is_active"], bool):
        return error_response("INVALID_STATE", "حدد حالة المؤشر: مفعّل أو موقوف", 422)

    with transaction():
        # Read where the change is written: the permission check and the previous values are those of the row changed.
        row = get_db().execute("SELECT * FROM watchlist_entries WHERE id = ? AND workspace_id = ?", (entry_id, workspace_id())).fetchone()
        if not row:
            return error_response("WATCHLIST_NOT_FOUND", "عنصر قائمة المراقبة غير موجود", 404)
        is_active = (1 if body["is_active"] else 0) if "is_active" in body else int(row["is_active"])
        if is_active != int(row["is_active"]) and not has_permission(current_user(), "intel.manage"):
            # The list watches the whole team's events: switching an indicator off or on is the intelligence owner's call.
            return error_response("PERMISSION_DENIED", "إيقاف مؤشرات قائمة المراقبة وتفعيلها لمدير الاستخبارات", 403)
        if is_active and not row["is_active"] and _active_limit_reached(workspace_id()):
            return error_response("WATCHLIST_LIMIT_REACHED", ACTIVE_LIMIT_MESSAGE, 409, {"limit": MAX_ACTIVE_ENTRIES})
        try:
            severity = _text(body, "severity", row["severity"]).strip().lower()
            note = _text(body, "note", row["note"] or "").strip()
        except ValueError as exc:
            return error_response("INVALID_WATCHLIST_INDICATOR", public_error_message(exc, "قيمة المؤشر غير صالحة"), 422)
        if severity not in SEVERITIES:
            return error_response("INVALID_SEVERITY", "درجة الخطورة غير صالحة", 422)
        if len(note) > 500:
            return error_response("INVALID_NOTE", "الملاحظة تتجاوز 500 محرف", 422)
        if refusal := _weakening_refusal(row, severity, note):
            return refusal
        # The state is written only when the request names it, so an edit of the note never switches an indicator.
        state = ", is_active = ?" if "is_active" in body else ""
        get_db().execute(
            f"UPDATE watchlist_entries SET severity = ?, note = ?, updated_at = ?{state} WHERE id = ? AND workspace_id = ?",
            (severity, note, iso_now(), *([is_active] if state else []), entry_id, workspace_id()),
        )
        record_audit(
            get_db(),
            "update",
            "watchlist",
            entry_id,
            details={
                "is_active": bool(is_active),
                "severity": severity,
                "previous_severity": row["severity"],
                "note": note,
                "previous_note": row["note"] or "",
            },
        )
        updated = get_db().execute("SELECT * FROM watchlist_entries WHERE id = ? AND workspace_id = ?", (entry_id, workspace_id())).fetchone()
    if updated is None:
        return error_response("WATCHLIST_NOT_FOUND", "عنصر قائمة المراقبة غير موجود", 404)
    return jsonify(_entry_view(updated)), 200


@watchlist_api.delete("/api/watchlist/<int:entry_id>")
@answers(200, 404)
@require_permission("intel.manage")
def delete_watchlist_entry(entry_id: int):
    row = get_db().execute("SELECT * FROM watchlist_entries WHERE id = ? AND workspace_id = ?", (entry_id, workspace_id())).fetchone()
    if not row:
        return error_response("WATCHLIST_NOT_FOUND", "عنصر قائمة المراقبة غير موجود", 404)
    with transaction():
        removed = get_db().execute("DELETE FROM watchlist_entries WHERE id = ? AND workspace_id = ?", (entry_id, workspace_id()))
        if removed.rowcount != 1:
            return error_response("WATCHLIST_NOT_FOUND", "عنصر قائمة المراقبة غير موجود", 404)
        record_audit(get_db(), "delete", "watchlist", entry_id, details={"type": row["indicator_type"], "value": row["value"]})
    return jsonify({"deleted": True, "id": entry_id}), 200


@watchlist_api.post("/api/cases/<int:case_id>/watchlist-scan")
@answers(200, 404, 409, 422)
@require_permission("cases.update")
@request_body({"after_id": integer(0, LARGEST_ID, description="The next_after_id of the page before; 0 or absent for the first page")}, optional=True)
def scan_case_against_watchlist(case_id: int):
    from .autopsy_domain import custody, touch_case
    from .autopsy_pipeline import CASE_EVENT_SQL
    from .cases import _case_row, record_alert_evidence

    case = _case_row(case_id)
    if not case:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] in EVIDENCE_LOCKED:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)

    body = request.get_json(silent=True)
    body = {} if body is None else body
    after_id = body.get("after_id", 0) if isinstance(body, dict) else None
    if not isinstance(body, dict) or type(after_id) is not int or not 0 <= after_id <= 2**63 - 1:
        return error_response("INVALID_WATCHLIST_SCAN", "حدد مؤشر الصفحة التالية برقم صحيح", 422)
    # Every event of the case: its own and those attached to it from the team's queue, a page at a time.
    events = (
        get_db()
        .execute(
            f"SELECT e.id FROM security_events e WHERE e.workspace_id = ? AND {CASE_EVENT_SQL} AND e.autopsy_active = 1 AND e.source != 'rules_engine' "
            "AND e.id > ? ORDER BY e.id LIMIT ?",
            (workspace_id(), case_id, case_id, after_id, SCAN_PAGE + 1),
        )
        .fetchall()
    )
    truncated = len(events) > SCAN_PAGE
    events = events[:SCAN_PAGE]
    matches: list[dict[str, Any]] = []
    alerts_created = 0
    alerts_attached = 0
    now = iso_now()
    user_id = actor_id()

    with transaction():
        # Read again where the alerts and evidence are written: a case closed or archived a moment ago takes none.
        current = _case_row(case_id)
        if current is None:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if current["status"] in EVIDENCE_LOCKED:
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        for ev in events:
            # A match raised earlier (when a team-queue event was stored, or by the scan of another case it is attached
            # to) is this case's match too: it is attached here and counted apart from the alerts this scan raises. It
            # keeps its place in the team queue; an alert another case owns is not this case's to take.
            earlier_ids: list[int] = []
            new_alert_ids = evaluate_watchlist_for_event(get_db(), int(ev["id"]), earlier_ids)
            found = [(alert_id, False) for alert_id in new_alert_ids] + [
                (alert_id, True)
                for alert_id in earlier_ids
                if get_db()
                .execute(
                    "SELECT 1 FROM alerts a WHERE a.id = ? AND (a.owner_case_id IS NULL OR a.owner_case_id = ?) "
                    "AND NOT EXISTS (SELECT 1 FROM case_alerts l WHERE l.case_id = ? AND l.alert_id = a.id)",
                    (alert_id, case_id, case_id),
                )
                .fetchone()
            ]
            for alert_id, existing in found:
                alert = get_db().execute("SELECT reason, dedup_key, evidence, trace FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                if not alert:
                    continue
                get_db().execute(
                    "INSERT OR IGNORE INTO case_alerts(case_id, alert_id, attached_by, attached_at) VALUES (?, ?, ?, ?)",
                    (case_id, alert_id, user_id, now),
                )
                record_alert_evidence(get_db(), case_id, alert_id, user_id, now)
                trace_obj = json.loads(alert["trace"])
                matches.append(
                    {
                        "alert_id": alert_id,
                        "event_id": int(ev["id"]),
                        "watchlist_id": trace_obj.get("watchlist_id"),
                        "indicator_type": trace_obj.get("indicator_type"),
                        "value": trace_obj.get("indicator_value"),
                        "reason": alert["reason"],
                        "existing": existing,
                    }
                )
                if existing:
                    alerts_attached += 1
                else:
                    alerts_created += 1
        counts = {"events_scanned": len(events), "alerts_created": alerts_created, "alerts_attached": alerts_attached}
        if alerts_created or alerts_attached:
            custody(case_id, "watchlist_retroactive_scan", counts)
            touch_case(case_id)
        record_audit(get_db(), "watchlist_scan", "case", case_id, details=counts)

    return jsonify(
        {
            "case_id": case_id,
            "events_scanned": len(events),
            "alerts_created": alerts_created,
            "alerts_attached": alerts_attached,
            "matches": matches,
            "truncated": truncated,
            "next_after_id": int(events[-1]["id"]) if truncated else None,
        }
    ), 200
