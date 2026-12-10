"""AI triage of incoming alerts and cases: an evidence pack, a model's assessment, and a person's decision.

Flow: an analyst asks for triage (or an intake rule asks for it on a new severe alert). The evidence pack is built at
that moment with the requester's own visibility (the case log query, the case's records and alerts, the alert's fields
and raw payload), stored encrypted with its SHA-256, and queued. The case worker sends the pack to the provider chosen
by the operator (socify.ai_provider) and validates the answer: a fixed schema, bilingual text, ATT&CK ids that exist in
the local catalogue, quick-report answers from the real option lists, and a citation on every claim that points at an
item in the pack. Claims without valid citations are dropped and counted. Nothing is applied until a person accepts,
edits or dismisses the result; every decision is audited.

Who sees a result: intake results follow intake.read (raw payload lines only with intake.triage); case results need the
whole case (cases.read, case membership and every restricted batch in it), because the pack was built from all of it.
"""

import hashlib
import json
import logging
import math
import re
import sqlite3
import time
from datetime import timedelta
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from . import ai_provider
from .api_contract import answers, boolean, identifier, integer, query, request_body, text
from .audit import record_audit
from .case_states import NO_NEW_WORK
from .chronology_time import sql_utc_key
from .db import get_db, inserted_id, transaction
from .security import (
    actor_id,
    current_user,
    decrypt_secret,
    encrypt_secret,
    error_response,
    has_permission,
    login_required,
    require_permission,
    workspace_id,
)
from .timeutils import iso_now, iso_stamp, utc_now
from .validation import BIDI_CONTROL_CHARS, TECHNIQUE_ID, TECHNIQUE_IN_TEXT, ValidationError

ai_triage_api = Blueprint("ai_triage", __name__)
logger = logging.getLogger(__name__)

VERDICTS = ("true_positive", "benign_positive", "false_positive", "needs_investigation")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MANAGER_ROLES = {"soc_manager", "admin"}
PACK_LIMIT = 96 * 1024
ITEM_TEXT = 400
MAX_ITEMS = 140
LEASE_SECONDS = 300
# A run's lease outlasts the model call it waits for (SOCIFY_AI_TIMEOUT_SECONDS, up to 600 s) with room to read the
# pack and write the result: a lease that ended first would let a second worker send the same evidence again, and the
# first worker's finished result would be thrown away.
LEASE_MARGIN_SECONDS = 60


def lease_seconds(config) -> int:
    return max(LEASE_SECONDS, int(config.get("AI_TIMEOUT_SECONDS") or 90) + LEASE_MARGIN_SECONDS)


MAX_ATTEMPTS = 3
QUEUE_LIMIT = 50
# Runs queued or running that automatic triage after intake fills a team's queue to at most: the other half stays free
# for the analysts' own requests, so an alert storm never locks them out.
AUTO_QUEUE_LIMIT = QUEUE_LIMIT // 2
# Control and direction characters, and unpaired surrogates (a model's "\ud800" escape), which no text column can store.
CONTROL = re.compile(rf"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f{BIDI_CONTROL_CHARS}\ud800-\udfff]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_settings (
    workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    auto_intake_min_severity TEXT CHECK (auto_intake_min_severity IS NULL OR auto_intake_min_severity IN ('critical', 'high', 'medium', 'low')),
    manual_minutes INTEGER NOT NULL DEFAULT 15 CHECK (manual_minutes BETWEEN 1 AND 480),
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS ai_triage_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    subject_type TEXT NOT NULL CHECK (subject_type IN ('intake_alert', 'case')),
    subject_id INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'failed')),
    decision TEXT CHECK (decision IS NULL OR decision IN ('accepted', 'dismissed')),
    pack_ciphertext TEXT NOT NULL,
    pack_sha256 TEXT NOT NULL,
    pack_items INTEGER NOT NULL,
    provider TEXT,
    model TEXT,
    result TEXT CHECK (result IS NULL OR json_valid(result)),
    rejected_claims INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    requested_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    duration_ms INTEGER,
    worker_id TEXT,
    lease_expires_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    decided_by INTEGER REFERENCES users(id),
    decided_at TEXT,
    decision_note TEXT,
    edited INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ai_runs_subject ON ai_triage_runs(subject_type, subject_id, id);
CREATE INDEX IF NOT EXISTS idx_ai_runs_queue ON ai_triage_runs(state, id)
"""
# One queued or running triage per alert or case. Requests check it inside their write transaction; the index holds
# it for any other writer too.
ACTIVE_UNIQUE = "CREATE UNIQUE INDEX IF NOT EXISTS idx_ai_runs_active ON ai_triage_runs(subject_type, subject_id) WHERE state IN ('queued', 'running')"


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)
    try:
        connection.execute(ACTIVE_UNIQUE)
    except sqlite3.IntegrityError:
        # Two active runs for one subject, queued before requests were checked inside their transaction. They finish
        # within minutes; the index is created at the next start after that.
        logger.warning("ai triage: duplicate active runs exist; the one-active-run index waits until they finish")


def _clean(value: object, limit: int = ITEM_TEXT) -> str:
    return CONTROL.sub(" ", str(value if value is not None else "")).strip()[:limit]


def _stored_result(text: str) -> dict[str, Any]:
    """A completed run's stored answer as the views and decisions read it. A run completed before a confidence that is
    not a finite number was refused may hold NaN, which no browser's JSON reader accepts and no percentage can be made
    of: it reads as 0, as such a confidence is now stored."""
    result = json.loads(text)
    confidence = result.get("confidence")
    if not isinstance(confidence, (int, float)) or not math.isfinite(confidence):
        result["confidence"] = 0.0
    return result


# Settings -------------------------------------------------------------------------------------------------------


def team_settings(workspace: int) -> dict[str, Any]:
    row = get_db().execute("SELECT * FROM ai_settings WHERE workspace_id = ?", (workspace,)).fetchone()
    if row is None:
        return {"enabled": True, "auto_intake_min_severity": None, "manual_minutes": 15}
    return {"enabled": bool(row["enabled"]), "auto_intake_min_severity": row["auto_intake_min_severity"], "manual_minutes": row["manual_minutes"]}


def _available(workspace: int) -> bool:
    return current_app.config.get("AI_PROVIDER", "off") != "off" and team_settings(workspace)["enabled"]


@ai_triage_api.get("/api/ai/settings")
@answers(200)
@login_required
def read_settings():
    user = current_user() or {}
    return jsonify(
        {
            "provider": ai_provider.status(current_app.config),
            "settings": team_settings(workspace_id()),
            "can_manage": user.get("role") in MANAGER_ROLES,
        }
    )


@ai_triage_api.put("/api/ai/settings")
@answers(200, 403, 422)
@require_permission("cases.assign")
@request_body(
    {
        "enabled": boolean(),
        "auto_intake_min_severity": text(
            choices=("critical", "high", "medium", "low"), nullable=True, description="Lowest severity of an incoming alert triaged on arrival; null for none"
        ),
        "manual_minutes": integer(1, 480, description="Minutes a requested triage may run"),
    },
    required=("enabled", "auto_intake_min_severity", "manual_minutes"),
)
def save_settings():
    user = current_user() or {}
    if user.get("role") not in MANAGER_ROLES:
        return error_response("PERMISSION_DENIED", "إعدادات الفرز الذكي لمدير الأمن السيبراني", 403)
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or not {"enabled", "auto_intake_min_severity", "manual_minutes"} <= data.keys()
        or type(data["enabled"]) is not bool
        or not (
            data["auto_intake_min_severity"] is None
            or (isinstance(data["auto_intake_min_severity"], str) and data["auto_intake_min_severity"] in {"critical", "high", "medium", "low"})
        )
        or type(data["manual_minutes"]) is not int
        or not 1 <= data["manual_minutes"] <= 480
    ):
        return error_response("INVALID_AI_SETTINGS", "حدد التفعيل وحد الفرز التلقائي ومدة الفرز اليدوي (1 إلى 480 دقيقة)", 422)
    with transaction():
        get_db().execute(
            """INSERT INTO ai_settings(workspace_id, enabled, auto_intake_min_severity, manual_minutes, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(workspace_id) DO UPDATE SET enabled = excluded.enabled, auto_intake_min_severity = excluded.auto_intake_min_severity,
            manual_minutes = excluded.manual_minutes, updated_by = excluded.updated_by, updated_at = excluded.updated_at""",
            (workspace_id(), int(data["enabled"]), data["auto_intake_min_severity"], data["manual_minutes"], actor_id(), iso_now()),
        )
        record_audit(get_db(), "update", "ai_settings", workspace_id(), details=data)
    return read_settings()


# Evidence packs -------------------------------------------------------------------------------------------------


class _Pack:
    def __init__(self, subject_type: str, subject_id: int, title: str, severity: str):
        self.subject = {"type": subject_type, "id": subject_id, "title": _clean(title, 255), "severity": severity}
        self.items: list[dict[str, str]] = []
        self.counters: dict[str, int] = {}

    def add(self, prefix: str, kind: str, label: str, text: object) -> None:
        value = _clean(text)
        if not value or len(self.items) >= MAX_ITEMS:
            return
        self.counters[prefix] = self.counters.get(prefix, 0) + 1
        self.items.append({"id": f"{prefix}{self.counters[prefix]}", "kind": kind, "label": _clean(label, 80), "text": value})

    def finish(self, workspace: int) -> dict[str, Any]:
        techniques = sorted({word for item in self.items for word in TECHNIQUE_IN_TEXT.findall(item["text"] + " " + item["label"])})
        items = list(self.items)
        pack: dict[str, Any] = {
            "subject": self.subject,
            "items": items,
            "attack_catalog": _techniques(techniques),
            "quick_report_options": _quick_report_options(),
            "playbooks": _playbooks(workspace),
        }
        while len(json.dumps(pack, ensure_ascii=False).encode()) > PACK_LIMIT and len(items) > 10:
            items = items[: int(len(items) * 0.8)]
            pack["items"] = items
        return pack


def _techniques(ids: list[str]) -> list[dict[str, str]]:
    if not ids:
        return []
    marks = ",".join("?" for _ in ids)
    rows = get_db().execute(f"SELECT technique_id, name, tactic FROM attack_techniques WHERE technique_id IN ({marks}) AND revoked = 0", ids).fetchall()
    return [{"id": row["technique_id"], "name": row["name"], "tactic": row["tactic"]} for row in rows]


def _quick_report_options() -> dict[str, list[str]]:
    from .quick_reports import QUICK_REPORT_QUESTIONS

    return {question["id"]: [option["value"] for option in question["options"]] for question in QUICK_REPORT_QUESTIONS}


# The rule-based pattern (socify.ai_provider.CLASSIFY) each pack playbook answers, so offline triage can recommend it.
# A pattern names one playbook only; a team's own templates reach a model through their match rules alone.
PLAYBOOK_CLASSIFICATIONS = {
    "ransomware": "ransomware_sabotage",
    "phishing_bec": "phishing_bec",
    "account_compromise": "unauthorized_access",
    "malware": "malware_execution",
    "data_exfiltration": "data_exfiltration",
    "web_exploitation": "web_application_attack",
}


def _playbooks(workspace: int) -> list[dict[str, str]]:
    """The team's published playbooks, each with its match rules in one short line: the pattern offline triage maps it
    to (pack playbooks), and its ATT&CK techniques and keywords, which a model reads to choose one."""
    rows = (
        get_db()
        .execute(
            "SELECT id, name, pack_key, details FROM autopsy_templates WHERE workspace_id = ? AND state = 'published' ORDER BY name LIMIT 40", (workspace,)
        )
        .fetchall()
    )
    entries = []
    for row in rows:
        try:
            rules = (json.loads(row["details"]) or {}).get("match") or {} if row["details"] else {}
        except (ValueError, AttributeError):
            rules = {}
        parts = []
        if row["pack_key"] in PLAYBOOK_CLASSIFICATIONS:
            parts.append(f"classification: {PLAYBOOK_CLASSIFICATIONS[row['pack_key']]}")
        if isinstance(rules, dict) and isinstance(rules.get("techniques"), list) and rules["techniques"]:
            parts.append("techniques: " + ", ".join(str(item) for item in rules["techniques"][:8]))
        if isinstance(rules, dict) and isinstance(rules.get("keywords"), list) and rules["keywords"]:
            parts.append("keywords: " + ", ".join(str(item) for item in rules["keywords"][:8]))
        entries.append({"id": f"template:{row['id']}", "name": _clean(row["name"], 160), "match": _clean("; ".join(parts), 400)})
    return entries


def _watchlist(pack: _Pack, workspace: int, values: list[str]) -> None:
    wanted = sorted({value.lower() for value in values if value})[:60]
    if not wanted:
        return
    marks = ",".join("?" for _ in wanted)
    rows = (
        get_db()
        .execute(
            f"SELECT indicator_type, value, severity, note FROM watchlist_entries WHERE workspace_id = ? AND is_active = 1 AND lower(value) IN ({marks}) LIMIT 20",
            (workspace, *wanted),
        )
        .fetchall()
    )
    for row in rows:
        pack.add("W", "intel", f"watchlist {row['indicator_type']}", f"{row['value']} matches an active watchlist entry ({row['severity']}) {row['note']}")


def _local_intelligence(pack: _Pack, workspace: int, values: list[str]) -> None:
    """Matches in the team's active local intelligence (uploaded STIX 2.1 and MISP feeds), as citable intel items."""
    from .autopsy_intel import lookup_local

    seen = 0
    for raw in sorted({value for value in values if value})[:40]:
        kind = (
            "ip"
            if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", raw) and (raw.count(".") == 3 or ":" in raw)
            else "sha256"
            if re.fullmatch(r"[0-9a-fA-F]{64}", raw)
            else "domain"
            if "." in raw and " " not in raw
            else None
        )
        if kind is None:
            continue
        try:
            result = lookup_local(workspace, kind, raw)
        except (ValueError, TypeError):
            continue
        if result["status"] != "matched":
            continue
        best = result["matches"][0]
        pack.add(
            "I", "intel", f"local intelligence {kind}", f"{raw} is {result['verdict']} in {best['name']} {best['version']} (confidence {result['confidence']})"
        )
        seen += 1
        if seen >= 10:
            return


def _knowledge(pack: _Pack, texts: list[str]) -> None:
    """Living-off-the-land binaries named in the evidence, then the D3FEND techniques that counter the ATT&CK techniques
    in the pack (the source's own and the binaries'), each as an item the triage can cite."""
    from .triage_knowledge import countermeasures, lolbins

    seen = " ".join(text for text in texts if text)
    techniques = set(TECHNIQUE_IN_TEXT.findall(" ".join(item["text"] for item in pack.items if item["kind"] == "attack")))
    for name, ids, abuse in lolbins(seen)[:10]:
        pack.add("L", "lolbas", f"LOLBin {name}", f"{name} appears in the evidence: commonly {abuse} ({', '.join(ids)})")
        techniques.update(ids)
    for defence, label, covered in countermeasures(sorted(techniques))[:6]:
        pack.add("D", "d3fend", f"D3FEND {defence}", f"{defence} {label} counters {', '.join(covered)}")


def alert_pack(alert: sqlite3.Row) -> dict[str, Any]:
    """Everything the triage may use about one incoming alert: its fields, entities, techniques and raw payload."""
    normalized = json.loads(alert["normalized"])
    pack = _Pack("intake_alert", int(alert["id"]), alert["title"], alert["severity"])
    pack.add("F", "field", "title", alert["title"])
    pack.add("F", "field", "severity", alert["severity"])
    pack.add("F", "field", "rule", " | ".join(str(part) for part in (normalized.get("rule_name"), normalized.get("rule_id")) if part))
    pack.add("F", "field", "source", alert["integration_kind"])
    pack.add("F", "field", "first_seen", alert["first_seen"])
    pack.add("F", "field", "last_seen", alert["last_seen"])
    pack.add("F", "field", "occurrences", alert["occurrence_count"])
    pack.add("F", "field", "description", normalized.get("description"))
    entity_values: list[str] = []
    for kind, values in (normalized.get("entities") or {}).items():
        for value in values[:15]:
            pack.add("N", "entity", kind, value)
            entity_values.append(str(value))
    for technique in normalized.get("mitre") or []:
        catalog = _techniques([technique])
        name = f"{catalog[0]['name']} ({catalog[0]['tactic']})" if catalog else ""
        pack.add("T", "attack", technique, f"{technique} {name}".strip())
    _watchlist(pack, int(alert["workspace_id"]), entity_values)
    _local_intelligence(pack, int(alert["workspace_id"]), entity_values)
    raw = json.loads(decrypt_secret(alert["raw_ciphertext"]))
    _knowledge(pack, [str(normalized.get("description") or ""), " ".join(entity_values), json.dumps(raw, ensure_ascii=False)])
    for number, line in enumerate(json.dumps(raw, ensure_ascii=False, indent=1, sort_keys=True).splitlines()[:80], 1):
        if line.strip() not in {"{", "}", "[", "]", "},", "],"}:
            pack.add("R", "raw", f"line {number}", line)
    return pack.finish(int(alert["workspace_id"]))


def case_pack(case: sqlite3.Row) -> dict[str, Any]:
    """The case as the requesting analyst sees it: its facts, logs (case log visibility), alerts, assets and indicators."""
    from .autopsy_ingestion import log_query

    pack = _Pack("case", int(case["id"]), case["title"], case["severity"])
    pack.add("F", "field", "title", case["title"])
    pack.add("F", "field", "severity", case["severity"])
    pack.add("F", "field", "status", case["status"])
    pack.add("F", "field", "description", case["description"])
    context = get_db().execute("SELECT reason, objective, alert_verdict FROM autopsy_case_context WHERE case_id = ?", (case["id"],)).fetchone()
    if context:
        pack.add("F", "field", "objective", context["objective"])
        pack.add("F", "field", "reason", context["reason"])
    for technique in json.loads(case["mitre_ids"] or "[]"):
        catalog = _techniques([technique])
        pack.add("T", "attack", technique, f"{technique} {catalog[0]['name']} ({catalog[0]['tactic']})" if catalog else technique)
    where, args = log_query(int(case["id"]))
    events = (
        get_db()
        .execute(
            f"""SELECT e.id, e.event_time, e.severity, e.event_type, e.title, e.source_ip, e.destination_ip, e.username, e.hostname, e.process_name
            FROM case_events ce JOIN security_events e ON e.id = ce.event_id WHERE {where} ORDER BY {sql_utc_key("ce.event_time")} DESC, ce.event_id DESC LIMIT 60""",
            args,
        )
        .fetchall()
    )
    entity_values: list[str] = []
    for event in events:
        parts = [event["event_time"], event["severity"], event["event_type"], event["title"]]
        parts += [f"{key}={event[key]}" for key in ("source_ip", "destination_ip", "username", "hostname", "process_name") if event[key]]
        pack.add("E", "event", f"event {event['id']}", " | ".join(str(part) for part in parts if part))
        entity_values += [str(event[key]) for key in ("source_ip", "destination_ip", "username", "hostname") if event[key]]
    alerts = (
        get_db()
        .execute(
            "SELECT a.id, a.reason, a.severity, a.mitre_technique_ids FROM alerts a JOIN case_alerts c ON c.alert_id = a.id WHERE c.case_id = ? ORDER BY a.id DESC LIMIT 20",
            (case["id"],),
        )
        .fetchall()
    )
    for alert in alerts:
        pack.add("A", "alert", f"alert {alert['id']} {alert['severity']}", f"{alert['reason']} {' '.join(json.loads(alert['mitre_technique_ids'] or '[]'))}")
    records = (
        get_db()
        .execute(
            """SELECT id, kind, payload FROM autopsy_records WHERE case_id = ? AND kind IN ('asset', 'indicator')
            AND COALESCE(json_extract(payload, '$.visibility'), 'team') != 'private' ORDER BY id DESC LIMIT 40""",
            (case["id"],),
        )
        .fetchall()
    )
    for record in records:
        payload = json.loads(record["payload"])
        value = payload.get("value") or payload.get("name") or ""
        pack.add(
            "K",
            record["kind"],
            f"{record['kind']} {record['id']}",
            " | ".join(
                str(part)
                for part in (
                    value,
                    payload.get("type"),
                    payload.get("role"),
                    payload.get("assessment"),
                    payload.get("importance"),
                    payload.get("classification"),
                )
                if part
            ),
        )
        entity_values.append(str(value))
    evidence = get_db().execute("SELECT id, evidence_type, title FROM case_evidence WHERE case_id = ? ORDER BY id DESC LIMIT 30", (case["id"],)).fetchall()
    for item in evidence:
        pack.add("V", "evidence", f"evidence {item['id']} {item['evidence_type']}", item["title"])
    # Static sample findings (verdict, risk score, YARA rules) recorded in the case.
    from .triage_knowledge import static_finding

    analyses = (
        get_db()
        .execute(
            "SELECT id, payload FROM autopsy_records WHERE case_id = ? AND kind = 'analysis' AND COALESCE(json_extract(payload, '$.visibility'), 'team') != 'private' ORDER BY id DESC LIMIT 10",
            (case["id"],),
        )
        .fetchall()
    )
    for record in analyses:
        finding = static_finding(json.loads(record["payload"]))
        if finding:
            pack.add("Y", "static", f"static analysis {record['id']}", finding)
    _watchlist(pack, int(case["workspace_id"]), entity_values)
    _local_intelligence(pack, int(case["workspace_id"]), entity_values)
    _knowledge(pack, [item["text"] for item in pack.items if item["kind"] in {"event", "alert", "evidence", "field", "static"}])
    return pack.finish(int(case["workspace_id"]))


# Validation -----------------------------------------------------------------------------------------------------


def validate(raw: dict[str, Any], pack: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """The model's answer reduced to what the schema allows and the evidence supports; returns it and the dropped count."""
    known = {item["id"] for item in pack.get("items", [])}
    rejected = 0

    def cited(value: object) -> list[str]:
        if not isinstance(value, list):
            return []
        return [item for item in dict.fromkeys(str(entry) for entry in value[:12]) if item in known]

    def statement(value: object) -> dict[str, Any] | None:
        nonlocal rejected
        if not isinstance(value, dict):
            rejected += 1
            return None
        citations = cited(value.get("citations"))
        ar, en = _clean(value.get("ar"), 600), _clean(value.get("en"), 600)
        if not citations or not (ar or en):
            rejected += 1
            return None
        return {"ar": ar, "en": en, "citations": citations}

    findings_value = raw.get("findings")
    listed = findings_value if isinstance(findings_value, list) else []
    findings = [entry for entry in (statement(item) for item in listed[:12]) if entry]
    summary, hypothesis = statement(raw.get("summary")), statement(raw.get("hypothesis"))
    verdict = raw.get("verdict") if raw.get("verdict") in VERDICTS else "needs_investigation"
    try:
        confidence = float(raw.get("confidence", 0))
    except (TypeError, ValueError, OverflowError):  # OverflowError: an integer too long for a float
        confidence = 0.0
    # NaN passes both comparisons of a clamp unchanged, and the stored answer would then hold a token no JSON reader
    # accepts; a confidence that is not a finite number is no confidence at all.
    confidence = min(max(confidence, 0.0), 1.0) if math.isfinite(confidence) else 0.0
    if not findings and verdict != "needs_investigation":
        # A verdict without one supported finding is not a verdict.
        verdict, confidence = "needs_investigation", min(confidence, 0.3)
    candidates = (
        [value for value in (raw.get("attack_ids") or [])[:20] if isinstance(value, str) and TECHNIQUE_ID.fullmatch(value)]
        if isinstance(raw.get("attack_ids"), list)
        else []
    )
    attack_ids = [entry["id"] for entry in _techniques(sorted(set(candidates)))]
    playbook_ids = {entry["id"] for entry in pack.get("playbooks", [])}
    # Only text is looked up: a list or an object cannot be hashed for the set lookup at all.
    playbook = raw.get("playbook") if isinstance(raw.get("playbook"), str) and raw.get("playbook") in playbook_ids else None
    options = pack.get("quick_report_options", {})
    quick_report = (
        {key: value for key, value in (raw.get("quick_report") or {}).items() if key in options and value in options[key]}
        if isinstance(raw.get("quick_report"), dict)
        else {}
    )
    return {
        "verdict": verdict,
        "confidence": round(confidence, 2),
        "summary": summary,
        "hypothesis": hypothesis,
        "findings": findings,
        "attack_ids": attack_ids,
        "playbook": playbook,
        "quick_report": quick_report,
    }, rejected


# Queue and worker ------------------------------------------------------------------------------------------------


def _active(subject_type: str, subject_id: int) -> sqlite3.Row | None:
    return (
        get_db()
        .execute("SELECT id FROM ai_triage_runs WHERE subject_type = ? AND subject_id = ? AND state IN ('queued', 'running')", (subject_type, subject_id))
        .fetchone()
    )


def queue(subject_type: str, subject_id: int, pack: dict[str, Any], workspace: int, requested_by: int | None) -> int:
    serialized = json.dumps(pack, ensure_ascii=False, sort_keys=True)
    return inserted_id(
        get_db().execute(
            """INSERT INTO ai_triage_runs(workspace_id, subject_type, subject_id, state, pack_ciphertext, pack_sha256, pack_items, requested_by, created_at)
            VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?)""",
            (
                workspace,
                subject_type,
                subject_id,
                encrypt_secret(serialized),
                hashlib.sha256(serialized.encode()).hexdigest(),
                len(pack["items"]),
                requested_by,
                iso_now(),
            ),
        )
    )


def _queue_refusal(subject_type: str, subject_id: int, workspace: int):
    if not _available(workspace):
        return error_response("AI_TRIAGE_UNAVAILABLE", "الفرز الذكي غير مفعّل لهذا الفريق", 409)
    if _active(subject_type, subject_id):
        return error_response("AI_TRIAGE_RUNNING", "يجري فرز ذكي لهذا العنصر الآن", 409)
    waiting = get_db().execute("SELECT COUNT(*) FROM ai_triage_runs WHERE workspace_id = ? AND state IN ('queued', 'running')", (workspace,)).fetchone()[0]
    if waiting >= QUEUE_LIMIT:
        return error_response("AI_TRIAGE_BUSY", "قائمة الفرز الذكي ممتلئة؛ أعد المحاولة بعد قليل", 429)
    return None


def run_once(identity: str, now=None) -> int | None:
    """Process one queued run (or one whose worker lease expired); returns its id, or None when the queue is empty."""
    now = now or utc_now()
    stamp = iso_stamp(now)
    with transaction():
        # A run whose worker died MAX_ATTEMPTS times (a poison pill: it crashes every worker that takes it) is failed
        # with a code instead of being leased again for ever and holding a place in the team's queue.
        get_db().execute(
            "UPDATE ai_triage_runs SET state = 'failed', error_code = 'AI_RUN_ATTEMPTS_EXHAUSTED', completed_at = ?, worker_id = NULL, lease_expires_at = NULL "
            "WHERE state = 'running' AND lease_expires_at < ? AND attempts >= ?",
            (stamp, stamp, MAX_ATTEMPTS),
        )
        row = (
            get_db()
            .execute(
                "SELECT * FROM ai_triage_runs WHERE state = 'queued' OR (state = 'running' AND lease_expires_at < ? AND attempts < ?) ORDER BY id LIMIT 1",
                (stamp, MAX_ATTEMPTS),
            )
            .fetchone()
        )
        if row is None:
            return None
        lease = iso_stamp(now + timedelta(seconds=lease_seconds(current_app.config)))
        get_db().execute(
            "UPDATE ai_triage_runs SET state = 'running', worker_id = ?, lease_expires_at = ?, started_at = ?, attempts = attempts + 1 WHERE id = ?",
            (identity, lease, stamp, row["id"]),
        )
    started = time.monotonic()
    config = current_app.config
    result, rejected, model, provider = None, 0, None, config.get("AI_PROVIDER")
    state: str = "failed"
    error: str | None = None
    try:
        # A pack that no configured key opens (a rotated-away key, a damaged row) or that is not JSON fails this run
        # alone, at once, with a code; it would fail the same way on every retry and must not crash the worker loop.
        pack = json.loads(decrypt_secret(row["pack_ciphertext"]))
    except ValueError:  # decrypt_secret's unreadable token; json.JSONDecodeError is a ValueError too
        logger.error("ai_triage run %s: the evidence pack cannot be read", row["id"])
        pack = None
        state, error = "failed", "AI_PACK_UNREADABLE"
    if pack is not None:
        try:
            raw, model = ai_provider.run(config, pack)
            result, rejected = validate(raw, pack)
            state, error = "completed", None
        except ai_provider.ProviderError as failure:
            result, rejected, model = None, 0, None
            state, error = (
                ("queued" if row["attempts"] + 1 < MAX_ATTEMPTS and failure.code in {"AI_ENDPOINT_UNREACHABLE", "AI_ENDPOINT_ERROR"} else "failed"),
                failure.code,
            )
        except Exception as failure:  # Any other fault reading the model's answer is the answer's, not the worker's.
            # The model's output is steered by untrusted evidence and, at temperature 0, repeats on every retry: an answer
            # that breaks the reading fails the run at once instead of leaving it running until its lease ends three times.
            logger.warning("ai_triage run %s: the model's answer could not be read (%s)", row["id"], type(failure).__name__)
            result, rejected, model = None, 0, None
            state, error = "failed", "AI_RESPONSE_INVALID"
    stored = None
    if result is not None:
        try:
            # Strict JSON (no NaN or Infinity) in text the database can bind: what cannot be stored fails the run here,
            # with a code, rather than inside the write below.
            stored = json.dumps(result, ensure_ascii=False, allow_nan=False)
            stored.encode()
        except (ValueError, UnicodeError):
            logger.warning("ai_triage run %s: the validated answer cannot be stored", row["id"])
            result, rejected, model, stored = None, 0, None, None
            state, error = "failed", "AI_RESPONSE_INVALID"
    duration = int((time.monotonic() - started) * 1000)
    with transaction():
        get_db().execute(
            """UPDATE ai_triage_runs SET state = ?, provider = ?, model = ?, result = ?, rejected_claims = ?, error_code = ?,
            completed_at = ?, duration_ms = ?, worker_id = NULL, lease_expires_at = NULL WHERE id = ? AND worker_id = ?""",
            (
                state,
                provider,
                model,
                stored,
                rejected,
                error,
                iso_now() if state != "queued" else None,
                duration if state != "queued" else None,
                row["id"],
                identity,
            ),
        )
    return int(row["id"])


def auto_queue(integration: sqlite3.Row, alert_ids: list[int]) -> int:
    """After intake: queue triage for new alerts at or above the team's automatic threshold, the most severe first, while
    the team has fewer than AUTO_QUEUE_LIMIT runs queued or running; returns how many were queued. Alerts left out stay
    new for a person to send to triage (none is queued later on its own: a storm's alerts would be triaged for hours
    after it ended), and the delivery's audit record says how many were queued and left out."""
    workspace = int(integration["workspace_id"])
    settings = team_settings(workspace)
    threshold = settings["auto_intake_min_severity"]
    if not alert_ids or not threshold or not _available(workspace):
        return 0
    from .intake import ALERT_SELECT

    eligible = []
    for alert_id in alert_ids:
        alert = get_db().execute(f"{ALERT_SELECT} WHERE a.id = ? AND a.status = 'new'", (alert_id,)).fetchone()
        if alert is not None and SEVERITY_RANK.get(alert["severity"], 0) >= SEVERITY_RANK[threshold]:
            eligible.append(alert)
    eligible.sort(key=lambda alert: (-SEVERITY_RANK.get(alert["severity"], 0), int(alert["id"])))
    queued = left_out = 0
    for alert in eligible:
        with transaction():
            if _active("intake_alert", int(alert["id"])) is not None:
                continue
            # Counted where the run is added: another delivery or a person may have filled the queue meanwhile.
            waiting = (
                get_db().execute("SELECT COUNT(*) FROM ai_triage_runs WHERE workspace_id = ? AND state IN ('queued', 'running')", (workspace,)).fetchone()[0]
            )
            if waiting >= AUTO_QUEUE_LIMIT:
                left_out += 1
                continue
            queue("intake_alert", int(alert["id"]), alert_pack(alert), workspace, None)
            queued += 1
    if queued or left_out:
        with transaction():
            record_audit(
                get_db(),
                "ai_triage_auto_queued",
                "intake_integration",
                int(integration["id"]),
                details={"triage_queued": queued, "triage_left_out": left_out},
                workspace=workspace,
                system=True,
            )
    return queued


# Reading and deciding -------------------------------------------------------------------------------------------


def _subject_visible(subject_type: str, subject_id: int, user: dict[str, Any]) -> bool:
    from .notifications import _sees_case

    if subject_type == "intake_alert":
        return (
            has_permission(user, "intake.read")
            and get_db().execute("SELECT 1 FROM intake_alerts WHERE id = ? AND workspace_id = ?", (subject_id, user["workspace_id"])).fetchone() is not None
        )
    return _sees_case(user, subject_id)


def _view(row: sqlite3.Row, user: dict[str, Any]) -> dict[str, Any]:
    names = {
        key: get_db().execute("SELECT socify_user_name(name, name_ar, name_en) FROM users WHERE id = ?", (row[key],)).fetchone()[0] if row[key] else None
        for key in ("requested_by", "decided_by")
    }
    view: dict[str, Any] = {
        "id": row["id"],
        "subject_type": row["subject_type"],
        "subject_id": row["subject_id"],
        "state": row["state"],
        "decision": row["decision"],
        "provider": row["provider"],
        "model": row["model"],
        "result": _stored_result(row["result"]) if row["result"] else None,
        "rejected_claims": row["rejected_claims"],
        "error_code": row["error_code"],
        "pack_items": row["pack_items"],
        "pack_sha256": row["pack_sha256"],
        "created_at": row["created_at"],
        "completed_at": row["completed_at"],
        "duration_ms": row["duration_ms"],
        "requested_by_name": names["requested_by"],
        "decided_by_name": names["decided_by"],
        "decided_at": row["decided_at"],
        "decision_note": row["decision_note"],
        "edited": bool(row["edited"]),
        "automatic": row["requested_by"] is None,
    }
    if view["result"]:
        # What each cited id points at, so a reader can check a claim without opening the pack; raw alert lines only for triagers.
        try:
            pack = json.loads(decrypt_secret(row["pack_ciphertext"]))
        except ValueError:  # a pack no configured key opens: the result still shows, its citations without their text
            logger.warning("ai_triage run %s: the evidence pack cannot be read for its citations", row["id"])
            pack = {"items": []}
        cited = {
            citation
            for part in [view["result"].get("summary"), view["result"].get("hypothesis"), *view["result"]["findings"]]
            if part
            for citation in part["citations"]
        }
        show_raw = row["subject_type"] != "intake_alert" or has_permission(user, "intake.triage")
        view["citations"] = {
            item["id"]: {"kind": item["kind"], "label": item["label"], "text": item["text"] if item["kind"] != "raw" or show_raw else None}
            for item in pack["items"]
            if item["id"] in cited
        }
    return view


def _latest(subject_type: str, subject_id: int):
    user = current_user() or {}
    if not _subject_visible(subject_type, subject_id, user):
        return error_response("AI_SUBJECT_NOT_FOUND", "العنصر غير متاح", 404)
    row = (
        get_db()
        .execute(
            "SELECT * FROM ai_triage_runs WHERE subject_type = ? AND subject_id = ? AND workspace_id = ? ORDER BY id DESC LIMIT 1",
            (subject_type, subject_id, user["workspace_id"]),
        )
        .fetchone()
    )
    return jsonify({"run": _view(row, user) if row else None, "available": _available(int(user["workspace_id"]))})


@ai_triage_api.get("/api/intake/alerts/<int:alert_id>/ai-triage")
@answers(200, 404)
@require_permission("intake.read")
def alert_latest(alert_id: int):
    return _latest("intake_alert", alert_id)


@ai_triage_api.get("/api/cases/<int:case_id>/ai-triage")
@answers(200, 404)
@require_permission("cases.read")
def case_latest(case_id: int):
    return _latest("case", case_id)


@ai_triage_api.post("/api/intake/alerts/<int:alert_id>/ai-triage")
@answers(202, 404, 409, 429)
@require_permission("intake.triage")
def alert_request(alert_id: int):
    from .intake import _alert

    alert = _alert(alert_id)
    if alert is None:
        return error_response("INTAKE_ALERT_NOT_FOUND", "التنبيه الوارد غير موجود", 404)
    pack = alert_pack(alert)
    with transaction():
        # Checked inside the write transaction that queues: two requests sent at once cannot both pass.
        refusal = _queue_refusal("intake_alert", alert_id, workspace_id())
        if refusal is not None:
            return refusal
        run_id = queue("intake_alert", alert_id, pack, workspace_id(), actor_id())
        record_audit(get_db(), "ai_triage_requested", "intake_alert", alert_id, details={"run_id": run_id})
    return jsonify({"run": _view(get_db().execute("SELECT * FROM ai_triage_runs WHERE id = ?", (run_id,)).fetchone(), current_user() or {})}), 202


@ai_triage_api.post("/api/cases/<int:case_id>/ai-triage")
@answers(202, 404, 409, 422, 429)
@query(
    {
        "q": text(200, description="Narrows the case logs in the evidence pack, as the case log list does"),
        "severity": text(choices=("critical", "high", "medium", "low"), description="Narrows the case logs in the evidence pack"),
        "start": text(description="Narrows the evidence pack to logs at or after this time (ISO 8601)"),
        "end": text(description="Narrows the evidence pack to logs at or before this time (ISO 8601)"),
        "job_id": identifier(description="Takes the evidence pack's logs from one import batch of the case"),
    }
)
@require_permission("cases.update")
def case_request(case_id: int):
    from .cases import _case_row
    from .notifications import _sees_case

    case = _case_row(case_id)
    if case is None or not _sees_case(current_user() or {}, case_id):
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    # A quick refusal before the case's evidence pack is built; the deciding check is the one inside the transaction.
    refusal = _queue_refusal("case", case_id, workspace_id())
    if refusal is not None:
        return refusal
    try:
        pack = case_pack(case)
    except ValidationError:
        return error_response("AI_TRIAGE_PACK_FAILED", "تعذر تجهيز أدلة القضية للفرز", 422)
    with transaction():
        # Inside the queueing transaction: a case closed, cancelled or archived meanwhile takes no new triage.
        status = get_db().execute("SELECT status, archived_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
        if status is None or status["status"] in NO_NEW_WORK or status["archived_at"] is not None:
            return error_response("CASE_CLOSED", "القضية مغلقة؛ لا يُطلب لها فرز ذكي", 409)
        refusal = _queue_refusal("case", case_id, workspace_id())
        if refusal is not None:
            return refusal
        run_id = queue("case", case_id, pack, workspace_id(), actor_id())
        record_audit(get_db(), "ai_triage_requested", "case", case_id, details={"run_id": run_id})
    return jsonify({"run": _view(get_db().execute("SELECT * FROM ai_triage_runs WHERE id = ?", (run_id,)).fetchone(), current_user() or {})}), 202


@ai_triage_api.post("/api/ai/runs/<int:run_id>/decision")
@answers(200, 403, 404, 409, 422)
@login_required
@request_body(
    {
        "decision": text(choices=("accepted", "dismissed")),
        "note": text(1000, description="Why the result is dismissed (3 characters at least), or a note on accepting it"),
        "verdict": text(choices=VERDICTS, description="An edited verdict, when accepting"),
        "summary_ar": text(600, description="An edited Arabic summary, when accepting"),
        "summary_en": text(600, description="An edited English summary, when accepting"),
    },
    required=("decision",),
)
def decide(run_id: int):
    """Accept (optionally edited) or dismiss a completed run. Accepting a case run applies it to the case."""
    user = current_user() or {}
    row = get_db().execute("SELECT * FROM ai_triage_runs WHERE id = ? AND workspace_id = ?", (run_id, user["workspace_id"])).fetchone()
    if row is None or not _subject_visible(row["subject_type"], row["subject_id"], user):
        return error_response("AI_RUN_NOT_FOUND", "نتيجة الفرز غير متاحة", 404)
    needed = "intake.triage" if row["subject_type"] == "intake_alert" else "cases.update"
    if not has_permission(user, needed):
        return error_response("PERMISSION_DENIED", "ليست لديك صلاحية اعتماد نتيجة الفرز", 403)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("decision"), str) or data["decision"] not in {"accepted", "dismissed"}:
        return error_response("INVALID_AI_DECISION", "اختر اعتماد النتيجة أو استبعادها", 422)
    note = _clean(data.get("note"), 1000)
    if data["decision"] == "dismissed" and len(note) < 3:
        return error_response("INVALID_AI_DECISION", "اكتب سبب استبعاد النتيجة", 422)
    if row["state"] != "completed" or row["decision"] is not None:
        return error_response("AI_RUN_NOT_DECIDABLE", "النتيجة غير مكتملة أو تقرر فيها مسبقًا", 409)
    result = _stored_result(row["result"])
    edited = False
    if data["decision"] == "accepted":
        if "verdict" in data:
            if data["verdict"] not in VERDICTS:
                return error_response("INVALID_AI_DECISION", "حكم غير معروف", 422)
            edited = edited or data["verdict"] != result["verdict"]
            result["verdict"] = data["verdict"]
        for language in ("ar", "en"):
            key = f"summary_{language}"
            if key in data:
                text = _clean(data[key], 600)
                if not text:
                    return error_response("INVALID_AI_DECISION", "الملخص المعدل لا يكون فارغًا", 422)
                if result["summary"] is None or result["summary"][language] != text:
                    edited = True
                    result["summary"] = {**(result["summary"] or {"ar": "", "en": "", "citations": []}), language: text}
    with transaction():
        if data["decision"] == "accepted" and row["subject_type"] == "case":
            # Accepting changes the case (techniques, a note, custody); a closed or cancelled case is not changed.
            status = get_db().execute("SELECT status, archived_at FROM incident_cases WHERE id = ?", (row["subject_id"],)).fetchone()
            if status is None or status["status"] in NO_NEW_WORK or status["archived_at"] is not None:
                return error_response("CASE_CLOSED", "القضية مغلقة؛ لا تُطبق عليها نتيجة الفرز. استبعد النتيجة أو أعد فتح القضية", 409)
        changed = (
            get_db()
            .execute(
                "UPDATE ai_triage_runs SET decision = ?, decided_by = ?, decided_at = ?, decision_note = ?, edited = ?, result = ? "
                "WHERE id = ? AND state = 'completed' AND decision IS NULL",
                (data["decision"], user["id"], iso_now(), note or None, int(edited), json.dumps(result, ensure_ascii=False), run_id),
            )
            .rowcount
        )
        if changed != 1:
            return error_response("AI_RUN_NOT_DECIDABLE", "النتيجة غير مكتملة أو تقرر فيها مسبقًا", 409)
        if data["decision"] == "accepted" and row["subject_type"] == "case":
            _apply_to_case(int(row["subject_id"]), result, int(user["id"]))
        record_audit(
            get_db(),
            f"ai_triage_{data['decision']}",
            row["subject_type"],
            row["subject_id"],
            details={"run_id": run_id, "verdict": result["verdict"], "edited": edited, "model": row["model"]},
        )
    return jsonify({"run": _view(get_db().execute("SELECT * FROM ai_triage_runs WHERE id = ?", (run_id,)).fetchone(), user)})


def note_text(result: dict[str, Any], label: str) -> str:
    lines = [f"{label}: {result['verdict']} ({int(result['confidence'] * 100)}%)"]
    if result.get("summary"):
        lines += [result["summary"]["ar"], result["summary"]["en"]]
    for finding in result.get("findings", []):
        lines.append(f"- {finding['ar'] or finding['en']} [{', '.join(finding['citations'])}]")
    return "\n".join(line for line in lines if line)[:5000]


def _apply_to_case(case_id: int, result: dict[str, Any], author: int) -> None:
    """Accepted triage on a case: its techniques join the case's, and its assessment becomes a team note."""
    from .autopsy_domain import custody

    case = get_db().execute("SELECT mitre_ids FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    techniques = list(dict.fromkeys(json.loads(case["mitre_ids"] or "[]") + result.get("attack_ids", [])))[:20]
    now = iso_now()
    get_db().execute("UPDATE incident_cases SET mitre_ids = ?, updated_at = ?, version = version + 1 WHERE id = ?", (json.dumps(techniques), now, case_id))
    get_db().execute(
        "INSERT INTO case_notes (case_id, author_id, body, visibility, created_at, updated_at) VALUES (?, ?, ?, 'team', ?, ?)",
        (case_id, author, note_text(result, "AI triage (accepted)"), now, now),
    )
    custody(case_id, "ai_triage_applied", {"verdict": result["verdict"], "attack_ids": result.get("attack_ids", [])})


def carry_to_case(alert_id: int, case_id: int, author: int) -> None:
    """A case opened from an alert keeps the alert's accepted triage as its first note and techniques."""
    row = (
        get_db()
        .execute(
            "SELECT result FROM ai_triage_runs WHERE subject_type = 'intake_alert' AND subject_id = ? AND decision = 'accepted' ORDER BY id DESC LIMIT 1",
            (alert_id,),
        )
        .fetchone()
    )
    if row is not None:
        _apply_to_case(case_id, _stored_result(row["result"]), author)


def suggested_quick_report(case_id: int) -> dict[str, str]:
    """Answers from the latest accepted triage of the case, offered as defaults in the quick report form."""
    row = (
        get_db()
        .execute(
            "SELECT result FROM ai_triage_runs WHERE subject_type = 'case' AND subject_id = ? AND decision = 'accepted' ORDER BY id DESC LIMIT 1", (case_id,)
        )
        .fetchone()
    )
    return dict(_stored_result(row["result"]).get("quick_report") or {}) if row else {}


# Measures for the performance page -------------------------------------------------------------------------------


def measures(workspace: int, start: str, end: str) -> dict[str, Any]:
    rows = (
        get_db()
        .execute(
            "SELECT state, decision, duration_ms, created_at FROM ai_triage_runs WHERE workspace_id = ? AND created_at >= ? AND created_at < ?",
            (workspace, start, end),
        )
        .fetchall()
    )
    completed = [row for row in rows if row["state"] == "completed"]
    decided = [row for row in completed if row["decision"]]
    accepted = [row for row in decided if row["decision"] == "accepted"]
    minutes = team_settings(workspace)["manual_minutes"]
    durations = sorted(row["duration_ms"] for row in completed if row["duration_ms"] is not None)
    return {
        "runs": len(rows),
        "completed": len(completed),
        "failed": sum(row["state"] == "failed" for row in rows),
        "median_seconds": round(durations[len(durations) // 2] / 1000, 1) if durations else None,
        "decided": len(decided),
        "accepted": len(accepted),
        "acceptance_rate": round(len(accepted) / len(decided), 3) if decided else None,
        # An estimate from the team's own baseline for manual triage, shown as such.
        "estimated_hours_saved": round(len(accepted) * minutes / 60, 1),
        "manual_minutes": minutes,
    }
