"""Regulatory compliance for Saudi regulators: control catalogues, the controls a case touches, reporting deadlines and
the governance steps the NCA and SAMA expect, each recorded with its time and author.

Catalogues are data (``socify/compliance_data/*.json``): NCA ECC-2:2024 (every domain and subdomain, and the full text
of the event log and incident controls 2-12 and 2-13), NCA CCC-2:2024 (cloud provider and tenant controls for event logs
and incidents) and SAMA CSF 3.3.15 (summaries and the formal report fields a to k), each with its official source. Other
frameworks a team must follow (CSCC, NCNICC or an internal one) are imported by the manager in the same format from the
official text; SOCify does not ship controls it could not verify.

Deadlines are team settings, not built-in law: the regulators' texts say "immediately" or name no hour, so the manager
sets the minutes for each step (initial notification, detailed report, closure report) per regulator. A case's clock
starts at its detection time, which the team can correct. Every gate is an append-only record with who and when, mirrored
in the custody chain and the audit log. Control mapping is a suggestion from ATT&CK techniques and the case type; the
analyst or manager confirms, adds or removes controls.
"""

import json
import re
import sqlite3
from datetime import datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from flask import Blueprint, jsonify, request

from .api_contract import answers, array, form, integer, number, request_body, structure, text, upload
from .audit import record_audit
from .case_states import NO_NEW_WORK, SQL_NO_NEW_WORK
from .db import get_db, transaction
from .security import actor_id, current_user, error_response, has_permission, require_permission, workspace_id
from .timeutils import iso_now, parse_timestamp, utc_now
from .validation import BIDI_CONTROL_CHARS, BIDI_CONTROLS, ValidationError

compliance_api = Blueprint("compliance", __name__)

DATA = Path(__file__).resolve().parent / "compliance_data"
MANAGER_ROLES = {"soc_manager", "admin"}
REGULATORS = ("nca", "sama")
DEADLINE_STEPS = ("initial", "report", "closure")
# The step each deadline is met by, per regulator.
DEADLINE_GATES: dict[str, dict[str, Any]] = {
    "nca": {"initial": "nca_initial_notification", "report": "nca_detailed_report", "closure": "nca_closure_report"},
    "sama": {"initial": "sama_it_risk_notified", "report": "sama_formal_report", "closure": "sama_closure_report"},
}
GATES: dict[str, dict[str, Any]] = {
    "nca_initial_notification": {"regulator": "nca", "kind": "done"},
    "nca_detailed_report": {"regulator": "nca", "kind": "done"},
    "nca_closure_report": {"regulator": "nca", "kind": "done"},
    "nca_haseen_reference": {"regulator": "nca", "kind": "reference"},
    "nca_ioc_sharing": {"regulator": "nca", "kind": "choice", "choices": ("not_shared", "shared", "not_applicable")},
    "sama_it_risk_notified": {"regulator": "sama", "kind": "done"},
    "sama_formal_report": {"regulator": "sama", "kind": "done"},
    "sama_closure_report": {"regulator": "sama", "kind": "done"},
    "sama_media_no_objection": {"regulator": "sama", "kind": "choice", "choices": ("not_needed", "requested", "granted", "refused")},
}
# The steps a closed case still takes: a closure report reaches the regulator after the incident is closed, often days
# later. Every other step, and every step of a cancelled or false-positive case, is refused (record_gate).
CLOSURE_GATES = frozenset(DEADLINE_GATES[regulator]["closure"] for regulator in REGULATORS)
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}")
CATALOG_ID = re.compile(r"[a-z0-9][a-z0-9-]{2,62}")
CONTROL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,31}")
MAX_MINUTES = 60 * 24 * 365
# How far before the case's clock start a regulatory step may be dated: the same five minutes of clock skew a step or a
# clock start may run ahead of now. A step dated earlier than that would show as met on time against a clock that had
# not started; when detection really was earlier, the clock start is corrected first.
STEP_BEFORE_CLOCK_TOLERANCE = timedelta(minutes=5)

# SOCify's suggestion of the ECC subdomains or controls an ATT&CK technique bears on; reviewed by the analyst.
TECHNIQUE_CONTROLS: dict[str, tuple[str, ...]] = {
    "T1566": ("2-4",), "T1534": ("2-4",), "T1114": ("2-4", "2-7"), "T1684": ("2-4",),
    "T1078": ("2-2",), "T1110": ("2-2",), "T1621": ("2-2",), "T1098": ("2-2",), "T1556": ("2-2",),
    "T1528": ("2-2",), "T1550": ("2-2",), "T1539": ("2-2",), "T1003": ("2-2", "2-3"),
    "T1190": ("2-15", "2-10"), "T1505": ("2-15",), "T1595": ("2-5",),
    "T1486": ("2-9", "3-1"), "T1490": ("2-9", "3-1"), "T1485": ("2-9", "3-1"), "T1489": ("3-1",),
    "T1041": ("2-7", "2-5"), "T1048": ("2-7", "2-5"), "T1567": ("2-7",), "T1560": ("2-7",), "T1074": ("2-7",), "T1030": ("2-7",),
    "T1021": ("2-5", "2-2"), "T1570": ("2-5",), "T1105": ("2-5",), "T1557": ("2-5", "2-8"),
    "T1204": ("2-3",), "T1059": ("2-3",), "T1547": ("2-3",), "T1053": ("2-3",), "T1543": ("2-3",), "T1546": ("2-3",),
    "T1047": ("2-3",), "T1218": ("2-3",), "T1569": ("2-3",),
    "T1070": ("2-12-3-4",), "T1685": ("2-12-3-4", "2-3"), "T1686": ("2-12-3-4", "2-3"),
}  # fmt: skip
# Every incident handled in SOCify touches incident handling itself.
BASELINE = {
    "nca-ecc-2-2024": ("2-13-3-1", "2-13-3-2", "2-12-3-4"),
    "sama-csf-1-0": ("3.3.15-4e", "3.3.15-4f", "3.3.15-4g", "3.3.15-4h"),
}
REPORTING = {"nca-ecc-2-2024": ("2-13-3-3", "2-13-3-4"), "sama-csf-1-0": ("3.3.15-5", "3.3.15-7")}
CLOUD_CONTROLS = {"provider": ("2-11-P-1", "2-12-P-1"), "tenant": ("2-11-T-1",)}

SCHEMA = """
CREATE TABLE IF NOT EXISTS compliance_settings (
    workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id),
    regulators TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(regulators)),
    cloud_role TEXT NOT NULL DEFAULT 'none' CHECK (cloud_role IN ('none', 'provider', 'tenant', 'both')),
    deadlines TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(deadlines)),
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS compliance_catalogs (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    catalog_id TEXT NOT NULL,
    catalog TEXT NOT NULL CHECK (json_valid(catalog)),
    imported_by INTEGER REFERENCES users(id),
    imported_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, catalog_id)
);
CREATE TABLE IF NOT EXISTS case_compliance (
    case_id INTEGER PRIMARY KEY REFERENCES incident_cases(id),
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    regulators TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(regulators)),
    controls TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(controls)),
    dismissed TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(dismissed)),
    clock_started_at TEXT,
    figures TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(figures)),
    version INTEGER NOT NULL DEFAULT 1,
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS regulatory_gates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES incident_cases(id),
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    gate TEXT NOT NULL,
    value TEXT,
    occurred_at TEXT NOT NULL,
    note TEXT,
    recorded_by INTEGER NOT NULL REFERENCES users(id),
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_regulatory_gates_case ON regulatory_gates(case_id, gate, id)
"""


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)


# Catalogues --------------------------------------------------------------------------------------------------------


# Control characters other than tab and line feed, and the bidi controls that can reorder a requirement's text in the
# report; a catalogue is reference text, so neither has a place in it.
CATALOG_CONTROLS = re.compile(f"[\x00-\x08\x0b-\x1f\x7f{BIDI_CONTROL_CHARS}]")


def _text_pair(value: Any, limit: int, required: bool = True) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) - {"ar", "en"}:
        raise ValidationError("نص عربي وإنجليزي مطلوب")
    pair = {}
    for language in ("ar", "en"):
        item = value.get(language, "")
        if not isinstance(item, str) or len(item) > limit or (required and not item.strip()):
            raise ValidationError("نص عربي وإنجليزي مطلوب")
        if CATALOG_CONTROLS.search(item):
            raise ValidationError("النص يحتوي محارف تحكم غير مسموحة")
        pair[language] = item.strip()
    return pair


def _label(value: Any, limit: int, message: str) -> str:
    """A required one-line label (authority, code): text, not blank, within ``limit``; never truncated silently."""
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit or "\n" in value or CATALOG_CONTROLS.search(value):
        raise ValidationError(message)
    return value.strip()


def _https(value: Any) -> bool:
    """A public reference link: https, a host, no credentials, and no spaces or control characters to hide the target."""
    if not isinstance(value, str) or not value.startswith("https://") or len(value) > 500:
        return False
    if any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in value) or BIDI_CONTROLS.search(value):
        return False
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return False
    return bool(parts.hostname) and parts.username is None and parts.password is None


def _source(source: Any) -> dict[str, Any]:
    """The catalogue's ``source`` block, every field checked (docs/compliance-catalog-format.md)."""
    if not isinstance(source, dict) or not _https(source.get("url")):
        raise ValidationError("مصدر الكتالوج رابط https رسمي")
    if set(source) - {"url", "documents", "checked", "note", "translated", "summarised"}:
        raise ValidationError("حقول غير معروفة في مصدر الكتالوج")
    documents = source.get("documents", [])
    if not isinstance(documents, list) or len(documents) > 10 or not all(_https(url) for url in documents):
        raise ValidationError("وثائق المصدر قائمة من 10 روابط https على الأكثر")
    checked = source.get("checked", "")
    if not isinstance(checked, str) or (checked and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", checked)):
        raise ValidationError("تاريخ مراجعة المصدر بصيغة YYYY-MM-DD")
    translated = source.get("translated", [])
    if (
        not isinstance(translated, list)
        or not all(isinstance(language, str) and language in {"ar", "en"} for language in translated)
        or len(set(translated)) != len(translated)
    ):
        raise ValidationError("اللغات المترجمة ar أو en فقط")
    if not isinstance(source.get("summarised", False), bool):
        raise ValidationError("حقل التلخيص قيمة منطقية")
    note = source.get("note")
    return {
        "url": source["url"],
        "documents": list(documents),
        "checked": checked,
        "note": _text_pair(note, 1000, required=False) if note is not None else {"ar": "", "en": ""},
        "translated": list(translated),
        "summarised": source.get("summarised") is True,
    }


def _report_fields(fields: Any) -> list[dict[str, Any]]:
    """Report fields a regulator asks for: up to 20, each a short unique id and a bilingual name."""
    if not isinstance(fields, list) or len(fields) > 20:
        raise ValidationError("حقول التقرير قائمة من 20 حقلًا على الأكثر")
    clean, seen = [], set()
    for field in fields:
        if not isinstance(field, dict) or set(field) != {"id", "name"}:
            raise ValidationError("كل حقل تقرير له معرّف واسم فقط")
        if not isinstance(field["id"], str) or not re.fullmatch(r"[A-Za-z0-9]{1,4}", field["id"]) or field["id"] in seen:
            raise ValidationError("معرّف حقل التقرير غير صالح أو مكرر")
        seen.add(field["id"])
        clean.append({"id": field["id"], "name": _text_pair(field["name"], 200)})
    return clean


def validate_catalog(document: Any) -> dict[str, Any]:
    """A catalogue in SOCify's format: id, authority, code, name, source and up to 2000 controls; raises ValidationError
    (never another exception) for anything malformed, so an import answers 422 and nothing is stored."""
    if not isinstance(document, dict) or not {"id", "authority", "code", "name", "source", "controls"} <= set(document):
        raise ValidationError("الكتالوج يحتاج المعرّف والجهة والرمز والاسم والمصدر والضوابط")
    if set(document) - {"id", "authority", "code", "name", "source", "controls", "report_fields"}:
        raise ValidationError("حقول غير معروفة في الكتالوج")
    if not isinstance(document["id"], str) or not CATALOG_ID.fullmatch(document["id"]):
        raise ValidationError("معرّف الكتالوج غير صالح")
    authority = _label(document["authority"], 40, "الجهة المصدرة نص من سطر واحد حتى 40 محرفًا")
    code = _label(document["code"], 60, "رمز الإطار نص من سطر واحد حتى 60 محرفًا")
    source = _source(document["source"])
    report_fields = _report_fields(document.get("report_fields", []))
    controls = document["controls"]
    if not isinstance(controls, list) or not 1 <= len(controls) <= 2000:
        raise ValidationError("الكتالوج من ضابط إلى 2000 ضابط")
    seen: set[str] = set()
    clean = []
    for item in controls:
        if not isinstance(item, dict) or set(item) - {"id", "level", "parent", "name", "text", "audience"}:
            raise ValidationError("حقول ضابط غير معروفة")
        identifier = item.get("id")
        if not isinstance(identifier, str) or not CONTROL_ID.fullmatch(identifier) or identifier in seen:
            raise ValidationError("معرّف ضابط غير صالح أو مكرر")
        # Each value is checked for its type before any set lookup: a list or object there is refused, not a crash.
        if not isinstance(item.get("level"), str) or item["level"] not in {"domain", "subdomain", "control", "subcontrol"}:
            raise ValidationError("مستوى الضابط غير صالح")
        if item.get("parent") is not None and (not isinstance(item["parent"], str) or item["parent"] not in seen):
            raise ValidationError("الضابط الأب يسبق فروعه")
        entry: dict[str, Any] = {"id": identifier, "level": item["level"]}
        if item.get("parent") is not None:
            entry["parent"] = item["parent"]
        if "name" in item:
            entry["name"] = _text_pair(item["name"], 300)
        if "text" in item:
            entry["text"] = _text_pair(item["text"], 2000)
        if "name" not in entry and "text" not in entry:
            raise ValidationError("لكل ضابط اسم أو نص")
        if "audience" in item:
            if not isinstance(item["audience"], str) or item["audience"] not in {"provider", "tenant"}:
                raise ValidationError("جمهور الضابط provider أو tenant")
            entry["audience"] = item["audience"]
        seen.add(identifier)
        clean.append(entry)
    return {
        "id": document["id"],
        "authority": authority,
        "code": code,
        "name": _text_pair(document["name"], 200),
        "source": source,
        "controls": clean,
        "report_fields": report_fields,
    }


@cache
def builtin_catalogs() -> dict[str, dict[str, Any]]:
    catalogs = {}
    for path in sorted(DATA.glob("*.json")):
        catalog = validate_catalog(json.loads(path.read_text(encoding="utf-8")))
        catalogs[catalog["id"]] = {**catalog, "builtin": True}
    return catalogs


def catalogs(workspace: int) -> dict[str, dict[str, Any]]:
    found = dict(builtin_catalogs())
    for row in get_db().execute("SELECT catalog FROM compliance_catalogs WHERE workspace_id = ? ORDER BY catalog_id", (workspace,)):
        catalog = json.loads(row["catalog"])
        found.setdefault(catalog["id"], {**catalog, "builtin": False})
    return found


def _index(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in catalog["controls"]}


# Settings ----------------------------------------------------------------------------------------------------------


def settings(workspace: int) -> dict[str, Any]:
    row = get_db().execute("SELECT * FROM compliance_settings WHERE workspace_id = ?", (workspace,)).fetchone()
    deadlines = json.loads(row["deadlines"]) if row else {}
    return {
        "regulators": json.loads(row["regulators"]) if row else [],
        "cloud_role": row["cloud_role"] if row else "none",
        "deadlines": {regulator: {step: deadlines.get(regulator, {}).get(step) for step in DEADLINE_STEPS} for regulator in REGULATORS},
    }


def _manager(user: dict[str, Any]) -> bool:
    return user.get("role") in MANAGER_ROLES and has_permission(user, "cases.assign")


# Cases -------------------------------------------------------------------------------------------------------------


def _case(case_id: int):
    from .cases import _case_row
    from .notifications import _sees_case

    case = _case_row(case_id)
    return case if case is not None and _sees_case(current_user() or {}, case_id) else None


def _techniques(case_id: int) -> set[str]:
    from .playbook_pack import case_signals

    return case_signals(get_db(), case_id)[1]


def suggestions(case_id: int, regulators: list[str], cloud_role: str) -> list[dict[str, str]]:
    """Controls SOCify suggests for the case: incident handling always, reporting per regulator, techniques, cloud role."""
    found: dict[tuple[str, str], str] = {}
    for control in BASELINE["nca-ecc-2-2024"]:
        found[("nca-ecc-2-2024", control)] = "incident"
    if "nca" in regulators:
        for control in REPORTING["nca-ecc-2-2024"]:
            found[("nca-ecc-2-2024", control)] = "reporting"
    for technique in sorted(_techniques(case_id)):
        for control in TECHNIQUE_CONTROLS.get(technique.split(".")[0], ()):
            found.setdefault(("nca-ecc-2-2024", control), technique)
    roles = ("provider", "tenant") if cloud_role == "both" else (cloud_role,) if cloud_role in CLOUD_CONTROLS else ()
    for role in roles:
        for control in CLOUD_CONTROLS[role]:
            found.setdefault(("nca-ccc-2-2024", control), "cloud")
    if "sama" in regulators:
        for control in (*BASELINE["sama-csf-1-0"], *REPORTING["sama-csf-1-0"]):
            found.setdefault(("sama-csf-1-0", control), "reporting" if control in REPORTING["sama-csf-1-0"] else "incident")
    return [{"catalog": catalog, "id": control, "reason": reason} for (catalog, control), reason in found.items()]


def _state(case_id: int) -> sqlite3.Row | None:
    return get_db().execute("SELECT * FROM case_compliance WHERE case_id = ?", (case_id,)).fetchone()


AUTO_SEVERITIES = {"high", "critical"}
SQL_AUTO_SEVERITIES = "(" + ", ".join(f"'{severity}'" for severity in sorted(AUTO_SEVERITIES)) + ")"
# Cases the deadline view reads at most.
DEADLINE_CASES = 300


def _default_regulators(case, team: dict[str, Any]) -> list[str]:
    """The regulators a case has before anyone edits its compliance: the team's, for a high or critical case."""
    return team["regulators"] if case["severity"] in AUTO_SEVERITIES else []


def _virtual(case) -> dict[str, Any]:
    """The compliance a case has before anyone edits it: the team's regulators for high and critical cases, and
    SOCify's suggested controls. Nothing is stored until the first change, so later team settings still apply."""
    team = settings(int(case["workspace_id"]))
    regulators = _default_regulators(case, team)
    controls = [
        {"catalog": item["catalog"], "id": item["id"], "source": "suggested", "reason": item["reason"]}
        for item in suggestions(case["id"], regulators, team["cloud_role"])
    ]
    return {
        "regulators": json.dumps(regulators),
        "controls": json.dumps(controls),
        "dismissed": "[]",
        "clock_started_at": None,
        "figures": "{}",
        "version": 0,
    }


def _current(case) -> Any:
    return _state(case["id"]) or _virtual(case)


def _ensure(case) -> sqlite3.Row:
    """The stored compliance record, written from the current defaults on the first change."""
    row = _state(case["id"])
    if row is not None:
        return row
    initial = _virtual(case)
    get_db().execute(
        "INSERT INTO case_compliance(case_id, workspace_id, regulators, controls, clock_started_at, updated_at, version) VALUES (?, ?, ?, ?, ?, ?, 0) ON CONFLICT(case_id) DO NOTHING",
        (case["id"], case["workspace_id"], initial["regulators"], initial["controls"], None, iso_now()),
    )
    return _state(case["id"])  # type: ignore[return-value]


def recorded_clock(case, state: Any) -> str | None:
    """The clock start a person recorded, or None. Records stored before the start was kept empty hold the case's
    creation time, copied in when the record was first written: that copy is read as not recorded, since it was never
    anyone's statement of when the incident was detected."""
    value = state["clock_started_at"]
    return None if not value or value == case["created_at"] else str(value)


def case_clocks(case) -> tuple[str | None, list[str]]:
    """The clock start a person recorded for the case (None while none is) and the regulators that apply to it, read from
    its stored compliance or, before anyone edits it, from the team's settings, without building suggested controls."""
    state = _state(case["id"])
    if state is None:
        return None, _default_regulators(case, settings(int(case["workspace_id"])))
    return recorded_clock(case, state), json.loads(state["regulators"] or "[]")


def clock_start(case, state: Any) -> tuple[str, str]:
    """The start the deadlines run from and its basis: the recorded clock start ("recorded"), or, while none is
    recorded, the case's creation time ("case_created"), an assumption shown as one and never reported as the
    detection time."""
    recorded = recorded_clock(case, state)
    return (recorded, "recorded") if recorded else (str(case["created_at"]), "case_created")


def gate_history(case_id: int) -> dict[str, list[dict[str, Any]]]:
    from .user_names import localized_name

    history: dict[str, list[dict[str, Any]]] = {}
    for row in get_db().execute(
        "SELECT g.*, u.name, u.name_ar, u.name_en FROM regulatory_gates g LEFT JOIN users u ON u.id = g.recorded_by WHERE g.case_id = ? ORDER BY g.id",
        (case_id,),
    ):
        history.setdefault(row["gate"], []).append(
            {
                "value": row["value"],
                "occurred_at": row["occurred_at"],
                "note": row["note"],
                "recorded_by_name": localized_name(row["name"], row["name_ar"], row["name_en"]),
                "recorded_at": row["recorded_at"],
            }
        )
    return history


def deadlines(case, state: Any, history: dict[str, list[dict[str, Any]]], now=None) -> list[dict[str, Any]]:
    """Each configured deadline for the case's regulators: due time, whether it was met, and how much time is left."""
    now = now or utc_now()
    team = settings(int(case["workspace_id"]))
    start = parse_timestamp(clock_start(case, state)[0])
    items = []
    for regulator in json.loads(state["regulators"]):
        if regulator not in REGULATORS:
            continue
        for step in DEADLINE_STEPS:
            minutes = team["deadlines"][regulator][step]
            gate = DEADLINE_GATES[regulator][step]
            entries = history.get(gate) or []
            done = entries[-1] if entries else None
            # SAMA asks for notification of medium and high incidents; a low one does not start that clock.
            if regulator == "sama" and step == "initial" and case["severity"] not in {"medium", "high", "critical"}:
                items.append(
                    {"regulator": regulator, "step": step, "gate": gate, "status": "not_required", "due_at": None, "done_at": None, "minutes": minutes}
                )
                continue
            if minutes is None:
                items.append(
                    {
                        "regulator": regulator,
                        "step": step,
                        "gate": gate,
                        "status": "not_configured",
                        "due_at": None,
                        "done_at": done and done["occurred_at"],
                        "minutes": None,
                    }
                )
                continue
            due = start + timedelta(minutes=int(minutes))
            if done:
                status = "met" if parse_timestamp(done["occurred_at"]) <= due else "met_late"
            elif case["status"] in NO_NEW_WORK:
                status = "missed" if now > due else "open"
            else:
                remaining = (due - now).total_seconds()
                status = "overdue" if remaining < 0 else "due_soon" if remaining <= max(3600, int(minutes) * 60 * 0.25) else "running"
            items.append(
                {
                    "regulator": regulator,
                    "step": step,
                    "gate": gate,
                    "status": status,
                    "due_at": due.isoformat().replace("+00:00", "Z"),
                    "done_at": done and done["occurred_at"],
                    "minutes": int(minutes),
                }
            )
    return items


def case_view(case, state: Any) -> dict[str, Any]:
    workspace = int(case["workspace_id"])
    known = catalogs(workspace)
    indexes = {key: _index(value) for key, value in known.items()}
    controls = []
    for item in json.loads(state["controls"]):
        control = indexes.get(item["catalog"], {}).get(item["id"])
        catalog = known.get(item["catalog"], {})
        if control is None:
            # A control the case kept whose entry a later import of its catalogue dropped: shown with what the case
            # recorded and marked, never skipped, so an assessment the team made is not lost without a word.
            controls.append(
                {
                    **item,
                    "code": catalog.get("code", item["catalog"]),
                    "authority": catalog.get("authority"),
                    "name": None,
                    "text": None,
                    "level": None,
                    "in_catalog": False,
                }
            )
            continue
        parent = indexes[item["catalog"]].get(control.get("parent", "")) if control.get("parent") else None
        controls.append(
            {
                **item,
                "code": catalog["code"],
                "authority": catalog["authority"],
                "name": control.get("name") or (parent or {}).get("name"),
                "text": control.get("text"),
                "level": control["level"],
                "in_catalog": True,
            }
        )
    history = gate_history(case["id"])
    team = settings(workspace)
    effective, basis = clock_start(case, state)
    return {
        "regulators": json.loads(state["regulators"]),
        "controls": controls,
        "dismissed": json.loads(state["dismissed"]),
        # The recorded start (empty while nobody has set it), the start the deadlines use, and which of the two that is.
        "clock_started_at": recorded_clock(case, state),
        "clock_effective_at": effective,
        "clock_basis": basis,
        "figures": json.loads(state["figures"]),
        "version": state["version"],
        "gates": {gate: (entries[-1] if entries else None) for gate, entries in history.items()},
        "history": history,
        "deadlines": deadlines(case, state, history),
        "team": team,
        "catalogs": [{"id": key, "code": value["code"], "authority": value["authority"], "name": value["name"]} for key, value in known.items()],
    }


def _response(case, state: Any) -> dict[str, Any]:
    """The case view with what this person may do and the suggestions not yet kept or dismissed."""
    view = case_view(case, state)
    may_update = has_permission(current_user() or {}, "cases.update")
    view["can_update"] = may_update and case["status"] not in NO_NEW_WORK
    # A closed case takes only its closure-report steps (CLOSURE_GATES); everything else on it stays locked.
    view["can_record_closure"] = may_update and case["status"] == "closed"
    current = {(item["catalog"], item["id"]) for item in view["controls"]}
    dismissed = {(item["catalog"], item["id"]) for item in view["dismissed"]}
    view["suggested"] = [
        item for item in suggestions(case["id"], view["regulators"], view["team"]["cloud_role"]) if (item["catalog"], item["id"]) not in current | dismissed
    ]
    return view


@compliance_api.get("/api/cases/<int:case_id>/compliance")
@answers(200, 404)
@require_permission("cases.read")
def case_compliance(case_id: int):
    case = _case(case_id)
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    return jsonify(_response(case, _current(case)))


FIGURES = {"customers_impacted": int, "estimated_cost": float, "corrective_cost": float, "currency": str, "impact": str}
_FIGURE_SCHEMAS = {int: integer(0, 10**9, nullable=True), float: number(0, 10**13, nullable=True)}
# The impact figures as _figures checks them: every one optional, empty or null for none.
FIGURES_SCHEMA = structure(
    {
        key: _FIGURE_SCHEMAS.get(kind) or text(3 if key == "currency" else 2000, nullable=True, description="ISO 4217 code" if key == "currency" else None)
        for key, kind in FIGURES.items()
    }
)


def _figures(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - set(FIGURES):
        raise ValidationError("أرقام الأثر غير صالحة")
    clean: dict[str, Any] = {}
    for key, kind in FIGURES.items():
        item = value.get(key)
        if item is None or item == "":
            continue
        if kind is int and (type(item) is not int or not 0 <= item <= 10**9):
            raise ValidationError("عدد العملاء المتأثرين رقم صحيح غير سالب")
        if kind is float and (type(item) not in {int, float} or not 0 <= item <= 10**13):
            raise ValidationError("التكلفة رقم غير سالب")
        if kind is str and (not isinstance(item, str) or len(item) > (3 if key == "currency" else 2000)):
            raise ValidationError("نص الأثر أو العملة طويل")
        clean[key] = item.strip().upper() if key == "currency" else item.strip() if isinstance(item, str) else item
    if "currency" in clean and not re.fullmatch(r"[A-Z]{3}", clean["currency"]):
        raise ValidationError("رمز العملة ثلاثة أحرف")
    return clean


def _earliest_step(case_id: int) -> datetime | None:
    """The time of the earliest regulatory step recorded on the case, or None. Compared as times, not as text: a stored
    time with fractions of a second sorts after one without in the same second."""
    moments = [parse_timestamp(row[0]) for row in get_db().execute("SELECT occurred_at FROM regulatory_gates WHERE case_id = ?", (case_id,))]
    return min(moments, default=None)


@compliance_api.put("/api/cases/<int:case_id>/compliance")
@answers(200, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "version": integer(0, description="The compliance record version the change was made on; 0 for a case whose compliance was never changed"),
        "regulators": array(text(choices=REGULATORS)),
        "controls": array(
            structure(
                {
                    "catalog": text(),
                    "id": text(),
                    "source": text(description="suggested, or manual for anything else"),
                    "reason": text(description="Kept to 40 characters"),
                },
                required=("catalog", "id"),
            ),
            max_items=300,
            description="The controls kept, each from a known catalog and once; replaces the list",
        ),
        "dismissed": array(
            {
                "type": "object",
                "properties": {"catalog": text(), "id": text()},
                "description": "A suggested control set aside; one not in a known catalog is dropped",
            },
            max_items=300,
        ),
        "removed_controls": array(
            structure({"catalog": text(), "id": text()}, required=("catalog", "id")),
            max_items=300,
            description="Controls the case kept that are no longer in their catalog, to take off the case. Such a control "
            "is kept by the server on every other change, whether or not controls names it",
        ),
        "clock_started_at": text(format="date-time", description="When the regulatory clock started; not in the future, and needs a reason of 5 characters"),
        "figures": FIGURES_SCHEMA,
        "reason": text(1000, nullable=True, description="Recorded in custody and the audit log"),
    },
    required=("version",),
)
def update_case_compliance(case_id: int):
    """Regulators that apply, the controls kept (suggested or added), the clock start and the impact figures."""
    case = _case(case_id)
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] in NO_NEW_WORK:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or type(data.get("version")) is not int:
        return error_response("INVALID_CASE_COMPLIANCE", "حدد الإصدار والحقول المسموحة فقط", 422)
    with transaction():
        # Read again where the record is written: a case closed or archived a moment ago is not changed.
        case = _case(case_id)
        if case is None:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        if case["status"] in NO_NEW_WORK:
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        state: Any = _ensure(case)
        if state["version"] != data["version"]:
            return error_response("RECORD_VERSION_CONFLICT", "تغيرت بيانات الامتثال؛ حدّث الصفحة", 409)
        known = {key: _index(value) for key, value in catalogs(int(case["workspace_id"])).items()}
        try:
            regulators = data.get("regulators", json.loads(state["regulators"]))
            if not isinstance(regulators, list) or not all(isinstance(item, str) for item in regulators) or not set(regulators) <= set(REGULATORS):
                raise ValidationError("الجهات التنظيمية NCA و SAMA فقط")
            # Stored once each, as the team settings are: a regulator named twice would list each of its deadlines twice.
            regulators = sorted(set(regulators))
            controls = json.loads(state["controls"])
            dismissed = json.loads(state["dismissed"])
            # Controls the case kept whose entry a later catalogue import dropped. The interface cannot send them back
            # (it knows only the catalogue), so the server carries them on every change until one is removed by name in
            # removed_controls; no case can take one on anew.
            orphans = {(item["catalog"], item["id"]): item for item in controls if item["id"] not in known.get(item["catalog"], {})}
            if "removed_controls" in data:
                removed = data["removed_controls"]
                if (
                    not isinstance(removed, list)
                    or len(removed) > 300
                    or any(not isinstance(item, dict) or set(item) != {"catalog", "id"} or (item["catalog"], item["id"]) not in orphans for item in removed)
                ):
                    raise ValidationError("حدد لإزالتها ضوابط القضية التي لم تعد في الكتالوج فقط")
                for item in removed:
                    orphans.pop((item["catalog"], item["id"]), None)
            if "controls" in data:
                controls = []
                for item in data["controls"] if isinstance(data["controls"], list) else [None]:
                    if not isinstance(item, dict) or set(item) - {"catalog", "id", "source", "reason"}:
                        raise ValidationError("ضابط غير موجود في الكتالوجات")
                    if (str(item.get("catalog")), item.get("id")) in orphans:
                        # Sent back by a client that had it: kept as recorded, below.
                        continue
                    if item.get("id") not in known.get(str(item.get("catalog")), {}):
                        raise ValidationError("ضابط غير موجود في الكتالوجات")
                    controls.append(
                        {
                            "catalog": item["catalog"],
                            "id": item["id"],
                            "source": "suggested" if item.get("source") == "suggested" else "manual",
                            "reason": str(item.get("reason", ""))[:40],
                        }
                    )
                controls.extend(orphans.values())
            else:
                controls = [item for item in controls if item["id"] in known.get(item["catalog"], {}) or (item["catalog"], item["id"]) in orphans]
            if len(controls) > 300 or len({(item["catalog"], item["id"]) for item in controls}) != len(controls):
                raise ValidationError("ضوابط مكررة أو أكثر من 300")
            if "dismissed" in data:
                if not isinstance(data["dismissed"], list) or len(data["dismissed"]) > 300:
                    raise ValidationError("قائمة المستبعد غير صالحة")
                dismissed = [
                    {"catalog": item["catalog"], "id": item["id"]}
                    for item in data["dismissed"]
                    if isinstance(item, dict) and item.get("id") in known.get(str(item.get("catalog")), {})
                ]
            # The reason is written to the custody chain and the audit log whatever else changes, so it is checked
            # whenever it is sent: text of at most 1000 characters (and at least 5 when the clock start moves).
            reason = data.get("reason")
            if reason is not None and (not isinstance(reason, str) or len(reason) > 1000):
                raise ValidationError("السبب نص حتى 1000 محرف")
            reason = reason.strip() if isinstance(reason, str) else None
            # The stored clock start is written back as it is unless the request sets it: the reading of an old copy of
            # the creation time as "not recorded" belongs to the view (recorded_clock), and an edit of anything else
            # must not erase it.
            clock = state["clock_started_at"]
            if "clock_started_at" in data:
                moment = parse_timestamp(data["clock_started_at"]) if isinstance(data["clock_started_at"], str) else None
                if moment is None or moment > utc_now() + timedelta(minutes=5):
                    raise ValidationError("وقت بدء العد لا يكون في المستقبل")
                if not reason or len(reason) < 5:
                    raise ValidationError("اكتب سبب تغيير وقت بدء العد")
                # A step recorded earlier was checked against the clock of its time (record_gate); a start moved past
                # it would leave that step before the clock and its deadline shown as met.
                earliest = _earliest_step(case_id)
                if earliest is not None and moment > earliest + STEP_BEFORE_CLOCK_TOLERANCE:
                    raise ValidationError("وقت بدء العد بعد خطوة تنظيمية مسجلة؛ صحّح وقت تلك الخطوة أو اختر بدءًا لا يتجاوزها")
                clock = moment.isoformat().replace("+00:00", "Z")
            figures = _figures(data["figures"]) if "figures" in data else json.loads(state["figures"])
        except (ValidationError, ValueError, TypeError, KeyError) as error:
            message = error.public_message if isinstance(error, ValidationError) else "بيانات الامتثال غير صالحة"
            return error_response("INVALID_CASE_COMPLIANCE", message, 422)
        get_db().execute(
            "UPDATE case_compliance SET regulators = ?, controls = ?, dismissed = ?, clock_started_at = ?, figures = ?, version = version + 1, updated_by = ?, updated_at = ? WHERE case_id = ?",
            (json.dumps(regulators), json.dumps(controls), json.dumps(dismissed), clock, json.dumps(figures), actor_id(), iso_now(), case_id),
        )
        _trail(case_id, "compliance_updated", {"regulators": regulators, "controls": len(controls), "clock_started_at": clock, "reason": reason or None})
        state = _state(case_id)
    return jsonify(_response(case, state))


@compliance_api.post("/api/cases/<int:case_id>/compliance/gates")
@answers(201, 404, 409, 422)
@require_permission("cases.update")
@request_body(
    {
        "gate": text(choices=GATES.keys()),
        "value": text(
            nullable=True, description="A reference (letters and digits, 64 at most) or one of the step's choices; null for a step that records its time only"
        ),
        "occurred_at": text(format="date-time", nullable=True, description="With its time zone, not in the future; now when left out"),
        "note": text(1000, nullable=True),
    },
    required=("gate",),
)
def record_gate(case_id: int):
    """Record a regulatory step: done (with its time), a reference such as the Haseen portal number, or a status."""
    case = _case(case_id)
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("gate"), str) or data["gate"] not in GATES:
        return error_response("INVALID_REGULATORY_GATE", "حدد خطوة تنظيمية معروفة", 422)
    spec = GATES[data["gate"]]
    try:
        value = data.get("value")
        if spec["kind"] == "reference" and not (isinstance(value, str) and REFERENCE.fullmatch(value.strip())):
            raise ValidationError("الرقم المرجعي أحرف وأرقام حتى 64 محرفًا")
        if spec["kind"] == "choice" and not (isinstance(value, str) and value in spec["choices"]):
            raise ValidationError("اختر حالة معروفة")
        if spec["kind"] == "done" and value is not None:
            raise ValidationError("هذه الخطوة تسجل وقتها فقط")
        # Absent (or null) means now; anything else must be a timestamp, never silently replaced by now.
        occurred_at = data.get("occurred_at")
        if occurred_at is not None and not isinstance(occurred_at, str):
            raise ValidationError("وقت الخطوة نص بصيغة ISO 8601")
        try:
            moment = parse_timestamp(occurred_at) if occurred_at is not None else utc_now()
        except ValueError as error:
            raise ValidationError("وقت الخطوة غير صالح؛ اكتبه بصيغة ISO 8601 مع المنطقة الزمنية") from error
        if moment > utc_now() + timedelta(minutes=5):
            raise ValidationError("وقت الخطوة لا يكون في المستقبل")
        note = data.get("note")
        if note is not None and (not isinstance(note, str) or len(note) > 1000):
            raise ValidationError("الملاحظة حتى 1000 محرف")
    except (ValidationError, ValueError) as error:
        return error_response("INVALID_REGULATORY_GATE", error.public_message if isinstance(error, ValidationError) else "وقت غير صالح", 422)
    occurred = moment.isoformat().replace("+00:00", "Z")
    with transaction():
        # Read again where the gate is written: a case archived or moved out of reach meanwhile records nothing.
        case = _case(case_id)
        if case is None:
            return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
        # Read here, where the step is written: a case closed a moment ago takes only its closure reports.
        if case["status"] in NO_NEW_WORK and not (case["status"] == "closed" and data["gate"] in CLOSURE_GATES):
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        state = _ensure(case)
        if spec["regulator"] not in json.loads(state["regulators"]):
            return error_response("REGULATOR_NOT_APPLIED", "هذه الجهة التنظيمية غير مطبقة على القضية", 409)
        if moment < parse_timestamp(clock_start(case, state)[0]) - STEP_BEFORE_CLOCK_TOLERANCE:
            return error_response("INVALID_REGULATORY_GATE", "وقت الخطوة قبل بدء العد؛ إن كان الاكتشاف أبكر فصحّح وقت بدء العد أولًا", 422)
        get_db().execute(
            "INSERT INTO regulatory_gates(case_id, workspace_id, gate, value, occurred_at, note, recorded_by, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                case_id,
                case["workspace_id"],
                data["gate"],
                value.strip() if isinstance(value, str) else value,
                occurred,
                (note or "").strip() or None,
                actor_id(),
                iso_now(),
            ),
        )
        _trail(case_id, "regulatory_gate_recorded", {"gate": data["gate"], "value": value, "occurred_at": occurred})
    return jsonify(_response(case, _state(case_id))), 201


def _trail(case_id: int, event: str, details: dict[str, Any]) -> None:
    from .autopsy_domain import custody

    custody(case_id, event, details)
    record_audit(get_db(), event, "case_compliance", case_id, details=details)


# Team settings and catalogues ----------------------------------------------------------------------------------------


@compliance_api.get("/api/compliance/settings")
@answers(200)
@require_permission("cases.read")
def settings_view():
    workspace = workspace_id()
    known = catalogs(workspace)
    return jsonify(
        {
            **settings(workspace),
            "catalogs": [
                {
                    "id": key,
                    "code": value["code"],
                    "authority": value["authority"],
                    "name": value["name"],
                    "source": value["source"],
                    "builtin": value["builtin"],
                    "controls": len(value["controls"]),
                }
                for key, value in known.items()
            ],
            "can_manage": _manager(current_user() or {}),
        }
    )


@compliance_api.put("/api/compliance/settings")
@answers(200, 403, 422)
@require_permission("cases.assign")
@request_body(
    {
        "regulators": array(text(choices=REGULATORS)),
        "cloud_role": text(choices=("none", "provider", "tenant", "both")),
        "deadlines": structure(
            {regulator: structure({step: integer(0, MAX_MINUTES, nullable=True) for step in DEADLINE_STEPS}, nullable=True) for regulator in REGULATORS},
            description="Minutes allowed for each step, per regulator; null for none",
        ),
    },
    required=("regulators", "cloud_role", "deadlines"),
)
def settings_update():
    if not _manager(current_user() or {}):
        return error_response("PERMISSION_DENIED", "إعدادات الامتثال لمدير الأمن السيبراني", 403)
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict) or not {"regulators", "cloud_role", "deadlines"} <= data.keys():
            raise ValidationError("أرسل الجهات والدور السحابي والمهل")
        if (
            not isinstance(data["regulators"], list)
            or not all(isinstance(item, str) for item in data["regulators"])
            or not set(data["regulators"]) <= set(REGULATORS)
        ):
            raise ValidationError("الجهات التنظيمية NCA و SAMA فقط")
        if not isinstance(data["cloud_role"], str) or data["cloud_role"] not in {"none", "provider", "tenant", "both"}:
            raise ValidationError("الدور السحابي غير معروف")
        deadlines_in = data["deadlines"]
        if not isinstance(deadlines_in, dict) or set(deadlines_in) - set(REGULATORS):
            raise ValidationError("المهل لكل جهة تنظيمية")
        clean: dict[str, dict[str, int | None]] = {}
        for regulator in REGULATORS:
            steps = deadlines_in.get(regulator) or {}
            if not isinstance(steps, dict) or set(steps) - set(DEADLINE_STEPS):
                raise ValidationError("خطوات المهل: الإشعار الأولي والتقرير التفصيلي وتقرير الإغلاق")
            clean[regulator] = {}
            for step in DEADLINE_STEPS:
                minutes = steps.get(step)
                if minutes is not None and (type(minutes) is not int or not 0 <= minutes <= MAX_MINUTES):
                    raise ValidationError("المهلة بالدقائق من 0 إلى سنة")
                clean[regulator][step] = minutes
    except ValidationError as error:
        return error_response("INVALID_COMPLIANCE_SETTINGS", error.public_message, 422)
    with transaction():
        get_db().execute(
            "INSERT INTO compliance_settings(workspace_id, regulators, cloud_role, deadlines, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(workspace_id) DO UPDATE SET regulators = excluded.regulators, cloud_role = excluded.cloud_role, deadlines = excluded.deadlines, "
            "updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            (workspace_id(), json.dumps(sorted(set(data["regulators"]))), data["cloud_role"], json.dumps(clean), actor_id(), iso_now()),
        )
        record_audit(
            get_db(),
            "update",
            "compliance_settings",
            workspace_id(),
            details={"regulators": data["regulators"], "cloud_role": data["cloud_role"], "deadlines": clean},
        )
    return settings_view()


@compliance_api.get("/api/compliance/catalogs/<catalog_id>")
@answers(200, 404)
@require_permission("cases.read")
def catalog_view(catalog_id: str):
    catalog = catalogs(workspace_id()).get(catalog_id)
    if catalog is None:
        return error_response("CATALOG_NOT_FOUND", "الكتالوج غير موجود", 404)
    return jsonify(catalog)


@compliance_api.post("/api/compliance/catalogs")
@answers(201, 403, 409, 422)
@require_permission("cases.assign")
@request_body(form({"file": upload("The catalog as JSON, at most 2 MiB, written from the framework's official text")}, required=("file",)))
def catalog_import():
    """Import a framework the team follows (for example CSCC or an internal standard), written from its official text."""
    if not _manager(current_user() or {}):
        return error_response("PERMISSION_DENIED", "استيراد الكتالوجات لمدير الأمن السيبراني", 403)
    upload = request.files.get("file")
    try:
        if upload is None:
            raise ValidationError("اختر ملف الكتالوج بصيغة JSON")
        content = upload.stream.read(2 * 1024 * 1024 + 1)
        if len(content) > 2 * 1024 * 1024:
            raise ValidationError("ملف الكتالوج أكبر من 2 MiB")
        catalog = validate_catalog(json.loads(content.decode("utf-8")))
    except ValidationError as error:
        return error_response("INVALID_CATALOG", error.public_message, 422)
    except (ValueError, UnicodeDecodeError):
        return error_response("INVALID_CATALOG", "الملف ليس JSON صالحًا", 422)
    if catalog["id"] in builtin_catalogs():
        return error_response("CATALOG_BUILTIN", "هذا الكتالوج مدمج في SOCify؛ استخدم معرّفًا آخر", 409)
    with transaction():
        get_db().execute(
            "INSERT INTO compliance_catalogs(workspace_id, catalog_id, catalog, imported_by, imported_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(workspace_id, catalog_id) DO UPDATE SET catalog = excluded.catalog, imported_by = excluded.imported_by, imported_at = excluded.imported_at",
            (workspace_id(), catalog["id"], json.dumps(catalog, ensure_ascii=False), actor_id(), iso_now()),
        )
        cases_affected, controls_removed = _catalog_orphans(catalog)
        record_audit(
            get_db(),
            "import",
            "compliance_catalog",
            None,
            details={"catalog": catalog["id"], "controls": len(catalog["controls"]), "cases_affected": cases_affected, "controls_removed": controls_removed},
        )
    return jsonify({"id": catalog["id"], "controls": len(catalog["controls"]), "cases_affected": cases_affected, "controls_removed": controls_removed}), 201


def _catalog_orphans(catalog: dict[str, Any]) -> tuple[int, int]:
    """(cases, controls): how many of the team's cases keep a control of this catalogue that the imported edition no longer
    has, and how many such controls there are. A new edition of a framework does drop controls; the cases keep them
    (case_view marks them), and the manager is told how many."""
    present = {item["id"] for item in catalog["controls"]}
    cases, controls = set(), set()
    for row in get_db().execute("SELECT case_id, controls FROM case_compliance WHERE workspace_id = ?", (workspace_id(),)):
        for item in json.loads(row["controls"]):
            if item.get("catalog") == catalog["id"] and item.get("id") not in present:
                cases.add(row["case_id"])
                controls.add(item.get("id"))
    return len(cases), len(controls)


@compliance_api.get("/api/compliance/deadlines")
@answers(200)
@require_permission("cases.read")
def open_deadlines():
    """Open cases this person sees with their nearest regulatory deadline, for the case list and the dashboard."""
    from .autopsy_pipeline import full_case_scope_sql
    from .operational import case_scope

    user = current_user() or {}
    scope, args = case_scope(user)
    restricted, more = full_case_scope_sql(user)
    team = settings(workspace_id())
    # Only cases that can have a deadline: their own compliance record names a regulator, or (when the team names
    # regulators) they have none and their severity starts the team's deadlines by itself. Oldest first, since the
    # oldest are the likeliest to be overdue; a cut at the limit is said in the answer.
    eligible = "EXISTS (SELECT 1 FROM case_compliance cc WHERE cc.case_id = c.id AND cc.regulators != '[]')"
    if team["regulators"]:
        eligible += f" OR (NOT EXISTS (SELECT 1 FROM case_compliance cc WHERE cc.case_id = c.id) AND c.severity IN {SQL_AUTO_SEVERITIES})"
    rows = (
        get_db()
        .execute(
            f"SELECT c.* FROM incident_cases c WHERE c.workspace_id = ? AND c.archived_at IS NULL "  # nosec B608  # scope fragments are fixed SQL with bound values
            f"AND c.status NOT IN {SQL_NO_NEW_WORK}{scope}{restricted} AND ({eligible}) ORDER BY c.id LIMIT ?",
            (workspace_id(), *args, *more, DEADLINE_CASES + 1),
        )
        .fetchall()
    )
    truncated = len(rows) > DEADLINE_CASES
    rows = rows[:DEADLINE_CASES]
    items = []
    for case in rows:
        state: Any = _state(case["id"])
        if state is None and (not team["regulators"] or case["severity"] not in AUTO_SEVERITIES):
            continue
        state = state or _virtual(case)
        if state["regulators"] == "[]":
            continue
        pending = [item for item in deadlines(case, state, gate_history(case["id"])) if item["status"] in {"running", "due_soon", "overdue"}]
        if pending:
            nearest = min(pending, key=lambda item: item["due_at"])
            items.append({"case_id": case["id"], "reference": case["reference"], "title": case["title"], "title_en": case["title_en"], **nearest})
    items.sort(key=lambda item: item["due_at"])
    return jsonify({"items": items, "now": iso_now(), "truncated": truncated})


def check_regulatory_deadlines(now=None) -> int:
    """Bell notifications for regulatory deadlines of open cases: once when a step is due soon and once when it is
    overdue, to the case's people and the team's managers. The deadline's due time is part of the once-only key, so a
    moved clock or a changed team deadline notifies again for the new time."""
    from .autopsy_workspace import approved_cases_sql
    from .notifications import deadline_sweep_failed

    now = now or utc_now()
    sent = 0
    # A case still waiting for approval (or refused it) is not being worked: its deadlines send no reminders yet.
    rows = (
        get_db()
        .execute(
            f"SELECT * FROM incident_cases WHERE archived_at IS NULL AND status NOT IN {SQL_NO_NEW_WORK} AND {approved_cases_sql('incident_cases')} ORDER BY id"  # nosec B608  # fixed SQL fragments
        )
        .fetchall()
    )
    teams: dict[int, dict[str, Any]] = {}
    for case in rows:
        try:
            sent += _regulatory_notify(case, now, teams)
        except Exception as exc:
            # One case whose deadlines cannot be computed (a clock or a deadline past the last date) must not stop the
            # sweep for every other case, nor the worker that runs it before its jobs. Each notification is written in
            # its own transaction, so none is left half-written; the next sweep tries the case again.
            deadline_sweep_failed(case["id"], exc)
    return sent


def _regulatory_notify(case: sqlite3.Row, now, teams: dict[int, dict[str, Any]]) -> int:
    """One case's regulatory deadline notifications, each in its own transaction."""
    from .notifications import case_people, managers, notify

    sent = 0
    workspace = int(case["workspace_id"])
    team = teams.setdefault(workspace, settings(workspace))
    state: Any = _state(case["id"])
    if state is None and (not team["regulators"] or case["severity"] not in AUTO_SEVERITIES):
        return 0
    state = state or _virtual(case)
    if state["regulators"] == "[]":
        return 0
    for item in deadlines(case, state, gate_history(case["id"]), now):
        kind = {"due_soon": "regulatory_due_soon", "overdue": "regulatory_overdue"}.get(item["status"])
        if kind is None:
            continue
        key = f"{kind}:{case['id']}:{item['regulator']}:{item['step']}:{item['due_at']}"
        with transaction():
            sent += notify(
                case_people(int(case["id"])) + managers(workspace),
                kind,
                workspace=workspace,
                case_id=int(case["id"]),
                dedup_key=key,
                detail={"regulator": item["regulator"], "step": item["step"], "due_at": item["due_at"]},
            )
    return sent


def report_view(case) -> dict[str, Any]:
    """The compliance part of a report snapshot, as the case shows it now."""
    view = case_view(case, _current(case))
    return {key: view[key] for key in ("regulators", "controls", "clock_started_at", "clock_basis", "figures", "gates", "deadlines")}
