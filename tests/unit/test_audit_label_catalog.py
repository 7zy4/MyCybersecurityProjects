"""Every audit action, resource and detail key, and every custody and case-history event the server records (the
application, and the operator scripts that write to the same audit log), has a label in the interface's audit
catalogue (static/app.js) with an English translation, so the audit log, the custody chain and a case's activity never
show a raw internal key."""

import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Calls whose arguments name an audit action, resource or event: (function name, path part or None) -> argument
# positions. ``_trail`` exists twice with different signatures (compliance: case, event, details; containment: case,
# action id, event, details).
EVENT_ARGUMENTS = {
    ("record_audit", None): (1, 2),
    ("custody", None): (1,),
    ("_history", None): (2,),
    ("_trail", "compliance.py"): (1,),
    ("_trail", "containment"): (2,),
}
DETAIL_ARGUMENTS = {
    ("record_audit", None): (5,),
    ("custody", None): (2,),
    ("_trail", "compliance.py"): (2,),
    ("_trail", "containment"): (3,),
}

# Events whose name is built at run time, with every value the code can produce. A new dynamic site fails the test
# until it is listed here with its values.
DYNAMIC = {
    ("ai_triage.py", "f\"ai_triage_{data['decision']}\""): {"ai_triage_accepted", "ai_triage_dismissed"},
    ("ai_triage.py", "row['subject_type']"): {"intake_alert", "case"},
    ("autopsy_domain.py", "action"): set(),  # custody() itself, mirroring its caller's literal event.
    ("compliance.py", "event"): set(),  # compliance _trail() itself.
    ("__init__.py", "event"): set(),  # containment _trail() itself.
    ("autopsy_reports.py", "'job_' + action"): {"job_cancel", "job_retry"},
    ("autopsy_workspace.py", "'case_' + data['decision']"): {"case_approved", "case_rejected"},
    ("__init__.py", "f'containment_{target}'"): {"containment_approved", "containment_rejected"},
    ("__init__.py", "f'containment_{done}'"): {"containment_succeeded", "containment_rolled_back"},
    ("__init__.py", "f'containment_{operation}_queued'"): {"containment_execute_queued", "containment_rollback_queued"},
    ("__init__.py", "f'containment_{state}'"): {
        "containment_succeeded",
        "containment_failed",
        "containment_outcome_unknown",
        "containment_rolled_back",
        "containment_rollback_failed",
    },
    ("__init__.py", "f'containment_{failed_state}'"): {"containment_failed", "containment_rollback_failed"},
    # socify.auth.record_rejected_credential: the resource a wrong ingest credential was sent to (CREDENTIAL_RESOURCES).
    ("auth.py", "resource"): {"intake_integration", "source", "api_token"},
    ("cases.py", "case_id"): set(),  # the case id argument of _history, not an event name
    ("teams.py", "case['id']"): set(),
    ("teams.py", "row['case_id']"): set(),
    ("autopsy_api.py", "case_id"): set(),
    ("autopsy_reports.py", "case_id"): set(),
    ("autopsy_workspace.py", "case_id"): set(),
}

# Detail keys added outside a literal ``details={...}``: socify.audit (API token), socify.mssp.revoke (with the open
# work a provider revoke leaves, socify.teams.member_open_work) and socify.teams.deactivate_member.
EXTRA_DETAIL_KEYS = {
    "api_token_id",
    "origin",
    "reason",
    "grants_revoked",
    "handoff_to",
    "cases",
    "user_id",
    "grant_id",
    "open_work",
    "open_cases",
    "open_tasks",
    "open_assignments",
    "open_corrective",
    "open_escalations",
    # socify.mssp.retire_delegate_setup (what a linked account set up, ended with its grant), the credential events
    # (password change, MFA removal or reset, role change, deactivation: what ended with them) and
    # socify.auth.revoke_session (whose session ended).
    "invitations_withdrawn",
    "integrations_disabled",
    "ingest_keys_withdrawn",
    "sessions_ended",
    "session_user_id",
    "linked",
    # scripts.bootstrap_team.reset_password (the server-side password reset: the API tokens it revoked; who ran it is
    # its origin, listed above).
    "tokens",
    # scripts.bootstrap_team.reset_mfa (whether the account had MFA on), the sign-in and MFA removal (how the person
    # verified, socify.auth), the wrong-credential records (the state of the endpoint the credential was sent to) and a
    # capsule restore (how many control characters its event text had replaced, socify.autopsy_capsules).
    "mfa_enabled",
    "method",
    "state",
    "characters_replaced",
}
# The code that writes audit entries: the application and the operator scripts run on the server.
SCANNED = ("socify", "scripts")
# Enumerated detail values the audit page shows as words.
DETAIL_VALUES = {
    "client",
    "provider",
    "local_server_administrator",
    "approved",
    "accepted",
    "dismissed",
    "rejected",
    "success",
    "denied",
    "failure",
    "error",
    # How the person verified (method), and the state of a source or integration a wrong credential was sent to.
    "totp",
    "recovery_code",
    "paused",
    "retired",
    "disabled",
    # What a source's connection check found (the status it records): a local source ready to import, an allowed
    # address not yet called, a source not set up for pulling, a type the check does not cover.
    "connected",
    "ready",
    "not_configured",
    "unsupported",
}


def _matches(call: ast.Call, path: Path, table: dict) -> tuple[int, ...]:
    name = getattr(call.func, "id", getattr(call.func, "attr", None))
    for (function, part), positions in table.items():
        if name == function and (part is None or part in str(path)):
            return positions
    return ()


def _named_details(tree: ast.Module) -> dict[ast.AST, dict[str, set[str]]]:
    """For each function, the detail keys a local name is given before it is passed as the details: the keys of a
    dictionary literal assigned to it (``details = {...}``) and of ``details["key"] = ...``. The calls inside a function
    are mapped to its names (an inner function's own names win)."""
    names_by_call: dict[ast.AST, dict[str, set[str]]] = {}
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        names: dict[str, set[str]] = {}
        for node in ast.walk(function):
            if isinstance(node, ast.Assign | ast.AnnAssign):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and isinstance(node.value, ast.Dict):
                        names.setdefault(target.id, set()).update(
                            key.value for key in node.value.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)
                        )
                    elif (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)
                    ):
                        names.setdefault(target.value.id, set()).add(target.slice.value)
        for node in ast.walk(function):
            if isinstance(node, ast.Call):
                names_by_call[node] = names
    return names_by_call


def _scan():
    events, keys, unknown = set(), set(EXTRA_DETAIL_KEYS), []
    for path in sorted(path for folder in SCANNED for path in (ROOT / folder).rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        named = _named_details(tree)
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            for position in _matches(call, path, EVENT_ARGUMENTS):
                if len(call.args) <= position:
                    continue
                argument = call.args[position]
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    events.add(argument.value)
                    continue
                site = (path.name, ast.unparse(argument))
                if site in DYNAMIC:
                    events |= DYNAMIC[site]
                else:
                    unknown.append(f"{path.relative_to(ROOT)}:{call.lineno} {site[1]}")
            candidates = [keyword.value for keyword in call.keywords if keyword.arg == "details"]
            candidates += [call.args[position] for position in _matches(call, path, DETAIL_ARGUMENTS) if len(call.args) > position]
            for candidate in candidates:
                if isinstance(candidate, ast.Dict):
                    keys |= {key.value for key in candidate.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)}
                elif isinstance(candidate, ast.Name):
                    # A dictionary built in a name and then passed (an enrichment request's ``details = {...}``).
                    keys |= named.get(call, {}).get(candidate.id, set())
    return events, keys, unknown


def _catalogs():
    app = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    labels = json.JSONDecoder().raw_decode(app.split("const auditLabels = ", 1)[1])[0]
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    english = json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]
    return labels, english


def test_every_recorded_event_and_detail_key_has_a_label():
    events, keys, unknown = _scan()
    assert not unknown, "Event names built at run time need their values listed in DYNAMIC:\n" + "\n".join(unknown)
    assert len(events) > 150, len(events)  # the scan really found the server's events
    # ...and the operator scripts': team creation and the server-side password reset (scripts.bootstrap_team).
    assert {"bootstrap", "organization", "password_reset"} <= events
    # ...and the keys of a dictionary built in a name before it is passed: an enrichment request's values and lookups.
    assert {"values", "lookups", "providers"} <= keys
    labels, _ = _catalogs()
    missing = sorted((events | keys | DETAIL_VALUES) - labels.keys())
    assert not missing, "Missing audit labels in static/app.js auditLabels:\n" + "\n".join(missing)


def _origin_values() -> set[str]:
    """Every value the code records as the ``origin`` detail (who initiated a change): a literal ``"origin": "..."`` in a
    dictionary, a literal ``origin="..."`` argument, and the literal default of a parameter named ``origin``. Only
    values written as a key are kept: the audit page words those and shows any other text (a YARA pack's free-text
    origin in the demo script) as it is."""
    values: set[str] = set()
    for path in sorted(path for folder in SCANNED for path in (ROOT / folder).rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            pairs: list[tuple[object, ast.AST]] = []
            if isinstance(node, ast.Dict):
                pairs = [(key.value, value) for key, value in zip(node.keys, node.values, strict=True) if isinstance(key, ast.Constant)]
            elif isinstance(node, ast.Call):
                pairs = [(keyword.arg, keyword.value) for keyword in node.keywords]
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                arguments = node.args
                pairs = [(argument.arg, default) for argument, default in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True) if default]
                pairs += [(argument.arg, default) for argument, default in zip(arguments.args[::-1], arguments.defaults[::-1], strict=False)]
            values |= {value.value for key, value in pairs if key == "origin" and isinstance(value, ast.Constant) and isinstance(value.value, str)}
    return {value for value in values if re.fullmatch(r"[a-z][a-z0-9_]*", value)}


def test_every_recorded_origin_reads_as_words():
    origins = _origin_values()
    # The scan really found the MSSP revokes, the upgrade retirements and the server-side password reset.
    assert {"provider", "client", "member_deactivated", "upgrade", "local_server_administrator"} <= origins, origins
    labels, _ = _catalogs()
    assert not sorted(origins - labels.keys()), sorted(origins - labels.keys())


def test_every_audit_label_is_arabic_with_an_english_translation():
    labels, english = _catalogs()
    for key, value in labels.items():
        assert re.fullmatch(r"[a-z][a-z0-9_]*", key), key
        assert re.search(r"[؀-ۿ]", value), (key, value)
        assert value in english, (key, value)
        assert not re.search(r"[؀-ۿ]", english[value]), (key, english[value])
        assert "_" not in english[value], (key, english[value])


def test_audit_page_custody_and_case_activity_use_the_catalogue():
    app = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    autopsy = (ROOT / "static" / "autopsy.js").read_text(encoding="utf-8")
    assert "const label = auditLabel;" in app
    # Recorded report values (template, language, sharing profile, regulator, step) read as the case activity reads them:
    # the demo's audit page once showed "sama_formal" for a regulatory report.
    assert "autopsyReportValue(key, value)" in app
    reports = (ROOT / "static" / "autopsy_reports.js").read_text(encoding="utf-8")
    for value in ("investigation", "executive_brief", "nca_notification", "sama_formal", "full", "metadata_only_v1"):
        assert f"{value}: SOCifyLocale.text(" in reports, value
    assert autopsy.count("auditLabel(row.action)") == 2


def test_a_records_author_and_last_editor_fields_read_as_words_in_a_report():
    # The report preview hides a record's own identity fields inside that record, and shows them wherever else a report
    # holds them: each has its words there, or it reads as the bare key with spaces ("updated by") in either language.
    reports = (ROOT / "static" / "autopsy_reports.js").read_text(encoding="utf-8")
    for key, words in (("created_by", "معرف المؤلف"), ("updated_by", "معرف آخر محرر")):
        assert f'  {key}: SOCifyLocale.text("{words}"),' in reports, key
