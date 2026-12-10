"""Malformed JSON never reaches a set lookup or an SQL binding: every API route answers a wrong shape or type with a 4xx,
never an unhandled TypeError, sqlite3 binding error or 500. The named fields are the ones that crashed before."""

import inspect
import re

import pytest
from werkzeug.routing import IntegerConverter

from tests.conftest import DEMO_LOGIN_VALUE

BAD_VALUES = [[], {}, 123, True, [[]]]
UNHASHABLE = [[], {}, [[]]]


@pytest.fixture
def connectors_declared(app, tmp_path):
    app.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": ["block_indicator", "isolate_host"]}},
        OUTBOX_DATABASE=str(tmp_path / "outbox.db"),
        AI_PROVIDER="offline",
    )
    return app


def _containment_action(client, login_as, case_id):
    login_as("soc_manager")
    client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True})
    login_as("analyst")
    created = client.post(
        f"/api/cases/{case_id}/containment",
        json={
            "action": "block_indicator",
            "connector": "edge-fw",
            "target_type": "ip",
            "target_value": "198.51.100.9",
            "reason": "Command and control address",
        },
    )
    assert created.status_code == 201, created.json
    return created.json["action"]["id"]


def _containment_body(**override):
    body = {"action": "block_indicator", "connector": "edge-fw", "target_type": "ip", "target_value": "198.51.100.10", "reason": "Command and control address"}
    return {**body, **override}


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_every_named_field_answers_a_wrong_type_with_422(connectors_declared, client, login_as, autopsy_case, bad):
    action_id = _containment_action(client, login_as, autopsy_case)
    cases = [
        ("soc_manager", "post", f"/api/cases/{autopsy_case}/compliance/gates", {"gate": bad}),
        ("soc_manager", "put", "/api/compliance/settings", {"regulators": [bad], "cloud_role": "none", "deadlines": {}}),
        ("soc_manager", "put", "/api/compliance/settings", {"regulators": [], "cloud_role": bad, "deadlines": {}}),
        ("analyst", "post", f"/api/cases/{autopsy_case}/containment", _containment_body(action=bad)),
        ("analyst", "post", f"/api/cases/{autopsy_case}/containment", _containment_body(target_type=bad)),
        ("analyst", "post", f"/api/cases/{autopsy_case}/containment", _containment_body(connector=bad)),
        ("soc_manager", "post", f"/api/containment/{action_id}/decision", {"decision": bad}),
        ("soc_manager", "post", "/api/tokens", {"name": "Fuzz token", "scopes": [bad], "expires_in_days": 30, "current_password": DEMO_LOGIN_VALUE}),
        ("soc_manager", "post", "/api/intake/integrations", {"name": "Fuzz feed", "kind": bad, "auth_mode": "hmac"}),
        ("soc_manager", "post", "/api/intake/integrations", {"name": "Fuzz feed", "kind": "generic", "auth_mode": bad}),
        ("soc_manager", "post", "/api/intake/integrations", {"name": "Fuzz feed", "kind": "generic", "auth_mode": "hmac", "auto_case": {"min_severity": bad}}),
        ("soc_manager", "post", "/api/intake/integrations", {"name": "Fuzz feed", "kind": "generic", "auth_mode": "hmac", "auto_case": {"assignee": bad}}),
        ("soc_manager", "put", "/api/ai/settings", {"enabled": True, "auto_intake_min_severity": bad, "manual_minutes": 30}),
    ]
    # 123 is a valid record id; every other value (true included) is not one.
    if type(bad) is not int:
        cases += [
            ("analyst", "post", f"/api/cases/{autopsy_case}/containment", _containment_body(record_id=bad)),
            ("analyst", "post", "/api/cases", {"title": "Fuzz case title", "event_ids": [bad]}),
            ("analyst", "post", "/api/cases", {"title": "Fuzz case title", "alert_ids": [bad]}),
        ]
    for role, method, path, body in cases:
        login_as(role)
        answer = getattr(client, method)(path, json=body)
        assert answer.status_code == 422, (path, body, answer.status_code, answer.get_json(silent=True))


def test_booleans_never_link_record_one(client, login_as):
    login_as("analyst")
    for field in ("event_ids", "alert_ids"):
        answer = client.post("/api/cases", json={"title": "Boolean link attempt", field: [True]})
        assert answer.status_code == 422 and answer.json["error"]["code"] in {"INVALID_EVENT_LINKS", "INVALID_ALERT_LINKS"}


def test_mssp_grant_role_of_the_wrong_type_is_a_422(app, client):
    from socify import mssp
    from socify.db import get_db
    from tests.conftest import create_team
    from tests.security.test_mssp_isolation import PASSWORD, _sign_in

    manager = create_team(app, "fuzz@mssp.test", "Fuzz Lead", "Fuzz Provider", PASSWORD)
    with app.app_context():
        provider = get_db().execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
        mssp.link(get_db(), provider, 1)
    _sign_in(client, app, manager, provider, "soc_manager")
    for bad in BAD_VALUES:
        answer = client.post("/api/mssp/grants", json={"tenant_workspace_id": 1, "user_id": manager, "role": bad})
        assert answer.status_code == 422, bad


# Regulatory gates: the reason and the time ----------------------------------------------------------------------------------


def _apply_nca(client, case_id):
    state = client.get(f"/api/cases/{case_id}/compliance").json
    answer = client.put(f"/api/cases/{case_id}/compliance", json={"version": state["version"], "regulators": ["nca"]})
    assert answer.status_code == 200, answer.json
    return answer.json


@pytest.mark.parametrize("occurred_at", [123, True, [], {}, 1.5])
def test_a_gate_time_that_is_not_text_is_refused_not_replaced_by_now(client, login_as, autopsy_case, database, occurred_at):
    login_as("soc_manager")
    _apply_nca(client, autopsy_case)
    answer = client.post(f"/api/cases/{autopsy_case}/compliance/gates", json={"gate": "nca_initial_notification", "occurred_at": occurred_at})
    assert answer.status_code == 422 and answer.json["error"]["code"] == "INVALID_REGULATORY_GATE"
    assert database.execute("SELECT COUNT(*) FROM regulatory_gates WHERE case_id = ?", (autopsy_case,)).fetchone()[0] == 0


def test_an_unreadable_gate_time_gets_an_arabic_message(client, login_as, autopsy_case):
    login_as("soc_manager")
    _apply_nca(client, autopsy_case)
    answer = client.post(f"/api/cases/{autopsy_case}/compliance/gates", json={"gate": "nca_initial_notification", "occurred_at": "yesterday"})
    assert answer.status_code == 422 and re.search(r"[؀-ۿ]", answer.json["error"]["message"])


@pytest.mark.parametrize("reason", [123, ["x"], {"a": 1}, True, "r" * 1001])
def test_the_compliance_reason_is_checked_even_without_a_clock_change(client, login_as, autopsy_case, database, reason):
    login_as("soc_manager")
    state = _apply_nca(client, autopsy_case)
    answer = client.put(f"/api/cases/{autopsy_case}/compliance", json={"version": state["version"], "reason": reason})
    assert answer.status_code == 422 and answer.json["error"]["code"] == "INVALID_CASE_COMPLIANCE"
    custody = database.execute(
        "SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'compliance_updated' ORDER BY id DESC LIMIT 1", (autopsy_case,)
    ).fetchone()
    assert custody is None or str(reason) not in custody[0]


# The sweep ------------------------------------------------------------------------------------------------------------------

# Routes whose effect would end the test's session or need a body other than JSON; each is covered by its own tests.
SKIPPED = {
    "/api/auth/logout",
    "/api/mssp/switch",
    "/api/mssp/return",
    "/api/profile/password",
    "/api/auth/mfa",
    "/api/auth/mfa/enroll",
    "/api/auth/mfa/verify",
}


def _keys(view) -> list[str]:
    try:
        source = inspect.getsource(inspect.unwrap(view))
    except (OSError, TypeError):
        return []
    found = re.findall(r'data(?:\.get)?\(?\[?"([a-z_]+)"', source)
    return sorted(set(found))[:20]


def test_no_api_route_crashes_on_malformed_json(connectors_declared, client, login_as, autopsy_case):
    app = connectors_declared
    failures = []
    for rule in sorted(app.url_map.iter_rules(), key=lambda item: item.rule):
        if not rule.rule.startswith("/api/") or rule.rule in SKIPPED:
            continue
        methods = sorted((rule.methods or set()) & {"POST", "PUT", "PATCH", "DELETE"})
        if not methods:
            continue
        values = {
            name: (autopsy_case if name == "case_id" else 1) if isinstance(converter, IntegerConverter) else "x" for name, converter in rule._converters.items()
        }
        path = rule.build(values, append_unknown=False)[1]
        keys = _keys(app.view_functions[rule.endpoint])
        bodies = [*BAD_VALUES, *({key: bad for key in keys} for bad in BAD_VALUES if keys)]
        for method in methods:
            for body in bodies:
                login_as("soc_manager")
                try:
                    answer = client.open(path, method=method, json=body)
                except Exception as error:  # a crash is the finding; collected so one run lists every route
                    failures.append(f"{method} {rule.rule} {body!r}: raised {type(error).__name__}: {error}")
                    continue
                if answer.status_code >= 500:
                    failures.append(f"{method} {rule.rule} {body!r}: {answer.status_code}")
    assert failures == []
