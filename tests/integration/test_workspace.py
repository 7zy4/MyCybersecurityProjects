import json

import pytest

from socify import create_app
from socify.autopsy_worker import job_authorized
from socify.db import get_db
from tests.conftest import issue_session, refusal
from tests.integration.test_soc_workbench import alert


@pytest.fixture
def v4(app):
    app.config.update(REQUIRE_CASE_APPROVAL=True, REQUIRE_INVESTIGATION_SELECTION=True)
    return app


def request_case(client, title="Retained incident"):
    response = client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Establish facts from retained evidence"})
    assert response.status_code == 201, response.json
    return response.json["id"]


def approve(client, case):
    response = client.post(f"/api/cases/{case}/approval", json={"decision": "approved", "version": 1, "reason": "Authorized investigation scope"})
    assert response.status_code == 200, response.json


def select(client, ids):
    return client.post("/api/investigation-selection", json={"case_ids": ids})


@pytest.mark.parametrize(
    "suffix,method,body",
    [
        ("/logs", "get", None),
        ("/records", "get", None),
        ("/samples", "get", None),
        ("/custody", "get", None),
        ("/chronology", "get", None),
        ("/records/asset", "post", {"name": "Premature work"}),
        ("/reports", "post", {"version": 1, "profile": "full"}),
        ("/imports", "post", {"filename": "test.json", "content": "[]"}),
        ("/transitions", "post", {"version": 1, "status": "open", "reason": "too early"}),
    ],
)
def test_unapproved_cases_cannot_be_worked_even_by_manager(v4, client, login_as, suffix, method, body):
    login_as("soc_manager")
    case = request_case(client)
    assert client.get(f"/api/cases/{case}").json["approval"]["state"] == "pending"
    response = getattr(client, method)(f"/api/cases/{case}" + suffix, json=body)
    # A missing route may still be intercepted by Flask's 404, so test only real routes.
    assert response.status_code == 409, response.json
    assert response.json["error"]["code"] == "CASE_APPROVAL_REQUIRED"
    assert refusal(select(client, [case])) == (409, "CASE_APPROVAL_REQUIRED")


def test_review_permissions_conflict_rejection_and_scope(v4, client, login_as, database, user_ids):
    login_as("analyst")
    case = request_case(client)
    assert refusal(client.post(f"/api/cases/{case}/approval", json={"decision": "approved", "version": 1, "reason": "self approval"})) == (
        403,
        "PERMISSION_DENIED",
    )
    login_as("soc_manager")
    approve(client, case)
    assert refusal(client.post(f"/api/cases/{case}/approval", json={"decision": "rejected", "version": 1, "reason": "stale request"})) == (
        409,
        "REVIEW_CONFLICT",
    )
    pending = request_case(client, "Rejected request")
    assert (
        client.post(f"/api/cases/{pending}/approval", json={"decision": "rejected", "version": 1, "reason": "Insufficient intake details"}).status_code == 200
    )
    assert refusal(select(client, [pending])) == (409, "CASE_APPROVAL_REQUIRED")
    assert refusal(client.get(f"/api/cases/{case}/logs")) == (403, "CASE_SELECTION_REQUIRED")
    assert select(client, [case]).status_code == 200
    assert client.get(f"/api/cases/{case}/logs").status_code == 200
    assert refusal(client.post(f"/api/incidents/{pending}/notes", json={"body": "premature"})) == (409, "CASE_APPROVAL_REQUIRED")
    database.execute("DELETE FROM autopsy_case_members WHERE case_id=? AND user_id=?", (case, user_ids["analyst"]))
    login_as("analyst")
    assert refusal(select(client, [case])) == (404, "CASE_NOT_FOUND")


def test_two_related_cases_filter_monitoring_and_revalidate_access(v4, client, login_as, database, user_ids):
    login_as("analyst")
    cases = [request_case(client, f"Scope incident {index}") for index in range(3)]
    login_as("soc_manager")
    for case in cases:
        approve(client, case)
        alert(database, case, f"SCOPE-{case}")
    assert client.get("/api/soc/monitoring").json["total"] == 0
    assert client.get("/api/workflow/metrics").json["visible_cases"] == 0
    assert refusal(select(client, cases[:2])) == (422, "CASES_NOT_RELATED")
    response = client.post(f"/api/cases/{cases[0]}/relationships", json={"related_case_id": cases[1], "reason": "Shared synthetic campaign"})
    assert response.status_code == 200
    assert refusal(select(client, cases)) == (422, "INVALID_SELECTION")
    assert refusal(select(client, [cases[0], cases[0]])) == (422, "INVALID_SELECTION")
    assert select(client, cases[:2]).status_code == 200
    data = client.get("/api/soc/monitoring").json
    assert data["total"] == 2 and sum(data["counts"].values()) == 2
    assert {row["case_id"] for row in data["items"]} == set(cases[:2])
    assert client.get("/api/workflow/metrics").json["visible_cases"] == 2
    assert refusal(client.get(f"/api/cases/{cases[2]}/logs")) == (403, "CASE_SELECTION_REQUIRED")
    assert client.get(f"/api/cases/{cases[2]}").json["counts"] == {}
    login_as("analyst")
    assert select(client, cases[:2]).status_code == 200
    database.execute("DELETE FROM autopsy_case_members WHERE case_id=? AND user_id=?", (cases[1], user_ids["analyst"]))
    assert client.get("/api/investigation-selection").json["case_ids"] == []
    assert client.get("/api/soc/monitoring").json["total"] == 0


@pytest.mark.parametrize("value", [[], [True], [0], [2**64], ["1"], [1, 2, 3], "1", None])
def test_selection_rejects_malformed_inputs(v4, client, login_as, value):
    login_as("soc_manager")
    # A number past the 64-bit range is refused where the body is read, before the selection's own check.
    assert refusal(select(client, value)) == (422, "NUMERIC_INPUT_OUT_OF_RANGE" if value == [2**64] else "INVALID_SELECTION")


def test_demo_switch_is_explicit_restricted_rotates_and_clears_scope(v4, client, login_as, database, user_ids):
    login_as("soc_manager")
    assert client.get("/api/demo/accounts").json["enabled"] is False
    assert refusal(client.post("/api/demo/switch", json={"user_id": user_ids["analyst"]})) == (404, "DEMO_DISABLED")
    v4.config["DEMO_MODE"] = True
    database.executemany("INSERT INTO demo_accounts(user_id) VALUES (?)", [(user_ids["soc_manager"],), (user_ids["analyst"],)])
    with client.session_transaction() as browser:
        browser["investigation_cases"] = [123]
    assert len(client.get("/api/demo/accounts").json["items"]) == 2
    assert refusal(client.post("/api/demo/switch", json={"user_id": user_ids["admin"]})) == (404, "ACCOUNT_UNAVAILABLE")
    assert client.post("/api/demo/switch", json={"user_id": user_ids["analyst"]}).status_code == 200
    with client.session_transaction() as browser:
        assert browser["user_id"] == user_ids["analyst"] and "investigation_cases" not in browser and browser["session_id"]
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action='demo_account_switch'").fetchone()[0] == 1


def test_production_refuses_demo_mode(tmp_path):
    with pytest.raises(RuntimeError, match="restricted to development"):
        create_app({"ENV_NAME": "production", "DEMO_MODE": True, "DATABASE": str(tmp_path / "production.db")})


def test_pending_case_worker_and_migration_preservation(v4, client, login_as, database, user_ids):
    from socify.schema import ensure_schema

    login_as("soc_manager")
    case = request_case(client)
    with v4.app_context():
        assert job_authorized({"case_id": case, "created_by": user_ids["soc_manager"], "kind": "sample"}) is False
        ensure_schema(get_db())
    assert client.get(f"/api/cases/{case}").json["approval"]["state"] == "pending"


def test_csrf_is_required_for_selection_review_and_demo(v4, client, login_as):
    login_as("soc_manager")
    case = request_case(client)
    v4.config["WTF_CSRF_ENABLED"] = True
    for path, body in [
        ("/api/investigation-selection", {"case_ids": [case]}),
        (f"/api/cases/{case}/approval", {"decision": "approved", "version": 1, "reason": "reviewed"}),
        ("/api/demo/switch", {"user_id": 1}),
    ]:
        assert refusal(client.post(path, json=body)) == (400, "CSRF_VALIDATION_FAILED")


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"decision": []}, "INVALID_REVIEW"),
        ({"decision": None}, "INVALID_REVIEW"),
        ({"version": True}, "INVALID_REVIEW"),
        ({"reason": 0}, "INVALID_REVIEW"),
        ({"reason": "x" * 1001}, "INVALID_REVIEW"),
        ({"reason": "bad\ud800text"}, "INVALID_TEXT_ENCODING"),
        ({"reason": "bad\x00text"}, "INVALID_REVIEW"),
        ({"extra": "unsupported"}, "UNKNOWN_FIELDS"),
    ],
)
def test_review_input_errors_do_not_change_request(v4, client, login_as, change, code):
    login_as("soc_manager")
    case = request_case(client)
    response = client.post(f"/api/cases/{case}/approval", json={"decision": "approved", "version": 1, "reason": "Authorized request", **change})
    assert refusal(response) == (422, code)
    assert client.get(f"/api/cases/{case}").json["approval"]["state"] == "pending"


def test_missing_review_fails_closed_and_restart_does_not_approve_it(v4, client, login_as, database):
    from socify.schema import ensure_schema

    login_as("soc_manager")
    case = request_case(client)
    database.execute("DELETE FROM case_approvals WHERE case_id=?", (case,))
    with v4.app_context():
        ensure_schema(get_db())
    assert refusal(client.get(f"/api/cases/{case}/logs")) == (409, "CASE_APPROVAL_REQUIRED")
    assert refusal(client.post(f"/api/cases/{case}/approval", json={"decision": "approved", "version": 1, "reason": "Must have an intake record"})) == (
        409,
        "REVIEW_CONFLICT",
    )


def test_concurrent_decisions_have_one_winner(v4, client, login_as, user_ids, database):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    login_as("analyst")
    case = request_case(client)
    login_as("soc_manager")
    barrier = Barrier(2)

    def review(decision):
        browser = v4.test_client()
        with browser.session_transaction() as state:
            state.update(user_id=user_ids["soc_manager"], workspace_id=1, session_id=issue_session(v4, user_ids["soc_manager"]))
        barrier.wait(timeout=5)
        return browser.post(f"/api/cases/{case}/approval", json={"decision": decision, "version": 1, "reason": "Concurrent manager decision"}).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(review, ["approved", "rejected"]))
    assert sorted(results) == [200, 409]
    assert database.execute("SELECT COUNT(*) FROM case_history WHERE case_id=? AND action IN ('case_approved','case_rejected')", (case,)).fetchone()[0] == 1


def test_body_based_team_assignment_cannot_bypass_approval_or_selection(v4, client, login_as, user_ids):
    login_as("analyst")
    case = request_case(client)
    other = request_case(client, "Different work scope")
    login_as("soc_manager")
    body = {"job_id": 1, "case_id": case, "assignee": user_ids["analyst"], "instructions": "Cannot begin before review"}
    assert refusal(client.post("/api/team/assignments", json=body)) == (409, "CASE_APPROVAL_REQUIRED")
    approve(client, case)
    assert refusal(client.post("/api/team/assignments", json=body)) == (403, "CASE_SELECTION_REQUIRED")
    assert select(client, [case]).status_code == 200
    job = client.post(f"/api/cases/{case}/imports", json={"filename": "task.json", "content": '[{"title":"Scoped work item"}]'}).json["id"]
    assert client.post("/api/team/assignments", json={**body, "job_id": job}).status_code == 201
    assert len(client.get("/api/team").json["assignments"]) == 1
    approve(client, other)
    assert select(client, [other]).status_code == 200
    assert client.get("/api/team").json["assignments"] == []


def test_relationship_and_selection_cannot_cross_tenants(v4, client, login_as, database):
    login_as("analyst")
    first, other = request_case(client, "Tenant one"), request_case(client, "Other tenant")
    login_as("soc_manager")
    approve(client, first)
    approve(client, other)
    tenant = database.execute(
        "INSERT INTO workspaces(public_id,name,created_at) VALUES ('v4-private-tenant','Other workspace','2026-10-27T00:00:00Z')"
    ).lastrowid
    database.execute("UPDATE incident_cases SET workspace_id=? WHERE id=?", (tenant, other))
    assert refusal(client.post(f"/api/cases/{first}/relationships", json={"related_case_id": other, "reason": "Cannot connect workspaces"})) == (
        404,
        "CASE_NOT_FOUND",
    )
    assert refusal(select(client, [first, other])) == (404, "CASE_NOT_FOUND")
    assert refusal(client.post(f"/api/cases/{first}/relationships", json={"related_case_id": first, "reason": "Self link invalid"})) == (
        422,
        "INVALID_RELATIONSHIP",
    )
    assert refusal(client.post(f"/api/cases/{first}/relationships", json={"related_case_id": other, "reason": "bad\ud800text"})) == (
        422,
        "INVALID_TEXT_ENCODING",
    )


def test_selected_case_still_respects_restricted_imports(v4, client, login_as, database, user_ids):
    login_as("analyst")
    case = request_case(client)
    login_as("soc_manager")
    approve(client, case)
    assert select(client, [case]).status_code == 200
    job = client.post(f"/api/cases/{case}/imports", json={"filename": "private.json", "content": '[{"title":"RESTRICTED-LOG","source_ip":"192.0.2.77"}]'}).json[
        "id"
    ]
    assert client.put(f"/api/cases/{case}/imports/{job}/access", json={"restricted": True, "members": [], "reason": "Restricted subset"}).status_code == 200
    alert(database, case, "PRIVATE-BATCH-ALERT")
    login_as("analyst")
    assert select(client, [case]).status_code == 200
    assert client.get(f"/api/cases/{case}").json["full_case_access"] is False
    assert client.get(f"/api/cases/{case}/logs?q=RESTRICTED-LOG").json["total"] == 0
    assert client.get("/api/soc/monitoring").json["total"] == 0
    assert refusal(client.get(f"/api/cases/{case}/records")) == (403, "BATCH_SCOPE_REQUIRED")


def test_a_manager_does_not_approve_their_own_request_while_another_manager_can(v4, client, login_as, database, user_ids):
    login_as("soc_manager")
    case = request_case(client, "Manager's own request")
    refused = client.post(f"/api/cases/{case}/approval", json={"decision": "approved", "version": 1, "reason": "Authorized investigation scope"})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "CASE_SELF_REVIEW"
    pending = client.get(f"/api/cases/{case}").json
    assert pending["approval"]["state"] == "pending"
    # The case page tells the requester that another manager approves it instead of offering an approval that fails.
    assert pending["can_review_request"] is True and pending["own_request_awaits_review"] is True
    # Another manager approves it.
    login_as("admin")
    assert client.get(f"/api/cases/{case}").json["own_request_awaits_review"] is False
    approve(client, case)
    # With no other active manager in the team, the manager may go on, and the record says it was their own request.
    login_as("soc_manager")
    single = request_case(client, "Single-manager team request")
    database.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_ids["admin"],))
    assert client.get(f"/api/cases/{single}").json["own_request_awaits_review"] is False
    approve(client, single)
    custody = database.execute("SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'case_approved'", (single,)).fetchone()[0]
    audit = database.execute("SELECT details FROM security_audit_logs WHERE action = 'review' AND resource_id = ?", (str(single),)).fetchone()[0]
    assert json.loads(custody)["self_approved"] is True and json.loads(audit)["self_approved"] is True
    # Withdrawing one's own request by rejecting it needs nobody else.
    database.execute("UPDATE users SET is_active = 1 WHERE id = ?", (user_ids["admin"],))
    withdrawn = request_case(client, "Withdrawn request")
    assert client.post(f"/api/cases/{withdrawn}/approval", json={"decision": "rejected", "version": 1, "reason": "Opened by mistake"}).status_code == 200


@pytest.mark.parametrize("route", ["/api/cases/{case}/transitions", "/api/incidents/{case}/transitions"])
def test_a_case_waiting_for_or_refused_approval_can_be_cancelled_and_nothing_else(v4, client, login_as, route):
    login_as("analyst")
    pending, refused = request_case(client, "Pending request"), request_case(client, "Refused request")
    login_as("soc_manager")
    assert client.post(f"/api/cases/{refused}/approval", json={"decision": "rejected", "version": 1, "reason": "Outside our scope"}).status_code == 200
    login_as("analyst")
    for case in (pending, refused):
        version = client.get(f"/api/cases/{case}").json["version"]
        moved = client.post(route.format(case=case), json={"version": version, "status": "investigating", "reason": "Starting early"})
        assert moved.status_code == 409 and moved.json["error"]["code"] == "CASE_APPROVAL_REQUIRED"
        cancelled = client.post(route.format(case=case), json={"version": version, "status": "cancelled", "reason": "No longer needed"})
        assert cancelled.status_code == 200, cancelled.json
        assert client.get(f"/api/cases/{case}").json["status"] == "cancelled"


def test_an_approved_case_still_needs_selecting_before_it_moves(v4, client, login_as):
    login_as("analyst")
    case = request_case(client)
    login_as("soc_manager")
    approve(client, case)
    login_as("analyst")
    version = client.get(f"/api/cases/{case}").json["version"]
    moved = client.post(f"/api/cases/{case}/transitions", json={"version": version, "status": "investigating", "reason": "Starting work"})
    assert moved.status_code == 403 and moved.json["error"]["code"] == "CASE_SELECTION_REQUIRED"
    assert select(client, [case]).status_code == 200
    assert client.post(f"/api/cases/{case}/transitions", json={"version": version, "status": "investigating", "reason": "Starting work"}).status_code == 200


def test_a_refused_request_can_be_made_again_with_a_reason(v4, client, login_as, database):
    login_as("analyst")
    case = request_case(client)
    early = client.post(f"/api/cases/{case}/approval/request", json={"version": 1, "reason": "Asking twice"})
    assert early.status_code == 409 and early.json["error"]["code"] == "REVIEW_CONFLICT"
    login_as("soc_manager")
    assert client.post(f"/api/cases/{case}/approval", json={"decision": "rejected", "version": 1, "reason": "Scope missing"}).status_code == 200
    login_as("analyst")
    stale = client.post(f"/api/cases/{case}/approval/request", json={"version": 1, "reason": "Scope added"})
    assert stale.status_code == 409 and stale.json["error"]["code"] == "REVIEW_CONFLICT"
    assert refusal(client.post(f"/api/cases/{case}/approval/request", json={"version": 2, "reason": "x"})) == (422, "INVALID_REVIEW")
    again = client.post(f"/api/cases/{case}/approval/request", json={"version": 2, "reason": "Scope added to the objective"})
    assert again.status_code == 200, again.json
    assert (again.json["state"], again.json["version"], again.json["reviewed_by"], again.json["reason"]) == ("pending", 3, None, "Scope added to the objective")
    history = database.execute(
        "SELECT previous_value, new_value FROM case_history WHERE case_id = ? AND action = 'case_approval_requested'", (case,)
    ).fetchone()
    assert [json.loads(value) for value in history] == ["rejected", "pending"]
    login_as("soc_manager")
    assert client.post(f"/api/cases/{case}/approval", json={"decision": "approved", "version": 3, "reason": "Scope now clear"}).status_code == 200


def test_a_slow_request_answered_after_a_new_selection_does_not_undo_it(app, client):
    """The browser keeps the session cookie of whichever response reaches it last. A request that started before the
    selection changed and is answered after it carries the older session; it must not hand that session back."""
    from http.cookies import SimpleCookie
    from threading import Event, Thread

    from flask import request, request_started

    from tests.conftest import DEMO_LOGIN_VALUE

    # Signed in as a person is, so the session is a permanent one (socify.auth._start_session).
    assert client.post("/api/auth/login", json={"email": "manager@socify.local", "password": DEMO_LOGIN_VALUE}).status_code == 200
    case = request_case(client)
    before = client.get_cookie("session").value
    slow = app.test_client()
    slow.set_cookie("session", before)
    holding, release = Event(), Event()

    def hold(sender, **extra):
        # Runs once the slow request's session has been read from the older cookie, before its view does any work.
        if request.path == "/api/cases" and request.method == "GET":
            holding.set()
            release.wait(10)

    answers = {}
    with request_started.connected_to(hold, app):
        reader = Thread(target=lambda: answers.update(slow=slow.get("/api/cases")))
        reader.start()
        assert holding.wait(10)
        assert select(client, [case]).status_code == 200
        release.set()
        reader.join(10)
    assert answers["slow"].status_code == 200
    for header in answers["slow"].headers.getlist("Set-Cookie"):
        cookie = SimpleCookie(header)
        if "session" in cookie:
            client.set_cookie("session", cookie["session"].value)
    assert client.get("/api/investigation-selection").json["case_ids"] == [case]
