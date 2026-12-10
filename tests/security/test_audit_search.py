"""Audit search preserves workspace and case metadata boundaries."""

import pytest

from socify.audit import record_audit
from tests.integration.test_workspace import request_case


def test_case_search_and_facets_do_not_disclose_other_workspaces_or_hidden_titles(app, client, login_as, database, user_ids):
    app.config.update(REQUIRE_CASE_APPROVAL=False, REQUIRE_INVESTIGATION_SELECTION=False)
    login_as("soc_manager")
    case = request_case(client, "Private identity investigation")
    second = request_case(client, "Second private investigation")
    reference = client.get(f"/api/cases/{case}").json["reference"]
    record_audit(database, "review", "case", case, details={"decision": "approved"}, actor=user_ids["soc_manager"], workspace=1)
    # Rows about the case under other resource names: its autopsy record, its compliance gates, an assigned task, and a
    # selection that also names a case the auditor will never open.
    manager = user_ids["soc_manager"]
    record_audit(database, "scope-probe", "autopsy_case", case, details={}, actor=manager, workspace=1)
    record_audit(database, "scope-probe", "case_compliance", case, details={}, actor=manager, workspace=1)
    record_audit(database, "scope-probe", "team_logs", 77, details={"status": "completed", "case_id": case}, actor=manager, workspace=1)
    record_audit(database, "scope-probe", "investigation", case, details={"case_ids": [case, second]}, actor=manager, workspace=1)
    other = database.execute("INSERT INTO workspaces(public_id,name,created_at) VALUES ('audit-other','Other','2026-11-02T00:00:00Z')").lastrowid
    record_audit(database, "foreign-only", "foreign-resource", 99, details={"note": "Private identity investigation"}, workspace=other)
    found = client.get("/api/audit", query_string={"q": reference, "action": "review", "resource": "case", "result": "success"}).json
    assert found["total"] == 1
    assert found["items"][0]["resource_reference"] == reference
    assert found["items"][0]["resource_title"] == "Private identity investigation"
    assert "foreign-only" not in found["filters"]["actions"]
    assert "foreign-resource" not in found["filters"]["resources"]
    login_as("auditor")
    assert client.get("/api/audit", query_string={"q": "Private identity investigation"}).json["total"] == 0
    # A row about a case the auditor cannot open is not listed at all, so no case reference or title can show.
    assert client.get("/api/audit?action=review&resource=case").json["items"] == []
    assert client.get("/api/audit?action=scope-probe").json["items"] == []
    login_as("soc_manager")
    assert client.post(f"/api/cases/{case}/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    login_as("auditor")
    assert client.get("/api/audit", query_string={"q": reference, "action": "review"}).json["total"] == 1
    # Now a member: every row about the case shows, but not the selection that also names the second case.
    shown = {row["resource_type"] for row in client.get("/api/audit?action=scope-probe").json["items"]}
    assert shown == {"autopsy_case", "case_compliance", "team_logs"}
    login_as("analyst")
    assert client.get("/api/audit", query_string={"q": reference}).status_code == 403


def test_audit_search_literal_text_results_and_pagination(client, login_as, database):
    login_as("admin")
    identifiers = [
        record_audit(database, "audit-probe", "retained", index, result="denied" if index == 1 else "success", details={"note": note}, workspace=1)
        for index, note in enumerate(["75% ready", "key_one", "ordinary record"])
    ]
    for query, expected in [("%", identifiers[0]), ("_", identifiers[1])]:
        data = client.get("/api/audit", query_string={"q": query, "action": "audit-probe"}).json
        assert data["total"] == 1 and data["items"][0]["id"] == expected
    assert client.get("/api/audit", query_string={"q": "%' OR 1=1 --"}).json["total"] == 0
    assert client.get("/api/audit?action=audit-probe&result=denied").json["total"] == 1
    first = client.get("/api/audit?action=audit-probe&page_size=2").json
    second = client.get("/api/audit?action=audit-probe&page_size=2&page=2").json
    assert first["total"] == second["total"] == 3
    assert [row["id"] for row in first["items"] + second["items"]] == list(reversed(identifiers))
    assert client.get("/api/audit?action=audit-probe&page=3&page_size=2").json["items"] == []


@pytest.mark.parametrize(
    "query,status,code",
    [
        ({"q": "x" * 201}, 422, "INVALID_FILTER"),
        ({"action": "x" * 101}, 422, "INVALID_FILTER"),
        ({"resource": "x" * 101}, 422, "INVALID_FILTER"),
        ({"result": "x" * 101}, 422, "INVALID_FILTER"),
        # A page number past the last page anyone could reach, or one too long to read as a number, is refused as bad
        # paging, the same answer every paged list gives.
        ({"page": str(2**64)}, 422, "INVALID_PAGINATION"),
        ({"page": "9" * 5000}, 422, "INVALID_PAGINATION"),
    ],
)
def test_audit_query_rejects_oversized_filters(client, login_as, query, status, code):
    login_as("admin")
    response = client.get("/api/audit", query_string=query)
    assert response.status_code == status and response.json["error"]["code"] == code
