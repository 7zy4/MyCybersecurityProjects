"""Review decisions must obey the same evidence and state gates as case closure."""

import json

import pytest

from socify.quick_reports import QUICK_REPORT_QUESTIONS

ANSWERS = {q["id"]: q["options"][0]["value"] for q in QUICK_REPORT_QUESTIONS}


@pytest.mark.parametrize("note", ["", "   ", None])
def test_explicitly_cleared_note_is_not_restored_when_escalating(autopsy_case, client, note):
    base = f"/api/cases/{autopsy_case}"
    assert client.put(base + "/quick-report", json={"answers": ANSWERS, "executive_note": "Withdrawn finding"}).status_code == 200
    assert client.post(base + "/quick-report/escalate", json={"answers": ANSWERS}).json["report"]["executive_note"] == "Withdrawn finding"
    response = client.post(base + "/quick-report/escalate", json={"answers": ANSWERS, "executive_note": note})
    assert response.status_code == 200 and response.json["report"]["executive_note"] == ""
    assert "Withdrawn finding" not in client.get(f"/cases/{autopsy_case}/quick-report/print").text


def test_manager_close_cannot_bypass_case_requirements(autopsy_case, client, login_as, database):
    base = f"/api/cases/{autopsy_case}"
    assert client.post(base + "/quick-report/escalate", json={"answers": ANSWERS}).status_code == 200
    login_as("soc_manager")
    before = client.get(base).json
    report = client.get(base + "/quick-report").json
    assert not report["closure"]["ready"]
    assert {entry["tab"] for entry in report["closure"]["missing"]} >= {"summary", "logs", "investigation", "response", "reports"}
    denied = client.post(base + "/quick-report/acknowledge", json={"decision": "closed", "case_version": before["version"]})
    assert denied.status_code == 409
    assert denied.json["error"]["code"] == "CASE_CLOSURE_INCOMPLETE"
    assert client.get(base).json["status"] == "escalated"
    assert client.get(base).json["version"] == before["version"]
    assert client.get(base + "/quick-report").json["report"]["manager_decision"] is None
    assert database.execute("SELECT COUNT(*) FROM case_history WHERE case_id=? AND new_value=?", (autopsy_case, '"closed"')).fetchone()[0] == 0


@pytest.mark.parametrize(
    ("status", "after"), [("new", "escalated"), ("investigating", "escalated"), ("contained", "contained"), ("awaiting_review", "awaiting_review")]
)
def test_escalating_the_quick_report_moves_the_case_only_where_the_lifecycle_allows(autopsy_case, client, database, status, after):
    base = f"/api/cases/{autopsy_case}"
    database.execute("UPDATE incident_cases SET status = ? WHERE id = ?", (status, autopsy_case))
    answer = client.post(base + "/quick-report/escalate", json={"answers": ANSWERS})
    # The report always reaches the manager; the case moves only by a step its lifecycle has, and is recorded when it does.
    assert answer.status_code == 200 and answer.json["report"]["status"] == "escalated"
    assert client.get(base).json["status"] == after
    moved = database.execute("SELECT COUNT(*) FROM case_history WHERE case_id = ? AND new_value = ?", (autopsy_case, '"escalated"')).fetchone()[0]
    assert moved == (1 if after == "escalated" else 0)


@pytest.mark.parametrize("status", ["closed", "cancelled", "false_positive"])
def test_a_case_that_takes_no_new_work_cannot_be_escalated(autopsy_case, client, database, status):
    base = f"/api/cases/{autopsy_case}"
    database.execute("UPDATE incident_cases SET status = ? WHERE id = ?", (status, autopsy_case))
    answer = client.post(base + "/quick-report/escalate", json={"answers": ANSWERS})
    assert answer.status_code == 409 and answer.json["error"]["code"] == "CASE_CLOSED"
    assert client.get(base).json["status"] == status


@pytest.mark.parametrize("action", ["save", "escalate", "approve"])
def test_stale_review_cannot_replace_newer_case_work(autopsy_case, client, login_as, action):
    base = f"/api/cases/{autopsy_case}"
    assert client.put(base + "/quick-report", json={"answers": ANSWERS, "executive_note": "First review"}).status_code == 200
    version = client.get(base).json["version"]
    assert client.put(base + "/quick-report", json={"answers": ANSWERS, "executive_note": "Newer retained assessment"}).status_code == 200
    body = {"answers": ANSWERS, "case_version": version, "executive_note": "Stale replacement"}
    if action == "approve":
        login_as("soc_manager")
        result = client.post(base + "/quick-report/acknowledge", json={"decision": "approved", "case_version": version})
    elif action == "escalate":
        result = client.post(base + "/quick-report/escalate", json=body)
    else:
        result = client.put(base + "/quick-report", json=body)
    assert result.status_code == 409
    saved = client.get(base + "/quick-report").json["report"]
    assert saved["executive_note"] == "Newer retained assessment" and saved["manager_decision"] is None


def test_review_updates_invalidate_old_snapshot_and_closed_reviews_are_read_only(autopsy_case, client, login_as, database):
    base = f"/api/cases/{autopsy_case}"
    assert client.post(base + "/quick-report/escalate", json={"answers": ANSWERS}).status_code == 200
    first = client.get(base).json["version"]
    assert client.post(base + "/quick-report/escalate", json={"answers": ANSWERS}).status_code == 200
    assert client.get(base).json["version"] > first
    login_as("soc_manager")
    second = client.get(base).json["version"]
    assert client.post(base + "/quick-report/acknowledge", json={"decision": "approved", "case_version": second}).status_code == 200
    assert client.get(base).json["version"] > second
    saved = client.get(base + "/quick-report").json["report"]
    database.execute("UPDATE incident_cases SET status='closed' WHERE id=?", (autopsy_case,))
    assert not client.get(base + "/quick-report").json["can_acknowledge_as_manager"]
    denied = client.post(base + "/quick-report/acknowledge", json={"decision": "needs_followup"})
    assert denied.status_code == 409 and denied.json["error"]["code"] == "CASE_CLOSED"
    assert client.get(base + "/quick-report").json["report"] == saved


def test_analyst_without_close_permission_cannot_close(autopsy_case, client, login_as, database, user_ids):
    base = f"/api/cases/{autopsy_case}"
    assert client.put(base + "/quick-report", json={"answers": ANSWERS}).status_code == 200
    workspace = database.execute("SELECT workspace_id FROM users WHERE id=?", (user_ids["analyst"],)).fetchone()[0]
    database.execute(
        "INSERT OR REPLACE INTO team_role_permissions(workspace_id,role,permissions) VALUES (?,?,?)",
        (workspace, "analyst", json.dumps(["cases.read", "cases.update"])),
    )
    report = client.get(base + "/quick-report").json
    assert not report["closure"]["can_close"]
    response = client.post(base + "/quick-report/acknowledge", json={"decision": "closed", "case_version": report["case_version"]})
    assert response.status_code == 403


def test_legacy_resolved_case_can_return_to_canonical_review(autopsy_case, client, login_as, database):
    base = f"/api/cases/{autopsy_case}"
    database.execute("UPDATE incident_cases SET status='resolved' WHERE id=?", (autopsy_case,))
    login_as("soc_manager")
    current = client.get(base).json
    response = client.post(
        base + "/transitions", json={"status": "awaiting_review", "version": current["version"], "reason": "Review outstanding closure requirements"}
    )
    assert response.status_code == 200 and response.json["status"] == "awaiting_review"


def test_pending_evidence_choices_do_not_satisfy_closure_requirements(autopsy_case, client, login_as):
    base = f"/api/cases/{autopsy_case}"
    pending = {
        **ANSWERS,
        "incident_classification": "undetermined_pending_evidence",
        "triage_verdict": "undetermined_pending_evidence",
        "containment_status": "not_performed_pending_evidence",
        "recommended_next_step": "collect_and_validate_evidence",
    }
    missing_before = client.get(base + "/quick-report").json["closure"]["missing"]
    assert client.put(base + "/quick-report", json={"answers": pending}).status_code == 200
    assert client.get(base + "/quick-report").json["closure"]["missing"] == missing_before
    # The manager decides a report that reached them; a saved draft is refused before any closure check.
    assert client.post(base + "/quick-report/escalate", json={}).status_code == 200
    escalated_status = client.get(base).json["status"]
    denied = client.post(base + "/quick-report/acknowledge", json={"decision": "closed", "case_version": client.get(base).json["version"]})
    assert denied.status_code == 403
    login_as("soc_manager")
    denied = client.post(base + "/quick-report/acknowledge", json={"decision": "closed", "case_version": client.get(base).json["version"]})
    assert denied.status_code == 409 and denied.json["error"]["code"] == "CASE_CLOSURE_INCOMPLETE"
    assert client.get(base).json["status"] == escalated_status


def test_pending_evidence_save_invalidates_a_previous_report_snapshot(autopsy_case, client, login_as):
    base = f"/api/cases/{autopsy_case}"
    old_version = client.get(base).json["version"]
    created = client.post(base + "/reports", json={"version": old_version})
    assert created.status_code == 202, created.json
    report_path = base + f"/reports/{created.json['id']}"
    snapshot = client.get(report_path).json
    pending = {
        **ANSWERS,
        "incident_classification": "undetermined_pending_evidence",
        "triage_verdict": "undetermined_pending_evidence",
        "containment_status": "not_performed_pending_evidence",
        "recommended_next_step": "collect_and_validate_evidence",
    }
    assert client.put(base + "/quick-report", json={"answers": pending, "case_version": old_version}).status_code == 200
    current_version = client.get(base).json["version"]
    assert current_version > old_version
    assert client.get(report_path).json["source_version"] == snapshot["source_version"] == old_version
    login_as("soc_manager")
    stale = client.post(report_path + "/approve", json={"version": current_version})
    assert stale.status_code == 409 and stale.json["error"]["code"] == "STALE_REPORT"


def test_a_manager_cannot_decide_a_quick_report_that_was_saved_but_never_escalated(autopsy_case, client, login_as, database):
    base = f"/api/cases/{autopsy_case}"
    assert client.put(base + "/quick-report", json={"answers": ANSWERS}).status_code == 200
    login_as("soc_manager")
    refused = client.post(base + "/quick-report/acknowledge", json={"decision": "approved"})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "QUICK_REPORT_NOT_ESCALATED"
    report = client.get(base + "/quick-report").json["report"]
    assert report["status"] == "draft" and report["manager_decision"] is None
    assert client.get("/api/reports/escalated").json["total"] == 0


def test_the_decision_reaches_the_person_who_prepared_the_report_and_the_one_who_escalated_it_once_each(autopsy_case, client, login_as, database, user_ids):
    base = f"/api/cases/{autopsy_case}"

    def decided(user):
        return database.execute(
            "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND case_id = ? AND kind = 'escalation_decided'", (user_ids[user], autopsy_case)
        ).fetchone()[0]

    # The analyst prepares the report; the manager sends it on and decides it: the analyst is still told.
    assert client.put(base + "/quick-report", json={"answers": ANSWERS}).status_code == 200
    login_as("soc_manager")
    assert client.post(base + "/quick-report/escalate", json={}).status_code == 200
    assert client.post(base + "/quick-report/acknowledge", json={"decision": "needs_followup"}).status_code == 200
    assert (decided("analyst"), decided("soc_manager")) == (1, 0)
    # The analyst prepares and escalates it again: one notification, not one for each part.
    login_as("analyst")
    assert client.post(base + "/quick-report/escalate", json={"answers": ANSWERS}).status_code == 200
    login_as("soc_manager")
    assert client.post(base + "/quick-report/acknowledge", json={"decision": "approved"}).status_code == 200
    assert decided("analyst") == 2


def test_the_escalated_inbox_counts_and_pages_every_report_and_lists_finished_cases_only_when_asked(client, login_as, database):
    login_as("analyst")
    cases = []
    for index in range(3):
        made = client.post("/api/cases", json={"title": f"Escalated case {index}", "reason": "alert_review", "objective": "Establish impact"})
        assert made.status_code == 201, made.json
        assert client.post(f"/api/cases/{made.json['id']}/quick-report/escalate", json={"answers": ANSWERS}).status_code == 200
        cases.append(made.json["id"])
    database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (cases[0],))
    login_as("soc_manager")
    inbox = client.get("/api/reports/escalated").json
    assert inbox["total"] == 2 and {item["case_id"] for item in inbox["items"]} == set(cases[1:])
    everything = client.get("/api/reports/escalated?include_closed=1").json
    assert everything["total"] == 3 and len(everything["items"]) == 3
    first = client.get("/api/reports/escalated?include_closed=1&page_size=2").json
    second = client.get("/api/reports/escalated?include_closed=1&page_size=2&page=2").json
    assert (first["total"], len(first["items"]), first["has_more"]) == (3, 2, True)
    assert (second["total"], len(second["items"]), second["has_more"]) == (3, 1, False)
    assert {item["case_id"] for item in first["items"] + second["items"]} == set(cases)
    for query in ("page=0", "page_size=101", "page=x"):
        refused = client.get(f"/api/reports/escalated?{query}")
        assert refused.status_code == 422 and refused.json["error"]["code"] == "INVALID_PAGINATION", query
