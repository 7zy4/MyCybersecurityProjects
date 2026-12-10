"""A team-level SLA policy starts every new case on the same deadline the case page, the overdue flag and the dashboards read."""

import json
from datetime import timedelta

import pytest

from socify.timeutils import iso_stamp, parse_timestamp, utc_now

AROUND_THE_CLOCK = {"mode": "24x7", "timezone": "UTC"}
MINUTES = {"critical": 30, "high": 120, "medium": 480, "low": 1440}


def _case(client, severity="high", title="Suspicious sign-in burst"):
    made = client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Establish impact and contain", "severity": severity})
    assert made.status_code == 201, made.json
    return made.json


def _policy(client, minutes=None, calendar=None):
    return client.put("/api/team/sla-policy", json={"minutes": minutes or MINUTES, "calendar": calendar or AROUND_THE_CLOCK})


def _latest_sla(database, case_id):
    row = database.execute("SELECT payload FROM autopsy_records WHERE case_id = ? AND kind = 'workflow_sla' ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
    return json.loads(row[0]) if row else None


def test_without_a_team_policy_a_case_keeps_the_fixed_due_date(client, database, login_as):
    login_as("analyst")
    assert client.get("/api/team/sla-policy").json["policy"] is None
    case = _case(client)
    assert case["sla_due_at"] and _latest_sla(database, case["id"]) is None
    assert client.get(f"/api/cases/{case['id']}/workflow").json["sla"]["configured"] is False


def test_without_a_team_policy_a_priority_change_moves_the_due_date_from_the_opening_time(client, database, login_as):
    login_as("analyst")
    case = _case(client, "medium")
    opened = parse_timestamp(database.execute("SELECT created_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0])

    def reprioritise(priority):
        current = client.get(f"/api/cases/{case['id']}").json
        changed = client.patch(f"/api/incidents/{case['id']}", json={"version": current["version"], "priority": priority})
        assert changed.status_code == 200, changed.json
        return parse_timestamp(changed.json["sla_due_at"])

    assert reprioritise("urgent") == opened + timedelta(hours=1)
    assert reprioritise("low") == opened + timedelta(hours=72)
    # A case on a policy follows its severity: the priority leaves its due date where it is.
    login_as("soc_manager")
    _policy(client)
    policy_case = _case(client, "high", "Policy case")
    due = database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (policy_case["id"],)).fetchone()[0]
    current = client.get(f"/api/cases/{policy_case['id']}").json
    assert client.patch(f"/api/incidents/{policy_case['id']}", json={"version": current["version"], "priority": "low"}).json["sla_due_at"] == due


def test_only_the_manager_sets_the_policy_and_bad_values_are_refused(client, database, login_as):
    login_as("analyst")
    assert _policy(client).status_code == 403
    assert client.get("/api/team/sla-policy").json["can_manage"] is False
    login_as("soc_manager")
    assert client.get("/api/team/sla-policy").json["can_manage"] is True
    for minutes, calendar in (
        ({"critical": 30, "high": 120, "medium": 480}, AROUND_THE_CLOCK),
        ({**MINUTES, "low": 0}, AROUND_THE_CLOCK),
        ({**MINUTES, "low": "1440"}, AROUND_THE_CLOCK),
        (MINUTES, {"mode": "business", "timezone": "Mars/Base", "weekdays": [0], "start_hour": 8, "end_hour": 16}),
        (MINUTES, {"mode": "business", "timezone": "UTC", "weekdays": [0], "start_hour": 16, "end_hour": 8}),
    ):
        refused = _policy(client, minutes, calendar)
        assert refused.status_code == 422, (minutes, calendar)
    assert client.put("/api/team/sla-policy", json={"minutes": MINUTES}).status_code == 422
    saved = _policy(client)
    assert saved.status_code == 200 and saved.json["policy"]["version"] == 1 and saved.json["policy"]["minutes"] == MINUTES
    assert _policy(client, {**MINUTES, "low": 2880}).json["policy"]["version"] == 2
    audit = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'team_sla_policy' ORDER BY id DESC"
    ).fetchone()
    assert json.loads(audit[0])["version"] == 2


def test_a_new_case_starts_on_the_policy_for_its_severity(client, database, login_as):
    login_as("soc_manager")
    assert _policy(client).status_code == 200
    login_as("analyst")
    case = _case(client, "critical")
    sla = _latest_sla(database, case["id"])
    assert sla["source"] == "team_policy" and sla["minutes"] == 30 and sla["severity_at_configuration"] == "critical"
    due = parse_timestamp(database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0])
    assert due - parse_timestamp(case["created_at"]) == timedelta(minutes=30)
    status = client.get(f"/api/cases/{case['id']}/workflow").json["sla"]
    assert status["configured"] and status["status"] == "running" and status["projected_due_at"]
    assert abs(parse_timestamp(status["projected_due_at"]) - due) < timedelta(seconds=5)


def test_a_business_calendar_projects_the_due_date_into_working_hours(client, database, login_as):
    login_as("soc_manager")
    calendar = {"mode": "business", "timezone": "Asia/Riyadh", "weekdays": [6, 0, 1, 2, 3], "start_hour": 8, "end_hour": 16, "holidays": []}
    assert _policy(client, calendar=calendar).status_code == 200
    login_as("analyst")
    case = _case(client, "medium")
    due = database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0]
    from zoneinfo import ZoneInfo

    local = parse_timestamp(due).astimezone(ZoneInfo("Asia/Riyadh"))
    # Eight working hours always end inside a Sunday to Thursday working day.
    assert local.weekday() in {6, 0, 1, 2, 3} and 8 <= local.hour + local.minute / 60 <= 16
    assert parse_timestamp(due) - parse_timestamp(case["created_at"]) >= timedelta(hours=8)


def test_a_year_long_budget_on_a_working_week_still_has_a_due_date(client, database, login_as):
    login_as("soc_manager")
    calendar = {"mode": "business", "timezone": "UTC", "weekdays": [0, 1, 2, 3, 4], "start_hour": 8, "end_hour": 16, "holidays": []}
    assert _policy(client, minutes={**MINUTES, "low": 525600}, calendar=calendar).status_code == 200
    case = _case(client, "low")
    due = database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0]
    # A year of working time on eight-hour weekdays lies more than four calendar years ahead; it is projected, never left empty.
    assert due is not None and parse_timestamp(due) - parse_timestamp(case["created_at"]) > timedelta(days=4 * 365)
    status = client.get(f"/api/cases/{case['id']}/workflow").json["sla"]
    assert status["status"] == "running" and status["projected_due_at"] == due


def test_a_case_that_takes_no_new_work_is_never_shown_as_breached(app):
    from socify.autopsy_workflow import sla_status

    policy = {"minutes": 60, "calendar": AROUND_THE_CLOCK}
    records = {"workflow_sla": [policy], "workflow_sla_action": []}
    with app.app_context():
        for state, expected in (("open", "breached"), ("cancelled", "closed"), ("false_positive", "closed"), ("closed", "closed")):
            case = {"id": 1, "status": state, "created_at": "2026-01-01T00:00:00Z", "closed_at": None}
            status = sla_status(case, retained_records=records)
            assert status["status"] == expected, state
            assert (status["notification"] is None) is (expected == "closed"), state


def test_a_severity_change_moves_a_policy_case_to_its_new_budget(client, database, login_as):
    login_as("soc_manager")
    _policy(client)
    case = _case(client, "low")
    first = database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0]
    current = client.get(f"/api/cases/{case['id']}").json
    changed = client.patch(f"/api/incidents/{case['id']}", json={"version": current["version"], "severity": "critical"})
    assert changed.status_code == 200, changed.json
    sla = _latest_sla(database, case["id"])
    assert sla["minutes"] == 30 and sla["policy_version"] == 2 and sla["source"] == "team_policy"
    assert changed.json["sla_due_at"] < first


def test_a_hand_set_case_sla_is_kept_and_pause_and_resume_move_the_due_date(client, database, login_as):
    login_as("soc_manager")
    _policy(client)
    case = _case(client, "high")
    version = client.get(f"/api/cases/{case['id']}").json["version"]
    configured = client.post(
        f"/api/cases/{case['id']}/sla", json={"version": version, "minutes": 600, "calendar": AROUND_THE_CLOCK, "reason": "Customer contract"}
    )
    assert configured.status_code == 201, configured.json
    row = database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()
    assert parse_timestamp(row[0]) - parse_timestamp(case["created_at"]) == timedelta(minutes=600)
    version = client.get(f"/api/cases/{case['id']}").json["version"]
    assert client.patch(f"/api/incidents/{case['id']}", json={"version": version, "severity": "critical"}).status_code == 200
    assert _latest_sla(database, case["id"])["minutes"] == 600
    version = client.get(f"/api/cases/{case['id']}").json["version"]
    assert client.post(f"/api/cases/{case['id']}/sla/pause", json={"version": version, "reason": "Waiting for the vendor"}).status_code == 201
    database.execute("UPDATE incident_cases SET sla_due_at = ? WHERE id = ?", ((utc_now() - timedelta(hours=1)).isoformat().replace("+00:00", "Z"), case["id"]))
    paused = client.get(f"/api/cases/{case['id']}").json
    assert paused["sla_paused_at"] and paused["overdue"] is False
    assert client.post(f"/api/cases/{case['id']}/sla/resume", json={"version": paused["version"], "reason": "Vendor answered"}).status_code == 201
    resumed = client.get(f"/api/cases/{case['id']}").json
    assert resumed["sla_paused_at"] is None and resumed["overdue"] is False and resumed["sla_due_at"] > utc_now().isoformat()


def test_a_case_past_its_budget_is_overdue_on_the_list_and_the_dashboard(client, database, login_as):
    login_as("soc_manager")
    _policy(client, {**MINUTES, "low": 1})
    case = _case(client, "low")
    past = (utc_now() - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    database.execute("UPDATE incident_cases SET created_at = ? WHERE id = ?", (past, case["id"]))
    version = client.get(f"/api/cases/{case['id']}").json["version"]
    # A manager's later change on the same calendar recomputes the due date from the case start: now in the past.
    assert (
        client.post(f"/api/cases/{case['id']}/sla", json={"version": version, "minutes": 1, "calendar": AROUND_THE_CLOCK, "reason": "Re-applied"}).status_code
        == 201
    )
    assert client.get(f"/api/cases/{case['id']}").json["overdue"] is True
    assert client.get(f"/api/cases/{case['id']}/workflow").json["sla"]["status"] == "breached"


def test_the_policy_ticks_the_first_run_step(client, login_as):
    login_as("soc_manager")
    step = next(item for item in client.get("/api/onboarding").json["items"] if item["id"] == "sla_calendar")
    assert step["detected"] is False
    _policy(client)
    step = next(item for item in client.get("/api/onboarding").json["items"] if item["id"] == "sla_calendar")
    assert step["detected"] is True


# One working hour a week: a year's budget on it runs out more than a century ahead, beyond the ten-year projection.
ONE_HOUR_A_WEEK = {"mode": "business", "timezone": "UTC", "weekdays": [2], "start_hour": 9, "end_hour": 10, "holidays": []}


def _age_case(database, case_id, hours):
    """Move a case's opening and due date back, as if it had been opened ``hours`` ago."""
    row = database.execute("SELECT created_at, sla_due_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    shift = timedelta(hours=hours)
    database.execute(
        "UPDATE incident_cases SET created_at = ?, sla_due_at = ? WHERE id = ?",
        (iso_stamp(parse_timestamp(row[0]) - shift), iso_stamp(parse_timestamp(row[1]) - shift), case_id),
    )


def test_a_budget_beyond_the_projection_never_shows_an_urgent_case_overdue_while_its_time_runs(client, database, login_as):
    login_as("soc_manager")
    assert _policy(client, minutes={**MINUTES, "critical": 525600}, calendar=ONE_HOUR_A_WEEK).status_code == 200
    case = _case(client, "critical")
    assert case["priority"] == "urgent"
    # Its due date is the end of the projection, not the one hour an urgent case is given without a policy.
    due = parse_timestamp(database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0])
    assert due - parse_timestamp(case["created_at"]) > timedelta(days=9 * 365)
    _age_case(database, case["id"], 2)
    shown = client.get(f"/api/cases/{case['id']}").json
    assert shown["overdue"] is False and client.get(f"/api/cases/{case['id']}/workflow").json["sla"]["status"] == "running"


def test_a_hand_set_budget_beyond_the_projection_moves_a_short_due_date_out(client, database, login_as):
    login_as("soc_manager")
    case = _case(client, "critical", "Hand-set long budget")
    assert case["priority"] == "urgent"
    _age_case(database, case["id"], 2)
    assert client.get(f"/api/cases/{case['id']}").json["overdue"] is True
    version = client.get(f"/api/cases/{case['id']}").json["version"]
    configured = client.post(
        f"/api/cases/{case['id']}/sla", json={"version": version, "minutes": 525600, "calendar": ONE_HOUR_A_WEEK, "reason": "Long-running review"}
    )
    assert configured.status_code == 201, configured.json
    due = parse_timestamp(database.execute("SELECT sla_due_at FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0])
    assert due - utc_now() > timedelta(days=9 * 365)
    assert client.get(f"/api/cases/{case['id']}").json["overdue"] is False


def test_the_time_counted_stops_when_a_case_is_cancelled_or_given_the_false_positive_verdict(app, client, database, login_as):
    from socify.autopsy_workflow import sla_status

    login_as("soc_manager")
    assert _policy(client).status_code == 200
    for target in ("cancelled", "false_positive"):
        case = _case(client, "low", f"Stops when {target}")
        version = client.get(f"/api/cases/{case['id']}").json["version"]
        moved = client.post(f"/api/cases/{case['id']}/transitions", json={"status": target, "reason": "Opened for a test", "version": version})
        assert moved.status_code == 200, moved.json
        # Opened three hours ago, moved out of open work two hours ago: one hour counted, however late it is read.
        now = utc_now()
        database.execute("UPDATE incident_cases SET created_at = ? WHERE id = ?", (iso_stamp(now - timedelta(hours=3)), case["id"]))
        database.execute(
            "UPDATE case_history SET created_at = ? WHERE case_id = ? AND action = 'status_changed'", (iso_stamp(now - timedelta(hours=2)), case["id"])
        )
        with app.app_context():
            from socify.db import get_db

            row = get_db().execute("SELECT * FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()
            for later in (now, now + timedelta(days=3)):
                status = sla_status(row, later)
                assert status["status"] == "closed" and abs(status["elapsed_work_seconds"] - 3600) < 5, (target, status["elapsed_work_seconds"])


def test_a_due_date_stored_without_fraction_digits_by_an_earlier_release_still_reads_right(client, database, login_as):
    login_as("analyst")
    case = _case(client, "medium", "Stored by an earlier release")
    # Earlier releases wrote some due dates without the fraction; compared as text with today's stamps they still read
    # as before and after now.
    for stored, overdue in (("2020-01-01T00:00:00Z", True), ("2999-01-01T00:00:00Z", False)):
        database.execute("UPDATE incident_cases SET sla_due_at = ? WHERE id = ?", (stored, case["id"]))
        assert client.get(f"/api/cases/{case['id']}").json["overdue"] is overdue, stored


def _cancel_then_reopen(client, database, case_id, opened, cancelled):
    """Cancel the case, date its opening and its cancellation back, then reopen it now."""
    version = client.get(f"/api/cases/{case_id}").json["version"]
    cancel = client.post(f"/api/cases/{case_id}/transitions", json={"version": version, "status": "cancelled", "reason": "Duplicate of another case"})
    assert cancel.status_code == 200, cancel.json
    database.execute("UPDATE incident_cases SET created_at = ? WHERE id = ?", (iso_stamp(opened), case_id))
    database.execute(
        "UPDATE case_history SET created_at = ? WHERE case_id = ? AND action = 'status_changed' AND new_value = '\"cancelled\"'",
        (iso_stamp(cancelled), case_id),
    )
    reopened = client.post(
        f"/api/cases/{case_id}/transitions", json={"version": cancel.json["version"], "status": "reopened", "reason": "Not a duplicate after all"}
    )
    assert reopened.status_code == 200, reopened.json
    return reopened.json


def test_time_a_case_spent_cancelled_is_not_counted_against_its_policy_after_a_reopen(client, database, login_as):
    login_as("soc_manager")
    assert _policy(client).status_code == 200
    login_as("analyst")
    case = _case(client)
    now = utc_now()
    reopened = _cancel_then_reopen(client, database, case["id"], now - timedelta(hours=3), now - timedelta(hours=3) + timedelta(minutes=10))
    sla = client.get(f"/api/cases/{case['id']}/workflow").json["sla"]
    # Ten minutes of the high-severity case's 120 counted; the three hours it spent cancelled are a recorded pause.
    assert sla["status"] == "running" and 590 <= sla["elapsed_work_seconds"] <= 700, sla
    assert parse_timestamp(reopened["sla_due_at"]) > utc_now() + timedelta(minutes=100) and reopened["overdue"] is False
    pauses = [
        json.loads(row[0])["action"]
        for row in database.execute("SELECT payload FROM autopsy_records WHERE case_id = ? AND kind = 'workflow_sla_action'", (case["id"],))
    ]
    assert pauses == ["pause", "resume"]


def test_time_a_case_spent_cancelled_moves_its_fixed_due_date_on_a_reopen(client, database, login_as):
    login_as("analyst")
    case = _case(client, "medium")
    now = utc_now()
    opened = now - timedelta(hours=30)
    database.execute("UPDATE incident_cases SET sla_due_at = ? WHERE id = ?", (iso_stamp(opened + timedelta(hours=24)), case["id"]))
    reopened = _cancel_then_reopen(client, database, case["id"], opened, opened + timedelta(minutes=10))
    # Ten minutes of its 24 hours used: due about 23 hours 50 minutes from now, not six hours ago.
    due = parse_timestamp(reopened["sla_due_at"])
    assert now + timedelta(hours=23, minutes=45) <= due <= utc_now() + timedelta(hours=23, minutes=55), reopened["sla_due_at"]
    assert reopened["overdue"] is False


def test_a_priority_change_after_a_reopen_still_leaves_the_time_spent_closed_out_of_the_fixed_budget(client, database, login_as):
    login_as("analyst")
    case = _case(client, "medium", "Reprioritised after a reopen")
    now = utc_now()
    opened = now - timedelta(hours=30)
    database.execute("UPDATE incident_cases SET sla_due_at = ? WHERE id = ?", (iso_stamp(opened + timedelta(hours=24)), case["id"]))
    _cancel_then_reopen(client, database, case["id"], opened, opened + timedelta(minutes=10))
    excluded = database.execute("SELECT sla_excluded_seconds FROM incident_cases WHERE id = ?", (case["id"],)).fetchone()[0]
    # The case was cancelled ten minutes after it opened and reopened now: almost 30 hours it does not count.
    assert timedelta(hours=29, minutes=45) <= timedelta(seconds=excluded) <= timedelta(hours=29, minutes=55), excluded
    current = client.get(f"/api/cases/{case['id']}").json
    changed = client.patch(f"/api/incidents/{case['id']}", json={"version": current["version"], "priority": "low"})
    assert changed.status_code == 200, changed.json
    # 72 hours from the opening, plus the time it spent cancelled: not 72 hours from the opening alone.
    assert parse_timestamp(changed.json["sla_due_at"]) == opened + timedelta(hours=72, seconds=excluded)
    assert changed.json["overdue"] is False


def test_the_deadline_sweep_warns_on_the_time_used_not_on_the_time_a_case_spent_closed(app, client, database, login_as, user_ids):
    from socify.notifications import check_sla_deadlines

    login_as("analyst")
    case = _case(client, "medium", "Reopened after ten days")
    now = utc_now()
    opened = now - timedelta(hours=242)
    database.execute("UPDATE incident_cases SET sla_due_at = ? WHERE id = ?", (iso_stamp(opened + timedelta(hours=24)), case["id"]))
    # Two hours of its 24 used, then ten days cancelled: the reopened case has used a twelfth of its budget.
    _cancel_then_reopen(client, database, case["id"], opened, opened + timedelta(hours=2))
    with app.app_context():
        check_sla_deadlines(utc_now())
    kinds = {row[0] for row in database.execute("SELECT kind FROM notifications WHERE case_id = ?", (case["id"],))}
    assert not kinds & {"sla_warning", "sla_breached"}, kinds
    # Twenty of its 24 hours used: the warning is sent.
    with app.app_context():
        check_sla_deadlines(utc_now() + timedelta(hours=18))
    assert "sla_warning" in {row[0] for row in database.execute("SELECT kind FROM notifications WHERE case_id = ?", (case["id"],))}


def test_a_pause_a_person_left_open_stays_in_force_after_a_close_and_reopen(client, database, login_as):
    login_as("soc_manager")
    assert _policy(client).status_code == 200
    case = _case(client, "high", "Paused for the vendor")
    version = client.get(f"/api/cases/{case['id']}").json["version"]
    assert client.post(f"/api/cases/{case['id']}/sla/pause", json={"version": version, "reason": "Waiting for the vendor"}).status_code == 201
    now = utc_now()
    _cancel_then_reopen(client, database, case["id"], now - timedelta(hours=3), now - timedelta(hours=2))
    sla = client.get(f"/api/cases/{case['id']}/workflow").json["sla"]
    assert sla["status"] == "paused", sla
    actions = [
        json.loads(row[0])["action"]
        for row in database.execute("SELECT payload FROM autopsy_records WHERE case_id = ? AND kind = 'workflow_sla_action' ORDER BY id", (case["id"],))
    ]
    # Only the person's own pause: the reopen adds no pause of its own and no resume that would end theirs.
    assert actions == ["pause"]


def _transition(client, case_id, status, reason):
    version = client.get(f"/api/cases/{case_id}").json["version"]
    moved = client.post(f"/api/cases/{case_id}/transitions", json={"version": version, "status": status, "reason": reason})
    assert moved.status_code == 200, moved.json
    return moved.json


def test_time_a_case_spent_as_a_false_positive_is_not_counted_when_it_goes_to_review(client, database, login_as):
    login_as("soc_manager")
    assert _policy(client).status_code == 200
    login_as("analyst")
    case = _case(client, "high", "Set aside, then sent for review")
    now = utc_now()
    _transition(client, case["id"], "false_positive", "Benign administrator activity")
    database.execute("UPDATE incident_cases SET created_at = ? WHERE id = ?", (iso_stamp(now - timedelta(hours=3)), case["id"]))
    database.execute(
        "UPDATE case_history SET created_at = ? WHERE case_id = ? AND action = 'status_changed' AND new_value = '\"false_positive\"'",
        (iso_stamp(now - timedelta(hours=3) + timedelta(minutes=10)), case["id"]),
    )
    # Not a reopen: the verdict goes to review. The case takes work again, and the three hours it took none are no
    # response time, as after a reopen.
    _transition(client, case["id"], "awaiting_review", "The verdict needs a second look")
    sla = client.get(f"/api/cases/{case['id']}/workflow").json["sla"]
    assert sla["status"] in {"running", "breached"} and 590 <= sla["elapsed_work_seconds"] <= 700, sla
    actions = [
        json.loads(row[0])
        for row in database.execute("SELECT payload FROM autopsy_records WHERE case_id = ? AND kind = 'workflow_sla_action' ORDER BY id", (case["id"],))
    ]
    assert [item["action"] for item in actions] == ["pause", "resume"]
    assert actions[0]["reason"] == "المدة التي قضتها القضية منتهية لا تُحتسب من مهلة الاستجابة"


@pytest.mark.parametrize("state", ["false_positive", "cancelled"])
def test_a_case_that_takes_no_work_has_no_response_time_to_pause_or_resume(client, database, login_as, state):
    login_as("soc_manager")
    assert _policy(client).status_code == 200
    case = _case(client, "high", "Taking no work")
    _transition(client, case["id"], state, "No investigation needed")
    for action in ("pause", "resume"):
        version = client.get(f"/api/cases/{case['id']}").json["version"]
        refused = client.post(f"/api/cases/{case['id']}/sla/{action}", json={"version": version, "reason": "Waiting for the vendor"})
        assert refused.status_code == 409 and refused.json["error"]["code"] == "SLA_STATE_CONFLICT", (action, refused.json)
    assert database.execute("SELECT COUNT(*) FROM autopsy_records WHERE case_id = ? AND kind = 'workflow_sla_action'", (case["id"],)).fetchone()[0] == 0
