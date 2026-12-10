"""A task review is a second person's sign-off on completed work, recorded beside the person who completed it."""

import json


def _task(client, case_id):
    created = client.post(f"/api/incidents/{case_id}/tasks", json={"title": "Check the retained evidence", "required": True})
    assert created.status_code == 201, created.json
    return f"/api/incidents/{case_id}/tasks/{created.json['id']}", created.json["id"]


def test_a_completed_task_is_reviewed_by_someone_else_and_both_people_are_kept(autopsy_case, client, database, login_as, user_ids):
    path, task_id = _task(client, autopsy_case)
    login_as("soc_manager")
    early = client.patch(path, json={"status": "reviewed"})
    assert early.status_code == 409 and early.json["error"]["code"] == "TASK_NOT_COMPLETED"
    login_as("analyst")
    assert client.patch(path, json={"status": "completed"}).status_code == 200
    login_as("soc_manager")
    assert client.patch(path, json={"status": "reviewed"}).status_code == 200
    row = database.execute("SELECT status, completed_by, reviewed_by, reviewed_at FROM case_tasks WHERE id = ?", (task_id,)).fetchone()
    assert (row["status"], row["completed_by"], row["reviewed_by"]) == ("reviewed", user_ids["analyst"], user_ids["soc_manager"])
    assert row["reviewed_at"] is not None
    audits = [
        json.loads(item["details"])
        for item in database.execute(
            "SELECT details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'case_task' AND resource_id = ? ORDER BY id", (str(task_id),)
        )
    ]
    assert [(item["from"], item["to"]) for item in audits] == [("pending", "completed"), ("completed", "reviewed")]
    # Undoing the sign-off is a reviewer's decision too.
    login_as("analyst")
    refused = client.patch(path, json={"status": "pending"})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PERMISSION_DENIED"


def test_nobody_reviews_their_own_work_unless_they_are_the_teams_only_manager(autopsy_case, client, database, login_as, user_ids):
    path, task_id = _task(client, autopsy_case)
    login_as("soc_manager")
    assert client.patch(path, json={"status": "completed"}).status_code == 200
    refused = client.patch(path, json={"status": "reviewed"})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "TASK_SELF_REVIEW"
    # With no other manager or administrator in the team, the manager may go on, and the record says so.
    database.execute("UPDATE users SET is_active = 0 WHERE role = 'admin'")
    assert client.patch(path, json={"status": "reviewed"}).status_code == 200
    details = json.loads(
        database.execute(
            "SELECT details FROM security_audit_logs WHERE resource_type = 'case_task' AND resource_id = ? ORDER BY id DESC LIMIT 1", (str(task_id),)
        ).fetchone()[0]
    )
    assert details["self_reviewed"] is True
    assert tuple(database.execute("SELECT completed_by, reviewed_by FROM case_tasks WHERE id = ?", (task_id,)).fetchone()) == (
        user_ids["soc_manager"],
        user_ids["soc_manager"],
    )


def test_undoing_a_review_keeps_who_completed_the_task_and_when(autopsy_case, client, database, login_as, user_ids):
    path, task_id = _task(client, autopsy_case)
    assert client.patch(path, json={"status": "completed"}).status_code == 200
    completed = database.execute("SELECT completed_by, completed_at FROM case_tasks WHERE id = ?", (task_id,)).fetchone()
    login_as("soc_manager")
    assert client.patch(path, json={"status": "reviewed"}).status_code == 200
    # The reviewer takes the sign-off back: the task is completed again, by the analyst who did the work.
    assert client.patch(path, json={"status": "completed"}).status_code == 200
    row = database.execute("SELECT status, completed_by, completed_at, reviewed_by, reviewed_at FROM case_tasks WHERE id = ?", (task_id,)).fetchone()
    assert (row["status"], row["completed_by"], row["completed_at"]) == ("completed", user_ids["analyst"], completed["completed_at"])
    assert row["reviewed_by"] is None and row["reviewed_at"] is None


def test_a_task_marked_required_with_text_is_refused_not_stored_as_required(autopsy_case, client, database):
    for value in ("false", "true", 0, 1, None):
        refused = client.post(f"/api/incidents/{autopsy_case}/tasks", json={"title": "Check the retained evidence", "required": value})
        assert refused.status_code == 422 and refused.json["error"]["code"] == "INVALID_TASK", value
    optional = client.post(f"/api/incidents/{autopsy_case}/tasks", json={"title": "Optional follow-up", "required": False})
    assert optional.status_code == 201
    assert database.execute("SELECT required FROM case_tasks WHERE id = ?", (optional.json["id"],)).fetchone()[0] == 0
    assert client.post(f"/api/incidents/{autopsy_case}/tasks", json={"title": "Unmarked follow-up"}).status_code == 201


def test_a_reviewer_signs_off_completed_work_and_takes_it_back_and_makes_no_other_move(autopsy_case, client, database, login_as, user_ids):
    path, task_id = _task(client, autopsy_case)
    other_path, _ = _task(client, autopsy_case)
    assert client.patch(path, json={"status": "completed"}).status_code == 200
    login_as("soc_manager")
    assert client.post(f"/api/cases/{autopsy_case}/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    # The reviewer role: read access with the sign-off permission, never the right to change the case.
    database.execute("UPDATE users SET role = 'reviewer' WHERE id = ?", (user_ids["auditor"],))
    login_as("auditor")
    reviewed = client.patch(path, json={"status": "reviewed", "expected_status": "completed"})
    assert reviewed.status_code == 200, reviewed.json
    row = database.execute("SELECT status, completed_by, reviewed_by FROM case_tasks WHERE id = ?", (task_id,)).fetchone()
    assert tuple(row) == ("reviewed", user_ids["analyst"], user_ids["auditor"])
    assert client.patch(path, json={"status": "completed"}).status_code == 200
    assert database.execute("SELECT status, reviewed_by FROM case_tasks WHERE id = ?", (task_id,)).fetchone()[0] == "completed"
    # Every other move is a change to the case, refused as the route refuses any change the account may not make.
    for target, status in ((path, "pending"), (path, "in_progress"), (other_path, "completed"), (other_path, "reviewed")):
        refused = client.patch(target, json={"status": status})
        assert refused.status_code == 403, (target, status)
        assert refused.json["error"] == {**refused.json["error"], "code": "PERMISSION_DENIED", "message": "ليست لديك الصلاحية اللازمة لهذا الإجراء"}
    # An account with neither permission makes no move at all.
    database.execute("UPDATE users SET role = 'auditor' WHERE id = ?", (user_ids["auditor"],))
    assert client.patch(path, json={"status": "reviewed"}).status_code == 403


def test_a_log_assignments_task_is_reviewed_by_a_manager_alone(autopsy_case, client, database, login_as, user_ids):
    path, task_id = _task(client, autopsy_case)
    job = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "assigned.json", "content": json.dumps([{"title": "Assigned log"}])}).json["id"]
    database.execute(
        "INSERT INTO team_log_assignments(workspace_id, job_id, case_id, task_id, assignee, assigned_by, instructions, state, created_at) "
        "VALUES (1, ?, ?, ?, ?, ?, 'Review the batch', 'completed', '2026-11-01T00:00:00Z')",
        (job, autopsy_case, task_id, user_ids["analyst"], user_ids["soc_manager"]),
    )
    database.execute("UPDATE case_tasks SET status = 'completed', completed_by = ? WHERE id = ?", (user_ids["analyst"], task_id))
    login_as("soc_manager")
    assert client.post(f"/api/cases/{autopsy_case}/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    database.execute("UPDATE users SET role = 'reviewer' WHERE id = ?", (user_ids["auditor"],))
    login_as("auditor")
    refused = client.patch(path, json={"status": "reviewed"})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PERMISSION_DENIED"
    assert database.execute("SELECT status FROM case_tasks WHERE id = ?", (task_id,)).fetchone()[0] == "completed"
