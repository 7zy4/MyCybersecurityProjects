import hashlib
import io
import json
import sqlite3
import zipfile
from datetime import timedelta

import pytest

from socify.autopsy_domain import canonical
from socify.autopsy_report_render import bundled_report_asset_fetcher
from socify.autopsy_worker import run_autopsy_worker_once
from socify.autopsy_workflow import factual_metrics
from socify.timeutils import parse_timestamp, utc_now
from tests.conftest import linux_only


def request_report(client, case_id, profile="full"):
    version = client.get(f"/api/cases/{case_id}").json["version"]
    return client.post(f"/api/cases/{case_id}/reports", json={"version": version, "profile": profile})


def transition(client, case_id, status, path="/api/cases"):
    version = client.get(f"/api/cases/{case_id}").json["version"]
    return client.post(f"{path}/{case_id}/transitions", json={"status": status, "version": version, "reason": "Documented investigation decision"})


@linux_only
@pytest.mark.parametrize("quick_close", [False, True], ids=["case-transition", "manager-review"])
def test_local_report_formats_snapshot_review_and_closure(autopsy_case, app, client, login_as, database, user_ids, quick_close):
    case_id = autopsy_case
    base = f"/api/cases/{case_id}"
    for visibility, body in (("private", "PRIVATE_NOTE_NOT_FOR_REPORT"), ("team", "SHARED_DECISION_FOR_REPORT")):
        assert client.post(base + "/records/war_room", json={"title": "Decision", "body": body, "visibility": visibility}).status_code == 201
    assert client.post(base + "/imports", json={"filename": "evidence.json", "content": '[{"title":"Retained log"}]'}).status_code == 201
    assert (
        client.post(base + "/records/root_cause", json={"category": "unknown", "conclusion": "Insufficient logs to establish initial access"}).status_code
        == 201
    )
    assert (
        client.post(
            base + "/records/response",
            json={
                "title": "Review validation",
                "phase": "validation",
                "status": "not_applicable",
                "details": "This evidence review did not authorize containment actions",
            },
        ).status_code
        == 201
    )
    assert transition(client, case_id, "investigating").status_code == 200
    if quick_close:
        from socify.quick_reports import QUICK_REPORT_QUESTIONS

        answers = {question["id"]: question["options"][0]["value"] for question in QUICK_REPORT_QUESTIONS}
        assert client.put(base + "/quick-report", json={"answers": answers}).status_code == 200
    for task in client.get(base).json["tasks"]:
        assert client.patch(f"/api/incidents/{case_id}/tasks/{task['id']}", json={"status": "completed"}).status_code == 200
    assert transition(client, case_id, "awaiting_review").status_code == 200
    if quick_close:
        # The manager decides on a quick report only once it reaches them; a saved draft is refused (409).
        assert client.post(base + "/quick-report/escalate", json={}).status_code == 200
    created = request_report(client, case_id)
    assert created.status_code == 202, created.json
    report_id = created.json["id"]
    path = base + f"/reports/{report_id}"
    snapshot = client.get(path).json["payload"]
    assert snapshot["custody"]["integrity_valid"] is True
    assert "PRIVATE_NOTE_NOT_FOR_REPORT" not in canonical(snapshot)
    assert "SHARED_DECISION_FOR_REPORT" in canonical(snapshot)
    assert hashlib.sha256(canonical(snapshot).encode()).hexdigest() == created.json["sha256"]
    assert client.get(path + "/files/pdf").status_code == 404
    with app.app_context():
        assert run_autopsy_worker_once("integration-renderer") == created.json["job_id"]
    ready = client.get(path).json
    assert ready["job"]["state"] == "completed", ready
    assert set(ready["formats"]) == {"pdf", "docx", "md", "html", "json"}
    pdf = client.get(path + "/files/pdf")
    assert pdf.data.startswith(b"%PDF-")
    assert hashlib.sha256(pdf.data).hexdigest() == pdf.headers["X-Content-SHA256"]
    html = client.get(path + "/files/html").text
    assert "font/woff2;base64," in html
    assert "SHARED_DECISION_FOR_REPORT" in html and "PRIVATE_NOTE_NOT_FOR_REPORT" not in html
    assert "<script" not in html
    assert json.loads(client.get(path + "/files/json").data) == snapshot
    markdown = client.get(path + "/files/md").text
    assert "```text" in markdown and "الملخص التنفيذي" in markdown
    with zipfile.ZipFile(io.BytesIO(client.get(path + "/files/docx").data)) as archive:
        assert "word/document.xml" in archive.namelist()
        assert not any("vbaProject" in name for name in archive.namelist())
        relationships = archive.read("word/_rels/document.xml.rels")
        assert b'TargetMode="External"' not in relationships
        assert "SHARED_DECISION_FOR_REPORT" in archive.read("word/document.xml").decode()
    with pytest.raises(sqlite3.IntegrityError):
        database.execute("UPDATE autopsy_reports SET payload = '{}' WHERE id = ?", (report_id,))
    with pytest.raises(sqlite3.IntegrityError):
        database.execute("DELETE FROM autopsy_report_files WHERE report_id = ?", (report_id,))
    assert client.post(path + "/approve", json={"version": snapshot["source_version"]}).status_code == 403
    login_as("soc_manager")
    missing = transition(client, case_id, "closed")
    assert missing.status_code == 409 and "تقرير كامل معتمد" in str(missing.json)
    assert client.post(path + "/approve", json={"version": snapshot["source_version"]}).status_code == 200
    if quick_close:
        reviewed_version = client.get(base).json["version"]
        assert client.post(base + "/quick-report/acknowledge", json={"decision": "closed", "case_version": reviewed_version}).status_code == 200
        assert client.get(base).json["version"] == reviewed_version + 1
        assert client.get(base + "/quick-report").json["report"]["manager_decision"] == "closed"
    else:
        assert transition(client, case_id, "closed").status_code == 200
    assert client.get(base).json["status"] == "closed"
    assert client.get(base).json["closed_at"]
    assert client.post(base + "/records/asset", json={"name": "Late edit", "type": "workstation", "role": "defender"}).status_code == 409
    login_as("analyst")
    postmortem = client.post(base + "/postmortems", json={"version": client.get(base).json["version"]})
    assert postmortem.status_code == 201, postmortem.json
    corrective = client.post(
        base + "/records/corrective",
        json={
            "title": "Retain missing initial-access logs",
            "owner_id": user_ids["analyst"],
            "due_at": "2026-11-01T10:00:00Z",
            "status": "open",
            "root_cause_id": client.get(base + "/records?kind=root_cause").json["items"][0]["id"],
        },
    )
    assert corrective.status_code == 201, corrective.json
    login_as("soc_manager")
    reviewed = client.post(
        base + f"/postmortems/{postmortem.json['id']}/review",
        json={
            "version": 1,
            "case_version": client.get(base).json["version"],
            "executive_summary": "Retained evidence reviewed after closure",
            "lessons": "Improve initial-access source retention",
            "limitations": "Initial access remains unverified",
        },
    )
    assert reviewed.status_code == 409 and reviewed.json["error"]["code"] == "STALE_POSTMORTEM"
    login_as("analyst")
    current_draft = client.post(base + "/postmortems", json={"version": client.get(base).json["version"]})
    assert current_draft.status_code == 201
    login_as("soc_manager")
    reviewed = client.post(
        base + f"/postmortems/{current_draft.json['id']}/review",
        json={
            "version": 1,
            "case_version": client.get(base).json["version"],
            "executive_summary": "Retained evidence and corrective plan reviewed after closure",
            "lessons": "Improve initial-access source retention",
            "limitations": "Initial access remains unverified",
        },
    )
    assert reviewed.status_code == 200, reviewed.json
    resolved = client.patch(
        base + f"/records/{corrective.json['id']}",
        json={
            "version": 1,
            "payload": {**corrective.json["payload"], "status": "validated", "validation": "Verified source retention in a synthetic recurrence exercise"},
        },
    )
    assert resolved.status_code == 200, resolved.json
    assert client.get(base).json["status"] == "closed"
    assert client.get(path + "/files/pdf").data == pdf.data
    assert client.get(path).json["payload"] == snapshot
    assert transition(client, case_id, "reopened").status_code == 200
    assert client.get(path + "/files/pdf").data == pdf.data
    newer = request_report(client, case_id)
    assert newer.json["revision"] == 2
    assert client.get(path).json["payload"] == snapshot
    assert database.execute("SELECT content FROM autopsy_report_files WHERE report_id = ? AND format = 'pdf'", (report_id,)).fetchone()[0][:5] != b"%PDF-"


def _queued_report(client, case_id):
    assert transition(client, case_id, "investigating").status_code == 200
    assert transition(client, case_id, "awaiting_review").status_code == 200
    created = request_report(client, case_id)
    assert created.status_code == 202, created.json
    return created.json


@pytest.mark.parametrize(("budget", "lease"), [(None, 180), ("20", 120), ("300", 360), ("600", 660)])
def test_a_claimed_report_job_is_leased_for_the_whole_report_budget(autopsy_case, app, client, monkeypatch, budget, lease):
    from socify import autopsy_worker

    if budget is None:
        monkeypatch.delenv("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", raising=False)
    else:
        monkeypatch.setenv("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", budget)
    report = _queued_report(client, autopsy_case)
    with app.app_context():
        before = utc_now()
        job = autopsy_worker.claim_job("lease-test")
    assert job["id"] == report["job_id"]
    # The budget plus a minute for the request and the write, and never less than two minutes.
    held = (parse_timestamp(job["lease_expires_at"]) - before).total_seconds()
    assert lease <= held < lease + 5, held


def test_a_report_written_after_its_budget_but_inside_its_lease_is_kept(autopsy_case, app, client, monkeypatch):
    from socify import autopsy_worker

    monkeypatch.setenv("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", "300")
    report = _queued_report(client, autopsy_case)
    elapsed = {"render": timedelta(0)}
    monkeypatch.setattr(autopsy_worker, "utc_now", lambda: utc_now() + elapsed["render"])

    def long_render(payload):
        # Longer than the budget and than the two-minute lease jobs used to get; inside the budget plus its margin.
        elapsed["render"] = timedelta(seconds=330)
        return {kind: b"Rendered after a long wait" for kind in ("json", "html", "md", "pdf", "docx")}

    monkeypatch.setattr(autopsy_worker, "compute_report", long_render)
    with app.app_context():
        assert run_autopsy_worker_once("long-renderer") == report["job_id"]
    ready = client.get(f"/api/cases/{autopsy_case}/reports/{report['id']}").json
    assert ready["job"]["state"] == "completed" and set(ready["formats"]) == {"json", "html", "md", "pdf", "docx"}


def test_stale_approval_and_closure_cannot_use_legacy_override(autopsy_case, app, client, login_as, monkeypatch):
    from socify import autopsy_worker

    monkeypatch.setattr(
        autopsy_worker, "compute_report", lambda payload: {kind: b"Test artifact for approval boundary" for kind in ("json", "html", "md", "pdf", "docx")}
    )
    assert transition(client, autopsy_case, "investigating").status_code == 200
    assert transition(client, autopsy_case, "awaiting_review").status_code == 200
    report = request_report(client, autopsy_case).json
    with app.app_context():
        run_autopsy_worker_once()
    version = client.get(f"/api/cases/{autopsy_case}").json["version"]
    assert (
        client.post(
            f"/api/cases/{autopsy_case}/records/hypothesis",
            json={"title": "Later observation", "statement": "New data changes the review basis", "assessment": "open"},
        ).status_code
        == 201
    )
    login_as("soc_manager")
    assert client.post(f"/api/cases/{autopsy_case}/reports/{report['id']}/approve", json={"version": version}).status_code == 409
    assert transition(client, autopsy_case, "closed", "/api/incidents").status_code == 409
    assert (
        client.post(
            f"/api/incidents/{autopsy_case}/transitions",
            json={
                "status": "closed",
                "reason": "Legacy override attempt",
                "override": True,
                "override_reason": "Must never bypass V3 approval",
                "version": client.get(f"/api/cases/{autopsy_case}").json["version"],
            },
        ).status_code
        == 422
    )
    newer = request_report(client, autopsy_case).json
    with app.app_context():
        run_autopsy_worker_once()
    version = client.get(f"/api/cases/{autopsy_case}").json["version"]
    own = f"/api/cases/{autopsy_case}/reports/{newer['id']}/approve"
    assert client.post(own, json={"version": version}).status_code == 403
    assert client.post(own, json={"version": version, "override_reason": "Documented small-team independent review exception"}).status_code == 200


@linux_only
def test_report_bola_redaction_and_revoked_worker_access(autopsy_case, app, client, login_as, user_ids):
    created = request_report(client, autopsy_case).json
    base = f"/api/cases/{autopsy_case}"
    login_as("auditor")
    assert client.get(base + f"/reports/{created['id']}").status_code == 404
    assert client.get(base + f"/jobs/{created['job_id']}").status_code == 404
    login_as("soc_manager")
    assert client.post(base + "/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    login_as("auditor")
    assert "payload" not in client.get(base + f"/reports/{created['id']}").json
    assert request_report(client, autopsy_case).status_code == 403
    redacted = request_report(client, autopsy_case, "metadata_only_v1")
    assert redacted.status_code == 202
    login_as("soc_manager")
    assert client.post(base + f"/jobs/{created['job_id']}/cancel").status_code == 200
    login_as("auditor")
    with app.app_context():
        run_autopsy_worker_once()
    downloaded = client.get(base + f"/reports/{redacted.json['id']}/files/json")
    assert downloaded.status_code == 200
    assert downloaded.json["records"] == {}
    assert "reason" not in downloaded.json["context"]
    assert "Internal incident review" not in downloaded.text


@linux_only
@pytest.mark.parametrize("url", ["https://example.com/font.woff2", "file:///etc/passwd", "data:text/html;base64,QQ==", "data:font/woff2;base64,QQ=="])
def test_renderer_rejects_every_unbundled_resource(url):
    from weasyprint.urls import URLFetchingError

    with pytest.raises(URLFetchingError):
        bundled_report_asset_fetcher(url)


def test_evidence_based_metrics_do_not_invent_unknown_or_negative_durations():
    now = parse_timestamp("2026-10-25T00:00:00Z")
    metrics = factual_metrics(
        {"closed_at": None},
        {
            "foothold": [{"first_observed_at": "2026-10-24T10:00:00Z", "evidence_id": 1}],
            "response": [
                {"phase": "detection", "status": "succeeded", "performed_at": "2026-10-24T10:03:00Z", "evidence_id": 2},
                # A containment time recorded before detection is a negative interval: left out, and said so.
                {"phase": "containment", "status": "succeeded", "performed_at": "2026-10-24T09:00:00Z", "evidence_id": 3},
                # A time without its evidence counts for nothing.
                {"phase": "acknowledgement", "status": "succeeded", "performed_at": "2026-10-24T10:04:00Z"},
            ],
        },
        now,
    )
    assert metrics["detection_delay_seconds"] == 180
    assert metrics["containment_delay_seconds"] is None and "containment: negative interval excluded" in metrics["issues"]
    assert metrics["acknowledgement_delay_seconds"] is None
    assert metrics["closure_delay_seconds"] is None
    # A time in the future is not evidence of anything yet.
    future = factual_metrics(
        {"closed_at": None},
        {"response": [{"phase": "detection", "status": "succeeded", "performed_at": "2026-10-26T00:00:00Z", "evidence_id": 1}]},
        now,
    )
    assert future["milestones"]["detection"] is None and "detection: future timestamp" in future["issues"]


def test_a_person_at_their_report_limit_is_refused_before_the_snapshot_is_built(autopsy_case, client, login_as, monkeypatch):
    from socify import autopsy_reports

    base = f"/api/cases/{autopsy_case}"

    def ask():
        return client.post(base + "/reports", json={"version": client.get(base).json["version"], "profile": "metadata_only_v1"})

    assert [ask().status_code for _ in range(3)] == [202, 202, 202]
    built = []
    original = autopsy_reports.build_snapshot
    monkeypatch.setattr(autopsy_reports, "build_snapshot", lambda *args, **kwargs: built.append(args) or original(*args, **kwargs))
    # Building the snapshot reads the whole case: a person at their limit is refused without one being built.
    refused = ask()
    assert refused.status_code == 429 and refused.json["error"]["code"] == "REPORT_JOBS_PER_PERSON"
    assert built == []


def test_one_person_has_at_most_three_reports_in_preparation(autopsy_case, client, login_as, database, user_ids):
    base = f"/api/cases/{autopsy_case}"

    def ask():
        return client.post(base + "/reports", json={"version": client.get(base).json["version"], "profile": "metadata_only_v1"})

    assert [ask().status_code for _ in range(3)] == [202, 202, 202]
    refused = ask()
    assert refused.status_code == 429 and refused.json["error"]["code"] == "REPORT_JOBS_PER_PERSON"
    assert database.execute("SELECT COUNT(*) FROM autopsy_reports WHERE case_id = ?", (autopsy_case,)).fetchone()[0] == 3
    # Someone else's report is not held back by it, and once one is prepared the analyst may ask again.
    login_as("soc_manager")
    assert ask().status_code == 202
    database.execute(
        "UPDATE autopsy_jobs SET state = 'completed' WHERE id = (SELECT MIN(id) FROM autopsy_jobs WHERE kind = 'report' AND created_by = ?)",
        (user_ids["analyst"],),
    )
    login_as("analyst")
    assert ask().status_code == 202


def test_a_retried_report_meets_the_limits_a_new_report_meets(autopsy_case, client, login_as, database, user_ids):
    base = f"/api/cases/{autopsy_case}"

    def ask():
        return client.post(base + "/reports", json={"version": client.get(base).json["version"], "profile": "metadata_only_v1"})

    jobs = [ask().json["job_id"] for _ in range(3)]
    # Cancelled while queued, a job keeps attempts at 0: cancel and retry must not lift the author past the limit.
    assert client.post(base + f"/jobs/{jobs[0]}/cancel").status_code == 200
    assert ask().status_code == 202
    refused = client.post(base + f"/jobs/{jobs[0]}/retry")
    assert refused.status_code == 429 and refused.json["error"]["code"] == "REPORT_JOBS_PER_PERSON"
    # A manager retrying it meets the author's limit too, told whose limit it is.
    login_as("soc_manager")
    for_author = client.post(base + f"/jobs/{jobs[0]}/retry")
    assert for_author.status_code == 429 and for_author.json["error"]["code"] == "REPORT_JOBS_PER_PERSON"
    assert for_author.json["error"]["message"] != refused.json["error"]["message"]
    assert database.execute("SELECT state FROM autopsy_jobs WHERE id = ?", (jobs[0],)).fetchone()["state"] == "cancelled"
    # The team's queue holds 20 jobs of every kind; a retry is refused once it is full, whoever asks.
    database.execute("UPDATE autopsy_jobs SET state = 'completed' WHERE kind = 'report' AND created_by = ? AND state = 'queued'", (user_ids["analyst"],))
    for _ in range(20):
        database.execute(
            "INSERT INTO autopsy_jobs(case_id, kind, parameters, created_by, created_at) VALUES (?, 'report', '{}', ?, '2026-11-01T00:00:00Z')",
            (autopsy_case, user_ids["soc_manager"]),
        )
    full = client.post(base + f"/jobs/{jobs[0]}/retry")
    assert full.status_code == 429 and full.json["error"]["code"] == "JOB_QUEUE_FULL"
    database.execute("UPDATE autopsy_jobs SET state = 'completed' WHERE created_by = ? AND state = 'queued'", (user_ids["soc_manager"],))
    assert client.post(base + f"/jobs/{jobs[0]}/retry").status_code == 200


def test_the_milestones_are_written_with_the_z_suffix_every_other_time_has():
    now = parse_timestamp("2026-10-25T00:00:00Z")
    metrics = factual_metrics(
        {"closed_at": None},
        {
            "foothold": [{"first_observed_at": "2026-10-24T10:00:00+03:00", "evidence_id": 1}],
            "response": [{"phase": "detection", "status": "succeeded", "performed_at": "2026-10-24T10:03:00.500Z", "evidence_id": 2}],
        },
        now,
    )
    assert metrics["milestones"]["first_evidenced_activity"] == "2026-10-24T07:00:00Z"
    assert metrics["milestones"]["detection"] == "2026-10-24T10:03:00.500000Z"
    assert not any("+00:00" in value for value in metrics["milestones"].values() if value)
