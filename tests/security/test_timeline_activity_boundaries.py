"""The activity chart never shows more than the list beside it: a member shut out of an import batch gets neither its
counts nor its time range, a viewer without full case access gets the creation time alone among the markers, a private
bookmark stays its author's (and the managers'), and the case guards answer the chart as they answer the list."""

import json

import pytest

from socify import autopsy_ingestion, timeline_activity
from tests.conftest import DEMO_LOGIN_VALUE, create_team, issue_session

PUBLIC = [
    {"title": "Public gateway login", "event_time": "2026-10-20T10:00:00Z", "severity": "high"},
    {"title": "Public proxy request", "event_time": "2026-10-20T10:02:00Z", "severity": "low"},
    {"title": "Public resolver lookup", "event_time": "2026-10-20T10:04:30Z", "severity": "medium"},
]
# Besides two logs on the axis, the hidden batch holds one of each kind the chart counts without drawing: a log without a
# verified time, one stamped in the future and one far older than the 120 years a year axis keeps.
HIDDEN = [
    {"title": "Hidden manager evidence early", "event_time": "2026-10-19T03:00:00Z", "severity": "critical"},
    {"title": "Hidden gateway evidence late", "event_time": "2026-10-22T21:00:00Z", "severity": "high"},
    {"title": "Hidden gateway evidence without a time", "severity": "high"},
    {"title": "Hidden gateway evidence stamped ahead", "event_time": "2099-01-01T00:00:00Z", "severity": "high"},
    {"title": "Hidden gateway evidence of another century", "event_time": "1890-01-01T00:00:00Z", "severity": "high"},
]


def imported(client, base, rows, filename):
    response = client.post(base + "/imports", json={"filename": filename, "content": json.dumps(rows)})
    assert response.status_code == 201, response.json
    return response.json["id"]


def chart(client, base, **parameters):
    return client.get(base + "/timeline/activity", query_string=parameters)


@pytest.fixture
def shut_out(autopsy_case, client, database, login_as, user_ids):
    """A case whose manager restricted one import batch: the auditor, a member, may not see it. Every marker kind exists."""
    base = f"/api/cases/{autopsy_case}"
    public = imported(client, base, PUBLIC, "public.json")
    public_log = client.get(base + "/logs").json["items"][0]["id"]
    assert client.post(base + "/records/bookmark", json={"event_id": public_log, "title": "Team bookmark", "visibility": "team"}).status_code == 201
    assert (
        client.put(
            base + "/compliance",
            json={"version": 0, "regulators": ["nca"], "clock_started_at": "2026-10-20T10:01:00Z", "reason": "Detected by the gateway alert"},
        ).status_code
        == 200
    )
    rule = database.execute("SELECT id FROM rules ORDER BY id LIMIT 1").fetchone()[0]
    database.execute(
        "INSERT INTO alerts(alert_id,workspace_id,rule_id,rule_version,reason,evidence,severity,confidence,detected_at,dedup_key,trace,owner_case_id) VALUES ('boundary-alert',1,?,1,'Boundary alert','[]','high',.9,'2026-10-20T10:03:00Z','boundary-alert','{}',?)",
        (rule, autopsy_case),
    )
    action = database.execute(
        "INSERT INTO containment_actions(workspace_id,case_id,connector,action,target_type,target_value,criticality,blast_radius,reason,rollback_plan,dry_run,state,requested_by,requested_at,executed_at,updated_at) "
        "VALUES (1,?,'edr','isolate_host','host','FIN-WS-07','high','{}','Contain the host','isolate_host',0,'succeeded',?,'2026-10-20T10:05:00Z','2026-10-20T10:06:00Z','2026-10-20T10:06:00Z') RETURNING id",
        (autopsy_case, user_ids["soc_manager"]),
    ).fetchone()[0]
    database.execute(
        "INSERT INTO autopsy_custody(case_id,actor_id,action,details,previous_hash,entry_hash,created_at) VALUES (?,?,'containment_succeeded',?,'0','1','2026-10-20T10:06:00Z')",
        (autopsy_case, user_ids["soc_manager"], json.dumps({"containment_action_id": action})),
    )
    login_as("soc_manager")
    hidden = imported(client, base, HIDDEN, "hidden.json")
    assert client.post(base + "/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    restricted = client.put(base + f"/imports/{hidden}/access", json={"restricted": True, "members": [], "reason": "Boundary of the activity chart"})
    assert restricted.status_code == 200, restricted.json
    login_as("auditor")
    return base, hidden, public


def test_a_member_shut_out_of_a_batch_gets_neither_its_counts_nor_its_time_range(shut_out, client, login_as):
    base, _hidden, public = shut_out
    # Each filter matches logs in both batches (or, for the hidden batch's own words, in it alone), on each of the
    # chart's paths: the indexed one, the grouped pass for a severity, a batch or a reader who is not a manager, and the
    # one pass of a search.
    for filters in (
        {},
        {"severity": "critical"},
        {"severity": "high"},
        {"q": "gateway"},
        {"q": "evidence"},
        {"start": "2026-10-18T00:00:00Z", "end": "2026-10-23T00:00:00Z"},
        {"job_id": public},
        {"job_id": public, "severity": "high"},
    ):
        response = chart(client, base, **filters)
        assert response.status_code == 200, (filters, response.json)
        data = response.json
        own = client.get(base + "/timeline", query_string={"limit": 50, **filters}).json
        assert data["total"] == own["total"] and data["drawn"] == sum(bucket["count"] for bucket in data["buckets"]), filters
        # Every log the member's list holds is drawn or counted as not drawn, and nothing more: no hidden log is
        # counted as unknown, future or before the axis.
        assert data["drawn"] + sum((data["not_drawn"] or {}).values()) == own["total"], (filters, data["not_drawn"])
        assert data["not_drawn"] in ({"unknown_time": 0, "future": 0, "before_axis": 0, "other_entries": 0}, None), filters
        if data["axis"] and "start" not in filters:
            # The axis spans the member's own logs only; the hidden ones are on 19 and 22 October.
            assert data["axis"]["start"] >= "2026-10-20T09:00" and data["axis"]["end"] <= "2026-10-20T11:00", (filters, data["axis"])
        assert data["dense"] is None, filters
    data = chart(client, base).json
    assert (data["total"], data["drawn"]) == (3, 3)
    assert data["axis"]["start"] >= "2026-10-20T09:00" and data["axis"]["end"] <= "2026-10-20T11:00", data["axis"]
    assert data["bucket"]["unit"] == "minute"
    assert chart(client, base, severity="critical").json["state"] == "empty"
    # The manager sees both batches: the same chart reaches across three days.
    login_as("soc_manager")
    everything = chart(client, base).json
    assert everything["total"] == 8 and everything["axis"]["start"] < "2026-10-19T04:00" and everything["axis"]["end"] > "2026-10-22T20:00"
    # The hidden batch's logs off the axis are counted for the manager, as the member's assertions above never count them.
    assert everything["not_drawn"] == {"unknown_time": 1, "future": 1, "before_axis": 1, "other_entries": 0}, everything["not_drawn"]


def test_without_full_case_access_the_creation_time_is_the_only_marker(shut_out, client, database, login_as, monkeypatch):
    base, _hidden, public = shut_out
    case_id = int(base.rsplit("/", 1)[1])
    created = database.execute("SELECT created_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()[0]
    # Logs the member may see whose times keep them off the axis: one without a verified time, one stamped ahead.
    login_as("analyst")
    unknown = imported(client, base, [{"title": "Public record without a time"}], "unknown.json")
    future = imported(client, base, [{"title": "Public record stamped ahead", "event_time": "2099-01-01T00:00:00Z"}], "future.json")
    login_as("auditor")
    nothing = {"inside": 0, "outside": 0}
    cases = {
        "ready": {},
        "empty": {"severity": "critical"},
        "no_known_time": {"job_id": unknown},
        "only_future": {"job_id": future},
        "batch": {"job_id": public},
    }
    for state, filters in cases.items():
        data = chart(client, base, **filters).json
        assert data["state"] == ("ready" if state == "batch" else state), (state, data["state"])
        assert [(marker["kind"], marker["clocks"], marker["emphasis"]) for marker in data["markers"]] == [("case_opened", [], False)], state
        assert data["markers"][0]["at"].startswith(created[:19])
        assert data["markers_omitted"] == {"alert": nothing, "containment": nothing, "bookmark": nothing}, state
    monkeypatch.setattr(autopsy_ingestion, "SEARCH_COUNT_LIMIT", 1)
    capped = chart(client, base, q="public").json
    assert capped["state"] == "capped" and [marker["kind"] for marker in capped["markers"]] == ["case_opened"]
    assert capped["markers"][0]["clocks"] == [] and capped["markers_omitted"] == {"alert": nothing, "containment": nothing, "bookmark": nothing}
    monkeypatch.undo()
    # With full access every kind is there.
    login_as("soc_manager")
    assert {marker["kind"] for marker in chart(client, base).json["markers"]} == {"detection", "case_opened", "alert", "containment", "bookmark"}


def test_the_combined_timeline_and_a_hidden_batch_are_refused_as_the_list_refuses_them(shut_out, client):
    base, hidden, _public = shut_out
    combined = chart(client, base, scope="all")
    assert combined.status_code == 403 and combined.json["error"]["code"] == "BATCH_SCOPE_REQUIRED"
    assert client.get(base + "/chronology").status_code == 403
    batch = chart(client, base, job_id=hidden)
    listed = client.get(base + "/timeline", query_string={"job_id": hidden})
    assert batch.status_code == listed.status_code == 422
    assert batch.json["error"] == listed.json["error"]


def test_a_private_bookmark_is_its_authors_and_the_managers_only(autopsy_case, client, login_as, user_ids, monkeypatch):
    base = f"/api/cases/{autopsy_case}"
    public = imported(client, base, PUBLIC, "public.json")
    untimed = imported(client, base, [{"title": "Public record without a time"}], "untimed.json")
    logs = {item["title"]: item["id"] for item in client.get(base + "/logs").json["items"]}
    for log, title, visibility in (
        ("Public gateway login", "Shared with the team", "team"),
        ("Public proxy request", "Kept to myself", "private"),
        ("Public record without a time", "Untimed and private", "private"),
    ):
        assert client.post(base + "/records/bookmark", json={"event_id": logs[log], "title": title, "visibility": visibility}).status_code == 201
    login_as("soc_manager")
    assert client.post(base + "/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200

    def titles(**parameters):
        data = chart(client, base, **parameters).json
        omitted = data["markers_omitted"]["bookmark"]
        return sorted(marker["title"] for marker in data["markers"] if marker["kind"] == "bookmark"), omitted["inside"] + omitted["outside"]

    everything = ["Kept to myself", "Shared with the team", "Untimed and private"]
    assert titles() == (everything, 0)
    login_as("analyst")
    assert titles() == (everything, 0)
    # The combined timeline and one import batch apply the same rule.
    assert titles(scope="all") == (everything, 0)
    assert titles(job_id=public) == (["Kept to myself", "Shared with the team"], 0)
    untimed_marker = next(marker for marker in chart(client, base, job_id=untimed).json["markers"] if marker["kind"] == "bookmark")
    assert (untimed_marker["title"], untimed_marker["at"]) == ("Untimed and private", None)
    login_as("auditor")
    assert titles() == (["Shared with the team"], 0)
    assert titles(job_id=public) == (["Shared with the team"], 0)
    assert titles(job_id=untimed) == ([], 0)
    # Bounded to one: the hidden bookmarks are not even counted among those left out for the auditor.
    monkeypatch.setattr(timeline_activity, "BOOKMARK_LIMIT", 1)
    assert titles() == (["Shared with the team"], 0)
    login_as("soc_manager")
    assert titles()[1] == 2


def test_sign_in_permission_team_and_case_guards_answer_the_chart_as_they_answer_the_list(autopsy_case, app, client, database, login_as):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, PUBLIC, "public.json")
    with client.session_transaction() as state:
        state.clear()
    assert chart(client, base).status_code == 401
    login_as("soc_manager")
    assert (
        client.post(
            base + "/members", json={"user_id": database.execute("SELECT id FROM users WHERE role='auditor'").fetchone()[0], "responsibility": "reviewer"}
        ).status_code
        == 200
    )
    assert client.put("/api/team/roles/auditor", json={"permissions": ["events.read"]}).status_code == 200
    login_as("auditor")
    refused = chart(client, base)
    assert refused.status_code == client.get(base + "/timeline").status_code == 403
    other = create_team(app, "owner@activity-other.example.test", "Other", "Other Activity Team", DEMO_LOGIN_VALUE)
    workspace = database.execute("SELECT workspace_id FROM users WHERE id = ?", (other,)).fetchone()[0]
    with client.session_transaction() as state:
        state.clear()
        state.update(user_id=other, workspace_id=workspace, user_role="soc_manager", session_id=issue_session(app, other, workspace))
    foreign = chart(client, base)
    assert foreign.status_code == client.get(base + "/timeline").status_code == 404
    # Under the enforcement settings an unselected or unapproved case is refused here exactly as the list refuses it.
    login_as("analyst")
    app.config["REQUIRE_INVESTIGATION_SELECTION"] = True
    unselected, list_unselected = chart(client, base), client.get(base + "/timeline")
    assert unselected.status_code == list_unselected.status_code >= 400
    assert unselected.json["error"]["code"] == list_unselected.json["error"]["code"]
    app.config["REQUIRE_INVESTIGATION_SELECTION"] = False
    app.config["REQUIRE_CASE_APPROVAL"] = True
    pending = client.post("/api/cases", json={"title": "Pending approval review", "reason": "alert_review", "objective": "Wait for a manager's approval"})
    assert pending.status_code == 201, pending.json
    pending_base = f"/api/cases/{pending.json['id']}"
    unapproved, list_unapproved = chart(client, pending_base), client.get(pending_base + "/timeline")
    assert unapproved.status_code == list_unapproved.status_code >= 400
    assert unapproved.json["error"]["code"] == list_unapproved.json["error"]["code"]


def test_a_warm_count_never_replaces_a_fresh_batch_access_check(autopsy_case, client, database, login_as, user_ids):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, PUBLIC, "public.json")
    login_as("soc_manager")
    private = imported(client, base, HIDDEN, "private.json")
    assert client.post(base + "/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    login_as("auditor")
    assert chart(client, base).json["total"] == len(PUBLIC) + len(HIDDEN)
    version = client.get(base).json["version"]
    database.execute(
        "INSERT INTO autopsy_batch_access(job_id,restricted,changed_by,changed_at) VALUES (?,1,?,'2026-10-26T10:00:00Z')",
        (private, user_ids["soc_manager"]),
    )
    assert client.get(base).json["version"] == version
    data = chart(client, base).json
    assert (data["total"], data["drawn"]) == (3, 3) == (client.get(base + "/timeline").json["total"], sum(bucket["count"] for bucket in data["buckets"]))
    assert [marker["kind"] for marker in data["markers"]] == ["case_opened"]


def test_a_title_holding_markup_or_direction_controls_comes_back_as_plain_text(autopsy_case, client, database):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, PUBLIC, "public.json")
    log = client.get(base + "/logs").json["items"][0]["id"]
    title = '<img src=x onerror="alert(1)"> ‮evil‬ <b>bold</b>'
    saved = client.post(base + "/records/bookmark", json={"event_id": log, "title": title, "visibility": "team"})
    assert saved.status_code == 201, saved.json
    stored = next(record["payload"]["title"] for record in client.get(base + "/records?kind=bookmark").json["items"])
    rule = database.execute(
        "INSERT INTO rules(name, workspace_id, is_active, created_by, created_at) VALUES ('<script>rule()</script> ⁧name⁩', 1, 1, 1, '2026-10-24T00:00:00Z') RETURNING id"
    ).fetchone()[0]
    database.execute(
        "INSERT INTO alerts(alert_id,workspace_id,rule_id,rule_version,reason,evidence,severity,confidence,detected_at,dedup_key,trace,owner_case_id) VALUES ('markup-alert',1,?,1,'Markup alert','[]','low',.5,'2026-10-20T10:01:00Z','markup-alert','{}',?)",
        (rule, autopsy_case),
    )
    response = chart(client, base)
    assert response.headers["Content-Type"].startswith("application/json")
    markers = response.json["markers"]
    assert next(marker["title"] for marker in markers if marker["kind"] == "bookmark") == stored
    assert "<img" in stored
    assert next(marker["title"] for marker in markers if marker["kind"] == "alert") == "<script>rule()</script> ⁧name⁩"
