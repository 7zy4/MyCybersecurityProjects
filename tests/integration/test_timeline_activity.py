"""The activity chart above the case timeline (GET /api/cases/<id>/timeline/activity): its total is the list's under every
filter, every log the filters select is either in a bar or counted as not drawn with its reason, a bar's bounds sent
back to the list select exactly its logs, the case's own moments are marked from their own records, and the work stays
a fixed number of statements whatever the case's size."""

import json
import re
from datetime import UTC, datetime, timedelta

import pytest
from flask import session

from socify import autopsy_ingestion, timeline_activity
from socify.autopsy_ingestion import log_query
from socify.chronology_time import utc_key
from socify.db import get_db
from socify.timeutils import utc_now
from tests.conftest import DEMO_LOGIN_VALUE, create_team, issue_session

CORPUS = [
    {"title": "Alpha gateway login", "event_time": "2026-10-20T10:00:00Z", "severity": "high", "source_ip": "198.51.100.7"},
    {"title": "Alpha proxy request", "event_time": "2026-10-20T10:00:59.999999Z", "severity": "low"},
    {"title": "Beta resolver lookup", "event_time": "2026-10-20T10:01:00.5Z", "severity": "medium", "source_ip": "198.51.100.7"},
    {"title": "Beta firewall block", "event_time": "2026-10-20T10:07:30Z", "severity": "critical"},
    {"title": "Gamma backup finished", "event_time": "2026-10-20T11:45:00Z", "severity": "low"},
    {"title": "Gamma session opened", "event_time": "2026-10-21T02:00:00Z", "severity": "high", "source_ip": "198.51.100.7"},
    {"title": "Alpha without a source time", "severity": "medium"},
    {"title": "Alpha stamped far ahead", "event_time": "2099-01-01T00:00:00Z", "severity": "high"},
]
SECOND = [
    {"title": "Delta mail delivered", "event_time": "2026-10-20T10:03:00Z", "severity": "medium"},
    {"title": "Delta attachment saved", "event_time": "2026-10-20T10:04:15.25Z", "severity": "high", "source_ip": "198.51.100.7"},
]


def at(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def imported(client, base, rows, filename="activity.json"):
    response = client.post(base + "/imports", json={"filename": filename, "content": json.dumps(rows)})
    assert response.status_code == 201, response.json
    return response.json["id"]


def chart(client, base, **parameters):
    response = client.get(base + "/timeline/activity", query_string=parameters)
    assert response.status_code == 200, response.json
    return response.json


def listed(client, base, route="timeline", **parameters):
    response = client.get(f"{base}/{route}", query_string={"limit": 50, **parameters})
    assert response.status_code == 200, response.json
    return response.json


def assert_accounted(data):
    """Every log the filters select is in a bar or counted as not drawn, when the total is exact."""
    assert data["drawn"] == sum(bucket["count"] for bucket in data["buckets"])
    if data["total_relation"] == "eq":
        assert data["total"] == data["drawn"] + sum(data["not_drawn"].values())


@pytest.fixture
def corpus(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    first = imported(client, base, CORPUS)
    second = imported(client, base, SECOND, "second.json")
    return base, first, second


FILTERS = [
    {},
    {"q": "alpha"},
    {"q": "198.51.100.7"},
    {"severity": "critical"},
    {"severity": "high"},
    {"severity": "medium"},
    {"severity": "low"},
    {"start": "2026-10-20T10:01:00Z"},
    {"end": "2026-10-20T11:00:00Z"},
    {"start": "2026-10-20T10:00:00Z", "end": "2026-10-20T10:07:30Z"},
    {"job_id": "first"},
    {"job_id": "second"},
    {"q": "alpha", "severity": "high"},
    {"q": "198.51.100.7", "start": "2026-10-20T10:00:30Z"},
    {"job_id": "first", "severity": "low"},
    {"job_id": "second", "start": "2026-10-20T10:04:00Z", "end": "2026-10-20T10:05:00Z"},
]


@pytest.mark.parametrize("filters", FILTERS, ids=lambda filters: "&".join(f"{key}={value}" for key, value in filters.items()) or "none")
def test_the_total_and_its_relation_are_the_lists_under_every_filter(corpus, client, filters):
    base, first, second = corpus
    parameters = {key: {"first": first, "second": second}.get(value, value) for key, value in filters.items()}
    data = chart(client, base, **parameters)
    expected = listed(client, base, **parameters)
    assert (data["total"], data["total_relation"]) == (expected["total"], expected["total_relation"])
    assert data["scope"] == "logs" and data["not_drawn"]["other_entries"] == 0 and data["logs_total"] == data["total"]
    assert_accounted(data)


@pytest.mark.parametrize(
    "filters",
    [{}, {"q": "alpha"}, {"severity": "high"}, {"start": "2026-10-20T10:00:00Z", "end": "2026-10-20T12:00:00Z"}],
    ids=["none", "q", "severity", "period"],
)
def test_the_combined_timeline_counts_records_and_notes_the_viewer_may_read_without_drawing_them(corpus, client, login_as, user_ids, filters):
    base, _first, _second = corpus
    added = client.post(
        base + "/records/timeline",
        json={"title": "Alpha investigator observation", "event_time": "2026-10-20T10:02:00Z", "category": "observed", "source": "Retained exhibit"},
    )
    assert added.status_code == 201, added.json
    case_id = int(base.rsplit("/", 1)[1])
    assert client.post(f"/api/incidents/{case_id}/notes", json={"body": "Alpha shared team note", "visibility": "team"}).status_code == 201
    login_as("soc_manager")
    assert client.post(f"/api/incidents/{case_id}/notes", json={"body": "Alpha private manager note", "visibility": "private"}).status_code == 201
    login_as("analyst")
    data = chart(client, base, scope="all", **filters)
    combined = listed(client, base, "chronology", **filters)
    logs = listed(client, base, **filters)
    assert (data["total"], data["total_relation"]) == (combined["total"], combined["total_relation"])
    assert data["scope"] == "all"
    assert data["not_drawn"]["other_entries"] == combined["total"] - logs["total"] > 0
    assert data["logs_total"] == logs["total"]
    assert data["drawn"] + data["not_drawn"]["unknown_time"] + data["not_drawn"]["future"] + data["not_drawn"]["before_axis"] == logs["total"]
    assert_accounted(data)
    # The manager reads their own private note: one more entry for them, in the list and in the chart alike.
    login_as("soc_manager")
    assert chart(client, base, scope="all", **filters)["total"] == listed(client, base, "chronology", **filters)["total"]


def test_a_search_over_the_count_limit_is_said_and_not_charted(corpus, client, monkeypatch):
    base, _first, _second = corpus
    monkeypatch.setattr(autopsy_ingestion, "SEARCH_COUNT_LIMIT", 2)
    data = chart(client, base, q="alpha")
    assert listed(client, base, q="alpha")["total_relation"] == "gte"
    assert (data["state"], data["total"], data["logs_total"], data["total_relation"]) == ("capped", 2, 2, "gte")
    assert (data["bucket"], data["axis"], data["buckets"], data["drawn"], data["not_drawn"], data["dense"]) == (None, None, [], None, None, None)
    assert data["markers"], "markers are returned in every state"
    # The combined timeline adds its records and notes to the total in the capped state too, as its list does; the logs'
    # own lower bound stays apart in logs_total.
    case_id = int(base.rsplit("/", 1)[1])
    assert client.post(f"/api/incidents/{case_id}/notes", json={"body": "Alpha shared team note", "visibility": "team"}).status_code == 201
    combined = chart(client, base, q="alpha", scope="all")
    expected = listed(client, base, "chronology", q="alpha")
    assert (combined["state"], combined["total"], combined["total_relation"]) == ("capped", expected["total"], expected["total_relation"])
    assert combined["total"] > combined["logs_total"] == 2


def test_a_corpus_larger_than_one_page_is_counted_whole(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    imported(
        client, base, [{"title": f"Paged observation {index:03d}", "event_time": f"2026-10-20T10:{index // 60:02d}:{index % 60:02d}Z"} for index in range(120)]
    )
    page = listed(client, base)
    assert len(page["items"]) == 50 and page["total"] == 120
    data = chart(client, base)
    assert (data["state"], data["total"], data["drawn"]) == ("ready", 120, 120)
    assert data["bucket"]["unit"] == "minute"
    assert_accounted(data)


def test_each_bars_bounds_select_exactly_its_logs_in_the_list(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    imported(
        client,
        base,
        [
            {"title": "Edge first microsecond", "event_time": "2026-10-20T10:00:00Z"},
            {"title": "Edge last microsecond", "event_time": "2026-10-20T10:00:59.999999Z"},
            {"title": "Edge next minute", "event_time": "2026-10-20T10:01:00Z"},
            {"title": "Edge fraction", "event_time": "2026-10-20T10:01:00.000001Z"},
            {"title": "Edge half second", "event_time": "2026-10-20T10:02:30.5Z"},
            {"title": "Edge late", "event_time": "2026-10-20T10:14:59.999999Z"},
        ],
    )
    data = chart(client, base)
    filled = [bucket for bucket in data["buckets"] if bucket["count"]]
    assert [bucket["count"] for bucket in filled] == [2, 2, 1, 1]
    for bucket in data["buckets"]:
        assert listed(client, base, start=bucket["start"], end=bucket["end"])["total"] == bucket["count"]
        # Narrowing to the bar draws it alone, with the same count.
        narrowed = chart(client, base, start=bucket["start"], end=bucket["end"])
        if bucket["count"]:
            assert [item["count"] for item in narrowed["buckets"]] == [bucket["count"]]
            assert narrowed["axis"] == {"start": bucket["start"], "end": bucket["end"]}


def test_a_log_without_a_verified_time_is_counted_never_drawn_and_never_placed_by_its_import_time(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, [{"title": "Timed observation", "event_time": "2026-10-20T10:00:00Z"}, {"title": "Untimed observation"}])
    data = chart(client, base)
    assert data["not_drawn"]["unknown_time"] == 1 and data["drawn"] == 1
    assert data["axis"]["end"] < "2026-10-21"
    assert listed(client, base)["total"] == 2
    # A period already keeps known times only, in the list and in the chart.
    period = chart(client, base, start="2026-10-20T00:00:00Z")
    assert period["not_drawn"]["unknown_time"] == 0 and period["total"] == listed(client, base, start="2026-10-20T00:00:00Z")["total"] == 1


def test_a_log_stamped_after_now_is_counted_and_never_stretches_the_axis(autopsy_case, client, monkeypatch):
    base = f"/api/cases/{autopsy_case}"
    imported(
        client,
        base,
        [
            {"title": "Before the frozen moment", "event_time": "2026-10-20T10:00:00Z"},
            {"title": "Later before the frozen moment", "event_time": "2026-10-20T10:45:10Z"},
            {"title": "After the frozen moment", "event_time": "2026-10-20T11:30:00Z"},
        ],
    )
    monkeypatch.setattr(timeline_activity, "utc_now", lambda: at("2026-10-20T11:00:00Z"))
    data = chart(client, base)
    assert data["generated_at"] == "2026-10-20T11:00:00.000000Z"
    assert (data["drawn"], data["not_drawn"]["future"]) == (2, 1)
    assert data["axis"]["end"] == "2026-10-20T10:45:59.999999Z"
    assert data["bucket"]["unit"] == "minute"
    # An end in the future stops the axis at now, and the log after now stays counted beside the chart.
    ahead = chart(client, base, start="2026-10-20T10:00:00Z", end="2026-10-20T13:00:00Z")
    assert ahead["axis"] == {"start": "2026-10-20T10:00:00.000000Z", "end": "2026-10-20T11:00:00.000000Z"}
    assert (ahead["drawn"], ahead["not_drawn"]["future"], ahead["total"]) == (2, 1, 3)
    assert_accounted(ahead)
    # A period wholly after now has no axis: the logs it selects are only in the future, and the state says so.
    later = chart(client, base, start="2026-10-20T11:15:00Z", end="2026-10-20T12:00:00Z")
    assert (later["state"], later["axis"], later["bucket"], later["buckets"], later["not_drawn"]["future"]) == ("only_future", None, None, [], 1)


def test_nothing_drawable_is_said_by_the_fact_that_keeps_the_logs_off_the_axis(autopsy_case, client, monkeypatch):
    base = f"/api/cases/{autopsy_case}"
    monkeypatch.setattr(timeline_activity, "utc_now", lambda: at("2026-10-20T11:00:00Z"))
    unknown = imported(client, base, [{"title": "Unstamped record"}], "unknown.json")
    future = imported(client, base, [{"title": "Stamped ahead", "event_time": "2026-10-20T12:00:00Z"}], "future.json")
    states = {
        "no_known_time": chart(client, base, job_id=unknown),
        "only_future": chart(client, base, job_id=future),
        # Both facts at once: neither sentence alone is true.
        "no_drawable_time": chart(client, base),
    }
    for state, data in states.items():
        assert (data["state"], data["bucket"], data["axis"], data["buckets"], data["drawn"], data["dense"]) == (state, None, None, [], 0, None)
        assert_accounted(data)
    assert (states["no_drawable_time"]["not_drawn"]["unknown_time"], states["no_drawable_time"]["not_drawn"]["future"]) == (1, 1)


def test_the_states_of_an_empty_case_an_empty_period_a_single_log_and_logs_without_time(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    empty = chart(client, base)
    assert (empty["state"], empty["total"], empty["bucket"], empty["axis"], empty["buckets"]) == ("empty", 0, None, None, [])
    period = chart(client, base, start="2026-10-20T09:00:00Z", end="2026-10-20T09:29:59.999999Z")
    assert period["state"] == "empty" and period["bucket"]["unit"] == "minute"
    assert period["axis"] == {"start": "2026-10-20T09:00:00.000000Z", "end": "2026-10-20T09:29:59.999999Z"}
    assert len(period["buckets"]) == 30 and {bucket["count"] for bucket in period["buckets"]} == {0}
    one_side = chart(client, base, start="2026-10-20T09:00:00Z")
    assert (one_side["state"], one_side["axis"], one_side["buckets"]) == ("empty", None, [])
    imported(client, base, [{"title": "The only timed log", "event_time": "2026-10-20T10:00:30Z"}])
    single = chart(client, base)
    assert (single["state"], single["total"], single["bucket"]) == ("ready", 1, {"unit": "minute", "seconds": 60})
    assert len(single["buckets"]) == 30 and single["buckets"][14]["count"] == 1
    assert single["buckets"][14]["start"] == "2026-10-20T10:00:00.000000Z"


def test_logs_that_all_lack_a_verified_time_give_no_axis(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, [{"title": "Untimed first"}, {"title": "Untimed second"}])
    data = chart(client, base)
    assert (data["state"], data["bucket"], data["axis"], data["buckets"]) == ("no_known_time", None, None, [])
    assert data["not_drawn"]["unknown_time"] == data["total"] == 2


@pytest.mark.parametrize(
    "rows",
    [
        CORPUS + SECOND,
        [{"title": "Old record", "event_time": "2019-03-01T08:00:00Z"}, {"title": "Recent record", "event_time": "2026-10-20T10:00:00Z"}],
        [{"title": "Ancient stamp", "event_time": "1800-01-01T00:00:00Z"}, {"title": "Present stamp", "event_time": "2026-10-20T10:00:00Z"}],
        [{"title": f"Spread {index}", "event_time": f"2026-10-{1 + index % 28:02d}T{index % 24:02d}:30:00Z"} for index in range(60)],
    ],
    ids=["minutes-and-days", "months", "past-120-years", "days"],
)
def test_the_indexed_path_and_the_one_pass_path_count_the_same_buckets(autopsy_case, client, monkeypatch, rows):
    # One moment for both requests: an axis that reaches the present ends at now.
    monkeypatch.setattr(timeline_activity, "utc_now", lambda: datetime(2026, 11, 3, 9, tzinfo=UTC))
    base = f"/api/cases/{autopsy_case}"
    job = imported(client, base, rows)
    plain = chart(client, base)
    batch = chart(client, base, job_id=job)
    for key in ("state", "bucket", "axis", "buckets", "drawn", "not_drawn", "total"):
        assert plain[key] == batch[key], key
    assert_accounted(plain)
    if rows[0]["title"] == "Ancient stamp":
        assert plain["bucket"]["unit"] == "year" and len(plain["buckets"]) == 120
        assert plain["not_drawn"]["before_axis"] == 1 and plain["buckets"][0]["start"] == "1907-01-01T00:00:00.000000Z"


def kinds(data):
    return [(marker["kind"], marker["at"]) for marker in data["markers"]]


def test_detection_is_the_recorded_clock_start_else_the_evidenced_detection_step(autopsy_case, client, database, user_ids):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, CORPUS)
    log = next(item for item in listed(client, base)["items"] if item["title"] == "Alpha gateway login")
    exhibit = client.post(base + f"/logs/{log['id']}/exhibit", json={}).json["id"]
    created = database.execute("SELECT created_at FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0]
    data = chart(client, base)
    assert [marker["kind"] for marker in data["markers"]] == ["case_opened"]
    assert data["markers"][0]["at"] == utc_key(created) and data["markers"][0]["clocks"] == [] and data["markers"][0]["emphasis"] is False
    step = client.post(
        base + "/records/response",
        json={
            "title": "Gateway detection confirmed",
            "phase": "detection",
            "status": "succeeded",
            "performed_at": "2026-10-20T10:05:00Z",
            "performed_by": user_ids["analyst"],
            "evidence_id": exhibit,
            "details": "Detection confirmed from the retained gateway log",
        },
    )
    assert step.status_code == 201, step.json
    evidenced = chart(client, base)["markers"][0]
    assert (evidenced["kind"], evidenced["basis"], evidenced["at"], evidenced["emphasis"]) == ("detection", "evidenced", "2026-10-20T10:05:00.000000Z", True)
    recorded = client.put(base + "/compliance", json={"version": 0, "clock_started_at": "2026-10-20T10:02:00Z", "reason": "Detected by the gateway alert"})
    assert recorded.status_code == 200, recorded.json
    markers = chart(client, base)["markers"]
    detections = [marker for marker in markers if marker["kind"] == "detection"]
    assert [(marker["basis"], marker["at"]) for marker in detections] == [("recorded", "2026-10-20T10:02:00.000000Z")]
    assert markers[0]["kind"] == "detection"


@pytest.mark.parametrize(
    ("sla", "regulators", "clocks"), [(False, [], []), (True, [], ["sla"]), (False, ["nca"], ["regulatory"]), (True, ["nca"], ["sla", "regulatory"])]
)
def test_the_case_created_marker_carries_the_clocks_that_start_there(autopsy_case, client, database, user_ids, sla, regulators, clocks):
    base = f"/api/cases/{autopsy_case}"
    if sla:
        database.execute(
            "INSERT INTO autopsy_records(case_id,kind,payload,created_by,updated_by,created_at,updated_at) VALUES (?,'workflow_sla','{}',?,?,'2026-10-20T10:00:00Z','2026-10-20T10:00:00Z')",
            (autopsy_case, user_ids["soc_manager"], user_ids["soc_manager"]),
        )
    if regulators:
        assert client.put(base + "/compliance", json={"version": 0, "regulators": regulators}).status_code == 200
    opened = next(marker for marker in chart(client, base)["markers"] if marker["kind"] == "case_opened")
    assert opened["clocks"] == clocks and opened["emphasis"] is bool(clocks)
    if regulators:
        # A recorded clock start moves the regulatory deadlines off the creation time.
        version = client.get(base + "/compliance").json["version"]
        assert (
            client.put(
                base + "/compliance", json={"version": version, "clock_started_at": "2026-10-20T10:02:00Z", "reason": "Detected by the gateway alert"}
            ).status_code
            == 200
        )
        opened = next(marker for marker in chart(client, base)["markers"] if marker["kind"] == "case_opened")
        assert opened["clocks"] == [clock for clock in clocks if clock != "regulatory"]


def add_alert(database, case_id, detected_at, key, severity="high"):
    rule, name = database.execute("SELECT id, name FROM rules ORDER BY id LIMIT 1").fetchone()
    database.execute(
        "INSERT INTO alerts(alert_id,workspace_id,rule_id,rule_version,reason,evidence,severity,confidence,detected_at,dedup_key,trace,owner_case_id) VALUES (?,1,?,1,'Activity alert','[]',?,.9,?,?,'{}',?)",
        (key, rule, severity, detected_at, key, case_id),
    )
    return name


def add_containment(database, case_id, user_id, *, state, dry_run=0, confirmed=False, executed_at="2026-10-20T10:20:00Z", target="FIN-WS-07"):
    action = database.execute(
        "INSERT INTO containment_actions(workspace_id,case_id,connector,action,target_type,target_value,criticality,blast_radius,reason,rollback_plan,dry_run,state,requested_by,requested_at,executed_at,updated_at) "
        "VALUES (1,?,'edr','isolate_host','host',?,'high','{}','Contain the host','isolate_host',?,?,?,'2026-10-20T10:10:00Z',?,'2026-10-20T10:30:00Z') RETURNING id",
        (case_id, target, dry_run, state, user_id, executed_at),
    ).fetchone()[0]
    if confirmed:
        database.execute(
            "INSERT INTO autopsy_custody(case_id,actor_id,action,details,previous_hash,entry_hash,created_at) VALUES (?,?,'containment_succeeded',?,'0','1','2026-10-20T10:20:00Z')",
            (case_id, user_id, json.dumps({"containment_action_id": action})),
        )
    return action


def test_alerts_and_bookmarks_are_marked_at_their_own_times(autopsy_case, client, database):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, CORPUS)
    name = add_alert(database, autopsy_case, "2026-10-20T10:06:00Z", "activity-alert")
    logs = {item["title"]: item["id"] for item in listed(client, base)["items"]}
    for title, log in (("Gateway login of interest", "Alpha gateway login"), ("Untimed log of interest", "Alpha without a source time")):
        saved = client.post(base + "/records/bookmark", json={"event_id": logs[log], "title": title, "color": "gold", "visibility": "team"})
        assert saved.status_code == 201, saved.json
    data = chart(client, base)
    alert = next(marker for marker in data["markers"] if marker["kind"] == "alert")
    assert (alert["at"], alert["title"], alert["severity"], alert["emphasis"]) == ("2026-10-20T10:06:00.000000Z", name, "high", False)
    bookmarks = {marker["title"]: marker for marker in data["markers"] if marker["kind"] == "bookmark"}
    assert bookmarks["Gateway login of interest"]["at"] == "2026-10-20T10:00:00.000000Z"
    assert bookmarks["Untimed log of interest"]["at"] is None
    # A marker carries what the page shows and nothing more: no record, alert or log identifier, no bookmark colour.
    fields = {"kind", "at", "emphasis", "title", "basis", "clocks", "action", "target", "severity"}
    assert all(set(marker) == fields for marker in data["markers"]), [sorted(marker) for marker in data["markers"]]
    assert bookmarks["Gateway login of interest"]["severity"] is None
    # Ordered by time, a marker without one last; markers ignore the search and severity filters.
    assert data["markers"][-1]["at"] is None
    assert [marker["at"] for marker in data["markers"][:-1]] == sorted(marker["at"] for marker in data["markers"][:-1])
    assert kinds(chart(client, base, q="beta", severity="critical")) == kinds(data)


def test_only_containment_confirmed_by_the_custody_chain_is_marked(autopsy_case, client, database, user_ids):
    base = f"/api/cases/{autopsy_case}"
    user = user_ids["soc_manager"]
    add_containment(database, autopsy_case, user, state="succeeded", dry_run=1, confirmed=True, target="SIMULATED-HOST")
    add_containment(database, autopsy_case, user, state="failed", target="FAILED-HOST")
    add_containment(database, autopsy_case, user, state="outcome_unknown", target="UNKNOWN-HOST")
    add_containment(database, autopsy_case, user, state="rolled_back", target="UNKNOWN-ROLLED-BACK")
    live = add_containment(database, autopsy_case, user, state="succeeded", confirmed=True, executed_at="2026-10-20T10:21:00Z", target="LIVE-HOST")
    reverted = add_containment(database, autopsy_case, user, state="rolled_back", confirmed=True, executed_at="2026-10-20T10:22:00Z", target="REVERTED-HOST")
    assert live and reverted
    marked = [marker for marker in chart(client, base)["markers"] if marker["kind"] == "containment"]
    assert [(marker["target"], marker["action"], marker["at"]) for marker in marked] == [
        ("LIVE-HOST", "isolate_host", "2026-10-20T10:21:00.000000Z"),
        ("REVERTED-HOST", "isolate_host", "2026-10-20T10:22:00.000000Z"),
    ]


def test_containment_of_another_team_is_never_marked_on_this_case(autopsy_case, app, client, database, user_ids):
    base = f"/api/cases/{autopsy_case}"
    other = create_team(app, "owner@activity-containment.example.test", "Other", "Other Containment Team", DEMO_LOGIN_VALUE)
    workspace = database.execute("SELECT workspace_id FROM users WHERE id = ?", (other,)).fetchone()[0]
    add_containment(database, autopsy_case, user_ids["soc_manager"], state="succeeded", confirmed=True, target="OWN-HOST")
    foreign = add_containment(database, autopsy_case, user_ids["soc_manager"], state="succeeded", confirmed=True, target="FOREIGN-HOST")
    database.execute("UPDATE containment_actions SET workspace_id = ? WHERE id = ?", (workspace, foreign))
    marked = [marker["target"] for marker in chart(client, base)["markers"] if marker["kind"] == "containment"]
    assert marked == ["OWN-HOST"]


def test_marker_lists_are_bounded_and_say_how_many_were_left_out(autopsy_case, client, database, user_ids, monkeypatch):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, CORPUS)
    for index in range(4):
        add_alert(database, autopsy_case, f"2026-10-20T10:0{index}:30Z", f"bounded-alert-{index}")
    for index in range(3):
        add_containment(
            database,
            autopsy_case,
            user_ids["soc_manager"],
            state="succeeded",
            confirmed=True,
            executed_at=f"2026-10-20T10:2{index}:00Z",
            target=f"HOST-{index}",
        )
    logs = [item["id"] for item in listed(client, base)["items"]]
    for index, log in enumerate(logs[:3]):
        assert client.post(base + "/records/bookmark", json={"event_id": log, "title": f"Bounded bookmark {index}", "visibility": "team"}).status_code == 201
    monkeypatch.setattr(timeline_activity, "MARKER_LIMIT", 2)
    monkeypatch.setattr(timeline_activity, "BOOKMARK_LIMIT", 1)
    data = chart(client, base)
    count = {kind: sum(1 for marker in data["markers"] if marker["kind"] == kind) for kind in ("alert", "containment", "bookmark")}
    assert count == {"alert": 2, "containment": 2, "bookmark": 1}
    # The axis runs over the logs' minutes (10:00 to 11:45 and the next day): the alerts and the bookmarks' logs lie on
    # it, the actions at 10:20 to 10:22 too.
    assert data["markers_omitted"] == {
        "alert": {"inside": 2, "outside": 0},
        "containment": {"inside": 1, "outside": 0},
        "bookmark": {"inside": 2, "outside": 0},
    }
    # Each kind keeps its earliest on the axis: the earliest alerts and actions, and the bookmark on the earliest log.
    kept = next(marker for marker in data["markers"] if marker["kind"] == "bookmark")
    assert (kept["title"], kept["at"]) == ("Bounded bookmark 0", "2026-10-20T10:00:00.000000Z")
    assert [marker["at"] for marker in data["markers"] if marker["kind"] == "alert"] == ["2026-10-20T10:00:30.000000Z", "2026-10-20T10:01:30.000000Z"]


def test_a_narrowed_period_keeps_the_markers_inside_it_and_counts_the_rest_inside_and_outside(autopsy_case, client, database, monkeypatch):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, [{"title": f"Week observation {day}", "event_time": f"2026-10-{12 + day:02d}T12:00:00Z"} for day in range(7)])
    # 150 linked alerts over the week, every 67 minutes from Monday 00:00: the earliest 60 end on Wednesday.
    moments = [datetime(2026, 10, 12, tzinfo=UTC) + timedelta(minutes=67 * index) for index in range(150)]
    for index, moment in enumerate(moments):
        add_alert(database, autopsy_case, moment.strftime("%Y-%m-%dT%H:%M:%SZ"), f"week-alert-{index}")
    day_five = {"start": "2026-10-16T00:00:00Z", "end": "2026-10-16T23:59:59.999999Z"}
    on_day = [utc_key(moment) for moment in moments if moment.date().isoformat() == "2026-10-16"]
    assert 15 < len(on_day) < timeline_activity.MARKER_LIMIT
    data = chart(client, base, **day_five)
    alerts = [marker["at"] for marker in data["markers"] if marker["kind"] == "alert"]
    # Every alert of day 5 is there, and the rest of the limit is filled from the earliest of the others.
    assert set(on_day) <= set(alerts) and len(alerts) == timeline_activity.MARKER_LIMIT
    others = [utc_key(moment) for moment in moments if utc_key(moment) not in on_day][: timeline_activity.MARKER_LIMIT - len(on_day)]
    assert sorted(set(alerts) - set(on_day)) == others
    assert data["markers_omitted"]["alert"] == {"inside": 0, "outside": 150 - timeline_activity.MARKER_LIMIT}
    # With a smaller limit than the day holds, the day's earliest are kept and the rest of the day is counted inside.
    monkeypatch.setattr(timeline_activity, "MARKER_LIMIT", 5)
    narrowed = chart(client, base, **day_five)
    assert [marker["at"] for marker in narrowed["markers"] if marker["kind"] == "alert"] == on_day[:5]
    assert narrowed["markers_omitted"]["alert"] == {"inside": len(on_day) - 5, "outside": 150 - len(on_day)}
    # The whole week: the axis runs over the logs' days (six-hour bars from Monday noon), so the alerts before it and
    # after it are off the axis, and the earliest on it are kept.
    week = chart(client, base)
    on_axis = [utc_key(moment) for moment in moments if week["axis"]["start"] <= utc_key(moment) <= week["axis"]["end"]]
    assert 0 < len(on_axis) < 150
    assert [marker["at"] for marker in week["markers"] if marker["kind"] == "alert"] == on_axis[:5]
    assert week["markers_omitted"]["alert"] == {"inside": len(on_axis) - 5, "outside": 150 - len(on_axis)}


def plans(app, user_id, case_id, query=""):
    """For exactly what the statement builders return for the list's conditions, as that user: the query plan, and whether
    the program reads a column of a log row itself (rather than the index alone). SQLite reports a range on an indexed
    expression as "USING INDEX", not "COVERING", even when the program reads nothing but the index: the program shows it."""
    with app.test_request_context(f"/api/cases/{case_id}/timeline/activity{query}"):
        session.update(user_id=user_id, workspace_id=1, session_id=issue_session(app, user_id))
        where, args = log_query(case_id)
        now_key = utc_key(utc_now())
        edges = [(0, "2026-10-20T10:00:00.000000Z", "2026-10-20T10:01:00.000000Z"), (1, "2026-10-20T10:01:00.000000Z", "2026-10-20T10:02:00.000000Z")]
        statements = {
            "A1": timeline_activity.extent_sql(where, args, now_key),
            "A2": timeline_activity.extent_sql(where, args, now_key, latest=True),
            "A3": timeline_activity.future_sql(where, args, now_key),
            "A4 below": timeline_activity.unknown_sql(where, args, above=False),
            "A4 above": timeline_activity.unknown_sql(where, args, above=True),
            "A5": timeline_activity.bucket_counts_sql(where, args, edges),
            "alert": timeline_activity.alert_markers_sql(1, case_id),
            "containment": timeline_activity.containment_markers_sql(1, case_id),
            "bookmark": timeline_activity.bookmark_markers_sql(case_id),
        }
        root = get_db().execute("SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = 'case_events'").fetchone()[0]
        found = {}
        for name, (sql, values) in statements.items():
            plan = " / ".join(str(row[3]) for row in get_db().execute("EXPLAIN QUERY PLAN " + sql, values))
            program = get_db().execute("EXPLAIN " + sql, values).fetchall()
            rows = {step[2] for step in program if step[1] == "OpenRead" and step[3] == root}
            found[name] = (plan, any(step[1] in ("Column", "Rowid") and step[2] in rows for step in program))
        return found


def test_the_chart_reads_the_chronology_index_and_the_marker_indexes(autopsy_case, app, client, login_as, user_ids):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, CORPUS)
    login_as("soc_manager")
    private = imported(client, base, SECOND, "private.json")
    assert client.post(base + "/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    assert client.put(base + f"/imports/{private}/access", json={"restricted": True, "members": [], "reason": "Plan check boundary"}).status_code == 200
    manager = plans(app, user_ids["soc_manager"], autopsy_case)
    for name in ("A1", "A2", "A3", "A4 below", "A4 above", "A5"):
        plan, reads_rows = manager[name]
        # A range on the chronology index, read from the index alone: no scan, no sort, no log row.
        assert "SEARCH ce USING" in plan and "INDEX idx_autopsy_chronology_logs" in plan, (name, plan)
        assert "SCAN ce" not in plan and "TEMP B-TREE" not in plan and not reads_rows, (name, plan)
    assert "idx_containment_case" in manager["containment"][0], manager["containment"]
    assert "idx_autopsy_records_case" in manager["bookmark"][0], manager["bookmark"]


def statements_for(app, client, base, monkeypatch, **parameters):
    """The statements one chart request runs on its connection from the chart module's first read."""
    seen = []
    real = timeline_activity.get_db

    def traced():
        connection = real()
        connection.set_trace_callback(seen.append)
        return connection

    monkeypatch.setattr(timeline_activity, "get_db", traced)
    try:
        data = chart(client, base, **parameters)
    finally:
        monkeypatch.setattr(timeline_activity, "get_db", real)
    return data, [statement for statement in seen if not statement.startswith("--")]


def test_a_filter_that_reads_the_row_counts_in_one_grouped_pass_never_one_range_per_bucket(autopsy_case, app, client, login_as, user_ids, monkeypatch):
    base = f"/api/cases/{autopsy_case}"
    # Three batches over the same days, imported one after another: on disk their logs are out of time order.
    jobs = []
    for batch in range(3):
        rows = [
            {
                "title": f"Interleaved batch {batch} day {day} hour {hour}",
                "event_time": f"2026-10-{10 + day:02d}T{hour:02d}:{batch * 7:02d}:00Z",
                "severity": ("high", "low", "medium")[(day + hour + batch) % 3],
            }
            for day in range(5)
            for hour in range(0, 24, 3)
        ]
        jobs.append(imported(client, base, rows, f"interleaved-{batch}.json"))
    login_as("soc_manager")
    assert client.post(base + "/members", json={"user_id": user_ids["auditor"], "responsibility": "reviewer"}).status_code == 200
    for role, parameters in (("soc_manager", {"severity": "high"}), ("auditor", {}), ("soc_manager", {"job_id": jobs[1]})):
        login_as(role)
        data, statements = statements_for(app, client, base, monkeypatch, **parameters)
        assert data["state"] == "ready" and data["drawn"] == sum(bucket["count"] for bucket in data["buckets"]) > 0
        # (1) One grouped pass for the buckets; never a statement with a count per bucket. The ends and the logs not
        # drawn: from the chronology index while the filter keeps the case's active logs (a severity, a member's view),
        # in one summary pass for one import batch, which that index does not order.
        assert not [statement for statement in statements if "WITH edges" in statement], role
        assert sum("GROUP BY bucket" in statement for statement in statements) == 1, role
        assert sum("COUNT(*) FILTER (WHERE ce.time_known<>1)" in statement for statement in statements) == (1 if "job_id" in parameters else 0), role
        query = "?" + "&".join(f"{key}={value}" for key, value in parameters.items())
        with app.test_request_context(f"/api/cases/{autopsy_case}/timeline/activity{query}"):
            session.update(user_id=user_ids[role], workspace_id=1, session_id=issue_session(app, user_ids[role]))
            where, args = log_query(autopsy_case)
            now_key = utc_key(utc_now())
            first = timeline_activity.bucket_index(data["bucket"]["unit"], at(data["buckets"][0]["start"]))
            origin = int((timeline_activity.bucket_start(data["bucket"]["unit"], first) - timeline_activity.EPOCH).total_seconds())
            listed_plan = " / ".join(str(row[3]) for row in get_db().execute(f"EXPLAIN QUERY PLAN SELECT COUNT(*) FROM case_events ce WHERE {where}", args))
            for sql, values in (
                timeline_activity.summary_sql("case_events ce", where, args, now_key),
                timeline_activity.grouped_counts_sql(
                    "case_events ce", where, args, data["bucket"]["unit"], origin, data["buckets"][0]["start"], data["buckets"][-1]["end"]
                ),
            ):
                plan = [str(row[3]) for row in get_db().execute("EXPLAIN QUERY PLAN " + sql, values)]
                # (2) One pass over the logs; any per-row subquery is the reader's batch visibility, which the list's own
                # count pays as well.
                assert sum(bool(re.match(r"(SCAN|SEARCH) ce\b", line)) for line in plan) == 1, (role, plan)
                assert sum("CORRELATED" in line for line in plan) == listed_plan.count("CORRELATED"), (role, plan, listed_plan)
            if "job_id" not in parameters:
                for sql, values in (
                    timeline_activity.extent_sql(where, args, now_key),
                    timeline_activity.extent_sql(where, args, now_key, latest=True),
                    timeline_activity.future_sql(where, args, now_key),
                    timeline_activity.unknown_sql(where, args, above=False),
                    timeline_activity.unknown_sql(where, args, above=True),
                ):
                    plan = " / ".join(str(row[3]) for row in get_db().execute("EXPLAIN QUERY PLAN " + sql, values))
                    # A range on the chronology index (the first drawable key in its order, the short ranges of unknown
                    # and future times), never a pass that works the key out of every row.
                    assert "SEARCH ce USING INDEX idx_autopsy_chronology_logs" in plan and "SCAN ce" not in plan, (role, plan)
            # (3) The grouped pass counts what one range per bucket counts, for the same conditions.
            edges = [
                (
                    slot,
                    bucket["start"],
                    data["buckets"][slot + 1]["start"] if slot + 1 < len(data["buckets"]) else utc_key(at(bucket["end"]) + timedelta(microseconds=1)),
                )
                for slot, bucket in enumerate(data["buckets"])
            ]
            ranged = dict(get_db().execute(*timeline_activity.bucket_counts_sql(where, args, edges)).fetchall())
            assert [bucket["count"] for bucket in data["buckets"]] == [ranged[slot] for slot in range(len(edges))], role


def test_a_search_runs_once_for_the_chart(corpus, app, client, monkeypatch):
    base, _first, _second = corpus
    for query, predicate in (("alpha", "MATCH"), ("198.51.100.7", "socify_log_ip")):
        data, statements = statements_for(app, client, base, monkeypatch, q=query)
        assert data["state"] in {"ready", "no_drawable_time"}
        assert sum(predicate in statement for statement in statements) == 1, (query, statements)
        assert not [statement for statement in statements if "GROUP BY bucket" in statement or "WITH edges" in statement], query
        assert data["total"] == listed(client, base, q=query)["total"]
        assert_accounted(data)


def test_a_large_case_costs_the_same_number_of_statements_as_a_small_one(autopsy_case, app, client, database, login_as, user_ids, monkeypatch):
    small = f"/api/cases/{autopsy_case}"
    imported(client, small, [{"title": f"Small observation {index}", "event_time": f"2026-10-20T10:0{index}:00Z"} for index in range(10)])
    large_case = client.post(
        "/api/cases", json={"title": "Large activity review", "reason": "alert_review", "objective": "Measure the chart on a large case"}
    ).json["id"]
    large = f"/api/cases/{large_case}"
    database.execute("BEGIN")
    database.executemany(
        "INSERT INTO security_events(event_id,source,severity,category,title,event_time,ingested_at,normalized_fields,owner_case_id) VALUES (?,?,?,?,?,?,?,?,?)",
        [
            (
                f"activity-scale-{index}",
                "test-corpus",
                "low",
                "network",
                f"Scale observation {index}",
                datetime.fromtimestamp(at("2026-10-20T08:00:00Z").timestamp() + index, UTC).isoformat().replace("+00:00", "Z"),
                "2026-10-21T00:00:00Z",
                '{"event_time_known": true}',
                large_case,
            )
            for index in range(20000)
        ],
    )
    database.execute(
        "INSERT INTO case_events(case_id,event_id,attached_by,attached_at) SELECT ?,id,?,? FROM security_events WHERE owner_case_id=?",
        (large_case, user_ids["analyst"], "2026-10-21T00:00:00Z", large_case),
    )
    database.commit()
    small_data, small_statements = statements_for(app, client, small, monkeypatch)
    large_data, large_statements = statements_for(app, client, large, monkeypatch)
    assert small_data["drawn"] == 10
    assert (
        (large_data["total"], large_data["drawn"]) == (20000, 20000) == (listed(client, large)["total"], sum(item["count"] for item in large_data["buckets"]))
    )
    assert large_data["bucket"]["unit"] == "five_minutes" and len(large_data["buckets"]) <= timeline_activity.MAX_BARS
    assert len(small_statements) == len(large_statements) > 0


def vm_work(sql, values):
    """The thousands of virtual machine steps SQLite takes to run a statement, as its progress handler counts them."""
    ticks = [0]

    def tick():
        ticks[0] += 1
        return 0

    connection = get_db()
    connection.set_progress_handler(tick, 1000)
    try:
        connection.execute(sql, values).fetchall()
    finally:
        connection.set_progress_handler(None, 1000)
    return ticks[0]


def test_a_period_bounds_each_count_by_its_own_range_never_by_the_period_start(app, client, database, login_as, user_ids):
    login_as("soc_manager")
    case_id = client.post("/api/cases", json={"title": "Steady activity review", "reason": "alert_review", "objective": "Count a period by its buckets"}).json[
        "id"
    ]
    first = at("2026-10-20T08:00:00Z")
    database.execute("BEGIN")
    database.executemany(
        "INSERT INTO security_events(event_id,source,severity,category,title,event_time,ingested_at,normalized_fields,owner_case_id) VALUES (?,?,?,?,?,?,?,?,?)",
        [
            (
                f"activity-steady-{index}",
                "test-corpus",
                ("low", "high")[index % 2],
                "network",
                f"Steady observation {index}",
                utc_key(first + timedelta(seconds=6 * index)),
                "2026-10-21T00:00:00Z",
                '{"event_time_known": true}',
                case_id,
            )
            for index in range(6000)
        ],
    )
    database.execute(
        "INSERT INTO case_events(case_id,event_id,attached_by,attached_at) SELECT ?,id,?,? FROM security_events WHERE owner_case_id=?",
        (case_id, user_ids["analyst"], "2026-10-21T00:00:00Z", case_id),
    )
    database.commit()
    # Sixty ten-minute buckets over the ten hours the logs cover.
    edges = [(slot, utc_key(first + timedelta(minutes=10 * slot)), utc_key(first + timedelta(minutes=10 * (slot + 1)))) for slot in range(60)]
    period = "start=2026-10-20T08:00:00Z&end=2026-10-20T17:59:59Z"
    work = {}
    for name, query in (("whole", ""), ("period", period), ("severity", "severity=high"), ("severity in a period", f"severity=high&{period}")):
        with app.test_request_context(f"/api/cases/{case_id}/timeline/activity?{query}"):
            session.update(user_id=user_ids["soc_manager"], workspace_id=1, session_id=issue_session(app, user_ids["soc_manager"]))
            where, args = log_query(case_id)
            now_key = utc_key(utc_now())
            counts = timeline_activity.bucket_counts_sql(where, args, edges)
            assert [count for _slot, count in get_db().execute(*counts)] == [100 if "severity" not in query else 50] * 60, name
            work[name] = {
                "buckets": vm_work(*counts),
                "future": vm_work(*timeline_activity.future_sql(where, args, now_key)),
                "latest": vm_work(*timeline_activity.extent_sql(where, args, now_key, latest=True)),
                "grouped": vm_work(
                    *timeline_activity.grouped_counts_sql(
                        "case_events ce", where, args, "minute", int((first - timeline_activity.EPOCH).total_seconds()), edges[0][1], edges[-1][2]
                    )
                ),
            }
    # A period's own bound on the key never replaces a bucket's: each bucket is still a range of its own, read once, the
    # period's two comparisons added to each log read. A walk from the period's start for every bucket would read each
    # log thirty times over here.
    assert work["period"]["buckets"] <= 4 * work["whole"]["buckets"] + 5, work
    assert work["severity in a period"]["buckets"] <= 4 * work["severity"]["buckets"] + 5, work
    assert work["severity in a period"]["grouped"] <= 4 * work["severity"]["grouped"] + 5, work
    # No log is stamped after now: counting them reads nothing, and the latest log is found at once, period or not.
    for name, spent in work.items():
        assert spent["future"] <= 1 and spent["latest"] <= 1, (name, spent)


@pytest.mark.parametrize(
    ("parameters", "code", "message"),
    [
        ({"start": "0001-01-01T00:00:00+05:00"}, "INVALID_TIMELINE_FILTER", "الوقت خارج النطاق المدعوم"),
        ({"end": "9999-12-31T23:59:59-05:00"}, "INVALID_TIMELINE_FILTER", "الوقت خارج النطاق المدعوم"),
        ({"page": "2"}, "INVALID_TIMELINE_FILTER", "مرشح غير معروف"),
        ({"limit": "50"}, "INVALID_TIMELINE_FILTER", "مرشح غير معروف"),
        ({"scope": "records"}, "INVALID_TIMELINE_FILTER", "نطاق المخطط غير معروف"),
        ({"scope": "all", "job_id": "1"}, "INVALID_TIMELINE_FILTER", "مرشح الدفعة لا يُستخدم مع الخط الشامل"),
        ({"start": "not a time"}, "INVALID_TIMELINE_FILTER", None),
        ({"end": "2026-13-40T99:00:00Z"}, "INVALID_TIMELINE_FILTER", None),
        ({"start": "2026-10-21T00:00:00Z", "end": "2026-10-20T00:00:00Z"}, "INVALID_TIMELINE_FILTER", "بداية الفترة تتجاوز نهايتها"),
        ({"severity": "urgent"}, "INVALID_TIMELINE_FILTER", None),
        ({"job_id": "abc"}, "INVALID_TIMELINE_FILTER", "معرف نسخة الاستيراد غير صالح"),
        ({"q": "x" * 201}, "INVALID_TIMELINE_FILTER", "نص البحث يتجاوز الحد المسموح"),
    ],
    ids=[
        "start-before-year-1",
        "end-after-year-9999",
        "page",
        "limit",
        "scope",
        "scope-all-with-batch",
        "bad-start",
        "bad-end",
        "start-after-end",
        "severity",
        "batch-id",
        "long-search",
    ],
)
def test_the_contract_refuses_what_the_list_refuses_and_what_the_chart_cannot_draw(autopsy_case, client, parameters, code, message):
    response = client.get(f"/api/cases/{autopsy_case}/timeline/activity", query_string=parameters)
    assert response.status_code == 422, response.json
    assert response.json["error"]["code"] == code
    if message:
        assert response.json["error"]["message"] == message


def test_a_missing_case_is_not_found(client, login_as):
    login_as("analyst")
    response = client.get("/api/cases/999999/timeline/activity")
    assert response.status_code == 404 and response.json["error"]["code"] in {"CASE_NOT_FOUND", "NOT_FOUND"}


def test_an_empty_batch_filter_is_no_filter_with_the_combined_timeline_as_with_the_logs(autopsy_case, client):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, CORPUS)
    combined = chart(client, base, scope="all", job_id="")
    assert (combined["scope"], combined["total"]) == ("all", listed(client, base, "chronology")["total"])
    assert chart(client, base, job_id="")["total"] == listed(client, base, job_id="")["total"]


def test_a_refusal_that_is_not_a_public_message_names_the_filter_and_period_only(autopsy_case, client, monkeypatch):
    from socify import autopsy_investigation

    def broken(case_id):
        raise ValueError("internal detail")

    monkeypatch.setattr(autopsy_investigation, "log_query", broken)
    response = client.get(f"/api/cases/{autopsy_case}/timeline/activity")
    assert response.status_code == 422
    assert (response.json["error"]["code"], response.json["error"]["message"]) == ("INVALID_TIMELINE_FILTER", "حدد مرشحًا وفترة صالحين")


def test_full_case_access_is_read_once_by_the_chart(autopsy_case, client, monkeypatch):
    from socify import autopsy_investigation, autopsy_pipeline

    base = f"/api/cases/{autopsy_case}"
    imported(client, base, CORPUS)
    calls = []

    def counted(case_id, user=None):
        calls.append(case_id)
        return autopsy_pipeline.case_full_access(case_id, user)

    monkeypatch.setattr(autopsy_investigation, "case_full_access", counted)
    monkeypatch.setattr(timeline_activity, "case_full_access", counted, raising=False)
    data = chart(client, base, scope="all", q="alpha")
    assert {marker["kind"] for marker in data["markers"]} == {"case_opened"} and len(calls) == 1


def test_the_regulators_are_read_without_building_suggested_controls(autopsy_case, client, database, login_as, monkeypatch):
    from socify import compliance

    base = f"/api/cases/{autopsy_case}"
    login_as("soc_manager")
    settings = {"regulators": ["nca"], "cloud_role": "none", "deadlines": {"nca": {"initial": 60, "report": 4320, "closure": 43200}}}
    assert client.put("/api/compliance/settings", json=settings).status_code == 200
    database.execute("UPDATE incident_cases SET severity = 'high' WHERE id = ?", (autopsy_case,))

    def refuse(*_arguments):
        raise AssertionError("the chart built suggested controls")

    monkeypatch.setattr(compliance, "suggestions", refuse)
    opened = next(marker for marker in chart(client, base)["markers"] if marker["kind"] == "case_opened")
    assert opened["clocks"] == ["regulatory"] and opened["emphasis"] is True


def test_the_evidenced_detection_is_read_from_every_response_record_as_the_measurements_read_it(autopsy_case, client, database, user_ids):
    base = f"/api/cases/{autopsy_case}"
    imported(client, base, CORPUS)
    log = next(item for item in listed(client, base)["items"] if item["title"] == "Alpha gateway login")
    exhibit = client.post(base + f"/logs/{log['id']}/exhibit", json={}).json["id"]
    step = {
        "title": "Gateway detection confirmed",
        "phase": "detection",
        "status": "succeeded",
        "performed_at": "2026-10-20T10:05:00Z",
        "performed_by": user_ids["analyst"],
        "evidence_id": exhibit,
        "details": "Detection confirmed from the retained gateway log",
    }
    assert client.post(base + "/records/response", json=step).status_code == 201
    # Five hundred later response steps: the detection step is no longer among the newest 500 records.
    database.executemany(
        "INSERT INTO autopsy_records(case_id,kind,payload,created_by,updated_by,created_at,updated_at) VALUES (?,'response',?,?,?,'2026-10-20T11:00:00Z','2026-10-20T11:00:00Z')",
        [
            (
                autopsy_case,
                json.dumps({"title": f"Containment step {index}", "phase": "containment", "status": "planned"}),
                user_ids["analyst"],
                user_ids["analyst"],
            )
            for index in range(500)
        ],
    )
    detection = [marker for marker in chart(client, base)["markers"] if marker["kind"] == "detection"]
    assert [(marker["basis"], marker["at"]) for marker in detection] == [("evidenced", "2026-10-20T10:05:00.000000Z")]
    assert client.get(base + "/workflow").json["metrics"]["milestones"]["detection"].startswith("2026-10-20T10:05:00")


def test_a_stored_time_that_cannot_be_read_leaves_its_marker_out_and_never_stops_the_chart(autopsy_case, client, database):
    base = f"/api/cases/{autopsy_case}"
    imported(
        client,
        base,
        [{"title": f"Corrupt neighbourhood {minute}", "event_time": f"2026-10-20T10:{minute:02d}:00Z", "severity": "high"} for minute in (0, 5, 10)],
    )
    add_alert(database, autopsy_case, "2026-10-20 10:06:00", "naive-alert")
    add_alert(database, autopsy_case, "2026-10-20T10:07:00Z", "readable-alert")
    data = chart(client, base)
    assert [marker["at"] for marker in data["markers"] if marker["kind"] == "alert"] == ["2026-10-20T10:07:00.000000Z"]
    assert data["markers_omitted"]["alert"] == {"inside": 0, "outside": 1}
    # A log whose stored time SQLite cannot read as a date: every path still answers, and that log is not drawn.
    database.execute(
        "UPDATE case_events SET event_time = '2026-10-20T10:0x:00Z' WHERE event_id = (SELECT id FROM security_events WHERE title = 'Corrupt neighbourhood 5')"
    )
    for filters in ({}, {"severity": "high"}, {"q": "neighbourhood"}):
        response = client.get(base + "/timeline/activity", query_string=filters)
        assert response.status_code == 200, (filters, response.json)
        assert response.json["state"] == "ready" and response.json["drawn"] >= 2, filters
    # An unreadable end of the axis means no axis, never an error.
    database.execute(
        "UPDATE case_events SET event_time = 'not a time' WHERE event_id = (SELECT id FROM security_events WHERE title = 'Corrupt neighbourhood 10')"
    )
    for filters in ({}, {"severity": "high"}, {"q": "neighbourhood"}):
        response = client.get(base + "/timeline/activity", query_string=filters)
        assert response.status_code == 200, (filters, response.json)


def test_the_combined_list_builds_its_record_and_note_filters_once(corpus, client, monkeypatch):
    from socify import autopsy_chronology

    base, _first, _second = corpus
    calls = []
    real = autopsy_chronology.other_filters
    monkeypatch.setattr(autopsy_chronology, "other_filters", lambda case_id: calls.append(case_id) or real(case_id))
    assert listed(client, base, "chronology")["total"] > 0
    assert len(calls) == 1


DENSE_ROWS = [{"title": "Epoch zero observation", "event_time": "1970-01-01T00:00:00Z", "severity": "low"}] + [
    {"title": f"Dense observation {minute}", "event_time": f"2026-10-20T10:{minute:02d}:00Z", "severity": "low"} for minute in range(40)
]


@pytest.mark.parametrize("filters", [{}, {"q": "observation"}, {"severity": "low"}, {"job_id": "batch"}], ids=["none", "search", "severity", "batch"])
def test_a_few_far_stamps_keep_the_whole_axis_and_offer_the_part_that_holds_most_logs(autopsy_case, client, monkeypatch, filters):
    monkeypatch.setattr(timeline_activity, "utc_now", lambda: datetime(2026, 11, 3, 9, tzinfo=UTC))
    base = f"/api/cases/{autopsy_case}"
    job = imported(client, base, DENSE_ROWS)
    filters = {"job_id": job} if "job_id" in filters else filters
    data = chart(client, base, **filters)
    # Every log stays on the axis: 57 year bars from 1970.
    assert (data["bucket"]["unit"], len(data["buckets"]), data["drawn"]) == ("year", 57, 41)
    assert data["dense"] == {"start": "2026-10-20T10:00:00.000000Z", "end": "2026-10-20T10:39:59.999999Z", "count": 40}
    # The part is a period the list returns exactly its count for, and the chart draws it in minutes.
    assert listed(client, base, **filters, start=data["dense"]["start"], end=data["dense"]["end"])["total"] == 40
    narrowed = chart(client, base, **filters, start=data["dense"]["start"], end=data["dense"]["end"])
    assert (narrowed["bucket"]["unit"], narrowed["drawn"], narrowed["dense"]) == ("minute", 40, None)


def test_no_dense_part_is_offered_for_two_even_groups_or_an_axis_of_minutes(autopsy_case, client, monkeypatch):
    monkeypatch.setattr(timeline_activity, "utc_now", lambda: datetime(2026, 11, 3, 9, tzinfo=UTC))
    base = f"/api/cases/{autopsy_case}"
    even = [{"title": f"Early group {minute}", "event_time": f"1970-01-01T00:{minute:02d}:00Z"} for minute in range(20)] + [
        {"title": f"Late group {minute}", "event_time": f"2026-10-20T10:{minute:02d}:00Z"} for minute in range(20)
    ]
    job = imported(client, base, even)
    groups = chart(client, base, job_id=job)
    assert groups["bucket"]["unit"] == "year" and groups["dense"] is None
    minutes = imported(
        client, base, [{"title": f"Minute stamp {minute}", "event_time": f"2026-10-22T10:{minute:02d}:00Z"} for minute in range(40)], "minutes.json"
    )
    assert chart(client, base, job_id=minutes)["bucket"]["unit"] == "minute"
    assert chart(client, base, job_id=minutes)["dense"] is None
    # A period set by the analyst is theirs: no part of it is offered.
    assert chart(client, base, job_id=job, start="1970-01-01T00:00:00Z")["dense"] is None


@pytest.mark.parametrize("bound", [{"start": "0001-01-01T00:00:00+14:00"}, {"end": "9999-12-31T23:59:59-12:00"}], ids=["start", "end"])
def test_a_time_the_calendar_cannot_hold_in_utc_is_each_list_s_own_filter_refusal(autopsy_case, client, login_as, bound):
    from socify.timeutils import parse_timestamp
    from socify.validation import ValidationError

    with pytest.raises(ValidationError, match="الوقت خارج النطاق المدعوم"):
        parse_timestamp(next(iter(bound.values())))
    login_as("soc_manager")
    for path, code in (
        ("timeline", "INVALID_TIMELINE_FILTER"),
        ("timeline/activity", "INVALID_TIMELINE_FILTER"),
        ("logs", "INVALID_LOG_FILTER"),
        ("logs/export", "INVALID_LOG_FILTER"),
        ("chronology", "INVALID_CHRONOLOGY_FILTER"),
        ("graph", "INVALID_GRAPH_FILTER"),
    ):
        response = client.get(f"/api/cases/{autopsy_case}/{path}", query_string=bound)
        assert response.status_code == 422, (path, response.get_data(as_text=True))
        assert response.json["error"] == {"code": code, "message": "الوقت خارج النطاق المدعوم"}, path
