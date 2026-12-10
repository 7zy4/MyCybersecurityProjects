"""The rule engine at the point every producer reaches it: socify.events.ingest_event.

Case imports, source ingestion and capsule imports all store events through this function, so its windowing, grouping,
idempotency and event-time policy are checked here once, without going through any one producer's API.
"""

import json

import pytest

from socify.db import get_db, transaction
from socify.events import ingest_event
from socify.seeding import _rule
from socify.validation import ValidationError

THRESHOLD_RULE = "Five failed logins in ten minutes"


def emit(app, key, **fields):
    with app.app_context(), transaction():
        return ingest_event(get_db(), {"idempotency_key": key, **fields}, None, 1)


def failed_login(app, number, source_ip="198.51.100.20", prefix="login"):
    return emit(
        app,
        f"{prefix}-{source_ip}-{number}",
        source="integration-auth",
        source_type="synthetic",
        severity="medium",
        category="authentication",
        event_type="failed_login",
        title="Synthetic failed login",
        description="Isolated integration event",
        event_time=f"2026-10-19T10:0{number}:00Z",
        source_ip=source_ip,
        username="amina",
        hostname="idp-lab-01",
        action="login",
        outcome="failed",
        raw_payload={"synthetic": True},
    )


def test_failed_login_window_creates_one_explainable_alert(app, database):
    for index in range(1, 5):
        assert failed_login(app, index, prefix="threshold")[1:] == ([], False)
    _, alerts, duplicate = failed_login(app, 5, prefix="threshold")
    assert len(alerts) == 1 and duplicate is False
    alert = database.execute("SELECT * FROM alerts WHERE id = ?", (alerts[0],)).fetchone()
    assert alert["rule_version"] == 1
    assert json.loads(alert["mitre_technique_ids"]) == ["T1110"]
    assert json.loads(alert["trace"])["condition"]["matched"] is True
    assert database.execute("SELECT COUNT(*) FROM alert_events WHERE alert_id = ?", (alerts[0],)).fetchone()[0] == 5


def test_grouping_does_not_mix_source_addresses(app, database):
    for index in range(1, 5):
        assert failed_login(app, index, "198.51.100.20", "group")[1] == []
    assert failed_login(app, 5, "203.0.113.40", "group")[1] == []
    assert database.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_replayed_event_returns_the_stored_one_and_raises_no_second_alert(app, database):
    for index in range(1, 5):
        failed_login(app, index, prefix="dedup")
    fifth = failed_login(app, 5, prefix="dedup")
    replay = failed_login(app, 5, prefix="dedup")
    assert fifth[2] is False and replay[2] is True
    assert replay[0] == fifth[0]
    assert database.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE source = 'integration-auth'").fetchone()[0] == 5


def test_inactive_rule_does_not_detect(app, database):
    database.execute("UPDATE rules SET is_active = 0 WHERE name = ?", (THRESHOLD_RULE,))
    for index in range(1, 6):
        assert failed_login(app, index, prefix="disabled")[1] == []


def test_event_time_watermark_handles_late_out_of_order_and_replayed_events(app, database, user_ids):
    dsl = {
        "condition": {"field": "event_type", "operator": "equals", "value": "watermark_test"},
        "window": {"seconds": 600, "threshold": 2, "group_by": ["source_ip"], "mode": "count", "allowed_lateness_seconds": 60},
    }
    action = json.loads(database.execute("SELECT action_value FROM rules WHERE name = ?", (THRESHOLD_RULE,)).fetchone()[0])
    rule_id = _rule(database, user_ids["admin"], "Event-time watermark policy", "Late and replayed events", dsl, action)

    def at(key, event_time, source_ip="192.0.2.44"):
        return emit(app, key, source="watermark-fixture", event_type="watermark_test", source_ip=source_ip, event_time=event_time, title=key)

    assert at("watermark-newest", "2026-10-20T10:10:00Z")[1] == []
    assert at("watermark-too-late", "2026-10-20T10:00:00Z", "192.0.2.45")[1] == []
    out_of_order = at("watermark-first-out-of-order", "2026-10-20T12:09:00+02:00")
    assert out_of_order[1] == []
    completed = at("watermark-completed", "2026-10-20T10:09:30Z")
    assert len(completed[1]) == 1

    trace = json.loads(database.execute("SELECT trace FROM alerts WHERE id = ?", (completed[1][0],)).fetchone()[0])
    assert trace["policy"] == "event_time_window"
    assert trace["allowed_lateness_seconds"] == 60
    assert trace["late_by_seconds"] == 30
    times = [
        row[0]
        for row in database.execute(
            "SELECT e.event_time FROM alert_events ae JOIN security_events e ON e.id = ae.event_id WHERE ae.alert_id = ? ORDER BY e.event_time",
            (completed[1][0],),
        )
    ]
    assert times == ["2026-10-20T10:09:00Z", "2026-10-20T10:09:30Z"]

    assert at("watermark-completed", "2026-10-20T10:09:30Z")[2] is True
    assert at("watermark-overlapping", "2026-10-20T10:09:45Z")[1] == []
    assert database.execute("SELECT COUNT(*) FROM alerts WHERE rule_id = ?", (rule_id,)).fetchone()[0] == 1
    assert database.execute("SELECT suppressions FROM rules WHERE id = ?", (rule_id,)).fetchone()[0] == 1
    event = database.execute("SELECT event_time, ingested_at FROM security_events WHERE id = ?", (out_of_order[0],)).fetchone()
    assert event["event_time"] == "2026-10-20T10:09:00Z"
    assert event["ingested_at"] != event["event_time"]


def test_a_client_event_id_names_the_event_within_its_team_only(app, database):
    other = database.execute("INSERT INTO workspaces(public_id, name, created_at) VALUES ('other-soc', 'Other SOC', '2026-11-01T00:00:00Z')").lastrowid

    def send(workspace, **extra):
        with app.app_context(), transaction():
            return ingest_event(get_db(), {"source": "edr", "title": "Logon failure", "event_id": "4625", **extra}, None, workspace)

    first, _, duplicate = send(1)
    stored = database.execute("SELECT event_id, external_id, idempotency_key FROM security_events WHERE id = ?", (first,)).fetchone()
    # The public ID is the server's; the client's value is kept as the event's own reference, and the team-scoped key
    # covers it together with a hash of the record's content.
    assert duplicate is False and stored["event_id"].startswith("EVT-")
    assert stored["external_id"] == "4625"
    assert stored["idempotency_key"].startswith("event:4625:") and len(stored["idempotency_key"]) == len("event:4625:") + 64
    # The same team sending it again gets the stored event back, and no new row.
    assert send(1) == (first, [], True)
    # Another team's event with the same value is accepted as its own, and each team holds only its own.
    theirs, _, duplicate = send(other)
    assert duplicate is False and theirs != first
    for workspace, expected in ((1, first), (other, theirs)):
        rows = database.execute("SELECT id FROM security_events WHERE workspace_id = ? AND external_id = '4625'", (workspace,))
        assert [row[0] for row in rows] == [expected]
    # A reference and a key the payload gives itself win over the ones derived from its event ID.
    own, _, duplicate = send(1, external_id="edr-77", idempotency_key="edr-delivery-77")
    assert duplicate is False and own != first
    assert tuple(database.execute("SELECT external_id, idempotency_key FROM security_events WHERE id = ?", (own,)).fetchone()) == ("edr-77", "edr-delivery-77")


def test_different_records_with_the_same_client_event_id_are_each_stored_and_evaluated(app, database):
    def logon_failure(minute):
        with app.app_context(), transaction():
            return ingest_event(
                get_db(),
                {
                    "event_id": "4625",
                    "source": "windows-security",
                    "category": "authentication",
                    "event_type": "failed_login",
                    "title": "An account failed to log on",
                    "event_time": f"2026-10-21T08:0{minute}:00Z",
                    "source_ip": "198.51.100.77",
                    "username": "noura",
                    "action": "login",
                    "outcome": "failed",
                },
                None,
                1,
            )

    # Windows writes every logon failure as 4625: each one is its own event and reaches the detection rules.
    stored = [logon_failure(minute) for minute in range(1, 6)]
    assert [duplicate for _, _, duplicate in stored] == [False] * 5
    assert len({event for event, _, _ in stored}) == 5
    assert [len(alerts) for _, alerts, _ in stored] == [0, 0, 0, 0, 1]
    # The identical record sent again is the same event: stored once and not evaluated again.
    assert logon_failure(5) == (stored[-1][0], [], True)
    assert database.execute("SELECT COUNT(*) FROM security_events WHERE external_id = '4625'").fetchone()[0] == 5


def test_one_rule_chooses_the_key_of_an_event_outside_a_case(app, database):
    def send(record, **keys):
        with app.app_context(), transaction():
            return ingest_event(get_db(), {"source": "edr", "title": "Key rule", **record}, None, 1, **keys)

    def key(event):
        return database.execute("SELECT idempotency_key FROM security_events WHERE id = ?", (event,)).fetchone()[0]

    # Without an event ID or a key of its own, a record is keyed by its place in its file or batch.
    plain, _, _ = send({"hostname": "ws-1"}, transport_key="batch:1:0")
    assert key(plain) == "batch:1:0"
    # The client's own event ID, a whole number here, wins over the place in the batch, within the source it came through.
    named, _, duplicate = send({"event_id": 7, "hostname": "ws-2"}, transport_key="batch:1:1", key_scope={"source_id": 3})
    assert duplicate is False and key(named).startswith("event:7:")
    assert database.execute("SELECT external_id FROM security_events WHERE id = ?", (named,)).fetchone()[0] == "7"
    assert send({"event_id": 7, "hostname": "ws-2"}, transport_key="batch:2:0", key_scope={"source_id": 3}) == (named, [], True)
    # Another registered source sending the same record stores its own event, whatever the sources are called.
    other, _, duplicate = send({"event_id": 7, "hostname": "ws-2"}, transport_key="batch:3:0", key_scope={"source_id": 4})
    assert duplicate is False and other != named
    # A key the payload gives itself wins over both.
    own, _, _ = send({"event_id": 7, "hostname": "ws-2", "idempotency_key": "edr-delivery-9"}, transport_key="batch:4:0", key_scope={"source_id": 3})
    assert key(own) == "edr-delivery-9"


def test_an_event_id_that_is_not_text_or_a_whole_number_is_refused(app, database):
    for value in (True, 4625.5, ["4625"], {"id": 1}):
        with pytest.raises(ValidationError), app.app_context(), transaction():
            ingest_event(get_db(), {"source": "edr", "title": "Odd ID", "event_id": value}, None, 1)


def _custom_rule(database, user_ids, name, dsl):
    action = json.loads(database.execute("SELECT action_value FROM rules WHERE name = ?", (THRESHOLD_RULE,)).fetchone()[0])
    return _rule(database, user_ids["admin"], name, "Integration rule", dsl, action)


def _alerts_of(database, rule_id):
    return database.execute("SELECT id FROM alerts WHERE rule_id = ? ORDER BY id", (rule_id,)).fetchall()


def test_a_missing_field_equals_nothing_and_differs_from_every_value(app, database, user_ids):
    equals = _custom_rule(database, user_ids, "Username equals none", {"condition": {"field": "username", "operator": "equals", "value": "none"}})
    listed = _custom_rule(database, user_ids, "Username in none", {"condition": {"field": "username", "operator": "in", "value": ["none", "guest"]}})
    differs = _custom_rule(database, user_ids, "Username not amina", {"condition": {"field": "username", "operator": "not_equals", "value": "amina"}})
    emit(app, "no-username", source="field-fixture", event_type="anonymous_probe", title="No user named")
    assert _alerts_of(database, equals) == [] and _alerts_of(database, listed) == []
    assert len(_alerts_of(database, differs)) == 1


def test_a_condition_value_its_operator_cannot_compare_is_refused_and_numeric_text_still_works(app, database, user_ids):
    from socify.detection import RuleValidationError, validate_dsl

    for condition in (
        {"field": "severity", "operator": "gte", "value": "high"},
        {"field": "severity", "operator": "lt", "value": "0,8"},
        {"field": "severity", "operator": "boolean", "value": "yes"},
        {"field": "title", "operator": "contains", "value": 5},
        {"field": "title", "operator": "starts_with", "value": ["a"]},
    ):
        with pytest.raises(RuleValidationError):
            validate_dsl({"condition": condition})
    validate_dsl({"condition": {"field": "severity", "operator": "gte", "value": "0.8"}})
    # A rule stored before the check counts its evaluations as failures instead of silently never matching.
    stored = _custom_rule(database, user_ids, "Stored unreadable comparison", {"condition": {"field": "title", "operator": "gte", "value": "high"}})
    emit(app, "unreadable-comparison", source="field-fixture", event_type="comparison_probe", title="Any event")
    assert database.execute("SELECT failed_evaluations FROM rules WHERE id = ?", (stored,)).fetchone()[0] == 1


def test_the_mean_evaluation_time_counts_every_evaluation(app, database, user_ids, monkeypatch):
    import socify.detection as detection

    rule_id = _custom_rule(database, user_ids, "Timed rule", {"condition": {"field": "event_type", "operator": "equals", "value": "never_sent"}})
    database.execute("UPDATE rules SET average_evaluation_ms = 10, evaluation_count = 1, match_count = 0 WHERE id = ?", (rule_id,))
    event_id = emit(app, "timed-event", source="timing-fixture", event_type="timing_probe", title="Timed")[0]
    database.execute("UPDATE rules SET average_evaluation_ms = 10, evaluation_count = 1, match_count = 0 WHERE id = ?", (rule_id,))
    clock = iter([1.0, 1.020])
    monkeypatch.setattr(detection, "time", type("Clock", (), {"perf_counter": staticmethod(lambda: next(clock))}))
    with app.app_context(), transaction():
        detection.evaluate_rules(get_db(), event_id, only_rule_id=rule_id)
    average, count = database.execute("SELECT average_evaluation_ms, evaluation_count FROM rules WHERE id = ?", (rule_id,)).fetchone()
    assert count == 2 and average == pytest.approx(15)


def test_one_event_from_a_wrong_clock_in_the_future_does_not_silence_window_rules(app, database, user_ids):
    from datetime import timedelta

    from socify.timeutils import iso_stamp, utc_now

    dsl = {
        "condition": {"field": "event_type", "operator": "equals", "value": "clock_probe"},
        "window": {"seconds": 600, "threshold": 2, "group_by": ["source_ip"], "mode": "count", "allowed_lateness_seconds": 600},
    }
    rule_id = _custom_rule(database, user_ids, "Clock skew window", dsl)
    emit(app, "future-clock", source="clock-fixture", event_type="unrelated", event_time="2031-01-01T00:00:00Z", title="Wrong clock")
    now = utc_now()
    emit(
        app,
        "clock-first",
        source="clock-fixture",
        event_type="clock_probe",
        source_ip="192.0.2.80",
        event_time=iso_stamp(now - timedelta(minutes=2)),
        title="One",
    )
    second = emit(
        app,
        "clock-second",
        source="clock-fixture",
        event_type="clock_probe",
        source_ip="192.0.2.80",
        event_time=iso_stamp(now - timedelta(minutes=1)),
        title="Two",
    )
    assert len(second[1]) == 1 and len(_alerts_of(database, rule_id)) == 1


def test_a_continuing_burst_is_one_alert_that_grows(app, database, user_ids):
    dsl = {
        "condition": {"field": "event_type", "operator": "equals", "value": "burst_probe"},
        "window": {"seconds": 300, "threshold": 2, "group_by": ["source_ip"], "mode": "count"},
    }
    rule_id = _custom_rule(database, user_ids, "Continuing burst", dsl)
    for minute in range(10):
        emit(
            app,
            f"burst-{minute}",
            source="burst-fixture",
            event_type="burst_probe",
            source_ip="192.0.2.81",
            event_time=f"2026-10-21T10:0{minute}:00Z",
            title="Burst",
        )
    alerts = _alerts_of(database, rule_id)
    assert len(alerts) == 1
    assert database.execute("SELECT COUNT(*) FROM alert_events WHERE alert_id = ?", (alerts[0]["id"],)).fetchone()[0] == 10
    # Once the burst has been quiet longer than the window, a new burst is a new alert.
    emit(app, "burst-later-1", source="burst-fixture", event_type="burst_probe", source_ip="192.0.2.81", event_time="2026-10-21T11:00:00Z", title="Burst")
    emit(app, "burst-later-2", source="burst-fixture", event_type="burst_probe", source_ip="192.0.2.81", event_time="2026-10-21T11:01:00Z", title="Burst")
    assert len(_alerts_of(database, rule_id)) == 2


def test_a_window_reads_an_earlier_whole_second_beside_a_later_fraction_of_it(app, database, user_ids):
    dsl = {
        "condition": {"field": "event_type", "operator": "equals", "value": "fraction_probe"},
        "window": {"seconds": 60, "threshold": 2, "group_by": ["source_ip"], "mode": "count"},
    }
    rule_id = _custom_rule(database, user_ids, "Same-second window", dsl)
    emit(
        app, "fraction-whole", source="fraction-fixture", event_type="fraction_probe", source_ip="192.0.2.82", event_time="2026-10-22T10:00:05Z", title="Whole"
    )
    later = emit(
        app,
        "fraction-later",
        source="fraction-fixture",
        event_type="fraction_probe",
        source_ip="192.0.2.82",
        event_time="2026-10-22T10:00:05.250000Z",
        title="Fraction",
    )
    assert len(later[1]) == 1 and len(_alerts_of(database, rule_id)) == 1


GROWTH_DSL = {
    "condition": {"field": "event_type", "operator": "equals", "value": "growth_probe"},
    "window": {"seconds": 600, "threshold": 2, "group_by": ["source_ip"], "mode": "count"},
}


def _growth_event(app, minute, source_ip):
    return emit(
        app,
        f"growth-{source_ip}-{minute}",
        source="growth-fixture",
        event_type="growth_probe",
        source_ip=source_ip,
        event_time=f"2026-10-23T10:{minute:02d}:00Z",
        title="Growth",
    )


def test_a_growing_alert_keeps_its_count_and_latest_event_time(app, database, user_ids):
    from socify.timeutils import parse_timestamp

    rule_id = _custom_rule(database, user_ids, "Growing count", GROWTH_DSL)
    for minute in range(4):
        _growth_event(app, minute, "192.0.2.91")
    [alert] = _alerts_of(database, rule_id)
    trace = json.loads(database.execute("SELECT trace FROM alerts WHERE id = ?", (alert["id"],)).fetchone()[0])
    assert trace["count"] == 4
    assert parse_timestamp(trace["last_event_at"]) == parse_timestamp("2026-10-23T10:03:00Z")


@pytest.mark.parametrize("ended_by", ["review_verdict", "finished_case", "a_day_passed"])
def test_a_judged_finished_or_day_old_alert_takes_no_more_events_and_a_new_one_is_raised(app, database, user_ids, autopsy_case, ended_by):
    rule_id = _custom_rule(database, user_ids, f"Ends by {ended_by}", GROWTH_DSL)
    _growth_event(app, 0, "192.0.2.92")
    _growth_event(app, 1, "192.0.2.92")
    [first] = _alerts_of(database, rule_id)
    if ended_by == "a_day_passed":
        database.execute("UPDATE alerts SET detected_at = '2026-10-22T09:00:00Z' WHERE id = ?", (first["id"],))
    else:
        database.execute(
            "INSERT INTO case_alerts (case_id, alert_id, attached_by, attached_at) VALUES (?, ?, ?, '2026-10-23T10:01:30Z')",
            (autopsy_case, first["id"], user_ids["analyst"]),
        )
    if ended_by == "review_verdict":
        database.execute(
            "INSERT INTO autopsy_alert_reviews (alert_id, case_id, payload, changed_by, changed_at) VALUES (?, ?, ?, ?, '2026-10-23T10:01:40Z')",
            (first["id"], autopsy_case, json.dumps({"verdict": "malicious"}), user_ids["analyst"]),
        )
    if ended_by == "finished_case":
        database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (autopsy_case,))
    later = _growth_event(app, 2, "192.0.2.92")
    alerts = _alerts_of(database, rule_id)
    assert len(alerts) == 2, ended_by
    assert database.execute("SELECT COUNT(*) FROM alert_events WHERE alert_id = ?", (first["id"],)).fetchone()[0] == 2
    assert database.execute("SELECT 1 FROM alert_events WHERE alert_id = ? AND event_id = ?", (alerts[1]["id"], later[0])).fetchone()


def test_an_alert_reviewed_as_undetermined_still_grows(app, database, user_ids, autopsy_case):
    rule_id = _custom_rule(database, user_ids, "Undetermined keeps growing", GROWTH_DSL)
    _growth_event(app, 0, "192.0.2.93")
    _growth_event(app, 1, "192.0.2.93")
    [first] = _alerts_of(database, rule_id)
    database.execute(
        "INSERT INTO autopsy_alert_reviews (alert_id, case_id, payload, changed_by, changed_at) VALUES (?, ?, ?, ?, '2026-10-23T10:01:40Z')",
        (first["id"], autopsy_case, json.dumps({"verdict": "undetermined"}), user_ids["analyst"]),
    )
    _growth_event(app, 2, "192.0.2.93")
    assert [row["id"] for row in _alerts_of(database, rule_id)] == [first["id"]]
