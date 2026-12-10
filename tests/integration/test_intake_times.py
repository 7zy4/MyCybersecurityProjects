"""An integration's alert times are stored in one form, so a poll by time never misses an alert of the second it names,
and Splunk's _time sent as text is the alert's time rather than its arrival."""

from socify.intake import common, splunk
from tests.integration.test_intake_claims_and_case_states import _integration, _send


def test_unix_seconds_sent_as_text_are_read_and_iso_text_still_needs_its_time_zone():
    for value, expected in (
        ("1700000000", "2023-11-14T22:13:20.000000Z"),
        ("1700000000.250", "2023-11-14T22:13:20.250000Z"),
        (" 1700000000.000 ", "2023-11-14T22:13:20.000000Z"),
        (1700000000, "2023-11-14T22:13:20.000000Z"),
        ("2023-11-14T22:13:20Z", "2023-11-14T22:13:20.000000Z"),
    ):
        assert common.timestamp(value) == expected, value
    for unreadable in ("2023-11-14T22:13:20", "1700000000.", "-1700000000", "17000000000000", ""):
        assert common.timestamp(unreadable) is None, unreadable


def test_a_splunk_result_time_sent_as_text_is_the_alerts_time():
    alert = splunk.normalize({"sid": "scheduler__admin_1", "search_name": "Brute force", "result": {"_time": "1700000000.000", "severity": "high"}})
    assert alert["time"] == "2023-11-14T22:13:20.000000Z"


def test_a_poll_since_a_whole_second_finds_the_alerts_last_seen_within_that_second(client, login_as, database):
    created = _integration(client, login_as)
    assert _send(client, created).status_code == 202
    first_seen, last_seen = database.execute("SELECT first_seen, last_seen FROM intake_alerts").fetchone()
    # Both stored with six fraction digits: the adapter's time and the server's.
    assert first_seen == "2026-11-30T10:00:00.000000Z" and len(last_seen) == len(first_seen)
    login_as("soc_manager")
    listed = client.get(f"/api/intake/alerts?since={last_seen[:19]}Z")
    assert listed.status_code == 200 and len(listed.json["items"]) == 1, listed.json
