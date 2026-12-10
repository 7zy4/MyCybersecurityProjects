"""The outbox and the egress service: queueing, delivery, signatures, retries, failure and the manager view."""

import dataclasses
import hashlib
import hmac
import json
import logging
import socket
import threading
from datetime import timedelta

import pytest

from scripts import healthcheck
from scripts import run_egress_worker as egress
from socify.config import EgressSettings, egress_settings
from socify.containment.connectors import ConnectorConfig
from socify.outbound import OutboundResponse, send_https
from socify.outbox import backoff_seconds, claim, connect_outbox, enqueue, validate_message
from socify.timeutils import utc_now
from socify.validation import ValidationError
from socify.worker_health import StopRequest

SECRET = "w" * 40
DISPATCH = "d" * 32
ORDER = {
    "operation": "execute",
    "action": "block_indicator",
    "target_type": "ip",
    "target_value": "203.0.113.9",
    "comment": "Block",
    "action_id": 1,
    "dispatch_id": DISPATCH,
}
WAZUH = ConnectorConfig(
    "wazuh-lab",
    "wazuh",
    url="https://wazuh.lab:55000",
    user="api",
    password="pw",  # noqa: S106  # pragma: allowlist secret - synthetic test credential
    commands={"block_indicator": "firewall-drop"},
    agents={"block_indicator": "all"},
)


@pytest.fixture
def outbox(app, tmp_path):
    path = str(tmp_path / "outbox" / "outbox.db")
    app.config.update(EGRESS_ENABLED=True, OUTBOX_DATABASE=path)
    connection = connect_outbox(path)
    yield connection
    connection.close()


@pytest.fixture
def settings(outbox, app):
    return EgressSettings(
        outbox=app.config["OUTBOX_DATABASE"],
        allowlist=frozenset({"hooks.example.com", "smtp.example.com"}),
        webhooks={"ops": "https://hooks.example.com/socify"},
        webhook_secrets={"ops": SECRET},
        max_attempts=3,
        smtp={"host": "smtp.example.com", "port": 587, "username": "", "password": "", "sender": "soc@example.com", "tls": "starttls"},
    )


@pytest.fixture
def sent(monkeypatch):
    calls, answers = [], []

    def fake(method, url, **kwargs):
        calls.append({"method": method, "url": url, **kwargs})
        status = answers.pop(0) if answers else 200
        if isinstance(status, Exception):
            raise status
        return OutboundResponse(status, "application/json", b"{}")

    monkeypatch.setattr(egress, "send_https", fake)
    return calls, answers


def _queue(app, kind="webhook", target="ops", payload=None):
    with app.app_context():
        return enqueue(1, kind, target, payload or {"event": "case_assigned", "case": "CASE-1"})


def _message(outbox, message_id):
    return outbox.execute("SELECT * FROM outbox_messages WHERE id = ?", (message_id,)).fetchone()


def test_nothing_is_queued_while_outbound_delivery_is_off(app):
    assert app.config["EGRESS_ENABLED"] is False
    with app.app_context():
        assert enqueue(1, "webhook", "ops", {"event": "x"}) is None


@pytest.mark.parametrize(
    ("kind", "target", "payload"),
    [
        ("sms", "ops", {}),
        ("webhook", "https://evil.example/x", {}),
        ("email", "not-an-address", {"subject": "s", "text": "t"}),
        ("email", "a@b.example", {"text": "t"}),
    ],
)
def test_messages_that_cannot_be_sent_are_refused_before_queueing(kind, target, payload):
    with pytest.raises(ValueError):
        validate_message(kind, target, payload)
    with pytest.raises(ValueError, match="too large"):
        validate_message("webhook", "ops", {"blob": "x" * 300_000})


def test_a_webhook_is_delivered_with_a_verifiable_signature(app, outbox, settings, sent):
    calls, _ = sent
    message_id = _queue(app)
    assert egress.deliver_one(outbox, settings)
    [call] = calls
    assert call["method"] == "POST" and call["url"] == "https://hooks.example.com/socify" and call["allowed_hosts"] == {"hooks.example.com", "smtp.example.com"}
    headers = call["headers"]
    expected = hmac.new(SECRET.encode(), headers["X-SOCify-Timestamp"].encode() + b"." + call["body"], hashlib.sha256).hexdigest()
    assert headers["X-SOCify-Signature"] == "sha256=" + expected and headers["X-SOCify-Delivery"] == str(message_id)
    assert json.loads(call["body"]) == {"event": "case_assigned", "case": "CASE-1"}
    row = _message(outbox, message_id)
    assert row["status"] == "sent" and row["attempts"] == 1
    assert outbox.execute("SELECT outcome, status_code FROM outbox_results").fetchall()[0][:] == ("sent", 200)
    assert not egress.deliver_one(outbox, settings)


def test_temporary_failures_back_off_and_end_as_failed(app, outbox, settings, sent):
    _, answers = sent
    answers.extend([503, TimeoutError("slow"), 429])
    message_id = _queue(app)
    for attempt in range(1, 4):
        outbox.execute("UPDATE outbox_messages SET next_attempt_at = '2000-01-01T00:00:00Z' WHERE id = ?", (message_id,))
        assert egress.deliver_one(outbox, settings)
        row = _message(outbox, message_id)
        assert row["attempts"] == attempt
    assert row["status"] == "failed" and "429" in row["last_error"]
    assert [backoff_seconds(n) for n in (1, 2, 3, 8, 20)] == [30, 60, 120, 3600, 3600]


def test_permanent_failures_stop_at_once(app, outbox, settings, sent):
    _, answers = sent
    answers.append(404)
    first = _queue(app)
    unknown = _queue(app, target="nowhere")
    assert egress.deliver_one(outbox, settings) and egress.deliver_one(outbox, settings)
    assert _message(outbox, first)["status"] == "failed" and _message(outbox, unknown)["status"] == "failed"
    assert "not configured" in _message(outbox, unknown)["last_error"]


def test_a_stopped_worker_leaves_its_message_due_again(app, outbox):
    message_id = _queue(app)
    taken = claim(outbox, lease_seconds=60)
    assert taken["id"] == message_id and taken["status"] == "sending" and claim(outbox) is None
    outbox.execute(
        "UPDATE outbox_messages SET lease_expires_at = ? WHERE id = ?", ((utc_now() - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"), message_id)
    )
    assert claim(outbox)["id"] == message_id


def test_a_message_whose_worker_stopped_on_every_attempt_fails_instead_of_being_leased_again(app, outbox, settings, sent):
    stuck, under = _queue(app), _queue(app)
    expired = (utc_now() - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    for message_id, attempts in ((stuck, settings.max_attempts), (under, settings.max_attempts - 1)):
        outbox.execute("UPDATE outbox_messages SET status = 'sending', attempts = ?, lease_expires_at = ? WHERE id = ?", (attempts, expired, message_id))
    # The worker passes its own limit: the message that used every attempt fails, the one under it is taken again as before.
    assert egress.deliver_one(outbox, settings)
    row = _message(outbox, stuck)
    assert row["status"] == "failed" and row["lease_expires_at"] is None and row["last_error"] == f"stopped after {settings.max_attempts} attempts"
    results = outbox.execute("SELECT outcome, error FROM outbox_results WHERE message_id = ?", (stuck,)).fetchall()
    assert [tuple(result) for result in results] == [("failed", f"stopped after {settings.max_attempts} attempts")]
    delivered = _message(outbox, under)
    assert delivered["status"] == "sent" and delivered["attempts"] == settings.max_attempts
    assert not egress.deliver_one(outbox, settings)


def test_a_message_under_the_default_limit_is_leased_again_after_its_worker_stopped(app, outbox):
    message_id = _queue(app)
    expired = (utc_now() - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    outbox.execute("UPDATE outbox_messages SET status = 'sending', attempts = 3, lease_expires_at = ? WHERE id = ?", (expired, message_id))
    taken = claim(outbox)
    assert taken["id"] == message_id and taken["status"] == "sending" and taken["attempts"] == 4
    outbox.execute("UPDATE outbox_messages SET lease_expires_at = ? WHERE id = ?", (expired, message_id))
    assert claim(outbox, max_attempts=4) is None and _message(outbox, message_id)["status"] == "failed"


def test_a_due_containment_action_is_delivered_before_older_messages_of_other_kinds(app, outbox):
    lookup = _queue(app, "enrichment", "virustotal", {"provider": "virustotal", "indicator_type": "ip", "indicator_value": "8.8.8.8"})
    webhook = _queue(app)
    containment = ORDER
    action = _queue(app, "containment", "edr", containment)
    later = _queue(app, "containment", "edr", {**containment, "action_id": 2})
    outbox.execute("UPDATE outbox_messages SET next_attempt_at = '2000-01-01T00:00:00Z' WHERE id IN (?, ?)", (lookup, webhook))
    # A containment action waiting for its next attempt is not due yet and stays behind.
    outbox.execute("UPDATE outbox_messages SET next_attempt_at = '2999-01-01T00:00:00Z' WHERE id = ?", (later,))
    assert [claim(outbox)["id"] for _ in range(3)] == [action, lookup, webhook]
    assert claim(outbox) is None


def test_email_goes_to_the_vetted_address_over_tls(app, outbox, settings, monkeypatch):
    seen = {}

    class FakeSMTP:
        def __init__(self, host, port, address, **kwargs):
            seen.update(host=host, port=port, address=address)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def starttls(self, context):
            seen["tls"] = context.check_hostname and context.verify_mode

        def send_message(self, message):
            seen["to"], seen["subject"] = message["To"], message["Subject"]

    monkeypatch.setattr(egress, "vetted_address", lambda host, port, allowlist: ("198.51.100.25", port))
    monkeypatch.setattr(egress, "_pinned", lambda base: FakeSMTP)
    message_id = _queue(app, "email", "analyst@example.com", {"subject": "Case assigned", "text": "CASE-1 was assigned to you."})
    assert egress.deliver_one(outbox, settings)
    assert seen == {
        "host": "smtp.example.com",
        "port": 587,
        "address": ("198.51.100.25", 587),
        "tls": 2,
        "to": "analyst@example.com",
        "subject": "Case assigned",
    }
    assert _message(outbox, message_id)["status"] == "sent"


def test_only_allowlisted_public_hosts_are_contacted(monkeypatch):
    with pytest.raises(egress.PermanentFailure, match="ALLOWLIST"):
        egress.vetted_address("smtp.other.example", 587, frozenset({"smtp.example.com"}))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 587))])
    with pytest.raises(egress.PermanentFailure, match="non-public"):
        egress.vetted_address("smtp.example.com", 587, frozenset({"smtp.example.com"}))
    with pytest.raises(ValidationError):
        send_https("POST", "https://not-allowed.example/x", allowed_hosts={"hooks.example.com"})
    with pytest.raises(ValueError):
        send_https("DELETE", "https://hooks.example.com/x", allowed_hosts={"hooks.example.com"})


def test_managers_see_failed_messages_and_send_them_again(app, client, login_as, outbox, settings, sent):
    _, answers = sent
    answers.append(400)
    message_id = _queue(app)
    egress.deliver_one(outbox, settings)
    login_as("analyst")
    assert client.get("/api/outbox").status_code == 403
    login_as("soc_manager")
    listed = client.get("/api/outbox").json
    assert listed["enabled"] and listed["items"][0]["id"] == message_id and listed["items"][0]["status"] == "failed"
    assert "payload" not in listed["items"][0]
    assert client.post(f"/api/outbox/{message_id}/retry").json == {"id": message_id, "status": "pending"}
    assert _message(outbox, message_id)["status"] == "pending" and _message(outbox, message_id)["attempts"] == 0
    assert client.post(f"/api/outbox/{message_id}/retry").status_code == 404


def test_the_egress_worker_beats_in_the_outbox_and_the_health_check_reads_it(app, outbox, settings, sent):
    egress.serve(settings, once=True)
    assert outbox.execute("SELECT state FROM worker_heartbeats WHERE name = 'egress'").fetchone()[0] == "idle"
    assert healthcheck.main(["worker", "--name", "egress", "--database", settings.outbox]) == 0


def test_the_egress_service_listens_on_no_port_whatever_the_old_relay_settings_say(app, outbox, monkeypatch):
    # The relay that once listened inside the only container with internet access had no caller; its settings are no
    # longer read, so setting them opens nothing.
    monkeypatch.setenv("SOCIFY_EGRESS_TOKEN", "r" * 40)
    monkeypatch.setenv("SOCIFY_EGRESS_RELAY_PORT", "0")
    monkeypatch.setenv("SOCIFY_OUTBOX_DATABASE", app.config["OUTBOX_DATABASE"])
    parsed = egress_settings()
    assert not any("relay" in field.name for field in dataclasses.fields(parsed))
    stop = StopRequest()
    stop.requested = True
    threads = threading.active_count()
    egress.serve(parsed, stop=stop)
    assert threading.active_count() == threads
    assert outbox.execute("SELECT state FROM worker_heartbeats WHERE name = 'egress'").fetchone()[0] == "stopped"


def test_egress_settings_are_validated(monkeypatch):
    monkeypatch.setenv("SOCIFY_EGRESS_WEBHOOKS", "ops=https://hooks.example.com/a, soc=https://hooks.example.com/b")
    monkeypatch.setenv("SOCIFY_EGRESS_WEBHOOK_SECRET_OPS", SECRET)
    monkeypatch.setenv("SOCIFY_EGRESS_ALLOWLIST", "Hooks.Example.com.")
    parsed = egress_settings()
    assert parsed.webhooks == {"ops": "https://hooks.example.com/a", "soc": "https://hooks.example.com/b"} and parsed.webhook_secrets == {"ops": SECRET}
    assert parsed.allowlist == frozenset({"hooks.example.com"})
    for name, value in (
        ("SOCIFY_EGRESS_WEBHOOKS", "ops=http://plain.example"),
        ("SOCIFY_SMTP_TLS", "none"),
        ("SOCIFY_EGRESS_MAX_ATTEMPTS", "0"),
    ):
        with monkeypatch.context() as scoped:
            scoped.setenv(name, value)
            with pytest.raises(RuntimeError):
                egress_settings()
    assert dataclasses.is_dataclass(parsed)


def test_outbox_views_when_delivery_is_off_and_invalid_messages(app, client, login_as):
    login_as("soc_manager")
    assert client.get("/api/outbox").json == {"enabled": False, "items": []}
    assert client.post("/api/outbox/1/retry").status_code == 409
    app.config.update(EGRESS_ENABLED=True)
    with app.app_context(), pytest.raises(ValueError):
        enqueue(1, "webhook", "Not A Name!", {"event": "x"})


def test_a_message_that_cannot_be_built_fails_alone_and_delivery_goes_on(app, outbox, settings, sent, monkeypatch):
    with pytest.raises(ValueError, match="one line"):
        validate_message("email", "a@b.example", {"subject": "Case\nBcc: x@evil.example", "text": "t"})
    first = _queue(app)
    second = _queue(app)
    original = egress.send_webhook

    def broken_once(settings, message, payload):
        if message["id"] == first:
            raise ValueError("Header values may not contain linefeed or carriage return characters")
        return original(settings, message, payload)

    monkeypatch.setattr(egress, "send_webhook", broken_once)
    assert egress.deliver_one(outbox, settings) and egress.deliver_one(outbox, settings)
    assert _message(outbox, first)["status"] == "failed" and "invalid message" in _message(outbox, first)["last_error"]
    assert _message(outbox, second)["status"] == "sent"


def test_an_unexpected_error_fails_its_message_at_once_is_logged_and_delivery_goes_on(app, outbox, settings, sent, monkeypatch, caplog):
    first, second = _queue(app), _queue(app)
    original = egress.send_webhook

    def broken_once(settings, message, payload):
        if message["id"] == first:
            raise AttributeError("'NoneType' object has no attribute 'get'")
        return original(settings, message, payload)

    monkeypatch.setattr(egress, "send_webhook", broken_once)
    with caplog.at_level(logging.INFO, logger="socify.egress"):
        assert egress.deliver_one(outbox, settings) and egress.deliver_one(outbox, settings)
    row = _message(outbox, first)
    assert row["status"] == "failed" and row["attempts"] == 1 and row["last_error"] == "internal error: AttributeError"
    assert _message(outbox, second)["status"] == "sent"
    [logged] = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert logged.name == "socify.egress" and logged.exc_info[0] is AttributeError and f"id={first} kind=webhook" in logged.getMessage()
    assert "case_assigned" not in caplog.text and "CASE-1" not in caplog.text


def test_a_malformed_connector_reply_fails_its_message_alone_and_delivery_goes_on(app, outbox, settings, sent, monkeypatch):
    # A Wazuh login answered with "data": null used to crash the worker, which then took the same message after every restart.
    monkeypatch.setattr(egress, "connector_transport", lambda settings, config: lambda method, url, headers, body: (200, {"data": None}))
    settings = dataclasses.replace(settings, connectors={"wazuh-lab": WAZUH})
    action, webhook = _queue(app, "containment", "wazuh-lab", ORDER), _queue(app)
    assert egress.deliver_one(outbox, settings) and egress.deliver_one(outbox, settings)
    row = _message(outbox, action)
    assert row["status"] == "failed" and row["attempts"] == 1 and row["last_error"] == "CONTAINMENT_AUTH_FAILED"
    assert _message(outbox, webhook)["status"] == "sent"


def test_a_resolver_outage_is_retried(app, outbox, settings, sent):
    from socify.outbound import ResolutionError

    _, answers = sent
    answers.append(ResolutionError("تعذر حل اسم المضيف"))
    message_id = _queue(app)
    assert egress.deliver_one(outbox, settings)
    row = _message(outbox, message_id)
    assert row["status"] == "pending" and row["attempts"] == 1 and "ResolutionError" in row["last_error"]


def test_a_containment_order_carries_a_well_formed_dispatch_token():
    validate_message("containment", "edge-fw", ORDER)
    for token in (None, "", "xyz", DISPATCH.upper(), DISPATCH + "0", 12345, ["a" * 32]):
        with pytest.raises(ValueError, match="dispatch token"):
            validate_message("containment", "edge-fw", {**ORDER, "dispatch_id": token})
    without = {key: value for key, value in ORDER.items() if key != "dispatch_id"}
    with pytest.raises(ValueError, match="dispatch token"):
        validate_message("containment", "edge-fw", without)


def test_an_expired_containment_lease_fails_as_an_unknown_outcome_and_a_webhook_lease_is_taken_again(app, outbox, settings, sent):
    order, webhook = _queue(app, "containment", "wazuh-lab", ORDER), _queue(app)
    expired = (utc_now() - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    outbox.execute("UPDATE outbox_messages SET status = 'sending', attempts = 1, lease_expires_at = ? WHERE id IN (?, ?)", (expired, order, webhook))
    # The worker that held the order stopped mid-delivery: the order may have reached the vendor, so it is never sent again.
    taken = claim(outbox, max_attempts=settings.max_attempts)
    assert taken["id"] == webhook and taken["attempts"] == 2
    row = _message(outbox, order)
    assert row["status"] == "failed" and row["lease_expires_at"] is None and row["last_error"] == "CONTAINMENT_OUTCOME_UNKNOWN" and row["attempts"] == 1
    results = outbox.execute("SELECT outcome, error FROM outbox_results WHERE message_id = ?", (order,)).fetchall()
    assert [tuple(result) for result in results] == [("failed", "CONTAINMENT_OUTCOME_UNKNOWN")]
    assert claim(outbox) is None


def _wazuh_answers(monkeypatch, *answers):
    """A connector transport that answers Wazuh's calls in turn (an exception is raised), recording each method."""
    remaining, methods = list(answers), []

    def transport(method, url, headers, body):
        methods.append(method)
        answer = remaining.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(egress, "connector_transport", lambda settings, config: transport)
    return methods


def test_an_unexpected_error_after_the_changing_call_is_an_unknown_outcome_and_before_it_an_internal_error(app, outbox, settings, sent, monkeypatch):
    from socify.containment import connectors

    settings = dataclasses.replace(settings, connectors={"wazuh-lab": WAZUH})
    # After the active-response call was answered, building the result fails in a way SOCify did not expect.
    methods = _wazuh_answers(monkeypatch, (200, {"data": {"token": "jwt"}}), (200, {}))
    monkeypatch.setattr(connectors, "_digest", lambda body: (_ for _ in ()).throw(AttributeError("unexpected")))
    after = _queue(app, "containment", "wazuh-lab", ORDER)
    assert egress.deliver_one(outbox, settings)
    assert methods == ["POST", "PUT"]
    row = _message(outbox, after)
    assert row["status"] == "failed" and row["attempts"] == 1 and row["last_error"] == "CONTAINMENT_OUTCOME_UNKNOWN"
    # The same fault before the changing call (here while reading the login answer) is SOCify's own, as before.
    methods = _wazuh_answers(monkeypatch, (200, {"data": {"token": "jwt"}}))
    monkeypatch.setattr(connectors, "_member", lambda *args, **kwargs: (_ for _ in ()).throw(AttributeError("unexpected")))
    before = _queue(app, "containment", "wazuh-lab", {**ORDER, "action_id": 2})
    assert egress.deliver_one(outbox, settings)
    assert methods == ["POST"]
    assert _message(outbox, before)["last_error"] == "internal error: AttributeError"


def test_a_changing_call_that_may_have_run_is_not_retried_and_one_that_never_left_is(app, outbox, settings, sent, monkeypatch):
    from socify.outbound import NOT_SENT

    settings = dataclasses.replace(settings, connectors={"wazuh-lab": WAZUH})
    refused = ConnectionRefusedError("refused")
    setattr(refused, NOT_SENT, True)
    _wazuh_answers(monkeypatch, (200, {"data": {"token": "jwt"}}), refused)
    retried = _queue(app, "containment", "wazuh-lab", ORDER)
    assert egress.deliver_one(outbox, settings)
    row = _message(outbox, retried)
    assert row["status"] == "pending" and row["last_error"] == "ConnectionRefusedError"
    outbox.execute("UPDATE outbox_messages SET status = 'failed' WHERE id = ?", (retried,))
    _wazuh_answers(monkeypatch, (200, {"data": {"token": "jwt"}}), TimeoutError("read timed out"))
    unknown = _queue(app, "containment", "wazuh-lab", {**ORDER, "action_id": 2})
    assert egress.deliver_one(outbox, settings)
    row = _message(outbox, unknown)
    assert row["status"] == "failed" and row["attempts"] == 1 and row["last_error"] == "CONTAINMENT_OUTCOME_UNKNOWN"


def test_old_finished_messages_are_pruned_and_those_the_case_database_waits_on_are_kept(app, outbox, database, autopsy_case, user_ids):
    from socify.outbox import RETENTION_DAYS, prune_outbox

    old = "2020-01-01T00:00:00.000000Z"
    ids = {}
    for name, status in (("sent", "sent"), ("failed", "failed"), ("pending", "pending"), ("order", "sent"), ("recent", "sent")):
        ids[name] = outbox.execute(
            "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) VALUES (1, 'webhook', 'ops', '{}', ?, ?, ?, ?)",
            (status, old, old, old if name != "recent" else "2999-01-01T00:00:00.000000Z"),
        ).lastrowid
        outbox.execute("INSERT INTO outbox_results (message_id, attempted_at, outcome) VALUES (?, ?, 'sent')", (ids[name], old))
    # A live order still reads its result from its message, however old the message is.
    database.execute(
        "INSERT INTO containment_actions(workspace_id, case_id, connector, action, target_type, target_value, criticality, blast_radius, reason, rollback_plan, "
        "dry_run, state, requested_by, requested_at, updated_at, outbox_id) VALUES (1, ?, 'edge-fw', 'block_indicator', 'ip', '203.0.113.9', 'unknown', '{}', "
        "'Block the address', 'block_indicator', 0, 'executing', ?, ?, ?, ?)",
        (autopsy_case, user_ids["analyst"], old, old, ids["order"]),
    )
    with app.app_context():
        assert prune_outbox() == 2
    left = {row[0] for row in outbox.execute("SELECT id FROM outbox_messages")}
    assert left == {ids["pending"], ids["order"], ids["recent"]}
    assert {row[0] for row in outbox.execute("SELECT message_id FROM outbox_results")} == left
    assert RETENTION_DAYS == 30


# Every record the case database still waits on a result for keeps its message, whatever its age.
WAITING = {
    "executing order": (
        "INSERT INTO containment_actions(workspace_id, case_id, connector, action, target_type, target_value, criticality, blast_radius, reason, "
        "rollback_plan, dry_run, state, requested_by, requested_at, updated_at, outbox_id) VALUES (1, :case, 'edge-fw', 'block_indicator', 'ip', "
        "'203.0.113.9', 'unknown', '{}', 'Block the address', 'block_indicator', 0, 'executing', :user, :old, :old, :message)"
    ),
    "rollback in progress": (
        "INSERT INTO containment_actions(workspace_id, case_id, connector, action, target_type, target_value, criticality, blast_radius, reason, "
        "rollback_plan, dry_run, state, requested_by, requested_at, updated_at, outbox_id, rollback_outbox_id) VALUES (1, :case, 'edge-fw', "
        "'block_indicator', 'ip', '203.0.113.10', 'unknown', '{}', 'Block the address', 'block_indicator', 0, 'rolling_back', :user, :old, :old, "
        "NULL, :message)"
    ),
    "pending enrichment": (
        "INSERT INTO enrichment_results(workspace_id, provider, indicator_type, indicator_value, state, outbox_id, requested_by, requested_at) "
        "VALUES (1, 'virustotal', 'ip', '203.0.113.11', 'pending', :message, :user, :old)"
    ),
    "pending KEV sync": "INSERT OR REPLACE INTO kev_catalogs(workspace_id, state, source, outbox_id, updated_by, updated_at) VALUES (1, 'pending', 'egress', :message, :user, :old)",
}


@pytest.mark.parametrize("waiting", sorted(WAITING))
def test_an_old_message_is_kept_while_the_case_database_waits_on_it(app, outbox, database, autopsy_case, user_ids, waiting):
    from socify.outbox import prune_outbox

    old = "2020-01-01T00:00:00.000000Z"
    ids = [
        outbox.execute(
            "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) "
            "VALUES (1, 'webhook', 'ops', '{}', 'sent', ?, ?, ?)",
            (old, old, old),
        ).lastrowid
        for _ in range(2)
    ]
    database.execute(WAITING[waiting], {"case": autopsy_case, "user": user_ids["soc_manager"], "old": old, "message": ids[0]})
    with app.app_context():
        assert prune_outbox() == 1
    assert [row[0] for row in outbox.execute("SELECT id FROM outbox_messages")] == [ids[0]]


def test_a_certificate_that_fails_verification_is_retried_like_any_network_failure(app, outbox, settings, sent):
    import ssl

    _, answers = sent
    answers.extend([ssl.SSLCertVerificationError(1, "certificate has expired")] * 3)
    message_id = _queue(app)
    for attempt in range(1, 4):
        outbox.execute("UPDATE outbox_messages SET next_attempt_at = '2000-01-01T00:00:00Z' WHERE id = ?", (message_id,))
        assert egress.deliver_one(outbox, settings)
        row = _message(outbox, message_id)
        assert row["attempts"] == attempt and row["last_error"] == "SSLCertVerificationError"
        assert row["status"] == ("failed" if attempt == 3 else "pending")


def test_a_refusal_of_socify_s_own_fails_at_once_in_its_own_words(app, outbox, settings, monkeypatch):
    # Raised outside a transport's own handler (a connector's or a provider's check of the order it was given): the
    # same on every attempt, so the message fails at once, with SOCify's own sentence rather than a class name.
    def refuse(*_args, **_kwargs):
        raise ValidationError("المضيف غير موجود في قائمة السماح")

    monkeypatch.setattr(egress, "send_webhook", refuse)
    message_id = _queue(app)
    assert egress.deliver_one(outbox, settings)
    row = _message(outbox, message_id)
    assert row["status"] == "failed" and row["attempts"] == 1 and row["last_error"] == "ValidationError: المضيف غير موجود في قائمة السماح"
