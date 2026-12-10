"""Connector contracts: the exact requests each containment action sends to Wazuh, Microsoft Defender/Entra and webhooks."""

import hashlib
import hmac
import json
from urllib.parse import parse_qs

import pytest

from socify import outbound
from socify.containment import connectors
from socify.containment.connectors import ConnectorConfig, ConnectorFailure


class Recorder:
    """Answers each call in turn; an exception among the answers is raised instead, as the transport would."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append({"method": method, "url": url, "headers": headers, "body": body})
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def not_sent():
    """What send_https raises when the connection failed before the request was written (socify.outbound.NOT_SENT)."""
    error = ConnectionRefusedError("connection refused")
    setattr(error, outbound.NOT_SENT, True)
    return error


def request(action, target_type, value, operation="execute", **extra):
    return {
        "action_id": 7,
        "operation": operation,
        "action": action,
        "target_type": target_type,
        "target_value": value,
        "comment": "SOCify CASE-1: contain",
        **extra,
    }


WAZUH = ConnectorConfig(
    "wazuh-lab",
    "wazuh",
    url="https://wazuh.lab:55000",
    user="api",
    password="pw",  # noqa: S106  # pragma: allowlist secret - synthetic test credential
    commands={"block_indicator": "firewall-drop", "isolate_host": "!isolate"},
    rollback_commands={"isolate_host": "!release"},
    agents={"block_indicator": "all"},
)
MICROSOFT = ConnectorConfig("defender", "microsoft", tenant="tenant-1", client_id="client", client_secret="secret")  # noqa: S106  # pragma: allowlist secret - synthetic test credential


def test_wazuh_blocks_an_address_through_active_response_on_the_configured_agents():
    transport = Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": ["000"]}}))
    result = connectors.run(WAZUH, transport, request("block_indicator", "ip", "198.51.100.8"))
    login, response = transport.calls
    assert (
        login["method"] == "POST"
        and login["url"] == "https://wazuh.lab:55000/security/user/authenticate"
        and login["headers"]["Authorization"].startswith("Basic ")
    )
    assert response["method"] == "PUT" and response["url"] == "https://wazuh.lab:55000/active-response?agents_list=all"
    assert response["headers"]["Authorization"] == "Bearer jwt"
    body = json.loads(response["body"])
    assert body["command"] == "firewall-drop" and body["alert"]["data"]["srcip"] == "198.51.100.8"
    assert result["reference"] == {"agents": "all", "command": "firewall-drop"} and len(result["response_sha256"]) == 64


def test_wazuh_isolates_one_agent_found_by_name_and_refuses_ambiguity():
    transport = Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": [{"id": "004"}]}}), (200, {}))
    connectors.run(WAZUH, transport, request("isolate_host", "host", "web-01"))
    assert transport.calls[1]["url"] == "https://wazuh.lab:55000/agents?name=web-01&select=id"
    assert transport.calls[2]["url"].endswith("agents_list=004") and json.loads(transport.calls[2]["body"])["alert"]["data"]["hostname"] == "web-01"
    with pytest.raises(ConnectorFailure) as ambiguous:
        connectors.run(
            WAZUH,
            Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": [{"id": "001"}, {"id": "002"}]}})),
            request("isolate_host", "host", "web-01"),
        )
    assert ambiguous.value.code == "CONTAINMENT_TARGET_AMBIGUOUS"


def test_wazuh_refuses_actions_without_a_configured_command_and_retries_server_errors():
    with pytest.raises(ConnectorFailure) as unsupported:
        connectors.run(WAZUH, Recorder(), request("disable_user_and_revoke_sessions", "user", "svc-vpn"))
    assert unsupported.value.code == "CONTAINMENT_ACTION_UNSUPPORTED"
    with pytest.raises(ConnectorFailure) as manual:
        connectors.run(WAZUH, Recorder(), request("block_indicator", "ip", "198.51.100.8", operation="rollback"))
    assert manual.value.code == "CONTAINMENT_ROLLBACK_MANUAL"
    with pytest.raises(ConnectorFailure) as busy:
        connectors.run(WAZUH, Recorder((503, None)), request("block_indicator", "ip", "198.51.100.8"))
    assert busy.value.code == "CONTAINMENT_AUTH_FAILED" and busy.value.retry is True


def test_microsoft_isolates_a_machine_found_by_dns_name_and_releases_it():
    transport = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "abc123"}]}), (201, {"id": "act-1"}))
    result = connectors.run(MICROSOFT, transport, request("isolate_host", "host", "FIN-WS-07"))
    token, lookup, isolate = transport.calls
    form = parse_qs(token["body"].decode())
    assert token["url"] == "https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token"
    assert form["grant_type"] == ["client_credentials"] and form["scope"] == ["https://api.security.microsoft.com/.default"]
    assert lookup["url"].startswith("https://api.security.microsoft.com/api/machines?$filter=") and "fin-ws-07" in lookup["url"]
    assert isolate["url"] == "https://api.security.microsoft.com/api/machines/abc123/isolate"
    assert json.loads(isolate["body"]) == {"Comment": "SOCify CASE-1: contain", "IsolationType": "Full"}
    assert result["reference"] == {"machine_id": "abc123", "machine_action_id": "act-1"}
    release = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "abc123"}]}), (201, {"id": "act-2"}))
    connectors.run(MICROSOFT, release, request("isolate_host", "host", "FIN-WS-07", operation="rollback"))
    assert release.calls[2]["url"].endswith("/machines/abc123/unisolate")


def test_microsoft_disables_an_account_revokes_sessions_and_reenables_on_rollback():
    transport = Recorder((200, {"access_token": "t"}), (204, None), (200, {"value": True}))
    connectors.run(MICROSOFT, transport, request("disable_user_and_revoke_sessions", "user", "s.alharbi@corp.example"))
    token, patch, revoke = transport.calls
    assert parse_qs(token["body"].decode())["scope"] == ["https://graph.microsoft.com/.default"]
    assert (
        patch["method"] == "PATCH"
        and patch["url"] == "https://graph.microsoft.com/v1.0/users/s.alharbi%40corp.example"
        and json.loads(patch["body"]) == {"accountEnabled": False}
    )
    assert revoke["url"].endswith("/users/s.alharbi%40corp.example/revokeSignInSessions")
    back = Recorder((200, {"access_token": "t"}), (204, None))
    connectors.run(MICROSOFT, back, request("disable_user_and_revoke_sessions", "user", "s.alharbi@corp.example", operation="rollback"))
    assert json.loads(back.calls[1]["body"]) == {"accountEnabled": True} and len(back.calls) == 2


def test_microsoft_blocks_and_unblocks_an_indicator_and_quarantine_needs_sha1():
    transport = Recorder((200, {"access_token": "t"}), (200, {"id": 9921}))
    result = connectors.run(MICROSOFT, transport, request("block_indicator", "domain", "cdn-update.example.net"))
    body = json.loads(transport.calls[1]["body"])
    assert transport.calls[1]["url"] == "https://api.security.microsoft.com/api/indicators"
    assert body["indicatorType"] == "DomainName" and body["action"] == "AlertAndBlock" and body["indicatorValue"] == "cdn-update.example.net"
    assert result["reference"] == {"indicator_id": 9921}
    removal = Recorder((200, {"access_token": "t"}), (204, None))
    connectors.run(MICROSOFT, removal, request("block_indicator", "domain", "cdn-update.example.net", operation="rollback", reference={"indicator_id": 9921}))
    assert removal.calls[1]["method"] == "DELETE" and removal.calls[1]["url"].endswith("/indicators/9921")
    with pytest.raises(ConnectorFailure) as sha256:
        connectors.run(
            MICROSOFT, Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "m"}]})), request("quarantine_artifact", "sha256", "a" * 64, host="FS-02")
        )
    assert sha256.value.code == "CONTAINMENT_TARGET_INVALID"
    quarantine = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "m"}]}), (201, {"id": "q1"}))
    connectors.run(MICROSOFT, quarantine, request("quarantine_artifact", "sha1", "b" * 40, host="FS-02"))
    assert quarantine.calls[2]["url"].endswith("/machines/m/StopAndQuarantineFile") and json.loads(quarantine.calls[2]["body"])["Sha1"] == "b" * 40
    with pytest.raises(ConnectorFailure) as manual:
        connectors.run(
            MICROSOFT,
            Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "m"}]})),
            request("quarantine_artifact", "sha1", "b" * 40, operation="rollback", host="FS-02"),
        )
    assert manual.value.code == "CONTAINMENT_ROLLBACK_MANUAL"


def test_a_webhook_connector_signs_what_it_sends():
    config = ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32)
    transport = Recorder((202, {"reference": "rule-55"}))
    result = connectors.run(config, transport, request("block_indicator", "ip", "203.0.113.77", case_reference="CASE-1"))
    call = transport.calls[0]
    expected = hmac.new(b"s" * 32, call["headers"]["X-SOCify-Timestamp"].encode() + b"." + call["body"], hashlib.sha256).hexdigest()
    assert call["headers"]["X-SOCify-Signature"] == f"sha256={expected}"
    assert json.loads(call["body"])["target_value"] == "203.0.113.77" and result["reference"] == {"remote": "rule-55"}


def test_the_signed_webhook_body_carries_the_dispatch_token_so_a_receiver_can_drop_a_repeat():
    config = ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32)
    transport = Recorder((202, None), (202, None))
    dispatch = "7" * 32
    for _attempt in range(2):
        connectors.run(config, transport, request("isolate_host", "host", "web-01", dispatch_id=dispatch))
    first, second = (json.loads(call["body"]) for call in transport.calls)
    assert first["dispatch_id"] == second["dispatch_id"] == dispatch
    # The token is inside the signed bytes.
    call = transport.calls[0]
    expected = hmac.new(b"s" * 32, call["headers"]["X-SOCify-Timestamp"].encode() + b"." + call["body"], hashlib.sha256).hexdigest()
    assert dispatch.encode() in call["body"] and call["headers"]["X-SOCify-Signature"] == f"sha256={expected}"


@pytest.mark.parametrize(
    ("target_type", "value"),
    [
        ("host", "web 01"),
        ("host", "web-01/../x"),
        ("ip", "999.1.1.1"),
        ("user", "a b"),
        ("user", ".."),
        ("user", "../me"),
        ("sha256", "z" * 64),
        ("domain", "example"),
        ("url", "javascript:alert(1)"),
    ],
)
def test_targets_are_validated_before_any_request(target_type, value):
    action = next(name for name, spec in connectors.ACTIONS.items() if target_type in spec["targets"])
    transport = Recorder()
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(MICROSOFT, transport, request(action, target_type, value, host="FS-02" if action == "quarantine_artifact" else None))
    assert refused.value.code == "CONTAINMENT_TARGET_INVALID" and transport.calls == []


def test_identifiers_returned_by_the_remote_system_are_checked_before_reuse_in_a_url():
    transport = Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": [{"id": "001&agents_list=all"}]}}))
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(WAZUH, transport, request("isolate_host", "host", "FIN-WS-07"))
    assert refused.value.code == "CONTAINMENT_LOOKUP_FAILED" and len(transport.calls) == 2
    transport = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "../users/admin"}]}))
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(MICROSOFT, transport, request("isolate_host", "host", "FIN-WS-07"))
    assert refused.value.code == "CONTAINMENT_LOOKUP_FAILED" and len(transport.calls) == 2
    transport = Recorder((200, {"access_token": "t"}))
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(MICROSOFT, transport, request("block_indicator", "ip", "198.51.100.8", "rollback", reference={"indicator_id": "\u00b2"}))
    assert refused.value.code == "CONTAINMENT_ROLLBACK_MANUAL"


BLOCK = request("block_indicator", "ip", "198.51.100.8")
ISOLATE = request("isolate_host", "host", "FIN-WS-07")
WAZUH_LOGIN = (200, {"data": {"token": "jwt"}})
MS_LOGIN = (200, {"access_token": "t"})


@pytest.mark.parametrize(
    ("config", "answers", "payload", "code"),
    [
        (WAZUH, [(200, {"data": None})], BLOCK, "CONTAINMENT_AUTH_FAILED"),
        (WAZUH, [(200, ["jwt"])], BLOCK, "CONTAINMENT_AUTH_FAILED"),
        (WAZUH, [(200, {"data": "jwt"})], BLOCK, "CONTAINMENT_AUTH_FAILED"),
        (WAZUH, [(200, {"data": {"token": {"jwt": "x"}}})], BLOCK, "CONTAINMENT_AUTH_FAILED"),
        (WAZUH, [WAZUH_LOGIN, (200, {"data": None})], ISOLATE, "CONTAINMENT_LOOKUP_FAILED"),
        (WAZUH, [WAZUH_LOGIN, (200, {"data": {"affected_items": {"0": {"id": "001"}}}})], ISOLATE, "CONTAINMENT_LOOKUP_FAILED"),
        (MICROSOFT, [(200, ["t"])], ISOLATE, "CONTAINMENT_AUTH_FAILED"),
        (MICROSOFT, [MS_LOGIN, (200, {"value": None})], ISOLATE, "CONTAINMENT_LOOKUP_FAILED"),
        (MICROSOFT, [MS_LOGIN, (200, {"value": 3})], ISOLATE, "CONTAINMENT_LOOKUP_FAILED"),
        (MICROSOFT, [MS_LOGIN, (200, "machines")], ISOLATE, "CONTAINMENT_LOOKUP_FAILED"),
    ],
)
def test_a_reply_of_an_unexpected_shape_fails_with_the_connectors_code(config, answers, payload, code):
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(config, Recorder(*answers), payload)
    assert refused.value.code == code and refused.value.retry is False


def test_an_accepted_isolation_without_an_id_succeeds_and_an_indicator_without_one_is_an_unknown_outcome():
    # The machine was isolated; its rollback needs the machine only, so a reply that names no action id still succeeds.
    isolated = connectors.run(MICROSOFT, Recorder(MS_LOGIN, (200, {"value": [{"id": "abc123"}]}), (201, "accepted")), ISOLATE)
    assert isolated["reference"] == {"machine_id": "abc123", "machine_action_id": None}
    # An indicator accepted without the id that would remove it: whether a block stands, and which, is unknown.
    for reply in (["created"], {"title": "x"}, {"id": "../x"}):
        progress = connectors.Progress()
        with pytest.raises(ConnectorFailure) as unknown:
            connectors.run(MICROSOFT, Recorder(MS_LOGIN, (201, reply)), request("block_indicator", "domain", "cdn-update.example.net"), progress)
        assert unknown.value.code == connectors.OUTCOME_UNKNOWN and unknown.value.retry is False and progress.changed is True


# For each connector: the answers up to its changing call, the request it makes, and the method of that call.
CHANGING = {
    "wazuh": (WAZUH, [WAZUH_LOGIN], BLOCK, "PUT"),
    "microsoft": (MICROSOFT, [MS_LOGIN, (200, {"value": [{"id": "abc123"}]})], ISOLATE, "POST"),
    "webhook": (ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32), [], BLOCK, "POST"),
}


@pytest.mark.parametrize("kind", sorted(CHANGING))
def test_the_changing_call_is_retried_only_when_it_provably_did_not_reach_the_vendor(kind):
    config, before, payload, method = CHANGING[kind]
    # Nothing was sent: the connection failed before the request was written. The error goes on unchanged, and the egress
    # service retries it as before.
    progress = connectors.Progress()
    transport = Recorder(*before, not_sent())
    with pytest.raises(ConnectionRefusedError):
        connectors.run(config, transport, payload, progress)
    assert transport.calls[-1]["method"] == method and progress.changed is False
    # The vendor says it did not process it: rate limited, unavailable, or the request timed out waiting to be read.
    for status in (408, 429, 503):
        progress = connectors.Progress()
        with pytest.raises(ConnectorFailure) as busy:
            connectors.run(config, Recorder(*before, (status, None)), payload, progress)
        assert busy.value.code == "CONTAINMENT_REMOTE_REFUSED" and busy.value.retry is True and progress.changed is False, status
    # A refusal fails as before, without a retry.
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(config, Recorder(*before, (400, None)), payload)
    assert refused.value.code == "CONTAINMENT_REMOTE_REFUSED" and refused.value.retry is False
    # It may have reached the vendor: a read timeout or a reset after sending, or a 500, 502 or 504 answer. The outcome is
    # unknown and the order is never sent again.
    for answer in (TimeoutError("read timed out"), ConnectionResetError("reset"), (500, None), (502, None), (504, None)):
        progress = connectors.Progress()
        with pytest.raises(ConnectorFailure) as unknown:
            connectors.run(config, Recorder(*before, answer), payload, progress)
        assert unknown.value.code == connectors.OUTCOME_UNKNOWN and unknown.value.retry is False and progress.changed is True, answer


@pytest.mark.parametrize("kind", ["wazuh", "microsoft"])
def test_authentication_and_lookup_failures_are_retried_as_before(kind):
    config, before, payload, _method = CHANGING[kind]
    for answered in range(len(before)):
        for failure in ((503, None), (500, None), (429, None)):
            progress = connectors.Progress()
            with pytest.raises(ConnectorFailure) as busy:
                connectors.run(config, Recorder(*before[:answered], failure), payload, progress)
            assert busy.value.code in {"CONTAINMENT_AUTH_FAILED", "CONTAINMENT_LOOKUP_FAILED"} and busy.value.retry is True and progress.changed is False
        # An error of the transport itself (a timeout while authenticating) goes on unchanged: the egress service retries it.
        with pytest.raises(TimeoutError):
            connectors.run(config, Recorder(*before[:answered], TimeoutError("read timed out")), payload, progress)
        assert progress.changed is False


def test_a_disabled_account_whose_sessions_could_not_be_revoked_is_an_unknown_outcome():
    payload = request("disable_user_and_revoke_sessions", "user", "s.alharbi@corp.example")
    # The account is disabled; the session revocation then fails, even in a way that sent nothing.
    for failure in ((502, None), (503, None), (400, None), not_sent()):
        progress = connectors.Progress()
        transport = Recorder(MS_LOGIN, (204, None), failure)
        with pytest.raises(ConnectorFailure) as unknown:
            connectors.run(MICROSOFT, transport, payload, progress)
        assert unknown.value.code == connectors.OUTCOME_UNKNOWN and unknown.value.retry is False and progress.changed is True, failure
        assert [call["method"] for call in transport.calls] == ["POST", "PATCH", "POST"]
    # The account itself could not be disabled for want of a connection: nothing changed, so it is retried.
    with pytest.raises(ConnectionRefusedError):
        connectors.run(MICROSOFT, Recorder(MS_LOGIN, not_sent()), payload)


def test_the_outcome_code_is_the_one_the_outbox_records():
    from socify import outbox

    assert connectors.OUTCOME_UNKNOWN == outbox.CONTAINMENT_OUTCOME_UNKNOWN == "CONTAINMENT_OUTCOME_UNKNOWN"


def test_the_catalog_and_credentials_are_read_strictly():
    assert connectors.catalog({"SOCIFY_CONTAINMENT_CONNECTORS": "wazuh-lab:wazuh, defender:microsoft"}) == {"wazuh-lab": "wazuh", "defender": "microsoft"}
    for bad in ("Wazuh Lab:wazuh", "lab:soar", "lab"):
        with pytest.raises(RuntimeError):
            connectors.catalog({"SOCIFY_CONTAINMENT_CONNECTORS": bad})
    environment = {
        "SOCIFY_CONTAINMENT_CONNECTORS": "wazuh-lab:wazuh",
        "SOCIFY_CONNECTOR_WAZUH_LAB_URL": "https://wazuh.lab:55000",
        "SOCIFY_CONNECTOR_WAZUH_LAB_USER": "api",
    }
    with pytest.raises(RuntimeError, match="SOCIFY_CONNECTOR_WAZUH_LAB_PASSWORD"):
        connectors.configs(environment)
    environment["SOCIFY_CONNECTOR_WAZUH_LAB_PASSWORD"] = "pw"  # noqa: S105  # pragma: allowlist secret - synthetic
    environment["SOCIFY_CONNECTOR_WAZUH_LAB_BLOCK_INDICATOR_COMMAND"] = "firewall-drop"
    config = connectors.configs(environment)["wazuh-lab"]
    assert config.commands == {"block_indicator": "firewall-drop"} and "pw" not in repr(config)
    assert connectors.supported("wazuh", environment, "wazuh-lab") == ["block_indicator"]
    declared = {"SOCIFY_CONTAINMENT_CONNECTORS": "wazuh-lab:wazuh:isolate_host+block_indicator,defender:microsoft:block_indicator"}
    assert connectors.supported("wazuh", declared, "wazuh-lab") == ["isolate_host", "block_indicator"]
    assert connectors.supported("microsoft", declared, "defender") == ["block_indicator"]
    with pytest.raises(RuntimeError):
        connectors.catalog({"SOCIFY_CONTAINMENT_CONNECTORS": "lab:webhook:format_disk"})
    with pytest.raises(RuntimeError, match="https"):
        connectors.configs({**environment, "SOCIFY_CONNECTOR_WAZUH_LAB_URL": "http://wazuh.lab"})


def test_a_connector_is_bound_to_the_teams_its_declaration_names():
    declared = {"SOCIFY_CONTAINMENT_CONNECTORS": "edge-fw:webhook@3+7, lab:wazuh:block_indicator@12, spare:webhook"}
    assert connectors.bindings(declared) == {"edge-fw": frozenset({3, 7}), "lab": frozenset({12}), "spare": None}
    assert connectors.catalog(declared) == {"edge-fw": "webhook", "lab": "wazuh", "spare": "webhook"}
    assert connectors.supported("wazuh", declared, "lab") == ["block_indicator"]
    for bad in ("edge-fw:webhook@", "edge-fw:webhook@0", "edge-fw:webhook@team", "edge-fw:webhook@3+", "edge-fw:webhook@-3", "edge-fw:webhook@3@4"):
        with pytest.raises(RuntimeError):
            connectors.catalog({"SOCIFY_CONTAINMENT_CONNECTORS": bad})
    environment = {
        "SOCIFY_CONTAINMENT_CONNECTORS": "edge-fw:webhook@3",
        "SOCIFY_CONNECTOR_EDGE_FW_URL": "https://fw.lab/socify",
        "SOCIFY_CONNECTOR_EDGE_FW_SECRET": "s" * 32,
    }
    assert connectors.configs(environment)["edge-fw"].teams == frozenset({3})


def test_a_bound_connector_never_acts_for_a_team_it_is_not_bound_to():
    config = ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32, teams=frozenset({3}))
    transport = Recorder((202, {"reference": "rule-55"}))
    # An order with no team (stored before orders named one), another team, or the team id as text: nothing is sent.
    for team in ({}, {"workspace_id": 4}, {"workspace_id": "3"}):
        with pytest.raises(ConnectorFailure) as refused:
            connectors.run(config, transport, request("block_indicator", "ip", "203.0.113.77", **team))
        assert refused.value.code == "CONTAINMENT_TEAM_NOT_BOUND"
    assert transport.calls == []
    result = connectors.run(config, transport, request("block_indicator", "ip", "203.0.113.77", workspace_id=3))
    assert len(transport.calls) == 1 and result["reference"] == {"remote": "rule-55"}
    # A connector bound to no team (a server with one team) acts as before.
    unbound = ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32)
    sent = Recorder((202, None))
    connectors.run(unbound, sent, request("block_indicator", "ip", "203.0.113.77"))
    assert len(sent.calls) == 1
