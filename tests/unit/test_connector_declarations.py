"""Connector declarations fail closed: a Wazuh connector the app cannot see the commands of must list its actions, egress
must hold a command for each listed action, and per-kind target limits come from one table."""

import pytest

from socify.config import containment_catalog
from socify.containment import connectors

WAZUH_SECRETS = {
    "SOCIFY_CONNECTOR_WAZUH_LAB_URL": "https://wazuh.lab:55000",
    "SOCIFY_CONNECTOR_WAZUH_LAB_USER": "api",
    "SOCIFY_CONNECTOR_WAZUH_LAB_PASSWORD": "pw",  # pragma: allowlist secret - synthetic
}


def test_the_app_refuses_to_start_with_a_wazuh_connector_that_offers_nothing(monkeypatch):
    monkeypatch.setenv("SOCIFY_CONTAINMENT_CONNECTORS", "wazuh-lab:wazuh,edge:webhook")
    with pytest.raises(RuntimeError, match=r"wazuh-lab:wazuh:block_indicator\+isolate_host"):
        containment_catalog()


def test_a_wazuh_connector_with_listed_actions_is_offered_with_exactly_those(monkeypatch):
    monkeypatch.setenv("SOCIFY_CONTAINMENT_CONNECTORS", "wazuh-lab:wazuh:isolate_host+block_indicator")
    assert containment_catalog() == {"wazuh-lab": {"kind": "wazuh", "actions": ["isolate_host", "block_indicator"], "teams": None}}
    monkeypatch.setenv("SOCIFY_CONTAINMENT_CONNECTORS", "wazuh-lab:wazuh:isolate_host+block_indicator@2+5")
    assert containment_catalog()["wazuh-lab"]["teams"] == frozenset({2, 5})


def test_egress_needs_a_command_for_every_listed_wazuh_action():
    environment = {"SOCIFY_CONTAINMENT_CONNECTORS": "wazuh-lab:wazuh:isolate_host+block_indicator", **WAZUH_SECRETS}
    environment["SOCIFY_CONNECTOR_WAZUH_LAB_BLOCK_INDICATOR_COMMAND"] = "firewall-drop"
    with pytest.raises(RuntimeError, match="SOCIFY_CONNECTOR_WAZUH_LAB_ISOLATE_HOST_COMMAND"):
        connectors.configs(environment)
    environment["SOCIFY_CONNECTOR_WAZUH_LAB_ISOLATE_HOST_COMMAND"] = "isolate"
    assert connectors.configs(environment)["wazuh-lab"].commands == {"isolate_host": "isolate", "block_indicator": "firewall-drop"}


def test_target_limits_per_connector_kind():
    assert connectors.targets_for("microsoft", "quarantine_artifact") == ("sha1",)
    assert connectors.targets_for("webhook", "quarantine_artifact") == ("sha1", "sha256")
    assert connectors.targets_for("microsoft", "block_indicator") == connectors.ACTIONS["block_indicator"]["targets"]
