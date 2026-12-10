"""Containment connectors: what each action does on Wazuh, Microsoft Defender + Entra, or a signed webhook.

The operator declares connectors in the environment. ``SOCIFY_CONTAINMENT_CONNECTORS`` (names and kinds, no secrets) is
read by the app to offer them to teams; credentials (``SOCIFY_CONNECTOR_<NAME>_*``) are given to the egress service only,
which is the one service with network access and no case database. Each connector is a set of functions that take a
``transport`` (method, url, headers, body) -> (status, parsed JSON or None); the egress service passes its pinned,
allowlisted HTTPS client, tests pass a recorder. A connector never builds a URL from free text: host names, user names,
hashes and addresses are validated against strict patterns first.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import quote, urlsplit

from ..outbound import request_not_sent

Transport = Callable[[str, str, dict[str, str], bytes | None], tuple[int, Any]]

ACTIONS: dict[str, dict[str, Any]] = {
    # target types the action accepts, and the MITRE D3FEND countermeasure it carries out
    "isolate_host": {"targets": ("host",), "d3fend": ("D3-NI", "Network Isolation")},
    "disable_user_and_revoke_sessions": {"targets": ("user",), "d3fend": ("D3-AL", "Account Locking")},
    "block_indicator": {"targets": ("ip", "domain", "url", "sha256", "sha1"), "d3fend": ("D3-ITF", "Inbound Traffic Filtering")},
    # D3FEND has no quarantine technique; File Removal is the closest eviction technique and is labelled as such.
    "quarantine_artifact": {"targets": ("sha1", "sha256"), "d3fend": ("D3-FR", "File Removal (closest)")},
}
KINDS = ("wazuh", "microsoft", "webhook")
# Rollbacks a connector kind cannot carry out itself: a person does them on the vendor's console. SOCify neither queues
# nor simulates them (socify.containment.rollback), and the stored rollback plan says so.
MANUAL_ROLLBACK = frozenset({("microsoft", "quarantine_artifact")})
# Target types a connector kind accepts where it is narrower than the action: Microsoft Defender's StopAndQuarantineFile
# takes a SHA-1 only. The request, the simulation and the live run all check this one table.
KIND_TARGETS: dict[tuple[str, str], tuple[str, ...]] = {("microsoft", "quarantine_artifact"): ("sha1",)}


def rollback_manual(kind: str, action: str) -> bool:
    return (kind, action) in MANUAL_ROLLBACK


def targets_for(kind: str, action: str) -> tuple[str, ...]:
    """The target types this connector kind can act on for ``action``."""
    return KIND_TARGETS.get((kind, action), ACTIONS[action]["targets"])


# Identifiers the remote system returns are placed in later URLs, so they are checked as strictly as user input.
REMOTE_ID = re.compile(r"[A-Za-z0-9-]{1,128}")
WAZUH_AGENT = re.compile(r"[0-9]{3,6}")
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
PATTERNS = {
    "host": re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}"),
    "user": re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}(@[A-Za-z0-9][A-Za-z0-9.-]{0,252})?"),
    "ip": re.compile(r"[0-9a-fA-F:.]{2,45}"),
    "domain": re.compile(r"(?=.{1,253}$)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+"),
    "url": re.compile(r"https?://[^\s\"'<>]{1,2000}"),
    "sha256": re.compile(r"[0-9a-fA-F]{64}"),
    "sha1": re.compile(r"[0-9a-fA-F]{40}"),
}


class ConnectorFailure(Exception):
    """The connector refused or the remote system did not do it; ``code`` is stored, ``retry`` says if it may be retried."""

    def __init__(self, code: str, retry: bool = False):
        super().__init__(code)
        self.code = code
        self.retry = retry


# The order may have run at the vendor, or may not: SOCify cannot tell, so it is never sent again and the action is
# recorded as such for a person to check on the vendor's console (socify.containment).
OUTCOME_UNKNOWN = "CONTAINMENT_OUTCOME_UNKNOWN"
# Answers to a changing call that say the vendor did not process it, so sending it again cannot do it twice: the request
# timed out waiting to be read (408), was rate limited (429) or the service was unavailable (503). A 500, 502, 504 or any
# other 5xx may come after the change was made.
NOT_PROCESSED = frozenset({408, 429, 503})


@dataclass
class Progress:
    """One run of an order: ``changed`` once a call that changes something at the vendor may have reached it. The egress
    service keeps one per delivery, so an unexpected error after that point is recorded as an unknown outcome, never as
    a failure that could be retried."""

    changed: bool = False


def valid_target(target_type: object, value: object) -> bool:
    pattern = PATTERNS.get(target_type) if isinstance(target_type, str) else None
    if pattern is None or not isinstance(value, str) or not pattern.fullmatch(value):
        return False
    if target_type == "ip":
        import ipaddress

        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
    return True


# Catalogue (app and egress) -------------------------------------------------------------------------------------


FORMAT = "name:kind[:action+action][@team+team] entries with kind wazuh, microsoft or webhook and numeric team ids"
TEAM_ID = re.compile(r"[1-9][0-9]{0,17}")


def _entries(environment: dict[str, str]) -> dict[str, tuple[str, list[str] | None, frozenset[int] | None]]:
    """Each declared connector: its kind, the actions listed with it (None: every action it can run) and the teams it is
    bound to (None: bound to none). A connector holds one customer's credentials, so on a server with several teams each
    entry names the teams that may use it (``@3+7``, the numeric ids scripts.mssp also takes); an unbound connector is
    offered only while the server has a single active team (socify.containment.team_connectors)."""
    entries: dict[str, tuple[str, list[str] | None, frozenset[int] | None]] = {}
    for item in environment.get("SOCIFY_CONTAINMENT_CONNECTORS", "").split(","):
        if not item.strip():
            continue
        declaration, bound, team_list = item.strip().partition("@")
        name, _, rest = declaration.partition(":")
        kind, _, actions = rest.partition(":")
        name, kind = name.strip().lower(), kind.strip().lower()
        listed = [part.strip() for part in actions.split("+") if part.strip()] if actions.strip() else None
        team_ids = [part.strip() for part in team_list.split("+")] if bound else []
        if (
            not NAME.fullmatch(name)
            or kind not in KINDS
            or (listed is not None and any(action not in ACTIONS for action in listed))
            or not all(TEAM_ID.fullmatch(team) for team in team_ids)
        ):
            raise RuntimeError(f"SOCIFY_CONTAINMENT_CONNECTORS must list {FORMAT}")
        entries[name] = (kind, listed, frozenset(int(team) for team in team_ids) if bound else None)
    return entries


def catalog(environment: dict[str, str] | None = None) -> dict[str, str]:
    """Connector names and kinds from ``SOCIFY_CONTAINMENT_CONNECTORS`` (``name:kind[:action+action],...``); no secrets."""
    return {name: kind for name, (kind, _actions, _teams) in _entries(environment if environment is not None else dict(os.environ)).items()}


def bindings(environment: dict[str, str] | None = None) -> dict[str, frozenset[int] | None]:
    """The teams each declared connector is bound to (``@team+team``), None for a connector bound to none."""
    return {name: teams for name, (_kind, _actions, teams) in _entries(environment if environment is not None else dict(os.environ)).items()}


def supported(kind: str, environment: dict[str, str] | None = None, name: str | None = None) -> list[str]:
    """Actions a connector can carry out: the list declared with it, else every action (Wazuh: those with a command)."""
    environment = environment if environment is not None else dict(os.environ)
    declared = _entries(environment).get(name or "", (kind, None, None))[1]
    if declared is not None:
        return [action for action in ACTIONS if action in declared]
    if kind != "wazuh":
        return list(ACTIONS)
    prefix = _prefix(name or "")
    return [action for action in ACTIONS if environment.get(f"{prefix}{action.upper()}_COMMAND")]


def _prefix(name: str) -> str:
    return "SOCIFY_CONNECTOR_" + name.upper().replace("-", "_") + "_"


# Secrets (egress only) ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ConnectorConfig:
    name: str
    kind: str
    url: str = ""
    user: str = ""
    password: str = field(default="", repr=False)
    tenant: str = ""
    client_id: str = ""
    client_secret: str = field(default="", repr=False)
    secret: str = field(default="", repr=False)
    cafile: str | None = None
    internal: bool = False
    commands: dict[str, str] = field(default_factory=dict)
    rollback_commands: dict[str, str] = field(default_factory=dict)
    agents: dict[str, str] = field(default_factory=dict)
    # The teams whose orders this connector carries out (``@team+team``); None when it is bound to none.
    teams: frozenset[int] | None = None

    @property
    def hosts(self) -> set[str]:
        if self.kind == "microsoft":
            return {"login.microsoftonline.com", "api.security.microsoft.com", "graph.microsoft.com"}
        return {urlsplit(self.url).hostname or ""}


def configs(environment: dict[str, str] | None = None) -> dict[str, ConnectorConfig]:
    """Every declared connector with its credentials, validated; raises RuntimeError naming the missing setting."""
    environment = environment if environment is not None else dict(os.environ)
    result: dict[str, ConnectorConfig] = {}
    for name, kind in catalog(environment).items():
        prefix = _prefix(name)

        def value(key: str, required: bool = True, prefix: str = prefix, kind: str = kind, name: str = name) -> str:
            found = environment.get(prefix + key, "").strip()
            if required and not found:
                raise RuntimeError(f"{prefix}{key} is required for the {kind} connector {name}")
            return found

        if kind == "microsoft":
            result[name] = ConnectorConfig(name, kind, tenant=value("TENANT"), client_id=value("CLIENT_ID"), client_secret=value("CLIENT_SECRET"))
            continue
        url = value("URL")
        if urlsplit(url).scheme != "https" or not urlsplit(url).hostname:
            raise RuntimeError(f"{prefix}URL must be an https:// address")
        common: dict[str, Any] = {
            "url": url.rstrip("/"),
            "cafile": value("CA_FILE", False) or None,
            "internal": value("INTERNAL", False).lower() in {"1", "true", "yes"},
        }
        if kind == "webhook":
            result[name] = ConnectorConfig(name, kind, secret=value("SECRET"), **common)
            continue
        commands = {
            action: environment[prefix + f"{action.upper()}_COMMAND"].strip()
            for action in ACTIONS
            if environment.get(prefix + f"{action.upper()}_COMMAND", "").strip()
        }
        rollbacks = {
            action: environment[prefix + f"{action.upper()}_ROLLBACK_COMMAND"].strip()
            for action in ACTIONS
            if environment.get(prefix + f"{action.upper()}_ROLLBACK_COMMAND", "").strip()
        }
        agents = {
            action: environment[prefix + f"{action.upper()}_AGENTS"].strip()
            for action in ACTIONS
            if environment.get(prefix + f"{action.upper()}_AGENTS", "").strip()
        }
        declared = _entries(environment)[name][1]
        missing = [action for action in declared or () if action not in commands]
        if missing:
            # The app offers what the declaration lists; egress must be able to run every one of them.
            raise RuntimeError(f"{prefix}{missing[0].upper()}_COMMAND is required: the wazuh connector {name} declares {missing[0]}")
        result[name] = ConnectorConfig(
            name, kind, user=value("USER"), password=value("PASSWORD"), commands=commands, rollback_commands=rollbacks, agents=agents, **common
        )
    teams = bindings(environment)
    return {name: replace(config, teams=teams[name]) for name, config in result.items()}


# Execution ------------------------------------------------------------------------------------------------------


def run(config: ConnectorConfig, transport: Transport, request: dict[str, Any], progress: Progress | None = None) -> dict[str, Any]:
    """Carry out ``request`` (operation, action, target_type, target_value, host, comment, reference) on one connector.

    Returns what the remote system said, reduced to identifiers needed for rollback and a response hash; raises
    ConnectorFailure with a stored code otherwise. The read-only calls (authentication, looking up the agent or machine)
    may be retried as any request; the calls that change something go through _change, which retries only what provably
    did not reach the vendor. ``progress`` records whether one may have.
    """
    if config.teams is not None and request.get("workspace_id") not in config.teams:
        # The order names its team (socify.containment._request_body): a connector bound to other teams never acts with
        # its customer's credentials for anyone else, whatever reached the outbox.
        raise ConnectorFailure("CONTAINMENT_TEAM_NOT_BOUND")
    action, target_type, value = request["action"], request["target_type"], request["target_value"]
    if action not in ACTIONS or target_type not in targets_for(config.kind, action) or not valid_target(target_type, value):
        raise ConnectorFailure("CONTAINMENT_TARGET_INVALID")
    host = request.get("host")
    if host is not None and not valid_target("host", host):
        raise ConnectorFailure("CONTAINMENT_TARGET_INVALID")
    handler = {"wazuh": _wazuh, "microsoft": _microsoft, "webhook": _webhook}[config.kind]
    return handler(config, transport, request, progress if progress is not None else Progress())


def _expect(status: int, body: Any, accepted: set[int], code: str) -> Any:
    if status in accepted:
        return body
    raise ConnectorFailure(code, retry=status in {408, 429} or status >= 500)


def _change(progress: Progress, transport: Transport, method: str, url: str, headers: dict[str, str], body: bytes | None, accepted: set[int]) -> Any:
    """The call that changes something at the vendor. It is retried only when it provably did not reach the vendor: it
    failed before the request was sent (name resolution, connection, TLS handshake), or the answer says it was not
    processed (NOT_PROCESSED). A refusal (another 4xx) fails as before. Anything else (a read timeout or a reset after
    sending, a 500, 502 or 504) may have come after the change, and so does any failure once an earlier changing call of
    the same order went through: the outcome is unknown and the order is never sent again."""
    earlier = progress.changed
    progress.changed = True
    try:
        status, answer = transport(method, url, headers, body)
    except Exception as error:  # Whatever the transport raised, the request may have reached the vendor unless it says otherwise.
        if request_not_sent(error) and not earlier:
            progress.changed = earlier
            raise
        raise ConnectorFailure(OUTCOME_UNKNOWN) from error
    if status in accepted:
        return answer
    if not earlier and (status in NOT_PROCESSED or 400 <= status < 500):
        progress.changed = earlier
        raise ConnectorFailure("CONTAINMENT_REMOTE_REFUSED", retry=status in NOT_PROCESSED)
    raise ConnectorFailure(OUTCOME_UNKNOWN)


def _digest(body: Any) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def _member(body: Any, code: str, *path: str, default: Any = None) -> Any:
    """The value at ``path`` in a parsed reply (``default`` when its key is missing, an empty reply reading as an empty
    object). A level on the way that is there but is not an object (``"data": null``, a list, a string) is a malformed
    reply: it fails with ``code`` like any other unusable answer, never with an error the egress service does not expect."""
    level = {} if body is None else body
    for key in path[:-1]:
        if not isinstance(level, dict):
            raise ConnectorFailure(code)
        level = level.get(key, {})
    if not isinstance(level, dict):
        raise ConnectorFailure(code)
    return level.get(path[-1], default)


def _created_id(body: Any) -> Any:
    """The identifier in the reply to an accepted request, or None when the reply is not an object or has none. A machine
    action without one is still done (its rollback needs the machine only); an indicator without one is an unknown
    outcome (_microsoft)."""
    return body.get("id") if isinstance(body, dict) else None


def _wazuh(config: ConnectorConfig, transport: Transport, request: dict[str, Any], progress: Progress) -> dict[str, Any]:
    action, rollback = request["action"], request["operation"] == "rollback"
    command = (config.rollback_commands if rollback else config.commands).get(action)
    if not command:
        raise ConnectorFailure("CONTAINMENT_ROLLBACK_MANUAL" if rollback else "CONTAINMENT_ACTION_UNSUPPORTED")
    basic = base64.b64encode(f"{config.user}:{config.password}".encode()).decode()
    status, body = transport("POST", f"{config.url}/security/user/authenticate", {"Authorization": f"Basic {basic}"}, None)
    token = _member(_expect(status, body, {200}, "CONTAINMENT_AUTH_FAILED"), "CONTAINMENT_AUTH_FAILED", "data", "token")
    if not token or not isinstance(token, str):
        raise ConnectorFailure("CONTAINMENT_AUTH_FAILED")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    host = request.get("host") or (request["target_value"] if request["target_type"] == "host" else None)
    if host:
        status, body = transport("GET", f"{config.url}/agents?name={quote(host, safe='')}&select=id", headers, None)
        items = _member(_expect(status, body, {200}, "CONTAINMENT_LOOKUP_FAILED"), "CONTAINMENT_LOOKUP_FAILED", "data", "affected_items", default=[])
        if not isinstance(items, list):
            raise ConnectorFailure("CONTAINMENT_LOOKUP_FAILED")
        if len(items) != 1:
            raise ConnectorFailure("CONTAINMENT_TARGET_NOT_FOUND" if not items else "CONTAINMENT_TARGET_AMBIGUOUS")
        agents = str(items[0].get("id", "")) if isinstance(items[0], dict) else ""
        if not WAZUH_AGENT.fullmatch(agents):
            raise ConnectorFailure("CONTAINMENT_LOOKUP_FAILED")
    else:
        agents = config.agents.get(action, "")
        if not re.fullmatch(r"(all|[0-9]{3,6}(,[0-9]{3,6})*)", agents):
            raise ConnectorFailure("CONTAINMENT_AGENTS_NOT_CONFIGURED")
    field_name = {"ip": "srcip", "user": "dstuser", "host": "hostname"}.get(request["target_type"], "hash")
    payload = {"command": command, "alert": {"data": {field_name: request["target_value"], "socify_comment": request["comment"][:200]}}}
    body = _change(progress, transport, "PUT", f"{config.url}/active-response?agents_list={agents}", headers, json.dumps(payload).encode(), {200})
    return {"reference": {"agents": agents, "command": command}, "response_sha256": _digest(body)}


MS_API = "https://api.security.microsoft.com/api"
GRAPH = "https://graph.microsoft.com/v1.0"
MS_INDICATOR_TYPES = {"ip": "IpAddress", "domain": "DomainName", "url": "Url", "sha256": "FileSha256", "sha1": "FileSha1"}


def _ms_token(config: ConnectorConfig, transport: Transport, scope: str) -> dict[str, str]:
    form = f"client_id={quote(config.client_id, safe='')}&client_secret={quote(config.client_secret, safe='')}&scope={quote(scope, safe='')}&grant_type=client_credentials"
    status, body = transport(
        "POST",
        f"https://login.microsoftonline.com/{quote(config.tenant, safe='')}/oauth2/v2.0/token",
        {"Content-Type": "application/x-www-form-urlencoded"},
        form.encode(),
    )
    token = _member(_expect(status, body, {200}, "CONTAINMENT_AUTH_FAILED"), "CONTAINMENT_AUTH_FAILED", "access_token")
    if not token or not isinstance(token, str):
        raise ConnectorFailure("CONTAINMENT_AUTH_FAILED")
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _ms_machine(transport: Transport, headers: dict[str, str], host: str) -> str:
    name = host.replace("'", "")
    status, body = transport("GET", f"{MS_API}/machines?$filter={quote(f"computerDnsName eq '{name.lower()}'")}", headers, None)
    machines = _member(_expect(status, body, {200}, "CONTAINMENT_LOOKUP_FAILED"), "CONTAINMENT_LOOKUP_FAILED", "value", default=[])
    if not isinstance(machines, list):
        raise ConnectorFailure("CONTAINMENT_LOOKUP_FAILED")
    if len(machines) != 1:
        raise ConnectorFailure("CONTAINMENT_TARGET_NOT_FOUND" if not machines else "CONTAINMENT_TARGET_AMBIGUOUS")
    machine = str(machines[0].get("id", "")) if isinstance(machines[0], dict) else ""
    if not REMOTE_ID.fullmatch(machine):
        raise ConnectorFailure("CONTAINMENT_LOOKUP_FAILED")
    return machine


def _microsoft(config: ConnectorConfig, transport: Transport, request: dict[str, Any], progress: Progress) -> dict[str, Any]:
    action, rollback, value = request["action"], request["operation"] == "rollback", request["target_value"]
    comment = request["comment"][:1000]
    reference = request.get("reference") or {}
    if action == "disable_user_and_revoke_sessions":
        headers = _ms_token(config, transport, "https://graph.microsoft.com/.default")
        user = quote(value, safe="")
        body = _change(progress, transport, "PATCH", f"{GRAPH}/users/{user}", headers, json.dumps({"accountEnabled": rollback}).encode(), {200, 204})
        if not rollback:
            # The account is disabled by now: a failure here, even one that sent nothing, leaves the outcome unknown.
            body = _change(progress, transport, "POST", f"{GRAPH}/users/{user}/revokeSignInSessions", headers, b"{}", {200, 204})
        return {"reference": {"user": value}, "response_sha256": _digest(body)}
    headers = _ms_token(config, transport, "https://api.security.microsoft.com/.default")
    if action == "block_indicator":
        if rollback:
            indicator = str(reference.get("indicator_id", ""))
            if not re.fullmatch(r"[0-9]{1,20}", indicator):
                raise ConnectorFailure("CONTAINMENT_ROLLBACK_MANUAL")
            body = _change(progress, transport, "DELETE", f"{MS_API}/indicators/{indicator}", headers, None, {200, 204})
            return {"reference": reference, "response_sha256": _digest(body)}
        indicator_body = {
            "indicatorValue": value,
            "indicatorType": MS_INDICATOR_TYPES[request["target_type"]],
            "action": "Block" if request["target_type"] in {"sha256", "sha1"} else "AlertAndBlock",
            "title": f"SOCify containment {request.get('action_id')}",
            "description": comment,
            "severity": "High",
        }
        body = _change(progress, transport, "POST", f"{MS_API}/indicators", headers, json.dumps(indicator_body).encode(), {200, 201})
        indicator = _created_id(body)
        if not (isinstance(indicator, int | str) and re.fullmatch(r"[0-9]{1,20}", str(indicator))):
            # Accepted, but without the identifier that would remove it again: whether a block now stands, and which one,
            # is for a person to check on the console.
            raise ConnectorFailure(OUTCOME_UNKNOWN)
        return {"reference": {"indicator_id": indicator}, "response_sha256": _digest(body)}
    host = request.get("host") or value
    machine = _ms_machine(transport, headers, host)
    if action == "isolate_host":
        path, payload = ("unisolate", {"Comment": comment}) if rollback else ("isolate", {"Comment": comment, "IsolationType": "Full"})
    elif rollback:
        # Restoring a quarantined file is a Live Response step; it is recorded as manual, not attempted.
        raise ConnectorFailure("CONTAINMENT_ROLLBACK_MANUAL")
    else:
        if request["target_type"] != "sha1":
            raise ConnectorFailure("CONTAINMENT_TARGET_INVALID")
        path, payload = "StopAndQuarantineFile", {"Comment": comment, "Sha1": value}
    body = _change(progress, transport, "POST", f"{MS_API}/machines/{machine}/{path}", headers, json.dumps(payload).encode(), {200, 201})
    return {"reference": {"machine_id": machine, "machine_action_id": _created_id(body)}, "response_sha256": _digest(body)}


def _webhook(config: ConnectorConfig, transport: Transport, request: dict[str, Any], progress: Progress) -> dict[str, Any]:
    body = json.dumps(
        {
            "event": "socify.containment",
            "operation": request["operation"],
            "action_id": request.get("action_id"),
            # The same for every attempt at one order (and new for each order): a receiver drops an order it already ran.
            "dispatch_id": request.get("dispatch_id"),
            "action": request["action"],
            "target_type": request["target_type"],
            "target_value": request["target_value"],
            "host": request.get("host"),
            "comment": request["comment"][:1000],
            "case_reference": request.get("case_reference"),
            "reference": request.get("reference"),
        },
        sort_keys=True,
    ).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(config.secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    answer = _change(
        progress,
        transport,
        "POST",
        config.url,
        {"Content-Type": "application/json", "X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}"},
        body,
        set(range(200, 300)),
    )
    reference = answer.get("reference") if isinstance(answer, dict) and isinstance(answer.get("reference"), str | int) else None
    return {"reference": {"remote": str(reference)[:120]} if reference is not None else {}, "response_sha256": _digest(answer)}
