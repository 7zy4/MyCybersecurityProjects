"""Which recorded assets and indicators are a containment target, whatever way its name was written.

A target is matched to the team's records on a normalised identity, never on exact text: letter case, surrounding space
and a trailing dot are ignored; a short host name is the first label of a fully qualified one (``dc-01`` and
``dc-01.corp.example``); an IP address is compared in its canonical form (an IPv4-mapped IPv6 address as IPv4); a user
principal name (``jdoe@corp.example``) and a down-level name (``CORP\\jdoe``) are the same account as its
sAMAccountName (``jdoe``); a URL is its host (a name or an address), and text only when it has no host. Matching errs
towards a match: a wrongly matched record can only ask for the approver's password once more, never skip it.

A block reaches further than the name it is given: blocking a domain, or a URL whose host is a name, cuts off every host
name below it (``corp.example`` reaches ``dc-01.corp.example``, never ``xcorp.example`` or ``corp.example.org``), so
those records lend it their importance too (``reaches``). Isolating a host keeps to the host itself.
"""

import ipaddress
from typing import Any, NamedTuple
from urllib.parse import urlsplit


class Identity(NamedTuple):
    kind: str  # "ip", "name" (host or domain), "account" or "exact"
    full: str
    short: str
    raw: str


# How a containment target type, and each record field, is read.
TARGET_KINDS = {"host": "host", "domain": "host", "url": "url", "ip": "ip", "user": "account"}
INDICATOR_KINDS = {"ip": "ip", "hostname": "host", "domain": "host", "email": "account"}
# Target types that name a domain to block (only block_indicator takes them, socify.containment.connectors.ACTIONS):
# the block reaches every host name below the domain.
DOMAIN_TARGETS = frozenset({"domain", "url"})


def identity(kind: str, value: object) -> Identity | None:
    """The normalised identity of ``value`` read as ``kind`` ("host", "ip", "account", "url" or anything else for exact
    text)."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip().casefold()
    text = raw.rstrip(".")
    if kind == "url":
        try:
            host = urlsplit(raw).hostname
        except ValueError:  # an unbalanced IPv6 bracket, for one
            host = None
        found = identity("host", host) if host and host.strip(".") else None
        if found is not None:
            # The whole URL stays the raw text, so the same URL recorded as an indicator is still this target.
            return found._replace(raw=raw)
        return Identity("exact", text, "", raw)
    if kind in {"host", "ip"}:
        candidate = text[1:-1] if text.startswith("[") and text.endswith("]") else text
        try:
            address = ipaddress.ip_address(candidate.split("%", 1)[0])
        except ValueError:
            address = None
        if address is not None:
            mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
            return Identity("ip", str(mapped or address), "", raw)
        if kind == "host":
            return Identity("name", text, text.split(".", 1)[0], raw)
    if kind == "account":
        account = text.rsplit("\\", 1)[-1]
        return Identity("account", account, account.split("@", 1)[0], raw)
    return Identity("exact", text, "", raw)


def same(first: Identity | None, second: Identity | None) -> bool:
    if first is None or second is None:
        return False
    if first.raw == second.raw:
        return True
    if first.kind != second.kind:
        return False
    if first.full == second.full:
        return True
    if first.kind == "name":
        # A short name stands for any fully qualified name whose first label it is; two full names must agree.
        return ("." not in first.full or "." not in second.full) and first.short == second.short
    if first.kind == "account":
        return first.short == second.short
    return False


def record_identities(kind: str, payload: dict[str, Any]) -> list[Identity]:
    """The identities a case record stands for: an asset by its name and address (an account asset as an account), an
    indicator by its value read as its type."""
    if kind == "asset":
        reading = "account" if payload.get("type") == "user_account" else "host"
        found = [identity(reading, payload.get("name")), identity(reading, payload.get("address"))]
    elif kind == "indicator":
        found = [identity(INDICATOR_KINDS.get(str(payload.get("type")), "exact"), payload.get("value"))]
    else:
        found = []
    return [item for item in found if item is not None]


def target_identity(target_type: str, value: str) -> Identity | None:
    return identity(TARGET_KINDS.get(target_type, "exact"), value)


def matches(target: Identity | None, kind: str, payload: dict[str, Any]) -> bool:
    return any(same(target, item) for item in record_identities(kind, payload))


def below(domain: Identity | None, name: Identity | None) -> bool:
    """Whether ``name`` is a host name under ``domain``: whole labels only, so ``xcorp.example`` is not under
    ``corp.example``. A short name is not counted as under any domain: which one it belongs to is not recorded."""
    return domain is not None and name is not None and domain.kind == name.kind == "name" and name.full.endswith("." + domain.full)


def reaches(target_type: str, target: Identity | None, kind: str, payload: dict[str, Any]) -> bool:
    """Whether acting on the target reaches this record: the record is the target, or the target is a domain (or a URL's
    host name) to block and the record is a host name below it."""
    if target_type not in DOMAIN_TARGETS:
        return matches(target, kind, payload)
    return any(same(target, item) or below(target, item) for item in record_identities(kind, payload))
