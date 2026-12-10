"""Enrichment providers: what one lookup asks VirusTotal, AbuseIPDB or abuse.ch, and the CISA KEV catalogue reader.

These functions run in the egress service, the one service with network access, which also holds the API keys
(``SOCIFY_ENRICH_*`` in ``connectors.env``). Each takes a ``transport`` (method, url, headers, body) -> (status, parsed
JSON or None), so tests pass a recorder. Only an indicator's value leaves: public IP addresses, domains, SHA-256 hashes;
nothing else from a case. VirusTotal is used for lookups only, never uploads. Every answer is reduced to a small summary
of short, cleaned strings and numbers, stored as the provider's claim at a time, never as SOCify's verdict.
"""

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlencode

from ..outbound import policy_address
from ..validation import BIDI_CONTROL_CHARS

Transport = Callable[[str, str, dict[str, str], bytes | None], tuple[int, Any]]

# name -> indicator types it answers, the key it needs (SOCIFY_ENRICH_<KEY>_KEY), and the hosts egress must allow
PROVIDERS: dict[str, dict[str, Any]] = {
    "virustotal": {"types": ("ip", "domain", "sha256"), "key": "VIRUSTOTAL", "hosts": ("www.virustotal.com",)},
    "abuseipdb": {"types": ("ip",), "key": "ABUSEIPDB", "hosts": ("api.abuseipdb.com",)},
    "threatfox": {"types": ("ip", "domain", "sha256"), "key": "ABUSECH", "hosts": ("threatfox-api.abuse.ch",)},
    "urlhaus": {"types": ("ip", "domain"), "key": "ABUSECH", "hosts": ("urlhaus-api.abuse.ch",)},
    "malwarebazaar": {"types": ("sha256",), "key": "ABUSECH", "hosts": ("mb-api.abuse.ch",)},
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_HOST = "www.cisa.gov"
SHA256 = re.compile(r"[0-9a-f]{64}")
DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
# Suffixes that never name a public host, whatever the team lists (special-use and common internal names). Checked in
# sendable(), the one test the application, the outbox and the egress service all apply before a domain leaves.
RESERVED_SUFFIXES = ("local", "localhost", "localdomain", "lan", "internal", "intranet", "corp", "home", "home.arpa", "test", "example", "invalid", "arpa")
# Control characters and the bidirectional marks that could reorder how a provider's text reads on screen.
CONTROL = re.compile(rf"[\x00-\x1f\x7f{BIDI_CONTROL_CHARS}]")


class EnrichmentFailure(Exception):
    """The lookup did not produce an answer; ``code`` is stored, ``retry`` says whether trying again may help."""

    def __init__(self, code: str, retry: bool = False):
        super().__init__(code)
        self.code = code
        self.retry = retry


def reserved_domain(value: str) -> bool:
    """True for a name under a reserved or internal suffix (``.local``, ``.internal``, ``.home.arpa``…)."""
    name = value.rstrip(".").lower()
    return any(name == suffix or name.endswith("." + suffix) for suffix in RESERVED_SUFFIXES)


def sendable(indicator_type: str, value: str) -> bool:
    """The last check before anything leaves: a global IP address, a domain name or a lowercase SHA-256."""
    if indicator_type == "ip":
        if "%" in value:
            # policy_address drops a zone (fe80::1%eth0); the value sent would keep it, so only a bare address leaves.
            return False
        try:
            address = policy_address(value)
        except ValueError:
            return False
        return address.is_global and not address.is_multicast
    if indicator_type == "domain":
        return bool(DOMAIN.fullmatch(value)) and not reserved_domain(value)
    if indicator_type == "sha256":
        return bool(SHA256.fullmatch(value))
    return False


def _clean(value: Any, limit: int = 120) -> str | None:
    if value is None or isinstance(value, dict | list):
        return None
    text = CONTROL.sub(" ", str(value)).strip()
    return text[:limit] or None


def _object(value: Any) -> dict[str, Any]:
    """A JSON object from a provider's answer, or an empty one when the provider sent something else there."""
    return value if isinstance(value, dict) else {}


def _objects(value: Any) -> list[dict[str, Any]]:
    """The JSON objects in a provider's list, or none when the provider sent something else there."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _number(value: Any) -> int | None:
    return value if type(value) is int and -(10**9) < value < 10**9 else None


def _unique(values: list[Any], limit: int = 5) -> list[str]:
    seen: list[str] = []
    for value in values:
        text = _clean(value, 60)
        if text and text not in seen:
            seen.append(text)
        if len(seen) == limit:
            break
    return seen


def _expect(status: int, retry_codes: tuple[int, ...] = (408, 429)) -> None:
    if status in {401, 403}:
        raise EnrichmentFailure("ENRICHMENT_AUTH_FAILED")
    if status in retry_codes or status >= 500:
        raise EnrichmentFailure("ENRICHMENT_PROVIDER_BUSY", retry=True)
    if not 200 <= status < 300:
        raise EnrichmentFailure("ENRICHMENT_PROVIDER_REFUSED")


def lookup(provider: str, key: str, transport: Transport, indicator_type: str, value: str) -> dict[str, Any]:
    """One lookup; returns {"state": "found" | "not_found", "summary": {...}} or raises EnrichmentFailure."""
    spec = PROVIDERS.get(provider)
    if spec is None or indicator_type not in spec["types"] or not sendable(indicator_type, value):
        raise EnrichmentFailure("ENRICHMENT_NOT_SENDABLE")
    if not key:
        raise EnrichmentFailure("ENRICHMENT_KEY_MISSING")
    return {"virustotal": _virustotal, "abuseipdb": _abuseipdb, "threatfox": _threatfox, "urlhaus": _urlhaus, "malwarebazaar": _malwarebazaar}[provider](
        key, transport, indicator_type, value
    )


def _virustotal(key: str, transport: Transport, indicator_type: str, value: str) -> dict[str, Any]:
    collection = {"ip": "ip_addresses", "domain": "domains", "sha256": "files"}[indicator_type]
    status, body = transport("GET", f"https://www.virustotal.com/api/v3/{collection}/{quote(value, safe='')}", {"x-apikey": key}, None)
    if status == 404:
        return {"state": "not_found", "summary": {}}
    _expect(status)
    attributes = _object(_object(_object(body).get("data")).get("attributes"))
    stats = _object(attributes.get("last_analysis_stats"))
    return {
        "state": "found",
        "summary": {
            "malicious": _number(stats.get("malicious")),
            "suspicious": _number(stats.get("suspicious")),
            "harmless": _number(stats.get("harmless")),
            "undetected": _number(stats.get("undetected")),
            "reputation": _number(attributes.get("reputation")),
            "last_analysis_date": _number(attributes.get("last_analysis_date")),
        },
    }


def _abuseipdb(key: str, transport: Transport, indicator_type: str, value: str) -> dict[str, Any]:
    query = urlencode({"ipAddress": value, "maxAgeInDays": 90})
    status, body = transport("GET", f"https://api.abuseipdb.com/api/v2/check?{query}", {"Key": key, "Accept": "application/json"}, None)
    _expect(status)
    data = _object(_object(body).get("data"))
    return {
        "state": "found",
        "summary": {
            "abuse_confidence": _number(data.get("abuseConfidenceScore")),
            "total_reports": _number(data.get("totalReports")),
            "country": _clean(data.get("countryCode"), 2),
            "isp": _clean(data.get("isp")),
            "usage_type": _clean(data.get("usageType")),
            "last_reported_at": _clean(data.get("lastReportedAt"), 40),
            "whitelisted": data.get("isWhitelisted") if isinstance(data.get("isWhitelisted"), bool) else None,
        },
    }


def _abusech_status(body: Any, not_found: set[str]) -> str:
    state = (body or {}).get("query_status") if isinstance(body, dict) else None
    if state == "ok":
        return "found"
    if state in not_found:
        return "not_found"
    if state in {"no_api_key", "unknown_auth_key", "user_blacklisted"}:
        raise EnrichmentFailure("ENRICHMENT_AUTH_FAILED")
    raise EnrichmentFailure("ENRICHMENT_PROVIDER_REFUSED")


def _threatfox(key: str, transport: Transport, indicator_type: str, value: str) -> dict[str, Any]:
    # IP indicators are stored as "address:port", so an address is searched loosely and the matches filtered here.
    exact = indicator_type != "ip"
    request = json.dumps({"query": "search_ioc", "search_term": value, "exact_match": exact}).encode()
    status, body = transport("POST", "https://threatfox-api.abuse.ch/api/v1/", {"Auth-Key": key, "Content-Type": "application/json"}, request)
    _expect(status)
    if _abusech_status(body, {"no_result"}) == "not_found":
        return {"state": "not_found", "summary": {}}
    items = _objects(body.get("data"))
    if indicator_type == "ip":
        items = [
            item for item in items if str(item.get("ioc", "")) in {value, f"[{value}]"} or str(item.get("ioc", "")).startswith((f"{value}:", f"[{value}]:"))
        ]
    if not items:
        return {"state": "not_found", "summary": {}}
    confidence = [item["confidence_level"] for item in items if _number(item.get("confidence_level")) is not None]
    seen = sorted(str(item.get("first_seen")) for item in items if item.get("first_seen"))
    return {
        "state": "found",
        "summary": {
            "matches": len(items),
            "malware": _unique([item.get("malware_printable") for item in items]),
            "threat_types": _unique([item.get("threat_type") for item in items]),
            "confidence": max(confidence) if confidence else None,
            "first_seen": _clean(seen[0], 40) if seen else None,
            "last_seen": _clean(seen[-1], 40) if seen else None,
        },
    }


def _urlhaus(key: str, transport: Transport, indicator_type: str, value: str) -> dict[str, Any]:
    status, body = transport(
        "POST",
        "https://urlhaus-api.abuse.ch/v1/host/",
        {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"},
        urlencode({"host": value}).encode(),
    )
    _expect(status)
    if _abusech_status(body, {"no_results"}) == "not_found":
        return {"state": "not_found", "summary": {}}
    urls = _objects(body.get("urls"))
    blacklists = body.get("blacklists") if isinstance(body.get("blacklists"), dict) else {}
    return {
        "state": "found",
        "summary": {
            "url_count": _number(body.get("url_count")) if _number(body.get("url_count")) is not None else len(urls),
            "online": sum(1 for item in urls if item.get("url_status") == "online"),
            "threats": _unique([item.get("threat") for item in urls]),
            "tags": _unique([tag for item in urls for tag in (item.get("tags") or []) if isinstance(item.get("tags"), list)]),
            "first_seen": _clean(body.get("firstseen"), 40),
            "spamhaus_dbl": _clean(blacklists.get("spamhaus_dbl"), 40),
        },
    }


def _malwarebazaar(key: str, transport: Transport, indicator_type: str, value: str) -> dict[str, Any]:
    status, body = transport(
        "POST",
        "https://mb-api.abuse.ch/api/v1/",
        {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"},
        urlencode({"query": "get_info", "hash": value}).encode(),
    )
    _expect(status)
    if _abusech_status(body, {"hash_not_found"}) == "not_found":
        return {"state": "not_found", "summary": {}}
    sample = next(iter(_objects(body.get("data"))), {})
    return {
        "state": "found",
        "summary": {
            "signature": _clean(sample.get("signature")),
            "file_type": _clean(sample.get("file_type"), 20),
            "first_seen": _clean(sample.get("first_seen"), 40),
            "last_seen": _clean(sample.get("last_seen"), 40),
            "tags": _unique(sample.get("tags") or [] if isinstance(sample.get("tags"), list) else []),
        },
    }


# CISA Known Exploited Vulnerabilities ------------------------------------------------------------------------------


def parse_kev(document: Any) -> dict[str, Any]:
    """Validate the KEV catalogue (schema fields as published by CISA) and keep the fields SOCify shows; raises ValueError."""
    if not isinstance(document, dict) or not {"catalogVersion", "dateReleased", "count", "vulnerabilities"} <= set(document):
        raise ValueError("not a KEV catalog")
    items = document["vulnerabilities"]
    if not isinstance(items, list) or not 0 < len(items) <= 20000:
        raise ValueError("the KEV catalog has no vulnerabilities list")
    entries = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("cveID"), str) or not CVE.fullmatch(item["cveID"]):
            raise ValueError("a KEV entry has no valid cveID")
        entries.append(
            {
                "cve": item["cveID"],
                "vendor": _clean(item.get("vendorProject"), 80),
                "product": _clean(item.get("product"), 80),
                "name": _clean(item.get("vulnerabilityName"), 160),
                "date_added": _clean(item.get("dateAdded"), 10),
                "due_date": _clean(item.get("dueDate"), 10),
                "ransomware": _clean(item.get("knownRansomwareCampaignUse"), 10),
                "action": _clean(item.get("requiredAction"), 240),
            }
        )
    return {
        "catalog_version": _clean(document.get("catalogVersion"), 40),
        "date_released": _clean(document.get("dateReleased"), 40),
        "count": len(entries),
        "entries": entries,
    }


def fetch_kev(transport: Transport) -> dict[str, Any]:
    status, body = transport("GET", KEV_URL, {"Accept": "application/json"}, None)
    _expect(status)
    try:
        return parse_kev(body)
    except ValueError as error:
        raise EnrichmentFailure("KEV_INVALID") from error
