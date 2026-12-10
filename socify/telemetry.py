"""Read-only adapters for structured sensor and endpoint evidence."""

import json
import math
import re
from typing import Any

from .timeutils import iso_timestamp, parse_timestamp
from .validation import TECHNIQUE_ID, ValidationError

# An osquery record's context (its name, host, times, counters and decorations) is copied into every row it expands to.
# The refusals in osquery_rows write these two sizes into fixed sentences (each one entry the interface reads in either
# language), so a change to either must change its sentence too; tests/unit/test_telemetry.py compares them.
MAX_OSQUERY_CONTEXT_BYTES = 16 * 1024  # Real context is well under a kilobyte; more is padding, not query metadata.
MAX_OSQUERY_EXPANDED_CONTEXT_BYTES = 16 * 1024 * 1024  # Context times rows: one record may not store far more than its body.


# A digest label of a labelled hash list (Sysmon's Hashes: "SHA256=<hex>,IMPHASH=<hex>"), in any letter case.
HASH_LABEL = re.compile(r"^\s*(?:MD5|SHA1|SHA256|IMPHASH)\s*=", re.IGNORECASE)
LABELLED_SHA256 = re.compile(r"(?:^|,)\s*SHA256\s*=\s*([0-9A-Fa-f]{64})\s*(?=,|$)", re.IGNORECASE)
SHA256_DIGEST = re.compile(r"[0-9A-Fa-f]{64}")


def sha256_from_hashes(value: object) -> str | None:
    """The SHA-256 digest a file hash names, in lower case: a bare digest as it is, or the SHA256= item of a labelled list
    (what Sysmon writes, and what an event stored before the parser took the digest out still holds). None when it
    names no SHA-256."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if SHA256_DIGEST.fullmatch(text):
        return text.lower()
    match = LABELLED_SHA256.search(text)
    return match.group(1).lower() if match else None


def event_file_hash(value: object) -> object:
    """An event's file hash as the graph compares it: an event stored while the Sysmon parser kept the labelled list
    stands for the SHA-256 the list names (or for none); any other value is the event's own."""
    if isinstance(value, str) and HASH_LABEL.match(value):
        return sha256_from_hashes(value)
    return value


def falco_profile(record: dict[str, Any]) -> dict[str, Any]:
    """Normalize runtime alerts without treating the collector as an affected host."""
    values = record["output_fields"]
    if not isinstance(values, dict) or len(values) > 200:
        raise ValidationError("حقول مخرجات Falco غير صالحة")

    def text(value, limit=512):
        if value is None or isinstance(value, str) and value in {"", "<NA>", "<nil>"}:
            return None
        if not isinstance(value, str) or len(value) > limit:
            raise ValidationError("حقل نصي في Falco غير صالح أو أطول من المسموح")
        return value

    def process_id(key):
        value = values.get(key)
        return None if value in ("<NA>", "<nil>") else number(value, integral=True)

    rule = text(record["rule"], 255)
    priority = text(record["priority"], 32)
    timestamp = text(record.get("time"), 80)
    levels = {
        "emergency": "critical",
        "alert": "critical",
        "critical": "critical",
        "error": "high",
        "warning": "medium",
        "notice": "low",
        "informational": "low",
        "debug": "low",
    }
    if not rule or not priority or priority.casefold() not in levels or not timestamp:
        raise ValidationError("يلزم حدث Falco اسم قاعدته وأولويتها ووقته")
    tags = record.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 50 or any(not isinstance(tag, str) or len(tag) > 80 for tag in tags):
        raise ValidationError("وسوم Falco غير صالحة")
    fields = {
        "telemetry_schema": "falco",
        "runtime_rule": rule,
        "runtime_priority": priority.casefold(),
        "runtime_source": text(record.get("source"), 100),
        "sensor_hostname": text(record.get("hostname")),
        "process_id": process_id("proc.pid"),
        "parent_process_id": process_id("proc.ppid"),
        "process_path": text(values.get("proc.exepath"), 2048),
        "container_id": text(values.get("container.id")),
        "container_name": text(values.get("container.name")),
        "container_image": text(values.get("container.image.repository")),
        "container_image_tag": text(values.get("container.image.tag")),
        "kubernetes_namespace": text(values.get("k8s.ns.name")),
        "kubernetes_pod": text(values.get("k8s.pod.name")),
        "kubernetes_node": text(values.get("k8s.node.name")),
        "file_path": text(values.get("fd.name"), 2048),
    }
    if fields["container_id"] == "host":
        for key in ("container_id", "container_name", "container_image", "container_image_tag"):
            fields[key] = None
    return {
        "source": "Falco",
        "source_type": "falco",
        "event_type": "runtime_alert",
        "category": "runtime",
        "severity": levels[priority.casefold()],
        "title": rule,
        "description": text(record.get("output"), 4000) or "",
        "event_time": iso_timestamp(timestamp),
        "hostname": text(values.get("evt.hostname")) or "",
        "username": text(values.get("user.name")) or "",
        "process_name": text(values.get("proc.name")) or "",
        "parent_process": text(values.get("proc.pname")) or "",
        "command_line": text(values.get("proc.cmdline"), 2048) or "",
        "action": text(values.get("evt.type")) or "",
        "tags": tags,
        "mitre_ids": list(dict.fromkeys(tag for tag in tags if TECHNIQUE_ID.fullmatch(tag)))[:20],
        "normalized_fields": {key: value for key, value in fields.items() if value is not None},
        "parser_version": "socify-falco-1",
    }


def number(value, maximum=2**53 - 1, integral=False):
    if value in (None, "", "-"):
        return None
    if isinstance(value, bool):
        raise ValidationError("لا تصلح القيمة true أو false لحقل رقمي في سجل المستشعر")
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValidationError("حقل رقمي في سجل المستشعر غير صالح") from exc
    if not math.isfinite(parsed) or not 0 <= parsed <= maximum or integral and not parsed.is_integer():
        raise ValidationError("حقل رقمي في سجل المستشعر خارج نطاقه المسموح")
    return int(parsed) if integral else parsed


def osquery_rows(record):
    """Expand batch/snapshot rows without copying the entire batch into each event."""
    if not all(key in record for key in ("hostIdentifier", "name")):
        return None
    if "columns" in record:
        rows = [(record.get("action"), record["columns"], "columns")]
    elif "snapshot" in record:
        if not isinstance(record["snapshot"], list):
            raise ValidationError("لقطة osquery يجب أن تكون مصفوفة")
        rows = [("snapshot", row, f"snapshot/{index}") for index, row in enumerate(record["snapshot"])]
    elif "diffResults" in record:
        diff = record["diffResults"]
        if not isinstance(diff, dict) or set(diff) - {"added", "removed"}:
            raise ValidationError("نتائج osquery التفاضلية غير صالحة")
        rows = []
        for action, values in diff.items():
            if not isinstance(values, list):
                raise ValidationError("تغييرات osquery يجب أن تكون مصفوفات")
            rows.extend((action, row, f"diffResults/{action}/{index}") for index, row in enumerate(values))
    else:
        return None
    if len(rows) > 10000:
        raise ValidationError("نتيجة osquery تتجاوز 10000 صف")
    context = {key: value for key, value in record.items() if key not in {"snapshot", "diffResults", "columns", "action"}}
    # Bounded before any row is built: a large context times thousands of rows would store hundreds of times the body.
    context_bytes = len(json.dumps(context, ensure_ascii=False, separators=(",", ":")).encode())
    if context_bytes > MAX_OSQUERY_CONTEXT_BYTES:
        raise ValidationError("سياق نتيجة osquery يتجاوز 16 KiB")
    if context_bytes * max(len(rows), 1) > MAX_OSQUERY_EXPANDED_CONTEXT_BYTES:
        raise ValidationError("سياق نتيجة osquery مكررًا على كل صف يتجاوز 16 MiB")
    if not rows:
        # An empty snapshot is evidence too; never invent an endpoint process.
        return [({**context, "action": "snapshot" if "snapshot" in record else "unchanged", "columns": {}}, "")]
    result = []
    for action, columns, pointer in rows:
        if action not in {"added", "removed", "snapshot"} or not isinstance(columns, dict) or len(columns) > 200:
            raise ValidationError("صف نتيجة osquery غير صالح")
        if any(not isinstance(value, (str, int, float, bool, type(None))) for value in columns.values()):
            raise ValidationError("أعمدة osquery يجب أن تحوي قيمًا مفردة")
        result.append(({**context, "action": action, "columns": columns}, pointer))
    return result


def profile(record: dict[str, Any]) -> dict[str, Any]:
    if all(key in record for key in ("rule", "priority", "output_fields")):
        return falco_profile(record)
    if all(key in record for key in ("rule", "pkt_num", "proto")) and any(key in record for key in ("src_ap", "src_addr", "dst_ap", "dst_addr")):
        from .snort import snort_profile

        return snort_profile(record)

    def section(key) -> dict[str, Any]:
        value = record.get(key)
        return value if isinstance(value, dict) else {}

    fields: dict[str, Any] = {}
    result: dict[str, Any] = {}
    if all(key in record for key in ("uid", "id.orig_h", "id.resp_h")):
        fields, result = _zeek_profile(record)
    elif all(key in record for key in ("flow_id", "src_ip", "dest_ip", "event_type")):
        fields, result = _suricata_profile(record, section)
    elif all(key in record for key in ("hostIdentifier", "name", "columns")):
        fields, result = _osquery_profile(record)
    if not result:
        return {}
    for key, limit in (("flow_id", 256), ("protocol", 32), ("dns_question", 512), ("tls_sni", 512), ("http_host", 512), ("query_name", 255)):
        value = fields.get(key)
        if value is not None and (not isinstance(value, str) or len(value) > limit):
            raise ValidationError("حقل في سجل المستشعر غير صالح أو أطول من المسموح")
    if result["category"] == "network":
        # An HTTP Host header names a destination, not the endpoint hostname.
        result["hostname"] = ""
    observed = result.pop("event_time", None)
    if observed is not None:
        result["event_time"] = iso_timestamp(observed)
    result["normalized_fields"] = {key: value for key, value in fields.items() if value is not None}
    result["parser_version"] = "socify-telemetry-1"
    return result


UNIX_TIME_TEXT = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,9})?")


def _unix_time(value):
    """A Unix time written as digit text (Zeek's TSV logs, older osquery agents and forwarders that turn every value
    into text) read as the number it is; anything else is passed on for the usual timestamp checks."""
    return float(value) if isinstance(value, str) and UNIX_TIME_TEXT.fullmatch(value.strip()) else value


# A sensor record's title is a sentence saying what was seen between which addresses ("TLS session from 10.0.0.2 to
# 203.0.113.9"), as the other importers word theirs. Parts joined with " | " showed on the timeline as one run, in which
# an address could change places with the Arabic words around it.
NETWORK_RECORD_WORDS = {"dns": "DNS query", "http": "HTTP request", "tls": "TLS session"}
OSQUERY_ACTION_TITLES = {
    "added": "Row added to osquery query {name}",
    "removed": "Row removed from osquery query {name}",
    "snapshot": "Snapshot of osquery query {name}",
    "unchanged": "No change in osquery query {name}",
}


def network_title(sensor, kind, protocol, source, destination):
    """A Zeek or Suricata record's title: a connection or flow by its protocol, a DNS, HTTP or TLS record by its kind,
    any other record by its sensor and kind."""
    if kind in {"conn", "flow"}:
        what = f"{protocol.upper()} connection" if protocol else "Connection"
    elif kind == "event":
        what = f"{sensor} record"
    else:
        what = NETWORK_RECORD_WORDS.get(kind, f"{sensor} {kind} record")
    return f"{what} from {source} to {destination}"


def osquery_title(record):
    """An osquery row's title: what happened to the row in which query (an action the format does not name, or one
    that is not text, reads as the query's result)."""
    action = record.get("action")
    template = OSQUERY_ACTION_TITLES.get(action, "Result of osquery query {name}") if isinstance(action, str) else "Result of osquery query {name}"
    return template.format(name=record["name"])


def _zeek_profile(record):
    """Fields and event values for a Zeek log record: connection, DNS, HTTP, TLS or another log."""
    if not isinstance(record["uid"], str) or not record["uid"]:
        raise ValidationError("معرف UID في Zeek يجب أن يكون نصًا غير فارغ")
    connection = any(key in record for key in ("conn_state", "orig_bytes", "orig_pkts"))
    kind = "conn" if connection else "dns" if "query" in record else "http" if "method" in record else "tls" if "server_name" in record else "event"
    fields = {
        "telemetry_schema": "zeek",
        "flow_id": str(record["uid"]),
        "connection_summary": connection,
        "source_port": number(record.get("id.orig_p"), 65535, True),
        "destination_port": number(record.get("id.resp_p"), 65535, True),
        "protocol": str(record.get("proto") or "").lower(),
        "bytes_sent": number(record.get("orig_bytes"), integral=True),
        "bytes_received": number(record.get("resp_bytes"), integral=True),
        "duration_seconds": number(record.get("duration")),
        "dns_question": record.get("query"),
        "tls_sni": record.get("server_name"),
        "http_host": record.get("host"),
        "http_method": record.get("method"),
        "http_path": record.get("uri"),
        "connection_state": record.get("conn_state"),
    }
    result = {
        "source_type": "zeek",
        "event_type": f"zeek_{kind}",
        "category": "network",
        "severity": "low",
        "source_ip": record["id.orig_h"],
        "destination_ip": record["id.resp_h"],
        "event_time": _unix_time(record.get("ts")),
        "http_status": record.get("status_code"),
        "title": network_title("Zeek", kind, fields["protocol"], record["id.orig_h"], record["id.resp_h"]),
    }
    return fields, result


def _suricata_profile(record, section):
    """Fields and event values for a Suricata EVE record of any event type, read from its alert, flow, DNS, HTTP and TLS sections."""
    if (
        isinstance(record["flow_id"], bool)
        or not isinstance(record["flow_id"], (str, int))
        or not str(record["flow_id"]).isascii()
        or not str(record["flow_id"]).isdecimal()
    ):
        raise ValidationError("معرف التدفق في Suricata يجب أن يكون عددًا صحيحًا غير سالب")
    kind = record["event_type"]
    flow = section("flow")
    alert = section("alert")
    http = section("http")
    dns = section("dns")
    tls = section("tls")
    duration = None
    if kind == "flow" and flow.get("start") and flow.get("end"):
        duration = number((parse_timestamp(flow["end"]) - parse_timestamp(flow["start"])).total_seconds())
    fields = {
        "telemetry_schema": "suricata",
        "flow_id": str(record["flow_id"]),
        "connection_summary": kind == "flow",
        "source_port": number(record.get("src_port"), 65535, True),
        "destination_port": number(record.get("dest_port"), 65535, True),
        "protocol": str(record.get("proto") or "").lower(),
        "bytes_sent": number(flow.get("bytes_toserver"), integral=True),
        "bytes_received": number(flow.get("bytes_toclient"), integral=True),
        "duration_seconds": duration,
        "dns_question": dns.get("rrname"),
        "tls_sni": tls.get("sni"),
        "http_host": http.get("hostname"),
        "http_method": http.get("http_method"),
        "http_path": http.get("url"),
        "signature_id": alert.get("signature_id"),
        "ids_severity": number(alert.get("severity"), 255, True),
        "ids_signature": alert.get("signature"),
    }
    result = {
        "source_type": "suricata",
        "event_type": f"suricata_{kind}",
        "category": "network",
        "source_ip": record["src_ip"],
        "destination_ip": record["dest_ip"],
        "event_time": flow.get("start", record.get("timestamp")) if kind == "flow" else record.get("timestamp"),
        "severity": {1: "high", 2: "medium", 3: "low"}.get(fields["ids_severity"], "low"),
        "title": alert.get("signature") or network_title("Suricata", kind, fields["protocol"], record["src_ip"], record["dest_ip"]),
        "action": alert.get("action"),
        "http_status": http.get("status"),
    }
    return fields, result


def _osquery_profile(record):
    """Fields and event values for an osquery result row."""
    columns = record["columns"]
    if not isinstance(columns, dict):
        raise ValidationError("أعمدة osquery غير صالحة")
    fields = {
        "telemetry_schema": "osquery",
        "query_name": str(record["name"]),
        "query_action": record.get("action"),
        "query_columns": columns,
        "process_id": columns.get("pid"),
        "parent_process_id": columns.get("parent"),
        "command_line": columns.get("cmdline"),
        "process_path": columns.get("path"),
    }
    result = {
        "source_type": "osquery",
        "event_type": "osquery_result",
        "category": "endpoint",
        "severity": "low",
        "hostname": record["hostIdentifier"],
        "event_time": _unix_time(record.get("unixTime")),
        "action": record.get("action"),
        "title": osquery_title(record),
        "process_name": columns.get("name") if "pid" in columns else None,
        "username": columns.get("username"),
        "source_ip": columns.get("local_address"),
        "destination_ip": columns.get("remote_address"),
        "file_hash": columns.get("sha256"),
    }
    return fields, result
