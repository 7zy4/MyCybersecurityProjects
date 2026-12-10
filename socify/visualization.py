import json
from collections import OrderedDict
from typing import Any

from flask import request

from .case_titles import localized_case_title
from .chronology_time import sql_utc_key, utc_key
from .db import get_db
from .security import workspace_id
from .telemetry import event_file_hash
from .validation import ValidationError


def _filters(case_id: int) -> tuple[str, list[object]]:
    """Events of one case that the caller may see, narrowed by the graph's severity and time filters."""
    from .autopsy_pipeline import active_event_sql, visibility_sql

    scope, arguments = visibility_sql("e")
    clauses = ["e.workspace_id = ?", active_event_sql("e"), scope, "e.source != 'rules_engine'", "e.id IN (SELECT event_id FROM case_events WHERE case_id = ?)"]
    parameters: list[object] = [workspace_id(), *arguments, case_id]
    severity = request.args.get("severity")
    if severity:
        if severity not in {"low", "medium", "high", "critical"}:
            raise ValidationError("invalid severity")
        clauses.append("e.severity = ?")
        parameters.append(severity)
    start = request.args.get("start")
    end = request.args.get("end")
    # Compared on the key the ordering uses: a stored time leaves out a zero fraction, so as text a whole second sorts
    # after every fraction of it and events within a second of a bound would fall on the wrong side.
    if start:
        clauses.append(f"{sql_utc_key('e.event_time')} >= ?")
        parameters.append(utc_key(start))
    if end:
        clauses.append(f"{sql_utc_key('e.event_time')} <= ?")
        parameters.append(utc_key(end))
    return " AND ".join(clauses), parameters


def _node(
    node_id: str, node_type: str, label: object, timestamp: object, source: object, reference_id: object, confidence: float = 1.0, provenance: str = "observed"
) -> dict[str, Any]:
    return {
        "id": node_id,
        "type": node_type,
        "label": str(label)[:255],
        "timestamp": timestamp,
        "source": source,
        "reference_id": reference_id,
        "confidence": confidence,
        "provenance": provenance,
    }


def _edge(
    edge_id: str, source: str, target: str, relation: str, timestamp: object, reference_id: object, confidence: float = 1.0, provenance: str = "observed"
) -> dict[str, Any]:
    return {
        "id": edge_id,
        "source": source,
        "target": target,
        "type": relation,
        "timestamp": timestamp,
        "reference_id": reference_id,
        "confidence": confidence,
        "provenance": provenance,
    }


def build_graph(limit: int, case_id: int) -> dict[str, Any]:
    where, parameters = _filters(case_id)
    rows = (
        get_db()
        .execute(f"SELECT e.* FROM security_events e WHERE {where} ORDER BY {sql_utc_key('e.event_time')} DESC, e.id DESC LIMIT ?", (*parameters, limit))
        .fetchall()
    )
    nodes: OrderedDict[str, dict[str, Any]] = OrderedDict()
    edges: OrderedDict[str, dict[str, Any]] = OrderedDict()
    for event in rows:
        event_node = f"event:{event['id']}"
        nodes[event_node] = _node(event_node, "Event", event["title"], event["event_time"], event["source"], event["id"])
        if case_id is not None:
            known = json.loads(event["normalized_fields"] or "{}").get("event_time_known") is True
            nodes[event_node]["observed_time_known"] = known
            nodes[event_node]["time_basis"] = json.loads(event["provenance"] or "{}").get("event_time_basis", "legacy_timestamp_not_verified")
            if not known:
                nodes[event_node]["timestamp"] = None
        relationships = [
            ("source_ip", "IP", event["source_ip"], "observed_on"),
            ("destination_ip", "IP", event["destination_ip"], "communicated_with"),
            ("username", "User", event["username"], "related_to"),
            ("hostname", "Host", event["hostname"], "observed_on"),
            ("process_name", "Process", event["process_name"], "executed"),
            ("file_hash", "FileHash", event_file_hash(event["file_hash"]), "related_to"),
        ]
        for field, node_type, value, relation in relationships:
            if not value:
                continue
            entity = f"{node_type.lower()}:{value}"
            nodes.setdefault(entity, _node(entity, node_type, value, event["event_time"], event["source"], value))
            identifier = f"edge:{event['id']}:{field}"
            edges[identifier] = _edge(identifier, event_node, entity, relation, event["event_time"], event["id"])
        for technique_id in json.loads(event["mitre_ids"] or "[]"):
            technique = get_db().execute("SELECT name, attack_version FROM attack_techniques WHERE technique_id = ?", (technique_id,)).fetchone()
            entity = f"technique:{technique_id}"
            nodes.setdefault(
                entity,
                _node(
                    entity,
                    "Technique",
                    f"{technique_id} {technique['name'] if technique else ''}".strip(),
                    event["event_time"],
                    f"MITRE ATT&CK {technique['attack_version'] if technique else 'unknown'}",
                    technique_id,
                    1.0,
                    "mapped",
                ),
            )
            identifier = f"edge:{event['id']}:technique:{technique_id}"
            edges[identifier] = _edge(identifier, event_node, entity, "related_to", event["event_time"], event["id"], 0.9, "mapped")
    if rows:
        event_ids = [int(row["id"]) for row in rows]
        placeholders = ",".join("?" for _ in event_ids)
        alerts = (
            get_db()
            .execute(
                f"SELECT DISTINCT a.* FROM alerts a JOIN alert_events ae ON ae.alert_id = a.id WHERE ae.event_id IN ({placeholders}) AND a.workspace_id = ?",
                (*event_ids, workspace_id()),
            )
            .fetchall()
        )
        for alert in alerts:
            if not get_db().execute("SELECT 1 FROM case_alerts WHERE case_id = ? AND alert_id = ?", (case_id, alert["id"])).fetchone():
                continue
            alert_node = f"alert:{alert['id']}"
            nodes[alert_node] = _node(alert_node, "Alert", alert["reason"], alert["detected_at"], "rules_engine", alert["id"], alert["confidence"], "derived")
            for event in get_db().execute("SELECT event_id FROM alert_events WHERE alert_id = ?", (alert["id"],)).fetchall():
                if f"event:{event['event_id']}" in nodes:
                    identifier = f"edge:alert:{alert['id']}:event:{event['event_id']}"
                    edges[identifier] = _edge(
                        identifier,
                        f"event:{event['event_id']}",
                        alert_node,
                        "triggered_rule",
                        alert["detected_at"],
                        alert["id"],
                        alert["confidence"],
                        "derived",
                    )
        cases = (
            get_db()
            .execute(
                f"SELECT DISTINCT c.* FROM incident_cases c JOIN case_events ce ON ce.case_id = c.id WHERE ce.event_id IN ({placeholders}) AND c.workspace_id = ?",
                (*event_ids, workspace_id()),
            )
            .fetchall()
        )
        for case in cases:
            if case["id"] != case_id:
                continue
            case_node = f"incident:{case['id']}"
            nodes[case_node] = _node(
                case_node,
                "Incident",
                f"{case['reference']} {localized_case_title(case['title'], case['title_en'])}",
                case["created_at"],
                "case_management",
                case["id"],
            )
            for event in get_db().execute("SELECT event_id FROM case_events WHERE case_id = ?", (case["id"],)).fetchall():
                if f"event:{event['event_id']}" in nodes:
                    identifier = f"edge:case:{case['id']}:event:{event['event_id']}"
                    edges[identifier] = _edge(identifier, f"event:{event['event_id']}", case_node, "attached_to_case", case["created_at"], case["id"])
    return {
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "event_count": len(rows),
        "truncated": len(rows) >= limit,
        "limit": limit,
        "accuracy_policy": "Observed relationships reference source events; mapped and derived relationships declare provenance and confidence.",
    }
