from flask import Blueprint, current_app, jsonify, request

from .api_contract import answers, identifier, integer, query, text
from .autopsy_pipeline import case_alert_links, full_case_scope_sql
from .case_counts import consistent_read
from .case_states import SQL_NO_NEW_WORK
from .db import contains, get_db
from .operational import case_scope
from .security import current_user, error_response, has_permission, require_permission, workspace_id
from .timeutils import iso_now

autopsy_soc_api = Blueprint("autopsy_soc", __name__)
# A case that takes no new work (socify.case_states) sits in the closed channel.
CHANNEL = f"CASE WHEN c.status IN {SQL_NO_NEW_WORK} THEN 'closed' WHEN c.status IN ('new','open','triaged') THEN 'main' ELSE 'investigation' END"


@autopsy_soc_api.get("/api/soc/monitoring")
@answers(200, 422)
@query(
    {
        "channel": text(choices=("main", "investigation", "closed"), default="main"),
        "page": integer(1, 1000000, default=1),
        "page_size": integer(1, 50, default=25),
        "q": text(200, description="Text in the rule, the alert ID or the case reference or title"),
        "case_id": identifier(),
        "severity": text(choices=("critical", "high", "medium", "low")),
        "mine": text(choices=("0", "1"), default="0"),
        "sort": text(choices=("detected_at", "severity", "rule_name"), default="detected_at"),
        "direction": text(choices=("asc", "desc"), default="desc"),
    }
)
@require_permission("cases.read")
@consistent_read
def monitoring():
    try:
        allowed = {"channel", "page", "page_size", "q", "severity", "mine", "sort", "direction", "case_id"}
        if set(request.args) - allowed or any(len(request.args.getlist(key)) != 1 for key in request.args):
            raise ValueError
        channel = request.args.get("channel", "main")
        page, size = int(request.args.get("page", 1)), int(request.args.get("page_size", 25))
        query, severity = request.args.get("q", "").strip(), request.args.get("severity", "")
        mine, direction = request.args.get("mine", "0"), request.args.get("direction", "desc")
        sort = request.args.get("sort", "detected_at")
        case_id = int(request.args["case_id"]) if "case_id" in request.args else None
        if case_id is not None and not 1 <= case_id <= 9223372036854775807:
            raise ValueError
        sorts = {
            "detected_at": "a.detected_at",
            "severity": "CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END",
            "rule_name": "r.name",
        }
        if channel not in {"main", "investigation", "closed"} or not 1 <= page <= 1000000 or not 1 <= size <= 50:
            raise ValueError
        if len(query) > 200 or severity not in {"", "critical", "high", "medium", "low"} or mine not in {"0", "1"}:
            raise ValueError
        if sort not in sorts or direction not in {"asc", "desc"}:
            raise ValueError
    except ValueError:
        return error_response("INVALID_MONITORING_FILTER", "تحقق من مرشحات المراقبة وقيم الترقيم", 422)
    user = current_user() or {}
    where = "c.workspace_id=? AND a.workspace_id=c.workspace_id AND c.archived_at IS NULL"
    args: list[object] = [workspace_id()]
    if case_id is not None:
        where += " AND c.id=?"
        args.append(case_id)
    if current_app.config["REQUIRE_INVESTIGATION_SELECTION"]:
        from .autopsy_workspace import selected_ids

        ids = selected_ids()
        where += " AND c.id IN (" + (",".join("?" for _ in ids) or "NULL") + ")"
        args.extend(ids)
    if current_app.config["REQUIRE_CASE_APPROVAL"]:
        where += " AND EXISTS(SELECT 1 FROM case_approvals ap WHERE ap.case_id=c.id AND ap.state='approved')"
    for clause, parameters in (case_scope(user), full_case_scope_sql(user)):
        where += clause
        args.extend(parameters)
    if query:
        where += " AND (a.alert_id LIKE ? ESCAPE '\\' OR r.name LIKE ? ESCAPE '\\' OR c.reference LIKE ? ESCAPE '\\' OR c.title LIKE ? ESCAPE '\\' OR c.title_en LIKE ? ESCAPE '\\')"
        like = contains(query)
        args.extend([like] * 5)
    if severity:
        where += " AND a.severity=?"
        args.append(severity)
    if mine == "1":
        where += " AND c.assignee=?"
        args.append(user["id"])
    # Every alert of each case, owned or linked (a team alert the case was opened from): one row per case and alert.
    links, link_args = case_alert_links(workspace_id())
    source = f"{links} JOIN alerts a ON a.id=link.alert_id JOIN incident_cases c ON c.id=link.case_id LEFT JOIN rules r ON r.id=a.rule_id LEFT JOIN users u ON u.id=c.assignee"
    args = [*link_args, *args]
    counts = {key: 0 for key in ("main", "investigation", "closed")}
    for row in get_db().execute(f"SELECT {CHANNEL} AS channel,COUNT(*) AS total FROM {source} WHERE {where} GROUP BY channel", args):
        counts[row["channel"]] = row["total"]
    rows = (
        get_db()
        .execute(
            f"""SELECT a.id,a.alert_id,a.severity,a.detected_at,a.reason,a.trace,a.rule_version,r.name AS rule_name,
        c.id AS case_id,c.reference,socify_case_title(c.title, c.title_en) AS case_title,c.status AS case_status,c.version AS case_version,
        c.assignee,socify_user_name(u.name,u.name_ar,u.name_en) AS assignee_name,
        (SELECT COUNT(*) FROM alert_events ae WHERE ae.alert_id=a.id) AS evidence_events,
        (SELECT json_extract(v.payload,'$.verdict') FROM autopsy_alert_reviews v WHERE v.alert_id=a.id AND v.case_id=c.id) AS verdict
        FROM {source} WHERE {where} AND ({CHANNEL})=?
        ORDER BY {sorts[sort]} {direction},a.id {direction} LIMIT ? OFFSET ?""",
            (*args, channel, size, (page - 1) * size),
        )
        .fetchall()
    )
    if has_permission(current_user(), "intake.read"):
        from .intake import open_count

        # Alerts from SIEM and EDR still waiting for triage, shown on the Intake tab beside the case alert channels.
        counts["intake"] = open_count(workspace_id())
    from .watchlist import match_view

    items = []
    for row in rows:
        # A watchlist alert also says what it matched, for the interface to put in the reader's words; the stored
        # trace itself stays on the server.
        item = dict(row)
        item["watchlist_match"] = match_view(item.pop("trace"))
        items.append(item)
    return jsonify(
        {
            "items": items,
            "total": counts[channel],
            "counts": counts,
            "page": page,
            "page_size": size,
            "channel": channel,
            "fetched_at": iso_now(),
        }
    )
