import hmac
import json
import logging
import sqlite3

from flask import Blueprint, abort, current_app, jsonify, request

from .api_contract import answers, integer, query, text
from .api_tokens import accepts_token
from .db import contains, get_db
from .security import ALL_PERMISSIONS, ROLE_PERMISSIONS, current_user, error_response, login_required, require_permission, workspace_id
from .timeutils import iso_now
from .version import VERSION
from .worker_health import heartbeat_ages, worker_healthy

# Matches the Compose health checks: a worker that has not reported for two minutes, and holds no live lease, is unhealthy.
WORKER_MAX_AGE_SECONDS = 120

platform_api = Blueprint("platform", __name__)


@platform_api.get("/health/live")
@answers(200)
def health_live():
    return jsonify({"status": "live", "service": "socify", "version": VERSION, "time": iso_now()})


@platform_api.get("/health/ready")
@answers(200, 503)
def health_ready():
    """Ready when the database answers and carries the newest numbered migration (socify.migrations): the version is
    SQLite's ``user_version``, the number the migrations advance, so an orchestrator sees an upgrade that has not run."""
    from .migrations import MIGRATIONS, schema_version

    try:
        get_db().execute("SELECT 1").fetchone()
        version = schema_version(get_db())
    except sqlite3.Error:
        return jsonify({"status": "not_ready", "database": "unavailable"}), 503
    newest = MIGRATIONS[-1][0]
    body = {"database": "available", "schema_version": version, "schema_newest": newest}
    if version < newest:
        return jsonify({"status": "not_ready", **body}), 503
    return jsonify({"status": "ready", **body})


IMPORT_STATES = ("queued", "processing", "interrupted", "completed", "completed_with_errors", "failed", "cancelled")
ANALYSIS_STATES = ("queued", "processing", "completed", "failed", "cancelled")


def label_value(value: object) -> str:
    """A Prometheus label value: backslash, double quote and line feed escaped as the text exposition format requires."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _state_counts(sql: str, states: tuple[str, ...]) -> dict[str, int]:
    """Counts per known state; anything else is reported as "other", so label values never come from stored text."""
    counts = dict.fromkeys((*states, "other"), 0)
    for state, count in get_db().execute(sql).fetchall():
        counts[state if state in states else "other"] += int(count)
    return counts


def _age_seconds(sql: str) -> float:
    oldest = get_db().execute(sql).fetchone()[0]
    if not oldest:
        return 0.0
    from .timeutils import parse_timestamp, utc_now

    return max((utc_now() - parse_timestamp(str(oldest))).total_seconds(), 0.0)


def _metrics_refusal():
    """None when the request carries the configured metrics token, otherwise the response to send instead.

    Without SOCIFY_METRICS_TOKEN the path does not exist. deploy/nginx.conf also refuses it, so the token is what still
    protects it when port 5000 is published or the ingress is replaced.
    """
    from .auth import attempts_exhausted, record_failed_attempt

    expected = current_app.config.get("METRICS_TOKEN")
    if not expected:
        abort(404)
    # Wrong tokens are counted per address like wrong ingest keys, and each one is logged: /health/ paths are left out
    # of the request log, so without this line a scraper guessing the token would leave no trace at all.
    if attempts_exhausted("metrics", "RATE_LIMIT_SOURCE_KEY_ATTEMPTS"):
        return error_response("METRICS_RATE_LIMITED", "محاولات كثيرة برمز مقاييس غير صالح من هذا العنوان. حاول لاحقًا", 429)
    scheme, _, supplied = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.strip().encode(), str(expected).encode()):
        record_failed_attempt("metrics", "metrics_token")
        logging.getLogger("socify").warning("metrics: refused a request without the metrics token from %s", request.remote_addr or "unknown")
        response = error_response("METRICS_TOKEN_REQUIRED", "يلزم رمز المقاييس", 401)
        response[0].headers["WWW-Authenticate"] = 'Bearer realm="socify-metrics"'
        return response
    return None


@platform_api.get("/health/metrics")
@answers(200, 401, 404, 429)
def health_metrics():
    """Prometheus text format, read from SQLite on each request.

    Counts and ages only: no case, user, workspace or file values and no label taken from stored text.
    """
    refusal = _metrics_refusal()
    if refusal is not None:
        return refusal
    now = iso_now()
    families: list[tuple[str, str, list[tuple[str, float]]]] = [
        ("socify_schema_version", "Last applied schema migration.", [("", float(get_db().execute("PRAGMA user_version").fetchone()[0]))]),
        (
            "socify_database_bytes",
            "Size of the main database file.",
            [("", float(get_db().execute("SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()").fetchone()[0]))],
        ),
        (
            "socify_import_jobs",
            "Import jobs by state.",
            [
                (f'{{state="{state}"}}', float(count))
                for state, count in _state_counts("SELECT status, COUNT(*) FROM ingestion_jobs GROUP BY status", IMPORT_STATES).items()
            ],
        ),
        (
            "socify_analysis_jobs",
            "Isolated analysis, detection and report jobs by state.",
            [
                (f'{{state="{state}"}}', float(count))
                for state, count in _state_counts("SELECT state, COUNT(*) FROM autopsy_jobs GROUP BY state", ANALYSIS_STATES).items()
            ],
        ),
        (
            "socify_import_oldest_waiting_seconds",
            "Age of the oldest queued or interrupted import job.",
            [("", _age_seconds("SELECT MIN(COALESCE(available_at, created_at)) FROM ingestion_jobs WHERE status IN ('queued', 'interrupted')"))],
        ),
        (
            "socify_analysis_oldest_waiting_seconds",
            "Age of the oldest queued analysis job.",
            [("", _age_seconds("SELECT MIN(COALESCE(available_at, created_at)) FROM autopsy_jobs WHERE state = 'queued'"))],
        ),
        (
            "socify_expired_leases",
            "Jobs still marked processing after their worker lease expired.",
            [
                (
                    '{queue="import"}',
                    float(get_db().execute("SELECT COUNT(*) FROM ingestion_jobs WHERE status = 'processing' AND lease_expires_at <= ?", (now,)).fetchone()[0]),
                ),
                (
                    '{queue="analysis"}',
                    float(get_db().execute("SELECT COUNT(*) FROM autopsy_jobs WHERE state = 'processing' AND lease_expires_at <= ?", (now,)).fetchone()[0]),
                ),
            ],
        ),
        (
            "socify_active_sessions",
            "Signed-in sessions that are neither revoked nor expired.",
            [("", float(get_db().execute("SELECT COUNT(*) FROM auth_sessions WHERE revoked_at IS NULL AND expires_at > ?", (now,)).fetchone()[0]))],
        ),
        (
            "socify_worker_heartbeat_age_seconds",
            "Seconds since each worker last reported; a worker that never reported has no sample.",
            [(f'{{worker="{label_value(name)}"}}', age) for name, age in sorted(heartbeat_ages(get_db()).items())],
        ),
    ]
    last_backup = get_db().execute("SELECT MAX(finished_at) FROM backup_runs WHERE status = 'succeeded'").fetchone()[0]
    if last_backup:
        families.append(
            (
                "socify_backup_last_success_age_seconds",
                "Seconds since the last successful scheduled backup; absent until the first one succeeds.",
                [("", _age_seconds("SELECT MAX(finished_at) FROM backup_runs WHERE status = 'succeeded'"))],
            )
        )
        # Without SOCIFY_BACKUP_KEY the backup service keeps running and writes plain files; this says which the latest is.
        encrypted = get_db().execute("SELECT encrypted FROM backup_runs WHERE status = 'succeeded' ORDER BY finished_at DESC, id DESC LIMIT 1").fetchone()[0]
        families.append(
            (
                "socify_backup_last_success_encrypted",
                "1 when the last successful scheduled backup is encrypted with SOCIFY_BACKUP_KEY, 0 when it is a plain file.",
                [("", float(1 if encrypted else 0))],
            )
        )
    lines = []
    for name, description, samples in families:
        lines += [f"# HELP {name} {description}", f"# TYPE {name} gauge"]
        lines += [f"{name}{labels} {value:g}" for labels, value in samples]
    return current_app.response_class("\n".join(lines) + "\n", mimetype="text/plain", content_type="text/plain; version=0.0.4; charset=utf-8")


@platform_api.get("/api/health")
@answers(200)
@login_required
def health_api():
    import_states = {
        row["status"]: int(row["count"])
        for row in get_db().execute("SELECT status, COUNT(*) AS count FROM ingestion_jobs WHERE workspace_id = ? GROUP BY status", (workspace_id(),)).fetchall()
    }
    queue = import_states.get("processing", 0)
    expired_import_leases = int(
        get_db()
        .execute(
            "SELECT COUNT(*) FROM ingestion_jobs WHERE workspace_id = ? AND status = 'processing' AND lease_expires_at <= ?",
            (workspace_id(), iso_now()),
        )
        .fetchone()[0]
    )
    failed_rules = int(get_db().execute("SELECT COALESCE(SUM(failed_evaluations), 0) FROM rules WHERE workspace_id = ?", (workspace_id(),)).fetchone()[0])
    attack_version = get_db().execute("SELECT value FROM schema_meta WHERE key = 'attack_version'").fetchone()
    states = {row["name"]: row["state"] for row in get_db().execute("SELECT name, state FROM worker_heartbeats").fetchall()}
    workers = {
        name: {"heartbeat_age_seconds": round(age, 1), "state": states.get(name), "healthy": worker_healthy(get_db(), name, WORKER_MAX_AGE_SECONDS)}
        for name, age in sorted(heartbeat_ages(get_db()).items())
    }
    summary = {
        "status": "healthy",
        "database": "available",
        "import_jobs_processing": queue,
        "import_jobs": {
            "queued": sum(import_states.get(state, 0) for state in ("queued", "interrupted")),
            "processing": queue,
            "failed": import_states.get("failed", 0),
            "expired_leases": expired_import_leases,
        },
        "rule_evaluation_failures": failed_rules,
        "attack_version": attack_version["value"] if attack_version else "unknown",
        "time": iso_now(),
    }
    # Which background services the deployment runs, and how each is doing, is operator detail: the service-wide
    # heartbeats are shown to managers and administrators; everyone else learns only whether all of them are healthy.
    if (current_user() or {}).get("role") in {"admin", "soc_manager"}:
        return jsonify({**summary, "workers": workers})
    # No worker has ever reported (none runs yet, or the database is new): not healthy, since nothing shows them working.
    return jsonify({**summary, "workers_healthy": bool(workers) and all(item["healthy"] for item in workers.values())})


# The case an audit row is about: the resource itself for a case, its autopsy record, its compliance gates or an
# investigation selection, otherwise the case_id its details were recorded with (evidence, notes, attached events and
# alerts, case connectors, assigned tasks), or NULL.
AUDIT_CASE_ID = "(CASE WHEN a.resource_type IN ('case', 'autopsy_case', 'case_compliance', 'investigation') THEN CAST(a.resource_id AS INTEGER) ELSE json_extract(a.details, '$.case_id') END)"


@platform_api.get("/api/audit")
@answers(200, 422)
@query(
    {
        "q": text(200, description="Literal text in actor names, operations, resource identifiers, trace IDs and retained details"),
        "action": text(100, description="An exact operation"),
        "resource": text(100, description="An exact resource type"),
        "result": text(100, description="An exact result"),
        "page": integer(1, 1000000, default=1, description="The page, counted from 1; below 1 reads as 1"),
        "page_size": integer(1, 200, default=100, description="Entries per page; values outside 1 to 200 are brought within it"),
        "limit": integer(1, 200, description="The older name of page_size, read only when page_size is absent"),
    },
    deprecated=("limit",),
)
@accepts_token("audit:read")
@require_permission("audit.read")
def audit_logs():
    from .autopsy_pipeline import full_case_scope_sql
    from .operational import case_scope

    try:
        page = max(int(request.args.get("page", 1)), 1)
        page_size = min(max(int(request.args.get("page_size", request.args.get("limit", 100))), 1), 200)
    except ValueError:
        return error_response("INVALID_PAGINATION", "قيم الترقيم غير صالحة", 422)
    if page > 1000000:
        return error_response("INVALID_PAGINATION", "قيم الترقيم غير صالحة", 422)
    action = request.args.get("action")
    resource = request.args.get("resource")
    result = request.args.get("result")
    query = request.args.get("q", "").strip()
    if len(query) > 200 or any(len(value or "") > 100 for value in (action, resource, result)):
        return error_response("INVALID_FILTER", "قيمة البحث أو الترشيح أطول من المسموح", 422)
    clauses = ["a.workspace_id = ?"]
    parameters: list[object] = [workspace_id()]
    if action:
        clauses.append("a.action = ?")
        parameters.append(action)
    if resource:
        clauses.append("a.resource_type = ?")
        parameters.append(resource)
    if result:
        clauses.append("a.result = ?")
        parameters.append(result)
    # A linked MSSP account reads the client team's audit without the team's API token names and scopes: the provider
    # side has no business with the client's own integrations. Searching cannot find them either.
    linked_reader = bool((current_user() or {}).get("delegate_of"))
    if query:
        pattern = contains(query)
        fields = [
            "a.action",
            "a.resource_type",
            "a.resource_id",
            "a.correlation_id",
            "CASE WHEN a.resource_type = 'api_token' THEN '' ELSE a.details END" if linked_reader else "a.details",
            "socify_user_name(u.name,u.name_ar,u.name_en)",
            "c.reference",
            "c.title",
            "c.title_en",
        ]
        clauses.append("(" + " OR ".join(f"{field} LIKE ? ESCAPE '\\'" for field in fields) + ")")
        parameters.extend([pattern] * len(fields))
    scope, scope_args = case_scope(current_user() or {})
    if scope:
        # A member who is not a manager reads the team's audit, but a row about a case (the case itself, a selection
        # naming it, or anything recorded with its case_id) only for a case they can open in full, restricted import
        # batches included; a selection only when every case it names is such a case.
        reader = current_user() or {}
        case_only, case_args = case_scope(reader, "s")
        batches, batch_args = full_case_scope_sql(reader, "s")
        clauses.append(
            f"({AUDIT_CASE_ID} IS NULL OR EXISTS (SELECT 1 FROM incident_cases s WHERE s.id = {AUDIT_CASE_ID} "
            f"AND s.workspace_id = a.workspace_id AND s.archived_at IS NULL{case_only}{batches}))"
        )
        parameters.extend([*case_args, *batch_args])
        clauses.append(
            "(a.resource_type != 'investigation' OR NOT EXISTS (SELECT 1 FROM json_each(a.details, '$.case_ids') n "
            "WHERE NOT EXISTS (SELECT 1 FROM incident_cases s WHERE s.id = n.value AND s.workspace_id = a.workspace_id "
            f"AND s.archived_at IS NULL{case_only}{batches})))"
        )
        parameters.extend([*case_args, *batch_args])
    joins = f"""LEFT JOIN users u ON u.id = a.actor_id
        LEFT JOIN incident_cases c ON a.resource_type = 'case' AND c.id = a.resource_id
        AND c.workspace_id = a.workspace_id AND c.archived_at IS NULL{scope}"""
    where = " AND ".join(clauses)
    values = [*scope_args, *parameters]
    total = int(get_db().execute(f"SELECT COUNT(*) FROM security_audit_logs a {joins} WHERE {where}", values).fetchone()[0])
    rows = (
        get_db()
        .execute(
            f"SELECT a.id, a.actor_id, socify_user_name(u.name,u.name_ar,u.name_en) AS actor_name, a.action, a.resource_type, a.resource_id, a.result, a.details, a.correlation_id, a.ip_address, a.created_at, c.reference AS resource_reference, socify_case_title(c.title, c.title_en) AS resource_title FROM security_audit_logs a {joins} WHERE {where} ORDER BY a.id DESC LIMIT ? OFFSET ?",
            (*values, page_size, (page - 1) * page_size),
        )
        .fetchall()
    )
    items = []
    for row in rows:
        item = dict(row)
        item["details"] = {} if linked_reader and item["resource_type"] == "api_token" else json.loads(item["details"] or "{}")
        items.append(item)
    facets = {}
    for key, column in (("actions", "action"), ("resources", "resource_type"), ("results", "result")):
        facets[key] = [
            row[0] for row in get_db().execute(f"SELECT DISTINCT {column} FROM security_audit_logs WHERE workspace_id=? ORDER BY {column}", (workspace_id(),))
        ]
    return jsonify({"items": items, "total": total, "page": page, "page_size": page_size, "filters": facets})


@platform_api.get("/api/admin/role-matrix")
@answers(200)
@require_permission("users.read")
def role_matrix():
    """Each active role with its framework job title code and every permission it holds; the administrator's "*" is
    spelled out, its administrator-only permissions included. The retired instructor role is not listed."""
    from .roles import ROLES

    rows = [
        {
            "role": role.slug,
            "scywf_code": role.scywf_code,
            "permissions": sorted(ALL_PERMISSIONS if "*" in ROLE_PERMISSIONS[role.slug] else ROLE_PERMISSIONS[role.slug]),
        }
        for role in ROLES
        if role.active and role.slug in ROLE_PERMISSIONS
    ]
    return jsonify({"items": rows, "default_deny": True})
