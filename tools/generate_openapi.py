import json
from pathlib import Path
from typing import Any

from socify import create_app
from socify.account_policy import SESSION_ENDPOINTS
from socify.api_contract import Body
from socify.case_policy import STRICT
from socify.version import VERSION

LINKED = "DELEGATE_ACCOUNT_MANAGED: a linked MSSP account cannot invite members, change a team member's role or activation, or change the role policy"
STEP_UP = (
    "REAUTHENTICATION_REQUIRED: send current_password, the acting person's own password (a request without it is not counted as a guess); "
    "REAUTHENTICATION_FAILED: the password sent is wrong (counted toward the re-check limit)"
)
LINKED_SETUP = "DELEGATE_ACCOUNT_MANAGED: a linked MSSP account cannot issue ingest keys or create or change alert intake integrations"
MANAGEMENT_CHANGE = "to promote a member to manager or administrator, demote one, or switch one off or back on"
# Security refusals per operation; they extend the generic responses above.
SECURITY_REFUSALS: dict[tuple[str, str], dict[str, str]] = {
    ("/api/team/invitations", "POST"): {
        "403": LINKED,
        "422": "INVALID_INVITATION_REQUEST: a valid email and a role this team may invite are required (registration's INVALID_INVITATION is a different refusal)",
    },
    ("/api/team/roles/{role}", "PUT"): {"403": LINKED},
    ("/api/team/members/{user_id}", "PATCH"): {
        "403": f"{LINKED}; {STEP_UP} to promote a member to manager or demote a manager",
        "409": "DELEGATE_ROLE_MANAGED, or LAST_MANAGER (refused before any password is asked for)",
    },
    ("/api/team/members/{user_id}/deactivate", "POST"): {
        "403": f"{LINKED}; DELEGATE_GRANT_MANAGED: a linked account cannot withdraw another; {STEP_UP} to switch a manager off"
    },
    ("/api/admin/users/{user_id}/mfa", "DELETE"): {"403": f"{LINKED}; {STEP_UP}"},
    ("/api/admin/users/{user_id}/mfa/unlock", "POST"): {
        "204": "The member's code step is open again and their MFA is kept: the next sign-in still asks for a code (audited as mfa_unlocked)",
        "403": f"PERMISSION_DENIED (users.manage, administrators only); {LINKED}; {STEP_UP}",
        "409": "MFA_NOT_LOCKED: the member's code step is not locked; DELEGATE_ACCOUNT_MANAGED: a linked MSSP account's MFA is managed in its provider's team",
        "422": "UNLOCK_REASON_REQUIRED: a reason of at least 10 characters",
    },
    ("/api/tokens", "POST"): {"403": f"PERMISSION_DENIED (managers only; a linked MSSP account issues no token); {STEP_UP}, asked once the fields are valid"},
    ("/api/auth/mfa", "DELETE"): {
        "403": "REAUTHENTICATION_FAILED: the password, or the code, is wrong, and the message says which; a code is used up as at sign-in, so one "
        "that already opened a session cannot be replayed, and a wrong code counts toward the code-step lock as at sign-in",
        "409": "MFA_REQUIRED_FOR_ROLE: the server requires MFA of managers and administrators (SOCIFY_REQUIRE_MFA_FOR_MANAGERS); DELEGATE_ACCOUNT_MANAGED",
        "423": "MFA_LOCKED: wrong codes in a row locked the code step (at sign-in or here); nothing is removed until an administrator unlocks it",
    },
    ("/api/auth/mfa/enroll", "POST"): {
        "403": "REAUTHENTICATION_FAILED: the password is wrong",
        "409": "MFA_ALREADY_ENABLED: refused before the password is compared; DELEGATE_ACCOUNT_MANAGED: a linked MSSP account's MFA is managed in its provider's team",
    },
    ("/api/profile/password", "POST"): {
        "422": "INVALID_PASSWORD_CHANGE: the new password breaks the password rules (length, the account's own email, name or team name, "
        "a repeated or sequential pattern, a common word with only digits and symbols around it), or repeats the temporary password the server administrator set"
    },
    **{
        ("/api/sources/{source_id}", method): {
            "403": "PERMISSION_DENIED, or DELEGATE_ACCOUNT_MANAGED: a linked MSSP account cannot change the address of a source holding a stored credential, nor resume a paused source",
            "409": "SOURCE_RETIRED: a retired source cannot be changed",
            "422": "SOURCE_CREDENTIAL_REQUIRED: a new address for a source holding a stored credential must come with the credential again, or null to remove it",
        }
        for method in ("PUT", "PATCH")
    },
    ("/api/sources/{source_id}/retire", "POST"): {
        "200": "Retired for good: the ingest key, stored credential and address are erased; the source stays listed with its name and past events",
        "403": "PERMISSION_DENIED, or DELEGATE_ACCOUNT_MANAGED: a linked MSSP account retires no source",
        "409": "SOURCE_RETIRED: already retired",
    },
    ("/api/intake/integrations/{integration_id}/rotate-secret", "POST"): {
        "200": "A new signing secret, shown once in hmac_secret; the old one stops working at once",
        "403": f"PERMISSION_DENIED or {LINKED_SETUP}",
        "409": "INTEGRATION_NOT_SIGNED (the integration takes an API token, not a signature) or INTEGRATION_RETIRED",
    },
    ("/api/intake/integrations/{integration_id}/retire", "POST"): {
        "200": "Retired for good: switched off with its signing secret erased; its alerts stay",
        "403": f"PERMISSION_DENIED or {LINKED_SETUP}",
        "409": "INTEGRATION_RETIRED: already retired",
    },
    ("/api/containment/connectors/{name}", "PUT"): {
        "403": f"PERMISSION_DENIED, DELEGATE_ACCOUNT_MANAGED (a linked MSSP account changes no connector setting), or {STEP_UP} to run the connector live (enabled, not simulated)",
        "404": "CONNECTOR_NOT_FOUND: not declared for this team (a connector declared with @team ids is offered to those teams only)",
    },
    ("/api/containment/{action_id}/rollback", "POST"): {
        "403": f"PERMISSION_DENIED or {STEP_UP}: needed to roll back a real action on a target its approval weighs as important",
    },
    ("/api/mssp/grants", "POST"): {
        "409": "TENANT_GRANT_EXISTS, or GRANT_WITHDRAWN_BY_CLIENT: the client team withdrew this member; the server administrator lifts it by linking the two teams again",
    },
    ("/api/mssp/switch", "POST"): {
        "403": "TENANT_NOT_GRANTED, or MFA_ENROLMENT_REQUIRED: a manager grant while the server requires MFA of managers and the home account has none",
    },
    ("/health/metrics", "GET"): {"429": "METRICS_RATE_LIMITED: too many wrong metrics tokens from this address"},
    ("/api/sources", "POST"): {"403": f"PERMISSION_DENIED or {LINKED_SETUP} (when generate_ingest_key is true)"},
    ("/api/sources/{source_id}/rotate-key", "POST"): {"403": f"PERMISSION_DENIED or {LINKED_SETUP}"},
    ("/api/cases/{case_id}/siem-connectors", "POST"): {"403": f"PERMISSION_DENIED or {LINKED_SETUP}"},
    ("/api/intake/integrations", "POST"): {"403": f"PERMISSION_DENIED or {LINKED_SETUP}"},
    ("/api/intake/integrations/{integration_id}", "PATCH"): {
        "403": f"PERMISSION_DENIED or {LINKED_SETUP}; a team manager who switches back on an integration a linked account created takes it over"
    },
    ("/api/auth/sessions/{session_id}", "DELETE"): {
        "204": "Session ended (also a session of one of the person's linked MSSP accounts); ending an ended session changes nothing",
        "404": "SESSION_NOT_FOUND: not a session of this person",
    },
    ("/api/intake/{integration_id}/alerts", "POST"): {
        "401": "INTAKE_AUTHENTICATION_FAILED (headers not strict ASCII: a 1-12 digit timestamp and sha256= with 64 lowercase hex digits, or a wrong signature) or INTAKE_SIGNATURE_EXPIRED; each counts toward the integration's attempt limit",
        "409": "INTAKE_REPLAYED: this signed request was stored before (recorded with the batch, so a batch refused as invalid can be sent again)",
        "503": "INTAKE_SECRET_UNAVAILABLE when the stored HMAC key cannot be decrypted with the configured credential key; not counted toward the attempt limit",
    },
    ("/api/cases/{case_id}/samples/{sample_id}/download", "GET"): {
        "200": "The sample inside a ZIP encrypted with the conventional password infected (traditional ZIP encryption); X-Content-SHA256 is the sample's digest"
    },
    ("/api/cases/{case_id}/capsules/{archive_id}/file/{member}", "GET"): {
        "200": "The archived member's bytes; a samples/ member comes inside a ZIP encrypted with the conventional password infected, as a sample "
        "download does, with X-SOCify-Quarantined; X-Content-SHA256 is the member's own digest"
    },
    ("/api/cases/{case_id}/jobs/{job_id}/{action}", "POST"): {
        "429": "JOB_QUEUE_FULL: the team already has 20 jobs queued or running; REPORT_JOBS_PER_PERSON: the report's author already has "
        "SOCIFY_REPORT_JOBS_PER_PERSON reports being prepared (a retry queues the job again and meets the limits a new request meets)"
    },
    ("/api/cases/{case_id}/compliance/gates", "POST"): {
        "409": "CASE_CLOSED: the case is closed (only nca_closure_report and sama_closure_report are recorded on a closed case), canceled "
        "or a false positive; REGULATOR_NOT_APPLIED: the step's regulator does not apply to the case"
    },
    ("/api/compliance/catalogs", "POST"): {
        "201": "Imported: id, controls, and cases_affected and controls_removed, how many of the team's cases keep controls of this catalog "
        "that the imported edition no longer has, and how many such controls (the cases keep them, marked in_catalog false)",
        "409": "CATALOG_BUILTIN: the identifier is a catalog SOCify ships",
    },
    ("/api/containment/{action_id}/decision", "POST"): {
        "403": f"PERMISSION_DENIED, CONTAINMENT_SELF_APPROVAL or {STEP_UP}: needed for a target rated high or critical in any open case of the team, and to isolate a host or disable an account whose importance nobody recorded"
    },
}


# Answered before anyone is known: signing in, registering, the sign-in form's CSRF token and the probes.
PUBLIC = {("/api/auth/login", "POST"), ("/api/auth/register", "POST"), ("/api/auth/csrf", "GET"), ("/health/live", "GET"), ("/health/ready", "GET")}
SECURITY_SCHEMES = {
    "cookieSession": {
        "type": "apiKey",
        "in": "cookie",
        "name": "session",
        "description": "The browser session from signing in. Every write also sends the session's CSRF token in X-CSRFToken (GET /api/auth/csrf).",
    },
    "bearerToken": {
        "type": "http",
        "scheme": "bearer",
        "description": "An API token (POST /api/tokens): Authorization: Bearer socify_pat_... Accepted only where an operation lists it, within the token's scopes; no CSRF token is needed. "
        "While the server requires MFA of managers and administrators, a token whose account is one of them without MFA is refused with 403 MFA_ENROLMENT_REQUIRED.",
    },
    "sourceIngestKey": {
        "type": "apiKey",
        "in": "header",
        "name": "X-SOCify-Source-Key",
        "description": "A log source's ingest key, shown once when it is issued; Authorization: Bearer <key> or Splunk <key> are accepted too.",
    },
    "signedIntake": {
        "type": "apiKey",
        "in": "header",
        "name": "X-SOCify-Signature",
        "description": "sha256=<hex HMAC-SHA256 of '<X-SOCify-Timestamp>.<body>'> with the integration's secret; X-SOCify-Timestamp is Unix time within five minutes.",
    },
    "metricsToken": {"type": "http", "scheme": "bearer", "description": "SOCIFY_METRICS_TOKEN, for the internal metrics scrape only."},
}


def _security(path: str, method: str, view: Any) -> list[dict[str, list[str]]]:
    """Which credentials an operation takes, from the routes and the token marks the views carry (socify.api_tokens)."""
    if (path, method) in PUBLIC:
        return []
    if path == "/health/metrics":
        return [{"metricsToken": []}]
    if path == "/api/sources/{source_id}/ingest":
        return [{"sourceIngestKey": []}]
    scope = getattr(view, "token_scope", None)
    if path == "/api/intake/{integration_id}/alerts":
        return [{"signedIntake": []}, {"bearerToken": [scope]}] if scope else [{"signedIntake": []}]
    if scope is None:
        return [{"cookieSession": []}]
    return [{"cookieSession": []}, {"bearerToken": [scope]}] if getattr(view, "session_auth", True) else [{"bearerToken": [scope]}]


WRITES = {"POST", "PUT", "PATCH", "DELETE"}
# What each status means wherever it appears; an operation may refine the description of one it answers.
STATUS_RESPONSES: dict[int, dict[str, str]] = {
    200: {"description": "Successful response"},
    201: {"description": "Created, or the original creation recovered"},
    202: {"description": "Accepted; the work continues in the background"},
    204: {"description": "Done; the answer has no body"},
    400: {"$ref": "#/components/responses/BadRequest"},
    401: {"$ref": "#/components/responses/Unauthorized"},
    403: {"$ref": "#/components/responses/Forbidden"},
    404: {"$ref": "#/components/responses/NotFound"},
    409: {"$ref": "#/components/responses/Conflict"},
    413: {"$ref": "#/components/responses/TooLarge"},
    422: {"$ref": "#/components/responses/Invalid"},
    423: {"$ref": "#/components/responses/Locked"},
    428: {"$ref": "#/components/responses/StepRequired"},
    429: {"$ref": "#/components/responses/TooManyRequests"},
    503: {"$ref": "#/components/responses/Unavailable"},
}


class Responses(dict[str, Any]):
    """An operation's responses: the statuses its view answers and those of the guards in front of it. A description
    may be refined below, but a status cannot be added here: a view that answers it declares it (socify.api_contract)."""

    def __init__(self, where: str, statuses: set[int]) -> None:
        super().__init__((str(status), STATUS_RESPONSES[status]) for status in sorted(statuses))
        self.where = where

    def __setitem__(self, key: str, value: Any) -> None:
        if key not in self:
            raise ValueError(f"{self.where} does not answer {key}; declare the status on its view")
        super().__setitem__(key, value)

    def update(self, other: Any = (), /, **kwargs: Any) -> None:
        for key, value in dict(other, **kwargs).items():
            self[key] = value


def _guard_statuses(rule: Any, method: str, view: Any, security: list[dict[str, list[str]]]) -> set[int]:
    """Refusals of the shared request guards, read from the marks they act on."""
    statuses: set[int] = set()
    if security:
        statuses.add(401)
    if getattr(view, "permission", None):
        statuses.add(403)
    if any("bearerToken" in scheme for scheme in security):
        # A wrong token, one without the operation's scope, and too many wrong tokens from one address.
        statuses |= {401, 403, 429}
    if method in WRITES and (not security or any("cookieSession" in scheme for scheme in security)):
        statuses.add(400)  # the CSRF check
    if method in {"POST", "PUT", "PATCH"}:
        statuses.add(413)  # the request body limit
    if any(f"<int:{argument}>" in rule.rule for argument in rule.arguments):
        statuses.add(404)  # an identifier outside the integer range
    if any(body.closed for body in getattr(view, "request_body", ())):
        statuses.add(422)  # a field the body declaration does not name (socify.api_contract.request_body)
    if rule.endpoint not in SESSION_ENDPOINTS and not rule.endpoint.startswith("platform.health_"):
        statuses.add(403)  # a session the account policy holds (a temporary password, MFA a manager lacks)
    policy = getattr(view, "case_policy", STRICT)
    if "case_id" in rule.arguments or policy.case_from != "url":
        if method not in policy.before_approval:
            statuses.add(409)  # the case awaits approval
            if not policy.outside_selection:
                statuses.add(403)  # the case is not chosen into the investigation workspace
        if method not in policy.batch_member:
            statuses.add(403)  # the caller sees only some of the case's import batches
    return statuses


def _request_body(bodies: tuple[Body, ...]) -> dict[str, Any]:
    """The request body a view declares (socify.api_contract.request_body), in each media type it takes."""
    return {"required": not any(body.optional for body in bodies), "content": {body.media: {"schema": body.schema()} for body in bodies}}


IDEMPOTENCY_KEY = {"name": "Idempotency-Key", "in": "header", "required": False, "schema": {"type": "string", "pattern": "^[A-Za-z0-9_.:-]{8,128}$"}}


def _query_parameters(view: Any) -> list[dict[str, Any]]:
    """The query parameters a view declares (socify.api_contract.query), each with its schema; the schema's description
    becomes the parameter's, and a parameter kept only for older clients is marked deprecated."""
    parameters = []
    for name, declared in getattr(view, "query", {}).items():
        schema = {key: value for key, value in declared.items() if key != "description"}
        parameter: dict[str, Any] = {"name": name, "in": "query", "required": False, "schema": schema}
        if "description" in declared:
            parameter["description"] = declared["description"]
        if name in view.query_deprecated:
            parameter["deprecated"] = True
        parameters.append(parameter)
    return parameters


def generate() -> dict[str, object]:
    app = create_app({"TESTING": True, "DATABASE": ":memory:", "SECRET_KEY": "openapi-generation-only", "CREDENTIAL_KEY": "openapi-generation-only"})
    paths: dict[str, dict[str, object]] = {}
    for rule in sorted(app.url_map.iter_rules(), key=lambda item: item.rule):
        if not rule.rule.startswith("/api/") and not rule.rule.startswith("/health/"):
            continue
        path = rule.rule
        for argument in rule.arguments:
            path = (
                path.replace(f"<int:{argument}>", "{" + argument + "}")
                .replace(f"<path:{argument}>", "{" + argument + "}")
                .replace(f"<{argument}>", "{" + argument + "}")
            )
        view = app.view_functions[rule.endpoint]
        parameters = [
            {"name": argument, "in": "path", "required": True, "schema": {"type": "integer" if f"<int:{argument}>" in rule.rule else "string"}}
            for argument in sorted(rule.arguments)
        ] + _query_parameters(view)
        declared = getattr(view, "answers", None)
        if declared is None:
            raise ValueError(f"{rule.endpoint} declares no statuses; add @answers(...) under its route decorators")
        for method in sorted(set(rule.methods or ()) - {"HEAD", "OPTIONS"}):
            security = _security(path, method, view)
            operation: dict[str, Any] = {
                "operationId": rule.endpoint.replace(".", "_") + "_" + method.lower() + "_" + path.replace("/", "_").replace("{", "").replace("}", ""),
                "responses": Responses(f"{method} {path}", set(declared) | _guard_statuses(rule, method, view, security)),
            }
            operation["security"] = security
            if parameters:
                operation["parameters"] = list(parameters)
            if bodies := getattr(view, "request_body", ()):
                operation["requestBody"] = _request_body(bodies)
            if path in {"/api/cases", "/api/incidents"} and method == "POST":
                operation["summary"] = "Create a case or recover a previous creation"
                operation["parameters"] = [*parameters, IDEMPOTENCY_KEY]
                operation["description"] = (
                    "An optional retry key is scoped to the authenticated author and workspace and bound to the creation body. "
                    "Identical retries return the same case identifier and its current authorized view, preserving later claims and approvals. "
                    "No additional case, tasks, approval or audit entries are created. Current cases.create permission and case visibility are required. "
                    "Changed content with the same key returns 409; an unavailable retained case returns 404 without creating a replacement. "
                    "The receipt commits atomically with the case. A distinct intentional creation uses a fresh key."
                )
                operation["responses"].update(
                    {
                        "201": {"description": "Case created or its authorized current view recovered"},
                        "404": {"description": "Previously created case is unavailable"},
                        "409": {"description": "Retry key is bound to different content"},
                        "422": {"description": "Invalid creation data or retry key"},
                    }
                )
            elif path == "/api/cases/import-capsule" and method == "POST":
                operation["summary"] = "Restore a case from an exported capsule or recover the earlier restore"
                operation["parameters"] = [*parameters, IDEMPOTENCY_KEY]
                operation["description"] = (
                    "A capsule is restored once per team: restoring the same file again returns 409 CAPSULE_ALREADY_RESTORED, naming the existing case when the caller may see it. "
                    "An optional retry key is scoped to the authenticated author and workspace and bound to the file; an identical retry returns the case the first attempt restored, and the same key with a different file returns 409."
                )
                operation["responses"].update(
                    {
                        "201": {
                            "description": "Case restored, or the restore made with this retry key recovered; characters_replaced counts the "
                            "control characters (other than carriage return, newline and tab) replaced with U+FFFD in the events' text"
                        },
                        "409": {"description": "Capsule already restored, or retry key bound to a different file"},
                    }
                )
            elif path == "/api/autopsy/intelligence" and method == "POST":
                operation["summary"] = "Import a local intelligence source or recover its acknowledgement"
                operation["parameters"] = [*parameters, IDEMPOTENCY_KEY]
                operation["description"] = (
                    "An optional retry key is scoped to the authenticated author and workspace and bound to the complete import body. "
                    "Identical retries return the original import receipt without adding entries or changing current activation. "
                    "A changed body with the same key returns 409. Existing source versions remain immutable; a new intent cannot overwrite them. "
                    "Current intel.manage permission is required on every request. The receipt commits atomically with the source. "
                    "Acknowledging an import after expiry does not renew it or permit its activation."
                )
                operation["responses"].update(
                    {
                        "201": {"description": "Source imported or original acknowledgement recovered"},
                        "409": {"description": "Conflicting request content or existing source version"},
                        "422": {"description": "Invalid source data or retry key"},
                    }
                )
            elif path == "/api/cases/{case_id}/members" and method == "POST":
                operation["summary"] = "Assign a case member's responsibility"
                operation["description"] = (
                    "Requires cases.assign and an active member in the same workspace. "
                    "An optional current case version prevents stale assignments from replacing newer work. "
                    "A version conflict returns 409 without changing membership, ownership or audit history. "
                    "The interface always supplies the reviewed version; older API clients may omit it."
                )
                operation["responses"].update(
                    {
                        "404": {"description": "Case or active workspace member unavailable"},
                        "409": {"description": "Case changed since the assignment was prepared"},
                        "422": {"description": "Invalid member, responsibility or case version"},
                    }
                )
            elif path == "/api/cases/{case_id}/members/{user_id}" and method == "DELETE":
                operation["summary"] = "Revoke a member's access to one case"
                operation["description"] = (
                    "Requires an operational case and a manager with cases.assign. "
                    "The current case version and a reason are required. Transfer open ownership, tasks, assignments, "
                    "corrective work and pending escalations before revocation. Manager-wide access cannot be removed here. "
                    "Removes case membership and explicit batch grants for this case only, preserving account access, "
                    "other cases and completed history. Audit and revocation commit atomically. "
                    "A retry after removal returns success without duplicate audit. A subsequent grant must pass the version guard."
                )
                operation["responses"].update(
                    {
                        "404": {"description": "Case or member unavailable"},
                        "409": {"description": "Case changed, open responsibility or inherited access"},
                        "422": {"description": "Invalid reason or case version"},
                    }
                )
            elif path == "/api/profile/display-name":
                operation["summary"] = "Save the authenticated user's display names"
                operation["description"] = (
                    "User-authored names are selected by interface language. Empty values fall back to the registered name. Account identity, email and role do not change."
                )
                operation["responses"]["422"] = {"description": "Invalid name or unknown field"}
            elif path == "/api/autopsy/sigma/{action}" and method == "POST":
                operation["summary"] = "Validate or publish a local detection rule"
                operation["parameters"] = [*parameters, IDEMPOTENCY_KEY]
                operation["description"] = (
                    "Publication optionally accepts an opaque retry key scoped to the authenticated author and workspace. "
                    "Identical retries return the original successful response without publishing or auditing again, even if the rule has since changed. "
                    "A changed payload with the same key returns 409. Current rules.manage permission is always required. "
                    "Only successful publications retain a receipt, atomically with the rule and audit entry. Compile ignores the key."
                )
                operation["responses"].update(
                    {
                        "201": {"description": "Publication committed or its original receipt recovered"},
                        "409": {"description": "Conflicting content, stale rule or capacity limit"},
                        "422": {"description": "Invalid rule, examples or retry key"},
                    }
                )
            elif path == "/api/incidents" and method == "GET":
                operation["summary"] = "List the cases the caller may see"
                operation["description"] = (
                    "Newest change first, then the higher identifier, so pages never repeat or skip a case. Filters are exact values; the search matches the reference and either title literally."
                )
                operation["responses"]["422"] = {"description": "Page or page size not a whole number in range, or search over 200 characters"}
            elif path == "/api/ai/settings" and method == "GET":
                operation["summary"] = "Read the AI triage provider and the team's triage settings"
                operation["responses"]["200"] = {
                    "description": "provider: provider (off, offline or local), model, endpoint_host (the host only), available, and remote_allowed "
                    "(true while the operator allows a model endpoint outside the internal network with SOCIFY_AI_ALLOW_REMOTE, so triage "
                    "evidence may leave the network); settings: the team's enabled, auto_intake_min_severity and manual_minutes; can_manage: "
                    "whether the reader may change them"
                }
            elif path == "/api/audit":
                operation["summary"] = "Search retained workspace activity"
                operation["description"] = (
                    "Requires audit.read. Searches literal text in actor names, operations, resource identifiers, trace IDs and retained redacted details. Case titles and references are searchable and returned only when that case is visible to the caller. Filter choices are workspace-scoped. Results are newest first; filters and pagination never change the underlying audit history."
                )
                operation["responses"]["422"] = {"description": "Search or filter exceeds its length limit"}
            elif path == "/api/cases/{case_id}/timeline/activity":
                operation["summary"] = "Count the logs the timeline's filters select per stretch of time, with the case's markers"
                operation["description"] = (
                    "Takes the filters of the log list (scope logs) or of the combined timeline (scope all). total and total_relation are that list's under every "
                    "filter; logs_total is the logs alone (total less the records and notes the combined timeline adds) and is a lower bound exactly when state is "
                    "capped. state: ready (bars drawn), empty (no log matches), capped (a search over the list's count limit: not charted), no_known_time (no matching "
                    "log has a verified event time), only_future (every matching log is stamped after now), no_drawable_time (neither alone; nothing is drawn). Only "
                    "ready and empty carry bucket, axis and buckets; each bucket's start and end, both inclusive, select exactly its logs in the list. not_drawn counts "
                    "the logs left off the axis and why (null when capped). dense, when set, is a period the list returns exactly count logs for, holding most drawn "
                    "logs when a few far stamps stretch the axis. markers are the case's own moments, never computed from the logs; each kind past its limit keeps "
                    "those on the axis first, and markers_omitted counts the rest per kind, on the axis (inside) and off it (outside). A member limited to some import "
                    "batches, as for the list, gets their batches' logs and the case's creation time as the only marker."
                )
                operation["responses"]["422"] = {"description": "Unknown, invalid or out-of-range filter, or an import batch with the combined timeline"}
            elif path in {"/api/cases/{case_id}/quick-file-triage", "/api/cases/{case_id}/samples/{sample_id}/quick-triage"} and method == "POST":
                operation["description"] = (
                    "Inspects retained bytes without executing them. Validates the selected published YARA package in the case workspace. A matching current result returns 200 with duplicate=true without changing the case, evidence or existing reports; changed content, filename risk or rule findings create a new result."
                )
            elif path == "/api/cases/{case_id}/samples" and method == "GET":
                operation["description"] = (
                    "Lists retained samples with their latest analysis job, readable processing state, result record reference and current cancel/retry capabilities. Jobs are scoped to the same case; internal parameters and sample bytes are excluded."
                )
            elif path == "/api/cases/{case_id}/email-triage" and method == "POST":
                operation["description"] = (
                    "Inspects an uploaded EML without executing attachments or visiting URLs. An identical current result in the same case returns 200 with duplicate=true and preserves the evidence, case version and report snapshots. New content or changed inspection findings create a new result."
                )
            elif path == "/api/cases/{case_id}/tasks" and method == "GET":
                operation["summary"] = "Find authorized case tasks and open the page containing an exact task"
                operation["description"] = (
                    "25 tasks per page, newest first. Search is literal and filters apply before pagination. "
                    "A focus identifier resolves only inside the authorized case and current filters, returning its page. "
                    "Case membership, approval, investigation selection and full batch access are required. "
                    "can_update reflects current role, assignment ownership and case status."
                )
                operation["responses"].update(
                    {
                        "404": {"description": "Case or focused task unavailable"},
                        "409": {"description": "Case approval required"},
                        "422": {"description": "Invalid, duplicate or unknown filter"},
                    }
                )
            elif path == "/api/cases/{case_id}/records" and method == "GET":
                operation["summary"] = "Find accessible investigation records and resolve an exact reference"
                operation["description"] = (
                    "Newest first with next_before cursor. Literal search matches the record title, conclusion or name. "
                    "Private notes remain restricted to their author and managers. Exact references obey the same case, "
                    "approval, investigation selection, batch and record visibility checks as the list."
                )
                operation["responses"].update(
                    {"404": {"description": "Case or focused record unavailable"}, "422": {"description": "Invalid filter or duplicate query parameter"}}
                )
            elif path == "/api/cases/{case_id}/records/{record_id}" and method == "PATCH":
                operation["description"] = (
                    "Updates an accessible record using its current version. Closed cases allow corrective follow-up only. "
                    "A root cause branch linked to a corrective action must be relinked or unlinked before removal."
                )
                operation["responses"]["409"] = {"description": "Stale record version, closed case, or cause branch still in use"}
            elif path == "/api/team/assignments" and method == "POST":
                operation["description"] = (
                    "Assigns a completed batch in an open case to an active operational investigator. The recipient must have cases.read, cases.update and events.read, and access to the batch. Restricted access is never granted implicitly. Rejection creates no assignment or task."
                )
                operation["responses"]["422"] = {"description": "Invalid scope, recipient permissions or batch access"}
            elif path == "/api/team/assignments" and method == "GET":
                operation["summary"] = "Authorized assigned work, filtered before pagination"
                operation["description"] = (
                    "25 items per page. Team scope is manager-only; other roles retain their own assignments. Case selection, membership and batch access are applied to both results and total. can_update reflects the current role and case status."
                )
                operation["responses"]["422"] = {"description": "Invalid filter or page"}
            elif path == "/api/team/assignments/{assignment_id}" and method == "PATCH":
                operation["description"] = (
                    "Updates both the assignment and its case task. Optional expected_status rejects stale changes with 409; repeating the current status makes no new history or completion timestamp."
                )
                operation["responses"]["409"] = {"description": "Task changed or case closed"}
            elif path == "/api/soc/performance":
                operation["summary"] = "Team and personal operational performance"
                operation["description"] = (
                    "Current authorized backlog and period completions. Team/member selection is manager-only; analysts can select themselves. The queue can show active cases, cases closed in the selected period, or cases awaiting review. Case rows use stable 50-row pagination; pages beyond the end resolve to the last page. Metrics retain the full selected member and period scope. Completion uses non-canceled cases created in the selected period; reopened cases are pending and unknown closure chronology makes the percentage null. Speed measures configured case SLA compliance among cases closed in the selected period, using retained business calendars and pauses; cases without a measurable policy are excluded from the rate. Empty denominators and missing evidenced times remain null. Pending tasks include case_reference and case_title from this same authorized case scope. Excludes archived, unapproved and restricted-batch cases. A period reads the cases open in it or created, updated or closed in it, however long the history; days=all returns 413 above 2000 scoped cases, and a period above 10000, and neither ever silently samples."
                )
                operation["responses"].update(
                    {
                        "413": {"description": "days=all covers more than 2000 cases, or a period more than 10000; choose a member or a shorter period"},
                        "422": {"description": "Invalid filters"},
                    }
                )
            elif path.endswith("/dossier"):
                operation["summary"] = "Retained alert investigation dossier"
                operation["description"] = (
                    "Full case scope required. Includes alert review, up to 50 linked events, case decisions, tasks and shared notes. Private notes are excluded. Case decisions are distinct from the alert verdict."
                )
            elif path.endswith("/content-inspection"):
                operation["summary"] = "Retained content inspection findings and decoded text"
                operation["description"] = (
                    "Full case scope required. Latest active case events with deterministic inspection results, 25 per page. Findings redact detected secret/financial values. Offsets are zero-based characters within the named source field or decoded layer. Original evidence is preserved separately. No execution or network lookups."
                )
                operation["responses"].update({"404": {"description": "Case unavailable"}, "422": {"description": "Invalid pagination"}})
            elif path.endswith("/observed-hosts"):
                operation["summary"] = "Hosts and process observations from active uploaded logs"
                operation["description"] = (
                    "25 grouped hostnames per page; latest 50 events for an exact selected hostname. Event evidence is retained log data, not a live endpoint inventory."
                )
            elif path == "/api/soc/monitoring":
                operation["summary"] = "Authorized SOC monitoring queue"
                operation["description"] = (
                    "Counts and rows are restricted to the server-session investigation selection, approved cases, workspace membership and full batch-scope authorization. No selection yields zero rows. Channels derive from linked case status. Search matches rule, alert ID or case reference/title."
                )
                operation["responses"]["422"] = {"description": "Unknown, duplicate or invalid filters"}
            elif path.endswith("/email-review"):
                operation["summary"] = "Inspect a quarantined EML and retain its analysis"
                operation["description"] = (
                    "Requires cases.update, evidence.download and full case scope. The original must be a retained .eml sample of at most 2 MiB with a valid digest. MIME inspection is static and does not verify authentication headers, visit URLs or execute attachments. An existing analysis is returned without duplication."
                )
                operation["responses"].update(
                    {
                        "201": {"description": "New retained email analysis"},
                        "404": {"description": "Case or sample unavailable"},
                        "409": {"description": "Closed case or invalid sample integrity"},
                        "422": {"description": "Invalid MIME, body, file type or resource bound"},
                    }
                )
            elif path.endswith("/email-reviews"):
                operation["summary"] = "List retained email analyses in an authorized case"
                operation["description"] = (
                    "Returns at most 10 analyses and a next_before cursor. Full batch scope is required. No raw sample bytes are returned."
                )
            if (
                path
                in {
                    "/api/investigation-selection",
                    "/api/cases/{case_id}/approval",
                    "/api/cases/{case_id}/relationships",
                    "/api/cases/{case_id}/approval/request",
                    "/api/demo/switch",
                }
                and method == "POST"
            ):
                shared = {
                    "404": {"description": "Resource unavailable within workspace scope"},
                    "409": {"description": "Manager approval required, already decided, or stale version"},
                    "422": {"description": "Invalid fields, bounds or unrelated pair"},
                }
                # Each of these operations answers some of the shared refusals; only those it answers are described.
                operation["responses"].update({status: text for status, text in shared.items() if status in operation["responses"]})
            if path == "/api/investigation-selection":
                operation["description"] = (
                    "Requires cases.read. Select one approved visible case or two approved visible cases with an explicit manager-created relationship. Selection is revalidated on every request; revoked membership or an invalid relationship clears the entire selection."
                )
            elif path.endswith("/approval/request"):
                operation["description"] = (
                    "Requires cases.update and access to the case. Asks again for the approval of a case a manager refused, with the refused request's version and a reason; the request becomes pending for another decision and is recorded in history, custody and the audit log. A case that is closed, canceled or marked a false positive is reopened first."
                )
            elif path.endswith("/approval"):
                operation["description"] = (
                    "Manager/admin with cases.override only. When case approval is required, each new case starts pending. A versioned decision is atomic, audited and recorded in custody; a refused request can be asked again (POST /api/cases/{case_id}/approval/request). With this policy enabled, case work other than canceling the case is blocked until approval, and the response-time and regulatory deadline sweeps leave the case alone. Existing cases retain their recorded access after migration."
                )
            elif path.startswith("/api/demo/"):
                operation["description"] = (
                    "Available only with explicit DEMO_MODE in development and a signed-in account in the isolated demo registry. Switching is restricted to registered active accounts in the same workspace without MFA. The previous session is revoked, a new session is created and case selection is cleared. Production refuses demo mode."
                )
            # A linked MSSP account is a passwordless copy kept in step from its provider-side account.
            if (path, method) in {
                ("/api/profile/display-name", "PUT"),
                ("/api/profile/password", "POST"),
                ("/api/auth/mfa/enroll", "POST"),
                ("/api/auth/mfa/verify", "POST"),
                ("/api/auth/mfa", "DELETE"),
                ("/api/admin/users/{user_id}/mfa", "DELETE"),
            }:
                operation["responses"]["409"] = {
                    "description": "DELEGATE_ACCOUNT_MANAGED: a linked MSSP account's name, password and MFA are managed in its provider's team"
                }
            if path == "/api/incidents/{case_id}/tasks/{task_id}" and method == "PATCH":
                operation["description"] = (
                    "Requires access to the case. A holder of cases.update moves a task to any status; a reviewer (reports.approve "
                    "without cases.update) makes the review moves only: a completed task to reviewed, and a reviewed one back to "
                    "completed. Nobody reviews their own work while the team has another manager, and a log assignment's task is "
                    "reviewed by a manager alone."
                )
                operation["responses"]["403"] = {
                    "description": "PERMISSION_DENIED: a move the account may not make; TASK_SELF_REVIEW: the account completed the task"
                }
            if path == "/api/admin/users/{user_id}" and method == "PATCH":
                operation["summary"] = "Change a team member's role or activation"
                operation["description"] = (
                    "Requires users.manage. Deactivation follows the team page's rules: a member who still holds cases, tasks, log "
                    "assignments, corrective actions or escalations is refused with HANDOFF_REQUIRED and the counts of each; a linked "
                    "MSSP account is withdrawn only by the team's own manager, never by another linked account, and its role and "
                    "re-activation follow the provider's grant. The answer is the member's administration row, as the list returns "
                    "it: a linked account's reserved placeholder address is never sent."
                )
                operation["responses"].update(
                    {
                        "403": {
                            "description": f"DELEGATE_GRANT_MANAGED: a linked account cannot withdraw another linked account; {LINKED}; {STEP_UP} {MANAGEMENT_CHANGE}"
                        },
                        "404": {"description": "Member unavailable in this team"},
                        "409": {
                            "description": "HANDOFF_REQUIRED, LAST_MANAGER (refused before any password is asked for), SELF_DISABLE_DENIED or DELEGATE_ROLE_MANAGED"
                        },
                        "422": {"description": "Invalid role, state or no change"},
                    }
                )
            for code_status, description in SECURITY_REFUSALS.get((path, method), {}).items():
                operation["responses"][code_status] = {"description": description}
            paths.setdefault(path, {})[method.lower()] = operation
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "SOCify API",
            "version": VERSION,
            "description": (
                "Case-centered incident investigation for SOC teams: cases and their members, tasks and evidence; log import "
                "and log sources; alert intake from SIEM and EDR with a triage queue; detection rules and alert review; "
                "investigation records, timeline and ATT&CK mapping; static file and email inspection; the indicator "
                "watchlist and enrichment; AI triage; governed containment; regulatory compliance; reports and case "
                "capsules; managed-service (MSSP) client teams; team administration, API tokens, audit and health. "
                "Every operation names the credentials it accepts (securitySchemes): the browser session, whose writes "
                "also send its CSRF token; an API token (Authorization: Bearer socify_pat_...), which needs no CSRF token, "
                "where the operation lists it within the token's scopes; a log source's ingest key on "
                "/api/sources/{source_id}/ingest; an HMAC signature (or an intake API token) on "
                "/api/intake/{integration_id}/alerts; and the metrics token on /health/metrics. Signing in, registering "
                "with an invitation, the sign-in form's CSRF token and the liveness and readiness probes need none. "
                "Every operation is also limited by the caller's role permissions and case scope. A request body lists the "
                "fields its operation reads; where its schema says additionalProperties false, a body with any other field "
                "is refused with 422 UNKNOWN_FIELDS, whose details.fields names them."
            ),
        },
        "servers": [{"url": "/"}],
        "paths": paths,
        "components": {
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["error", "correlation_id"],
                    "properties": {
                        "error": {
                            "type": "object",
                            "required": ["code", "message"],
                            "properties": {"code": {"type": "string"}, "message": {"type": "string"}, "details": {"type": "object"}},
                        },
                        "correlation_id": {"type": "string"},
                    },
                }
            },
            "responses": {
                "BadRequest": {"description": "Invalid request", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                "Unauthorized": {"description": "Authentication required", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                "Forbidden": {
                    "description": (
                        "Permission denied. A signed-in session the account policy holds answers PASSWORD_CHANGE_REQUIRED (an operator-set "
                        "password not yet replaced) or MFA_ENROLMENT_REQUIRED (a manager or administrator without MFA while the server "
                        "requires it) on every route but its own session, sign-out and the step that settles it"
                    ),
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "NotFound": {
                    "description": "Not found in the caller's team, or not visible to the caller",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "Conflict": {
                    "description": "Refused by the current state or version of the record",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "TooLarge": {
                    "description": "The request or its file is over the size limit",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "Invalid": {
                    "description": "Invalid fields, parameters or bounds, or a body field its schema does not list (UNKNOWN_FIELDS, the names in details.fields)",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "Locked": {
                    "description": "The step is locked after too many wrong attempts",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "StepRequired": {
                    "description": "A further sign-in step is required",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "TooManyRequests": {
                    "description": "Too many requests; retry later",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
                "Unavailable": {
                    "description": "A service or key the operation needs is unavailable",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                },
            },
            "securitySchemes": SECURITY_SCHEMES,
        },
        # Unless an operation says otherwise, the browser session.
        "security": [{"cookieSession": []}],
    }


if __name__ == "__main__":
    destination = Path("docs/api/openapi.yaml")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(generate(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
