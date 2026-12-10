"""SOCify: create_app builds the Flask application; importing the package itself stays light.

Modules are imported inside create_app, so a small tool (such as a container health check) that imports one module
does not load Flask and every blueprint first.
"""

import logging
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from flask import Flask


def require_secure_transport(app: "Flask") -> None:
    """The web service in production serves sessions over TLS: SOCIFY_HTTPS=1 marks the session cookie Secure and sends
    HSTS. Plain HTTP is accepted only with SOCIFY_ALLOW_PLAIN_HTTP=1, set on purpose for a loopback-only trial, and every
    start says so. Called by the WSGI entry point (app.py) only: the workers serve no HTTP."""
    if app.config["ENV_NAME"] != "production" or app.config.get("SESSION_COOKIE_SECURE"):
        return
    if not app.config.get("ALLOW_PLAIN_HTTP"):
        raise RuntimeError(
            "SOCIFY_HTTPS=1 is required in production (behind your TLS proxy, with SOCIFY_TRUSTED_HOSTS set to its names); "
            "for a loopback-only trial set SOCIFY_ALLOW_PLAIN_HTTP=1 on purpose"
        )
    logging.getLogger("socify").warning(
        "SOCIFY_ALLOW_PLAIN_HTTP=1: production is served over plain HTTP; session cookies are not marked Secure and HSTS is off"
    )


def log_startup_notices(app: "Flask") -> None:
    """Settings that leave a gap the operator should know about, said once as the web service starts. Called by the WSGI
    entry point (app.py) only, like require_secure_transport: the workers serve no sign-in and run no containment
    decision."""
    logger = logging.getLogger("socify")
    if app.config["ENV_NAME"] == "production" and not app.config.get("REQUIRE_MFA_FOR_MANAGERS"):
        logger.warning(
            "SOCIFY_REQUIRE_MFA_FOR_MANAGERS is off: managers and administrators may work without MFA, so one password opens every "
            "management action; docs/security-guide.md recommends turning it on"
        )
    unbound = sorted(name for name, entry in (app.config.get("CONTAINMENT_CONNECTORS") or {}).items() if entry.get("teams") is None)
    if not unbound:
        return
    from .containment import active_team_count

    with app.app_context():
        teams = active_team_count()
    if teams > 1:
        logger.warning(
            "SOCIFY_CONTAINMENT_CONNECTORS: %s bound to no team, so no team is offered %s while the server has %s active teams; "
            "end each entry with @<team id> (several joined with +)",
            ", ".join(unbound),
            "it" if len(unbound) == 1 else "them",
            teams,
        )


def create_app(test_config: dict[str, Any] | None = None) -> "Flask":
    from flask import Flask, g, request
    from werkzeug.middleware.proxy_fix import ProxyFix

    from .auth import auth_api
    from .autopsy_api import autopsy_api
    from .autopsy_capsules import autopsy_capsules_api
    from .autopsy_chronology import autopsy_chronology_api
    from .autopsy_detection import autopsy_detection_api
    from .autopsy_email import autopsy_email_api
    from .autopsy_ingestion import autopsy_ingestion_api
    from .autopsy_intel import autopsy_intel_api
    from .autopsy_investigation import autopsy_investigation_api
    from .autopsy_procedures import autopsy_procedures_api
    from .autopsy_reports import autopsy_reports_api
    from .autopsy_samples import autopsy_samples_api
    from .autopsy_soc import autopsy_soc_api
    from .autopsy_workflow import autopsy_workflow_api
    from .autopsy_workspace import autopsy_workspace_api
    from .autopsy_yara import autopsy_yara_api
    from .cases import cases_api
    from .codespaces_proxy import CodespacesProxy
    from .config import build_config
    from .db import close_db, connect_path
    from .errors import register_error_handlers
    from .extensions import csrf
    from .https_scheme import HttpsScheme
    from .platform import platform_api
    from .request_limits import BoundedRequest
    from .responses import register_response_policy
    from .schema import ensure_schema
    from .security import correlation_id, error_response
    from .soc_insights import soc_insights_api
    from .sources import sources_api
    from .static_assets import register_static_fingerprints
    from .teams import teams_api
    from .ui import ui

    root = Path(__file__).parent.parent
    app = Flask(__name__, template_folder=str(root / "templates"), static_folder=str(root / "static"))
    app.request_class = BoundedRequest
    app.config.update(build_config())
    if test_config:
        app.config.update(test_config)
    if app.config.get("DEMO_MODE") and app.config["ENV_NAME"] != "development":
        raise RuntimeError("Demo account switching is restricted to development")
    proxy_hops = int(app.config.get("TRUSTED_PROXY_HOPS") or 0)
    if proxy_hops > 0:
        # Only the client address is taken from the proxy chain; scheme and host stay governed by SOCIFY_HTTPS and TRUSTED_HOSTS.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxy_hops, x_proto=0, x_host=0, x_port=0, x_prefix=0)  # type: ignore[method-assign]
    if app.config["ENV_NAME"] == "development" and app.config.get("CODESPACE_PUBLIC_HOST"):
        app.wsgi_app = CodespacesProxy(app.wsgi_app, app.config["CODESPACE_PUBLIC_HOST"])  # type: ignore[method-assign]
    elif app.config.get("SESSION_COOKIE_SECURE"):
        # SOCIFY_HTTPS=1: the operator's TLS proxy terminates HTTPS, so requests are secure and CSRF checks the Referer.
        app.wsgi_app = HttpsScheme(app.wsgi_app)  # type: ignore[method-assign]

    @app.context_processor
    def product_context():
        return {"product_name": app.config["PRODUCT_NAME"]}

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    @app.before_request
    def start_request_timer():
        # Registered before CSRFProtect, so a request it rejects still gets the usual request log line.
        g.request_started = time.perf_counter()

    csrf.init_app(app)
    app.teardown_appcontext(close_db)
    for blueprint in (
        ui,
        autopsy_workspace_api,
        autopsy_api,
        autopsy_ingestion_api,
        autopsy_procedures_api,
        autopsy_reports_api,
        autopsy_samples_api,
        autopsy_soc_api,
        soc_insights_api,
        autopsy_email_api,
        autopsy_intel_api,
        autopsy_capsules_api,
        autopsy_chronology_api,
        autopsy_detection_api,
        autopsy_workflow_api,
        autopsy_yara_api,
        autopsy_investigation_api,
        auth_api,
        cases_api,
        sources_api,
        platform_api,
        teams_api,
    ):
        app.register_blueprint(blueprint)
    from .ai_triage import ai_triage_api
    from .api_tokens import api_tokens_api
    from .api_tokens import register as register_api_tokens
    from .branding import branding_api
    from .compliance import compliance_api
    from .containment import containment_api
    from .enrichment import enrichment_api
    from .intake import intake_api
    from .mssp import mssp_api
    from .notifications import notifications_api
    from .onboarding import onboarding_api
    from .outbox import outbox_api
    from .quick_reports import quick_reports_api
    from .sources import source_webhook_ingest
    from .team_sla import team_sla_api
    from .watchlist import watchlist_api

    app.register_blueprint(watchlist_api)
    app.register_blueprint(quick_reports_api)
    app.register_blueprint(onboarding_api)
    app.register_blueprint(api_tokens_api)
    app.register_blueprint(outbox_api)
    app.register_blueprint(intake_api)
    app.register_blueprint(team_sla_api)
    app.register_blueprint(notifications_api)
    app.register_blueprint(ai_triage_api)
    app.register_blueprint(containment_api)
    app.register_blueprint(enrichment_api)
    app.register_blueprint(compliance_api)
    app.register_blueprint(mssp_api)
    app.register_blueprint(branding_api)
    csrf.exempt(source_webhook_ingest)
    # Before prepare_request, so the workspace and batch guards see the token's account.
    register_api_tokens(app)

    @app.before_request
    def prepare_request():
        request.environ["socify.correlation_id"] = correlation_id()
        if any(type(value) is int and not 1 <= value <= 9223372036854775807 for value in (request.view_args or {}).values()):
            return error_response("INVALID_IDENTIFIER", "معرف المورد خارج النطاق المسموح", 404)
        from .account_policy import restricted_session_refusal
        from .autopsy_pipeline import guard_batch_scope
        from .autopsy_workspace import guard_workspace

        # A session held by the account policy (a temporary password, MFA a manager still lacks) first, so no route,
        # case route or not, is reached before it is settled.
        return restricted_session_refusal() or guard_workspace() or guard_batch_scope()

    register_response_policy(app)
    register_static_fingerprints(app)
    register_error_handlers(app)

    with app.app_context():
        connection = connect_path(str(app.config["DATABASE"]), bool(app.config.get("TESTING")))
        try:
            ensure_schema(connection)
        finally:
            connection.close()
    return app
