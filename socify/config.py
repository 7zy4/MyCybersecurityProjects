import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _boolean(name: str, default: bool = False) -> bool:
    """A yes/no setting; unset or empty keeps the default, so Compose's ``${NAME:-}`` never turns a default-on setting off."""
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _integer(name: str, default: int) -> int:
    """A whole number from the environment, or ``default`` when the variable is unset or empty. Anything else that is not
    an ASCII whole number stops start-up naming the variable: a typo is never replaced by the default in silence."""
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    if not re.fullmatch(r"-?[0-9]{1,18}", value.strip()):
        raise RuntimeError(f"{name} must be a whole number, not {value.strip()[:40]!r}")
    return int(value.strip())


def bounded_setting(name: str, default: int, low: int, high: int, *, zero_turns_off: bool = False) -> int:
    """A bounded number. Where ``zero_turns_off`` is set, 0 means the limit is off; nowhere else is 0 accepted, so no
    setting can mean "refuse everything" by accident (SOCIFY_LOGIN_ATTEMPTS=0 once blocked every sign-in)."""
    value = _integer(name, default)
    if zero_turns_off and value == 0:
        return 0
    if not low <= value <= high:
        raise RuntimeError(f"{name} must be {'0 (off) or ' if zero_turns_off else ''}between {low} and {high}")
    return value


# Production session and credential keys: at least 32 characters, as README.md's generator and Compose's messages say.
MINIMUM_KEY_LENGTH = 32


def secret_setting(name: str) -> str | None:
    """A key from the file ``<name>_FILE`` names (a Docker or Kubernetes secret mounted as a file), else from ``<name>``.
    The file wins when both are set, so a key moved into a secret is not overridden by a value left in the environment.
    A file that cannot be read, or is empty, stops start-up naming the variable; the key itself is never repeated."""
    path = os.environ.get(f"{name}_FILE", "").strip()
    if not path:
        return os.environ.get(name)
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"{name}_FILE names a file that cannot be read: {path}") from exc
    if not value:
        raise RuntimeError(f"{name}_FILE names an empty file: {path}")
    return value


def outbox_database_path(database: str) -> str:
    """The outbox database: ``SOCIFY_OUTBOX_DATABASE``, or ``outbox.db`` next to the case database when it is unset.

    The application and the backup service read it here, so a deployment without the variable backs up the outbox the
    application actually writes."""
    return os.environ.get("SOCIFY_OUTBOX_DATABASE", "").strip() or str(Path(database).with_name("outbox.db"))


ENVIRONMENTS = ("development", "production", "test")


def build_config() -> dict[str, object]:
    environment = os.environ.get("SOCIFY_ENV", "development").strip().lower()
    # A misspelt value ("prod", "Production " is fine) would otherwise run as neither: without production's key checks
    # and HTTPS rules, and without development's conveniences either.
    if environment not in ENVIRONMENTS:
        raise RuntimeError(f"SOCIFY_ENV must be development, production or test, not {environment[:40]!r}")
    secret_key = secret_setting("SOCIFY_SECRET_KEY")
    if environment == "production" and not secret_key:
        raise RuntimeError("SOCIFY_SECRET_KEY is required in production")
    # Measured without surrounding spaces or line ends: padding a short key does not make it stronger.
    if environment == "production" and len(str(secret_key).strip()) < MINIMUM_KEY_LENGTH:
        raise RuntimeError(
            f"SOCIFY_SECRET_KEY must be at least {MINIMUM_KEY_LENGTH} characters in production (README.md: generate it with secrets.token_urlsafe(48))"
        )
    effective_secret = secret_key or secrets.token_bytes(32)
    credential_key = secret_setting("SOCIFY_CREDENTIAL_KEY")
    if environment == "production" and not credential_key:
        raise RuntimeError("SOCIFY_CREDENTIAL_KEY is required in production; reuse the previous SOCIFY_SECRET_KEY value if data was encrypted without it")
    if environment == "production" and len(str(credential_key).strip()) < MINIMUM_KEY_LENGTH:
        raise RuntimeError(
            f"SOCIFY_CREDENTIAL_KEY must be at least {MINIMUM_KEY_LENGTH} characters in production (README.md: generate it with secrets.token_urlsafe(48))"
        )
    previous_credential_key = secret_setting("SOCIFY_CREDENTIAL_KEY_PREVIOUS") or None
    metrics_token = os.environ.get("SOCIFY_METRICS_TOKEN", "").strip() or None
    if metrics_token is not None and len(metrics_token) < 32:
        raise RuntimeError("SOCIFY_METRICS_TOKEN must be at least 32 characters; leave it unset to keep /health/metrics disabled")
    session_idle = bounded_setting("SOCIFY_SESSION_IDLE_SECONDS", 3600, 300, 86400, zero_turns_off=True)
    database = os.environ.get("SOCIFY_DATABASE", str(Path.cwd() / "socify.db"))
    configured_hosts = [item.strip() for item in os.environ.get("SOCIFY_TRUSTED_HOSTS", "localhost,127.0.0.1").split(",") if item.strip()]
    # Loopback names are always accepted, for the containers' own health checks: the host check keeps generated links
    # from naming a host an attacker chose, and a loopback name cannot be one.
    trusted_hosts = list(dict.fromkeys([*configured_hosts, "localhost", "127.0.0.1"]))
    codespace_name = os.environ.get("CODESPACE_NAME", "").strip()
    codespace_port = bounded_setting("SOCIFY_PORT", 5000, 1, 65535)
    codespace_host = None
    # A Codespace's forwarded address is trusted for a development trial only: no other environment accepts a github.dev
    # host. The name must make one DNS label with the port (at most 63 characters).
    if (
        environment == "development"
        and codespace_name
        and len(codespace_name) <= 57
        and all(char in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in codespace_name)
        and not codespace_name.startswith("-")
    ):
        codespace_host = f"{codespace_name}-{codespace_port}.app.github.dev"
        trusted_hosts.append(codespace_host)
    return {
        "ENV_NAME": environment,
        "CODESPACE_PUBLIC_HOST": codespace_host,
        "PRODUCT_NAME": "SOCify",
        "REQUIRE_CASE_APPROVAL": _boolean("SOCIFY_REQUIRE_CASE_APPROVAL", False),
        "REQUIRE_INVESTIGATION_SELECTION": _boolean("SOCIFY_REQUIRE_INVESTIGATION_SELECTION", False),
        "DEMO_MODE": _boolean("SOCIFY_DEMO_MODE", False),
        "SECRET_KEY": effective_secret,
        "DATABASE": database,
        "TESTING": False,
        "WTF_CSRF_ENABLED": True,
        "WTF_CSRF_TIME_LIMIT": 3600,
        "MAX_CONTENT_LENGTH": bounded_setting("SOCIFY_MAX_UPLOAD_BYTES", 10 * 1024 * 1024, 1024 * 1024, 1024 * 1024 * 1024),
        "MAX_IMPORT_ROWS": bounded_setting("SOCIFY_MAX_IMPORT_ROWS", 100000, 1, 10000000),
        "IMPORT_INLINE_EXECUTION": _boolean("SOCIFY_IMPORT_INLINE_EXECUTION", environment != "production"),
        "MAX_PENDING_IMPORT_JOBS": bounded_setting("SOCIFY_MAX_PENDING_IMPORT_JOBS", 100, 1, 10000),
        # Reports one person may have queued or being prepared at once (the team's queue holds twenty).
        "REPORT_JOBS_PER_PERSON": bounded_setting("SOCIFY_REPORT_JOBS_PER_PERSON", 3, 1, 20),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": _boolean("SOCIFY_HTTPS"),
        "ALLOW_PLAIN_HTTP": _boolean("SOCIFY_ALLOW_PLAIN_HTTP"),
        "PERMANENT_SESSION_LIFETIME": bounded_setting("SOCIFY_SESSION_SECONDS", 28800, 300, 604800),
        # The cookie is written only by a response that changed the session. Written on every response, a slow
        # request answered after a faster one that changed the session (the investigation selection, say) would
        # hand the browser the older session and undo that change. Nothing is lost by not refreshing it: the
        # absolute lifetime and the idle timeout are kept in auth_sessions (socify.security), and the cookie
        # written at sign-in already lives as long as the session it carries.
        "SESSION_REFRESH_EACH_REQUEST": False,
        "SESSION_IDLE_SECONDS": session_idle,
        "CREDENTIAL_KEY": credential_key or effective_secret,
        "CREDENTIAL_KEY_PREVIOUS": previous_credential_key,
        "METRICS_TOKEN": metrics_token,
        "TRUSTED_HOSTS": trusted_hosts,
        "TRUSTED_PROXY_HOPS": bounded_setting("SOCIFY_TRUSTED_PROXIES", 0, 0, 5),
        # Sign-in limits. The per-account-and-address limit is always on; the others may be turned off with 0.
        "RATE_LIMIT_LOGIN_ATTEMPTS": bounded_setting("SOCIFY_LOGIN_ATTEMPTS", 5, 1, 100),
        "RATE_LIMIT_LOGIN_IP_ATTEMPTS": bounded_setting("SOCIFY_LOGIN_IP_ATTEMPTS", 50, 1, 100000, zero_turns_off=True),
        "RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS": bounded_setting("SOCIFY_LOGIN_ACCOUNT_ATTEMPTS", 20, 1, 1000, zero_turns_off=True),
        "RATE_LIMIT_REGISTER_ATTEMPTS": bounded_setting("SOCIFY_REGISTER_ATTEMPTS", 20, 1, 10000, zero_turns_off=True),
        "RATE_LIMIT_SOURCE_KEY_ATTEMPTS": bounded_setting("SOCIFY_SOURCE_KEY_ATTEMPTS", 20, 1, 10000, zero_turns_off=True),
        "RATE_LIMIT_LOGIN_WINDOW_SECONDS": bounded_setting("SOCIFY_LOGIN_WINDOW_SECONDS", 900, 60, 86400),
        "RATE_LIMIT_REAUTH_ATTEMPTS": bounded_setting("SOCIFY_REAUTH_ATTEMPTS", 5, 1, 100, zero_turns_off=True),
        # Wrong MFA codes in a row, with no time window, after which the code step refuses until an administrator resets it.
        "MFA_LOCK_ATTEMPTS": bounded_setting("SOCIFY_MFA_LOCK_ATTEMPTS", 10, 3, 1000, zero_turns_off=True),
        # Managers and administrators without MFA reach only the MFA set-up until they enrol (socify.account_policy).
        # Off by default: turning it on sends every such account through enrolment at its next request, so the operator
        # chooses it knowingly; production logs a warning while it is off (socify.log_startup_notices).
        "REQUIRE_MFA_FOR_MANAGERS": _boolean("SOCIFY_REQUIRE_MFA_FOR_MANAGERS", False),
        "EGRESS_ENABLED": _boolean("SOCIFY_EGRESS_ENABLED", False),
        "INTAKE_GROUP_SECONDS": bounded_setting("SOCIFY_INTAKE_GROUP_SECONDS", 3600, 0, 86400),
        "OUTBOX_DATABASE": outbox_database_path(database),
        "REAUTH_REVOKE_SESSION": _boolean("SOCIFY_REAUTH_REVOKE_SESSION", True),
        **ai_settings(),
        "CONTAINMENT_CONNECTORS": containment_catalog(),
        "ENRICHMENT_PROVIDERS": enrichment_providers(),
        "ENRICHMENT_TTL_HOURS": bounded_setting("SOCIFY_ENRICHMENT_TTL_HOURS", 24, 1, 720),
    }


def enrichment_providers() -> list[str]:
    """Enrichment providers the operator offers teams (``SOCIFY_ENRICHMENT_PROVIDERS``); their keys reach egress only."""
    from .enrichment.providers import PROVIDERS

    names = [item.strip().lower() for item in os.environ.get("SOCIFY_ENRICHMENT_PROVIDERS", "").split(",") if item.strip()]
    unknown = [name for name in names if name not in PROVIDERS]
    if unknown:
        raise RuntimeError("SOCIFY_ENRICHMENT_PROVIDERS lists only " + ", ".join(PROVIDERS))
    return list(dict.fromkeys(names))


def enrichment_keys() -> dict[str, str]:
    """API keys for the declared providers, for the egress service; a declared provider without its key stops start-up."""
    from .enrichment.providers import PROVIDERS

    keys: dict[str, str] = {}
    for name in enrichment_providers():
        variable = f"SOCIFY_ENRICH_{PROVIDERS[name]['key']}_KEY"
        value = os.environ.get(variable, "").strip()
        if not value:
            raise RuntimeError(f"{variable} is required for the {name} enrichment provider")
        keys[name] = value
    return keys


def containment_catalog() -> dict[str, dict[str, Any]]:
    """Connectors the operator declared (names, kinds, the actions each can run and the teams each is bound to, None for
    none); never their credentials.

    A Wazuh connector's actions follow from its commands, which only the egress service reads. Where this process does
    not see them (the app container), the declaration must list the actions (``name:wazuh:action+action``); a Wazuh
    connector offering nothing would otherwise appear switched on and do nothing, so startup stops with the fix instead."""
    from .containment.connectors import bindings, catalog, supported

    teams = bindings()
    result = {name: {"kind": kind, "actions": supported(kind, name=name), "teams": teams[name]} for name, kind in catalog().items()}
    for name, entry in result.items():
        if entry["kind"] == "wazuh" and not entry["actions"]:
            raise RuntimeError(
                f"SOCIFY_CONTAINMENT_CONNECTORS: list the actions of the wazuh connector {name} ({name}:wazuh:block_indicator+isolate_host); "
                "the app does not read its commands, which egress holds in connectors.env"
            )
    return result


def connector_configs() -> dict[str, Any]:
    from .containment.connectors import configs

    return dict(configs())


def ai_settings() -> dict[str, object]:
    """AI triage provider set by the operator (never by users): off, the offline rule-based assistant, or a local model.

    A local model is an OpenAI-compatible server (Ollama, vLLM) on the customer's network; a remote endpoint is refused
    unless SOCIFY_AI_ALLOW_REMOTE=1 is set on purpose, because case data would leave the network.
    """
    provider = os.environ.get("SOCIFY_AI_PROVIDER", "off").strip().lower()
    if provider not in {"off", "offline", "local"}:
        raise RuntimeError("SOCIFY_AI_PROVIDER must be off, offline or local")
    endpoint = os.environ.get("SOCIFY_AI_ENDPOINT", "").strip()
    model = os.environ.get("SOCIFY_AI_MODEL", "").strip()
    if provider == "local" and (not endpoint or not model):
        raise RuntimeError("SOCIFY_AI_ENDPOINT and SOCIFY_AI_MODEL are required when SOCIFY_AI_PROVIDER=local")
    timeout = bounded_setting("SOCIFY_AI_TIMEOUT_SECONDS", 90, 5, 600)
    return {
        "AI_PROVIDER": provider,
        "AI_ENDPOINT": endpoint,
        "AI_MODEL": model[:120],
        "AI_API_KEY": os.environ.get("SOCIFY_AI_API_KEY") or None,
        "AI_TIMEOUT_SECONDS": timeout,
        "AI_ALLOW_REMOTE": _boolean("SOCIFY_AI_ALLOW_REMOTE", False),
    }


@dataclass(frozen=True)
class BackupSettings:
    database: str
    directory: str
    interval_hours: float
    keep: int
    key: str | None
    # The outbox database (outbox_database_path), copied in the same run when the file exists; None copies no outbox.
    outbox: str | None = None


def backup_settings() -> BackupSettings:
    """Settings for the backup service (scripts/backup_scheduler.py), validated when it starts.

    The backup key is separate from the credential key: losing one never exposes or locks the other.
    """
    # Read like every other number: ASCII whole hours, and an empty value means the default.
    interval = float(bounded_setting("SOCIFY_BACKUP_INTERVAL_HOURS", 24, 1, 720))
    keep = bounded_setting("SOCIFY_BACKUP_KEEP", 14, 1, 1000)
    key = (secret_setting("SOCIFY_BACKUP_KEY") or "").strip() or None
    if key is not None and len(key) < 32:
        raise RuntimeError("SOCIFY_BACKUP_KEY must be at least 32 characters; leave it unset to keep backups unencrypted")
    database = os.environ.get("SOCIFY_DATABASE", str(Path.cwd() / "socify.db"))
    return BackupSettings(
        database=database,
        directory=os.environ.get("SOCIFY_BACKUP_DIR", "/backups"),
        interval_hours=interval,
        keep=keep,
        key=key,
        outbox=outbox_database_path(database),
    )


@dataclass(frozen=True)
class EgressSettings:
    outbox: str
    allowlist: frozenset[str]
    webhooks: dict[str, str]
    webhook_secrets: dict[str, str]
    max_attempts: int
    smtp: dict[str, object]
    connectors: dict[str, Any] = field(default_factory=dict)
    enrichment_keys: dict[str, str] = field(default_factory=dict, repr=False)


def egress_settings() -> EgressSettings:
    """Settings for the egress service only; the app never sees destination URLs, secrets or SMTP credentials."""
    allowlist = frozenset(host.strip().lower().rstrip(".") for host in os.environ.get("SOCIFY_EGRESS_ALLOWLIST", "").split(",") if host.strip())
    webhooks: dict[str, str] = {}
    for item in os.environ.get("SOCIFY_EGRESS_WEBHOOKS", "").split(","):
        if not item.strip():
            continue
        name, separator, url = item.strip().partition("=")
        if not separator or not name.strip() or not url.strip().startswith("https://"):
            raise RuntimeError("SOCIFY_EGRESS_WEBHOOKS must list name=https://... pairs separated by commas")
        webhooks[name.strip().lower()] = url.strip()
    secrets_by_name = {
        name: value for name in webhooks if (value := os.environ.get(f"SOCIFY_EGRESS_WEBHOOK_SECRET_{name.upper().replace('-', '_')}", "").strip())
    }
    max_attempts = bounded_setting("SOCIFY_EGRESS_MAX_ATTEMPTS", 8, 1, 50)
    tls = os.environ.get("SOCIFY_SMTP_TLS", "starttls").strip().lower()
    if tls not in {"starttls", "ssl"}:
        raise RuntimeError("SOCIFY_SMTP_TLS must be starttls or ssl; unencrypted SMTP is not supported")
    smtp: dict[str, object] = {
        "host": os.environ.get("SOCIFY_SMTP_HOST", "").strip().lower(),
        "port": bounded_setting("SOCIFY_SMTP_PORT", 465 if tls == "ssl" else 587, 1, 65535),
        "username": os.environ.get("SOCIFY_SMTP_USERNAME", ""),
        "password": os.environ.get("SOCIFY_SMTP_PASSWORD", ""),
        "sender": os.environ.get("SOCIFY_SMTP_FROM", "").strip(),
        "tls": tls,
    }
    return EgressSettings(
        outbox=os.environ.get("SOCIFY_OUTBOX_DATABASE", "/outbox/outbox.db"),
        allowlist=allowlist,
        webhooks=webhooks,
        webhook_secrets=secrets_by_name,
        max_attempts=max_attempts,
        smtp=smtp,
        connectors=connector_configs(),
        enrichment_keys=enrichment_keys(),
    )
