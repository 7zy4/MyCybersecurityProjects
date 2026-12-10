import pytest


@pytest.mark.parametrize("value", ["production", "PRODUCTION", " Production "])
def test_development_environment_never_prepares_production_keys(monkeypatch, tmp_path, value):
    from scripts.environment import load_environment

    monkeypatch.setenv("SOCIFY_ENV", value)
    with pytest.raises(RuntimeError, match="Production requires"):
        load_environment(tmp_path)
    assert not (tmp_path / "instance").exists()


@pytest.mark.parametrize("value", ["production", "PRODUCTION", " Production "])
def test_development_server_never_starts_in_a_normalized_production_mode(monkeypatch, value):
    import run

    monkeypatch.setenv("SOCIFY_ENV", value)
    monkeypatch.setattr(run, "create_app", lambda: pytest.fail("Production must not start the development application"))
    with pytest.raises(RuntimeError, match="Use Gunicorn"):
        run.main()


@pytest.mark.parametrize("module", ["run_ai_worker", "run_autopsy_worker", "run_import_worker"])
@pytest.mark.parametrize("value", ["production", "PRODUCTION", " Production "])
def test_worker_entry_points_read_production_as_the_application_does(monkeypatch, module, value):
    """A worker under any spelling of production uses the environment it was given, as the web service does; it never
    reaches for the checkout's settings and stops with a message about keys."""
    import importlib
    import sys

    worker = importlib.import_module(f"scripts.{module}")
    monkeypatch.setenv("SOCIFY_ENV", value)
    monkeypatch.setattr(sys, "argv", [module, "--once"])
    monkeypatch.setattr(worker, "create_app", lambda: type("App", (), {"config": {"AI_PROVIDER": "offline"}})())
    # The stop request would install signal handlers in the test process; the loop itself is not under test.
    monkeypatch.setattr(worker, "StopRequest", lambda: type("Stop", (), {"install": lambda self: self})())
    served = []
    monkeypatch.setattr(worker, "serve", lambda *arguments: served.append(arguments))
    worker.main()
    assert len(served) == 1


@pytest.mark.parametrize("value", ["production", "PRODUCTION", " Production "])
def test_demonstration_data_is_never_seeded_in_production(monkeypatch, tmp_path, value):
    from socify.db import connect_path
    from socify.schema import ensure_schema
    from socify.seeding import _rule, _user, seed_demo_data

    connection = connect_path(str(tmp_path / "production.db"), True)
    try:
        ensure_schema(connection)
        monkeypatch.setenv("SOCIFY_ENV", value)
        with pytest.raises(RuntimeError, match="SOCIFY_ENV=production"):
            seed_demo_data(connection, "Synthetic-Only-Value-2026!")  # pragma: allowlist secret - never stored
        with pytest.raises(RuntimeError, match="SOCIFY_ENV=production"):
            _user(connection, "owner@example.test", "Owner", "admin", "SOC", "Synthetic-Only-Value-2026!")  # pragma: allowlist secret
        with pytest.raises(RuntimeError, match="SOCIFY_ENV=production"):
            _rule(connection, 1, "Synthetic rule", "", {}, {})
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0
    finally:
        connection.close()


# A mistyped number fell back to the default in silence, and SOCIFY_LOGIN_ATTEMPTS=0 blocked every
# sign-in while 0 turned other limits off. Now a value that is not a whole number within its bounds stops start-up, and
# 0 means "off" only where a limit may be off.


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SOCIFY_LOGIN_ATTEMPTS", "0"),
        ("SOCIFY_LOGIN_ATTEMPTS", "five"),
        ("SOCIFY_LOGIN_ATTEMPTS", "٥"),
        ("SOCIFY_LOGIN_WINDOW_SECONDS", "10"),
        ("SOCIFY_REAUTH_ATTEMPTS", "-1"),
        ("SOCIFY_SESSION_SECONDS", "1e4"),
        ("SOCIFY_TRUSTED_PROXIES", "9"),
        ("SOCIFY_INTAKE_GROUP_SECONDS", "999999"),
        ("SOCIFY_MAX_UPLOAD_BYTES", "12MB"),
        ("SOCIFY_SMTP_PORT", "70000"),
    ],
)
def test_an_invalid_number_stops_start_up_naming_the_variable(monkeypatch, name, value):
    from socify.config import build_config, egress_settings

    monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match=name):
        egress_settings() if name == "SOCIFY_SMTP_PORT" else build_config()


OPTIONAL_LIMITS = {
    "SOCIFY_LOGIN_IP_ATTEMPTS": "RATE_LIMIT_LOGIN_IP_ATTEMPTS",
    "SOCIFY_LOGIN_ACCOUNT_ATTEMPTS": "RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS",
    "SOCIFY_REGISTER_ATTEMPTS": "RATE_LIMIT_REGISTER_ATTEMPTS",
    "SOCIFY_SOURCE_KEY_ATTEMPTS": "RATE_LIMIT_SOURCE_KEY_ATTEMPTS",
    "SOCIFY_REAUTH_ATTEMPTS": "RATE_LIMIT_REAUTH_ATTEMPTS",
}


@pytest.mark.parametrize("name", list(OPTIONAL_LIMITS))
def test_zero_turns_an_optional_limit_off(monkeypatch, name):
    from socify.config import build_config

    monkeypatch.setenv(name, "0")
    assert build_config()[OPTIONAL_LIMITS[name]] == 0


def test_unset_and_empty_values_keep_the_defaults(monkeypatch):
    from socify.config import build_config

    monkeypatch.setenv("SOCIFY_LOGIN_ATTEMPTS", "")
    monkeypatch.delenv("SOCIFY_LOGIN_WINDOW_SECONDS", raising=False)
    monkeypatch.setenv("SOCIFY_TRUSTED_PROXIES", " 2 ")
    config = build_config()
    assert (config["RATE_LIMIT_LOGIN_ATTEMPTS"], config["RATE_LIMIT_LOGIN_WINDOW_SECONDS"], config["TRUSTED_PROXY_HOPS"]) == (5, 900, 2)


@pytest.mark.parametrize("value", ["prod", "staging", "developement", "live"])
def test_an_unknown_environment_name_stops_start_up(monkeypatch, value):
    from socify.config import build_config

    monkeypatch.setenv("SOCIFY_ENV", value)
    with pytest.raises(RuntimeError, match="SOCIFY_ENV must be development, production or test"):
        build_config()


@pytest.mark.parametrize("value", ["development", "test", " Development "])
def test_the_known_environment_names_start(monkeypatch, value):
    from socify.config import build_config

    monkeypatch.setenv("SOCIFY_ENV", value)
    assert build_config()["ENV_NAME"] == value.strip().lower()
