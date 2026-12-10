import importlib
from zoneinfo import ZoneInfoNotFoundError

import pytest


def test_cross_platform_modules_import_cleanly():
    for module_name in (
        "socify.analysis_sandbox",
        "socify.analysis_transport",
        "socify.autopsy_worker",
        "scripts.start_demo",
        "scripts.run_analysis_service",
        "scripts.start_codespace",
    ):
        imported = importlib.import_module(module_name)
        assert imported is not None


def test_ingestion_utc_fallback_when_system_tzdata_missing(monkeypatch):
    from datetime import UTC

    from socify import ingestion

    def missing_tz(key):
        raise ZoneInfoNotFoundError(key)

    monkeypatch.setattr(ingestion, "ZoneInfo", missing_tz)
    assert ingestion._resolve_timezone("UTC") is UTC
    assert ingestion._resolve_timezone("Etc/UTC") is UTC

    with pytest.raises(ZoneInfoNotFoundError):
        ingestion._resolve_timezone("Mars/Olympus")


@pytest.mark.parametrize("port", ["5000", "5123", None])
def test_the_windows_codespace_starter_listens_on_the_port_the_environment_settles(monkeypatch, port):
    import contextlib
    import sys

    import scripts.local_services
    import socify
    from scripts import start_codespace

    started = []

    class App:
        config: dict = {}

        def run(self, host, port):
            started.append((host, port))

    def settle(root):
        # The loader sets the port when it is unset (scripts.environment.load_environment); None stands for a loader
        # that does not, so the starter's own fallback, if it had one, would show.
        if port is not None:
            monkeypatch.setenv("SOCIFY_PORT", port)

    monkeypatch.delenv("SOCIFY_PORT", raising=False)
    monkeypatch.delenv("SOCIFY_HOST", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "argv", ["start_codespace"])
    monkeypatch.setattr(start_codespace, "load_environment", settle)
    monkeypatch.setattr(socify, "create_app", App)
    monkeypatch.setattr(scripts.local_services, "local_worker_services", lambda config: contextlib.nullcontext())
    monkeypatch.setattr(start_codespace.os, "chdir", lambda path: None)
    if port is None:
        # Never a port of its own, which could only disagree with the trusted host and the forwarded port.
        with pytest.raises(KeyError, match="SOCIFY_PORT"):
            start_codespace.main()
        assert started == []
    else:
        start_codespace.main()
        assert started == [("127.0.0.1", int(port))]
