"""Every long-running service in the stack reports its health, and the ingress check needs no application code."""

import http.server
import json
import re
import subprocess  # nosec B404  # the health check script, with fixed arguments
import sys
import threading
from pathlib import Path

import pytest
import yaml

from scripts import healthcheck
from socify.worker_health import WORKER_NAMES

ROOT = Path(__file__).parents[2]
SCRIPT = ROOT / "scripts" / "healthcheck.py"
READY = "http://127.0.0.1:5000/health/ready"


def _stages() -> dict[str, str]:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    parts = re.split(r"^FROM\s+\S+\s+AS\s+(\S+)\s*$", text, flags=re.M)
    return {name: body for name, body in zip(parts[1::2], parts[2::2], strict=True)}


def _healthcheck(stage: str) -> list[str] | None:
    match = re.search(r"^HEALTHCHECK\s+(.*)$", _stages()[stage], flags=re.M)
    if match is None or match.group(1).strip() == "NONE":
        return None
    return json.loads(match.group(1).split(" CMD ", 1)[1])


@pytest.mark.parametrize("stage", ["runtime", "ingress"])
def test_http_services_expose_their_port_and_check_readiness(stage):
    assert re.search(r"^EXPOSE 5000$", _stages()[stage], flags=re.M), f"{stage} does not expose 5000"
    assert _healthcheck(stage) == ["python", "/app/scripts/healthcheck.py", "http", READY]


def test_ingress_carries_the_health_check_script_and_nothing_else_from_the_application():
    copies = re.findall(r"^COPY\s+(?:--\S+\s+)*(\S+)\s+(\S+)$", _stages()["ingress"], flags=re.M)
    assert ("scripts/healthcheck.py", "/app/scripts/healthcheck.py") in copies
    assert {source for source, _ in copies} == {"deploy/nginx.conf", "scripts/healthcheck.py"}


# Scripts for demonstrations, Codespaces, local development and the containerised test runner: never in an image.
DEVELOPMENT_SCRIPTS = {
    "analysis_image.py",
    "local_services.py",
    "prepare_codespace.py",
    "prepare_demo.py",
    "recover_demo.py",
    "run_demo.py",
    "run_tests_docker.ps1",
    "run_tests_docker.sh",
    "setup_devcontainer.sh",
    "start_analysis.sh",
    "start_codespace.py",
    "start_demo.py",
    "try_codespace.sh",
    "try_demo.sh",
}


def _copied_sources(stage: str) -> list[str]:
    sources = []
    for line in re.findall(r"^COPY\s+(.+)$", re.sub(r"\\\n\s*", " ", _stages()[stage]), flags=re.M):
        arguments = [argument for argument in line.split() if not argument.startswith("--")]
        sources.extend(arguments[:-1])
    return sources


def test_the_application_images_carry_no_ingress_configuration_or_operator_proxy_file():
    # deploy/ is the ingress's: it copies nginx.conf itself, and the trusted-proxy file is mounted into it at run time.
    assert not [source for source in _copied_sources("app") if source == "deploy" or source.startswith("deploy/")]
    assert "deploy/trusted-proxy.conf" in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()


def test_service_images_carry_the_operator_scripts_and_no_demo_development_or_test_scripts():
    sources = _copied_sources("app")
    shipped = {Path(source).name for source in sources if source.startswith("scripts/")}
    assert "scripts" not in sources and "run.py" not in sources
    on_disk = {path.name for path in (ROOT / "scripts").iterdir() if path.is_file()}
    assert not shipped & DEVELOPMENT_SCRIPTS
    # A new script is either shipped by name or named here as development-only, never copied by accident.
    assert shipped | DEVELOPMENT_SCRIPTS == on_disk
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    modules = set()
    for service in compose["services"].values():
        for command in (service.get("command") or [], (service.get("healthcheck") or {}).get("test") or []):
            if "-m" in command:
                modules.add(command[command.index("-m") + 1])
    assert {module.removeprefix("scripts.") + ".py" for module in modules if module.startswith("scripts.")} <= shipped
    for name in sorted(shipped):
        imported = re.findall(r"^\s*(?:from|import) scripts\.(\w+)", (ROOT / "scripts" / name).read_text(encoding="utf-8"), flags=re.M)
        assert {f"{module}.py" for module in imported} <= shipped, name


def test_every_compose_service_reports_health():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    unchecked = []
    for name, service in compose["services"].items():
        if service.get("restart") == "no":
            # A one-shot (the migration) reports through its exit status, which the services after it wait for.
            assert service.get("healthcheck") == {"disable": True}, name
            continue
        if "healthcheck" in service:
            assert not service["healthcheck"].get("disable"), name
            continue
        build = service.get("build") or {}
        target = build.get("target") if isinstance(build, dict) else None
        if target is None or _healthcheck(target) is None:
            unchecked.append(name)
    assert unchecked == []


def test_worker_choices_match_the_heartbeat_catalogue():
    assert healthcheck.WORKER_CHOICES == WORKER_NAMES


class _Ready(http.server.BaseHTTPRequestHandler):
    status = 200

    def do_GET(self):  # noqa: N802 - the http.server hook name
        self.send_response(type(self).status)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@pytest.fixture
def ready_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ready)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def _run_isolated(url: str) -> int:
    # -I: neither the repository nor the script's folder is importable, as in the ingress image, which has no SOCify code.
    return subprocess.run([sys.executable, "-I", str(SCRIPT), "http", url, "--timeout", "2"], timeout=20, check=False).returncode  # noqa: S603 # nosec B603


def test_http_check_runs_without_the_application_and_follows_the_answer(ready_server):
    url = f"http://127.0.0.1:{ready_server.server_address[1]}/health/ready"
    _Ready.status = 200
    assert _run_isolated(url) == 0
    _Ready.status = 503
    try:
        assert _run_isolated(url) == 1
    finally:
        _Ready.status = 200


@pytest.mark.parametrize("url", ["https://127.0.0.1:5000/health/ready", "http://example.com/health/ready", "http://user@127.0.0.1:5000/", "file:///etc/passwd"])
def test_http_check_refuses_anything_but_a_loopback_http_url(url):
    assert healthcheck.check_http(url, 1) is False


def test_http_check_reports_an_unreachable_service_as_unhealthy():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ready) as closed:
        port = closed.server_address[1]
    assert healthcheck.check_http(f"http://127.0.0.1:{port}/health/ready", 1) is False


@pytest.mark.parametrize("variable", ["http_proxy", "HTTP_PROXY"])
def test_http_check_never_goes_through_a_proxy_named_in_the_environment(ready_server, monkeypatch, variable):
    # Docker passes the client's proxy settings into every container; from the internal network the proxy is
    # unreachable, here a closed port, and no_proxy is not set, as on such a host.
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ready) as closed:
        unreachable = f"http://127.0.0.1:{closed.server_address[1]}"
    for name in ("http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, unreachable)
    _Ready.status = 200
    assert healthcheck.check_http(f"http://127.0.0.1:{ready_server.server_address[1]}/health/ready", 2) is True


# A step that reaches the network: apt, pip, the Playwright browser download and the npm registry fetch.
DOWNLOADS = re.compile(r"apt-get .*install|pip install|playwright install|fetch_axe_core\.py /")


def test_every_step_that_downloads_takes_the_optional_build_certificate():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    steps = [line for line in text.splitlines() if line.startswith("RUN ") and DOWNLOADS.search(line)]
    assert len(steps) >= 8
    for step in steps:
        # Behind a proxy that re-signs TLS, a step without the secret could not reach its source and the build fails.
        assert "--mount=type=secret,id=build_ca" in step and "/run/secrets/build_ca" in step, step
    playwright = next(step for step in steps if "playwright install" in step)
    # The browser download (Node) and its apt packages both trust it, and the temporary apt setting is removed.
    assert "NODE_EXTRA_CA_CERTS=/run/secrets/build_ca" in playwright and "Acquire::https::CaInfo" in playwright
    assert "rm -f /etc/apt/apt.conf.d/99-build-ca" in playwright
    assert "SSL_CERT_FILE=/run/secrets/build_ca" in next(step for step in steps if "fetch_axe_core.py /" in step)


def test_the_analysis_image_carries_no_data_outbox_or_backup_folder():
    # scripts/run_analysis_service.py refuses to start if any of them exists, so the image itself must not have them.
    assert "rm -rf /data /outbox /backups" in _stages()["analysis-base"]
