"""The documented TLS-proxy deployment is configured from .env, not hard-coded: Compose passes
SOCIFY_HTTPS, SOCIFY_TRUSTED_HOSTS and SOCIFY_TRUSTED_PROXIES through, production refuses plain HTTP unless the operator
allows it on purpose, and NGINX trusts X-Forwarded-For only from an operator-named proxy, never from the client."""

import json
import logging
import re
from pathlib import Path

import pytest
import yaml
from flask import Flask

from socify import require_secure_transport

ROOT = Path(__file__).parents[2]


def _compose(name: str = "docker-compose.yml") -> dict:
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))


def test_compose_takes_the_transport_settings_from_the_environment():
    environment = _compose()["services"]["socify"]["environment"]
    assert environment["SOCIFY_HTTPS"] == "${SOCIFY_HTTPS:-0}"
    assert environment["SOCIFY_ALLOW_PLAIN_HTTP"] == "${SOCIFY_ALLOW_PLAIN_HTTP:-0}"
    assert environment["SOCIFY_TRUSTED_HOSTS"] == "${SOCIFY_TRUSTED_HOSTS:-localhost,127.0.0.1}"
    assert environment["SOCIFY_TRUSTED_PROXIES"] == "${SOCIFY_TRUSTED_PROXIES:-1}"


def _app(**config) -> Flask:
    app = Flask(__name__)
    app.config.update({"ENV_NAME": "production", "SESSION_COOKIE_SECURE": False, "ALLOW_PLAIN_HTTP": False, **config})
    return app


def test_production_refuses_plain_http_unless_allowed_on_purpose(caplog):
    with pytest.raises(RuntimeError, match="SOCIFY_HTTPS=1 is required in production"):
        require_secure_transport(_app())
    with caplog.at_level(logging.WARNING, logger="socify"):
        require_secure_transport(_app(ALLOW_PLAIN_HTTP=True))
    assert "SOCIFY_ALLOW_PLAIN_HTTP=1" in caplog.text and "HSTS is off" in caplog.text
    caplog.clear()
    require_secure_transport(_app(SESSION_COOKIE_SECURE=True))
    require_secure_transport(_app(ENV_NAME="development"))
    assert caplog.text == ""
    # Only the web entry point checks it: the workers build the same configuration but serve no HTTP.
    assert "require_secure_transport(app)" in (ROOT / "app.py").read_text(encoding="utf-8")


def test_the_allowance_and_https_are_read_from_the_environment(monkeypatch):
    from socify.config import build_config

    monkeypatch.setenv("SOCIFY_HTTPS", "1")
    monkeypatch.setenv("SOCIFY_ALLOW_PLAIN_HTTP", "1")
    config = build_config()
    assert config["SESSION_COOKIE_SECURE"] is True and config["ALLOW_PLAIN_HTTP"] is True


def test_loopback_names_stay_trusted_beside_the_public_names(monkeypatch):
    from socify.config import build_config

    monkeypatch.delenv("CODESPACE_NAME", raising=False)
    monkeypatch.setenv("SOCIFY_TRUSTED_HOSTS", "soc.example.com")
    assert build_config()["TRUSTED_HOSTS"] == ["soc.example.com", "localhost", "127.0.0.1"]
    # The operator's order is kept and a name listed twice appears once.
    monkeypatch.setenv("SOCIFY_TRUSTED_HOSTS", "127.0.0.1, soc.example.com,localhost,soc.example.com")
    assert build_config()["TRUSTED_HOSTS"] == ["127.0.0.1", "soc.example.com", "localhost"]


def test_the_health_checks_pass_behind_a_tls_proxy_and_an_unlisted_host_is_refused(app, monkeypatch):
    # The documented TLS-proxy settings in production. The web service's and the ingress's health checks ask for
    # 127.0.0.1:5000, which NGINX passes on as the Host; users open the public name.
    from socify import create_app

    settings = {
        "SOCIFY_ENV": "production",
        "SOCIFY_SECRET_KEY": "s" * 48,
        "SOCIFY_CREDENTIAL_KEY": "c" * 48,
        "SOCIFY_HTTPS": "1",
        "SOCIFY_TRUSTED_HOSTS": "soc.example.com",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    for name in ("SOCIFY_ALLOW_PLAIN_HTTP", "CODESPACE_NAME"):
        monkeypatch.delenv(name, raising=False)
    client = create_app({"DATABASE": app.config["DATABASE"]}).test_client()
    for host, status in (("127.0.0.1:5000", 200), ("soc.example.com", 200), ("evil.example", 400)):
        assert client.get("/health/ready", base_url=f"http://{host}").status_code == status, host


def test_nginx_never_trusts_a_client_supplied_forwarded_for():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert "$http_x_forwarded_for" not in conf and "proxy_add_x_forwarded_for" not in conf
    # Every location that reaches the application states the peer address itself.
    assert conf.count("proxy_pass http://socify:5000;") == conf.count("proxy_set_header X-Forwarded-For $remote_addr;") == 7
    # The operator's trusted proxy, if any, comes from one include that is empty by default.
    assert re.search(r"^\s*include /app/deploy/trusted-proxy\.d/\*\.conf;$", conf, flags=re.M)
    assert "set_real_ip_from" not in conf


def test_the_trusted_proxy_files_name_one_proxy_and_are_off_by_default():
    example = (ROOT / "deploy" / "trusted-proxy.conf.example").read_text(encoding="utf-8")
    directives = [line for line in example.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert directives == ["set_real_ip_from 192.0.2.10;", "real_ip_header X-Forwarded-For;", "real_ip_recursive on;"]
    overlay = _compose("docker-compose.tls-proxy.yml")
    # A missing file is an error naming it, never a directory Docker creates in its place.
    assert overlay["services"]["ingress"]["volumes"] == [
        {
            "type": "bind",
            "source": "./deploy/trusted-proxy.conf",
            "target": "/app/deploy/trusted-proxy.d/trusted-proxy.conf",
            "read_only": True,
            "bind": {"create_host_path": False},
        }
    ]
    assert "ingress" in _compose()["services"] and "volumes" not in _compose()["services"]["ingress"]
    assert "deploy/trusted-proxy.conf" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()


def test_the_ai_network_is_internal_and_only_the_remote_model_overlay_opens_it():
    compose = _compose()
    # The AI worker holds the case database and the credential key: by default its one network has no route out.
    assert compose["services"]["ai-worker"]["networks"] == ["ai"]
    assert compose["networks"]["ai"] == {"internal": True}
    # Every network but egress (and the published ingress) is internal.
    assert {name for name, network in compose["networks"].items() if not (network or {}).get("internal")} == {"ingress", "egress"}
    # The opt-in for a remote HTTPS model or a model on the Docker host changes the ai network and nothing else.
    overlay = _compose("docker-compose.ai-remote.yml")
    assert overlay == {"networks": {"ai": {"internal": False}}}


@pytest.mark.documentation
def test_adding_or_removing_the_remote_model_overlay_says_to_recreate_the_ai_network():
    # The network's setting applies when it is created: on a stack that already ran with the ai profile, adding or
    # removing the overlay may keep the old network, so both the overlay and the guide say to take the stack down first.
    down = "docker compose -f docker-compose.yml -f docker-compose.ai-remote.yml --profile ai down"
    header = (ROOT / "docker-compose.ai-remote.yml").read_text(encoding="utf-8")
    assert down in header and "adding or removing this file" in header
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    section = operations.split("الفرز الذكي", 1)[1]
    paragraph = section[section.index("يُطبَّق إعداد شبكة `ai` حين تُنشأ") :]
    assert "أضفت الملف `docker-compose.ai-remote.yml` أو أزلته" in paragraph and down in paragraph[:1200]


def _nginx_location(conf: str, name: str) -> str:
    match = re.search(r"location " + re.escape(name) + r" \{(.*?)\n        \}", conf, flags=re.S)
    assert match, name
    return match.group(1)


def test_nginx_admits_the_two_large_uploads_only_on_their_own_paths():
    from socify.request_limits import LARGE_UPLOAD_LIMITS

    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert re.search(r"^    client_max_body_size 10m;$", conf, flags=re.M)
    for path, megabytes in (("/api/enrichment/kev", 17), ("/api/cases/import-capsule", 65)):
        block = _nginx_location(conf, f"= {path}")
        assert f"client_max_body_size {megabytes}m;" in block
        # NGINX's ceiling covers what the application itself accepts on that path, so the application decides.
        assert megabytes * 1024 * 1024 >= LARGE_UPLOAD_LIMITS[path]
        assert "proxy_request_buffering off;" in block and "proxy_set_header X-Forwarded-Proto $scheme;" in block


def test_nginx_reads_ordinary_bodies_whole_and_streams_only_the_two_large_uploads():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    general = _nginx_location(conf, "/")
    # A slow client is held by NGINX, not by one of the application's threads.
    assert "proxy_request_buffering on;" in general and "proxy_request_buffering off;" not in general
    for path in ("/api/enrichment/kev", "/api/cases/import-capsule"):
        assert "proxy_request_buffering off;" in _nginx_location(conf, f"= {path}")


def test_one_address_cannot_fill_the_ingress_tmp_with_slow_uploads():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    ingress = _compose()["services"]["ingress"]
    tmp = int(re.search(r"size=(\d+)m", ingress["tmpfs"][0]).group(1))
    body = int(re.search(r"^    client_max_body_size (\d+)m;$", conf, flags=re.M).group(1))
    # Only bodies too large for memory, or of unknown length, count against the address: small ones and requests without
    # a body never do, so people behind one office address keep working. The key is the address itself.
    peer = re.search(r'map "\$content_length:\$http_transfer_encoding" \$large_body_peer \{(.*?)\n    \}', conf, flags=re.S).group(1)
    small = [line.split('"')[1] for line in peer.splitlines() if line.strip().endswith('"";')]
    assert "default $binary_remote_addr;" in peer and "limit_conn_zone $large_body_peer zone=large_bodies:1m;" in conf
    for length, counted in ((None, False), (0, False), (9999, False), (59999, False), (64999, False), (65536, True), (10 * 1024 * 1024, True)):
        key = f"{'' if length is None else length}:"
        assert any(re.fullmatch(pattern[1:], key) for pattern in small) is not counted, length
    assert any(re.fullmatch(pattern[1:], ":chunked") for pattern in small) is False
    server = conf.split("    server {", 1)[1].split("        location", 1)[0]
    per_address = {int(re.search(r"limit_conn large_bodies (\d+);", server).group(1))}
    for location in ("= /api/enrichment/kev", "= /api/cases/import-capsule"):
        per_address.add(int(re.search(r"limit_conn large_bodies (\d+);", _nginx_location(conf, location)).group(1)))
    (limit,) = per_address
    assert limit * body < tmp and "limit_conn_status 429;" in conf and "error_page 429 /__ingress/429;" in conf
    # Signing in and registering take small bodies only, refused before they reach the tmpfs.
    auth = _nginx_location(conf, "~ ^/(login|register|api/auth/login|api/auth/register)$")
    assert "client_max_body_size 64k;" in auth and "proxy_set_header X-Forwarded-For $remote_addr;" in auth


def _locations(conf: str) -> dict[str, str]:
    return {match.group(1): match.group(2) for match in re.finditer(r"\n        location (.+?) \{(.*?)\n        \}", conf, flags=re.S)}


def test_every_location_that_reads_bodies_into_tmp_is_counted_and_the_totals_fit():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    ingress = _compose()["services"]["ingress"]
    tmp = int(re.search(r"size=(\d+)m", ingress["tmpfs"][0]).group(1))
    body = int(re.search(r"^    client_max_body_size (\d+)m;$", conf, flags=re.M).group(1))
    server = conf.split("    server {", 1)[1].split("        location", 1)[0]
    # Counted at the server level, so any location added later is counted too. A location that sets a limit_conn of its
    # own loses the server's, so it states both again; only the two streamed uploads replace them with their own.
    assert "limit_conn large_bodies 4;" in server
    buffered_total = int(re.search(r"limit_conn large_bodies_total (\d+);", server).group(1))
    for name, block in _locations(conf).items():
        if "proxy_pass" not in block:
            continue
        streamed = "proxy_request_buffering off;" in block
        if streamed:
            assert "limit_conn large_bodies 4;" in block and "limit_conn large_streams_total 2;" in block, name
        elif "limit_conn " in block:
            assert "limit_conn large_bodies 4;" in block and f"limit_conn large_bodies_total {buffered_total};" in block, name
    # The totals hold for every address together (an IPv6 network is a great many addresses): the bodies NGINX reads at
    # once fit in the ingress /tmp, and the streamed uploads leave most application threads free.
    assert "map $large_body_peer $large_body_any {" in conf
    assert "limit_conn_zone $large_body_any zone=large_bodies_total:1m;" in conf and "limit_conn_zone $large_body_any zone=large_streams_total:1m;" in conf
    assert buffered_total * body < tmp
    gunicorn = (ROOT / "gunicorn.conf.py").read_text(encoding="utf-8")
    workers = int(re.search(r'_setting\("SOCIFY_WORKERS", (\d+),', gunicorn).group(1))
    threads = int(re.search(r'_setting\("SOCIFY_THREADS", (\d+),', gunicorn).group(1))
    streams = int(re.search(r"limit_conn large_streams_total (\d+);", conf).group(1))
    # A slow reader of a download holds an application thread as a streamed upload does: together they leave at least two
    # threads for everyone else.
    downloads = int(re.search(r"limit_conn downloads_total (\d+);", conf).group(1))
    assert streams + downloads <= workers * threads - 2


def test_no_response_is_written_to_the_ingress_tmp_and_slow_readers_are_bounded():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    locations = _locations(conf)
    server = conf.split("    server {", 1)[1].split("        location", 1)[0]
    pages = [line.strip() for line in server.splitlines() if line.strip().startswith("error_page ")]
    for name, block in locations.items():
        if "proxy_pass" not in block:
            continue
        # A response is either relayed as it comes (the downloads hold decrypted evidence) or held in memory only: never
        # in the /tmp that request bodies need.
        assert "proxy_buffering off;" in block or "proxy_max_temp_file_size 0;" in block, name
        # A location with an error page of its own loses the server's, so it states every one again; only the answer
        # to 429 may differ.
        if "error_page " in block:
            own = [line.strip() for line in block.splitlines() if line.strip().startswith("error_page ")]
            assert [page for page in own if not page.startswith("error_page 429 ")] == [page for page in pages if not page.startswith("error_page 429 ")], name
    # Static files: buffered whole in memory (more than the largest file), counted in total, and told to retry when busy.
    static = locations["^~ /static/"]
    first = int(re.search(r"proxy_buffer_size (\d+)k;", static).group(1))
    count, size = (int(value) for value in re.search(r"proxy_buffers (\d+) (\d+)k;", static).groups())
    largest = max(path.stat().st_size for path in (ROOT / "static").rglob("*") if path.is_file())
    assert (first + count * size) * 1024 > largest
    assert "limit_conn static_total 64;" in static and "error_page 429 /__ingress/busy;" in static
    # The downloads: relayed unbuffered, at most four at once from all clients together, told to retry when busy.
    block = next(block for block in locations.values() if "downloads_total" in block)
    assert "limit_conn downloads_total 4;" in block and "error_page 429 /__ingress/busy;" in block
    # The totals are kept under one key for every request, never per address: behind an outer proxy everyone shares one.
    assert 'map $request_method $every_request {\n        default "all";\n    }' in conf
    for zone in ("static_total", "downloads_total"):
        assert f"limit_conn_zone $every_request zone={zone}:1m;" in conf


@pytest.mark.parametrize(
    ("path", "download"),
    [
        ("/api/cases/7/capsule", True),
        ("/api/cases/7/capsules/3/file/evidence/a.bin", True),
        ("/api/cases/7/imports/4/original", True),
        ("/api/cases/7/logs/export", True),
        ("/api/cases/7/reports/5/files/pdf", True),
        ("/api/cases/7/samples/2/download", True),
        ("/api/incidents/7/evidence/2/content", True),
        ("/api/incidents/7/report", True),
        ("/api/cases/7", False),
        ("/api/cases/7/reports/5", False),
        ("/api/incidents/7/evidence/2", False),
    ],
)
def test_the_download_location_takes_the_download_routes_and_nothing_else(app, path, download):
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    pattern = next(name for name, block in _locations(conf).items() if "downloads_total" in block)
    assert pattern.startswith("~ ")
    assert bool(re.search(pattern[2:], path)) is download
    # Each sample is a route the application serves, so the pattern follows the real paths.
    adapter = app.url_map.bind("localhost")
    adapter.match(path, method="GET")


def test_every_download_the_application_serves_goes_through_the_download_location(app):
    import inspect

    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    pattern = next(name for name, block in _locations(conf).items() if "downloads_total" in block)[2:]
    samples = {"int": "7", "path": "evidence/a.bin"}
    downloads = []
    for rule in app.url_map.iter_rules():
        # A view that names its answer as an attachment is a download, however its path reads.
        if "attachment_disposition(" not in inspect.getsource(inspect.unwrap(app.view_functions[rule.endpoint])):
            continue
        path = re.sub(r"<(?:(\w+):)?\w+>", lambda match: samples.get(match.group(1) or "", "pdf"), rule.rule)
        downloads.append(path)
        assert re.search(pattern, path), rule.rule
    assert len(downloads) >= 8, downloads


def test_nginx_refuses_a_signed_alert_batch_larger_than_the_application_takes():
    from socify.intake import MAX_BODY

    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    block = _nginx_location(conf, "~ ^/api/intake/[0-9]+/alerts$")
    assert "client_max_body_size 1m;" in block and MAX_BODY == 1024 * 1024
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in block and "proxy_request_buffering on;" in block
    # The location's pattern takes the alert batch path of any integration, and nothing else of the intake API.
    assert re.match(r"^/api/intake/[0-9]+/alerts$", "/api/intake/12/alerts") and not re.match(r"^/api/intake/[0-9]+/alerts$", "/api/intake/integrations")


def test_the_ingress_has_room_for_the_bodies_it_reads_and_the_comment_states_the_arithmetic():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    ingress = _compose()["services"]["ingress"]
    mount, options = ingress["tmpfs"][0].split(":", 1)
    assert mount.strip("/") == "tmp"
    tmp = int(re.fullmatch(r"size=(\d+)m,noexec,nosuid,nodev", options).group(1))
    memory = int(re.fullmatch(r"(\d+)m", ingress["mem_limit"]).group(1))
    connections = int(re.search(r"^events \{ worker_connections (\d+); \}$", conf, flags=re.M).group(1))
    buffer_kib = int(re.search(r"^    client_body_buffer_size (\d+)k;$", conf, flags=re.M).group(1))
    body = int(re.search(r"^    client_max_body_size (\d+)m;$", conf, flags=re.M).group(1))
    buffers = connections * buffer_kib // 1024
    # The static files sent at once, each with up to 512 KiB of response buffers and as much again for compression.
    static_location = _nginx_location(conf, "^~ /static/")
    static_total = int(re.search(r"limit_conn static_total (\d+);", static_location).group(1))
    first = int(re.search(r"proxy_buffer_size (\d+)k;", static_location).group(1))
    count, size = (int(value) for value in re.search(r"proxy_buffers (\d+) (\d+)k;", static_location).groups())
    assert first + count * size <= 512
    static = static_total
    # Six bodies at the general limit fit in /tmp at once, and the memory limit covers that tmpfs (its pages count against
    # the container), the in-memory buffer of every connection, the static responses and NGINX itself.
    assert tmp // body == 6 and memory == tmp + buffers + static + 64
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = text.split("\n  ingress:\n", 1)[1].split("    tmpfs:\n", 1)[0]
    comment = " ".join(line.strip().removeprefix("# ") for line in block.splitlines() if line.strip().startswith("#"))
    assert f"up to {buffer_kib} KiB in memory" in comment
    assert f"A {tmp} MiB /tmp holds six bodies at the general {body} MiB limit at once." in comment
    assert (
        f"{memory} MiB = {tmp} MiB of /tmp + {buffers} MiB of in-memory body buffers ({connections} connections x {buffer_kib} KiB) "
        f"+ {static} MiB for static files ({static_total} at once x 1 MiB) + 64 MiB" in comment
    )


def test_nginx_answers_its_own_errors_as_json_with_the_application_headers():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert "error_page 413 /__ingress/413;" in conf and "error_page 500 502 503 504 /__ingress/unavailable;" in conf
    assert "error_page 429 /__ingress/429;" in conf
    # A request NGINX cannot read (malformed, timed out, a URI or headers too long) is answered the same way, never with
    # NGINX's own HTML page.
    assert "error_page 400 408 414 431 494 /__ingress/400;" in conf
    answers = (
        ("/__ingress/400", 400, "BAD_REQUEST"),
        ("/__ingress/413", 413, "UPLOAD_TOO_LARGE"),
        ("/__ingress/429", 429, "TOO_MANY_UPLOADS"),
        ("/__ingress/busy", 429, "TOO_MANY_DOWNLOADS"),
        ("/__ingress/unavailable", 503, "SERVICE_UNAVAILABLE"),
    )
    for name, status, code in answers:
        block = _nginx_location(conf, f"= {name}")
        assert "internal;" in block and "default_type application/json;" in block
        assert f'return {status} \'{{"error":{{"code":"{code}"' in block
    isolation = ("Cross-Origin-Opener-Policy same-origin", "Cross-Origin-Resource-Policy same-origin", "Cross-Origin-Embedder-Policy require-corp")
    for location in ("= /__ingress/400", "= /__ingress/413", "= /__ingress/429", "= /__ingress/busy", "= /__ingress/unavailable", "^~ /health/metrics"):
        block = _nginx_location(conf, location)
        for header in ("X-Content-Type-Options nosniff", "X-Frame-Options DENY", "Referrer-Policy no-referrer", "Cache-Control no-store", *isolation):
            assert f"add_header {header} always;" in block
        assert 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;' in block
        # A return of an error status without a body sends NGINX's own HTML page, whatever default_type says.
        assert re.search(r"return \d{3} '\{\"error\":\{\"code\":\"[A-Z_]+\",\"message\":\"[^\"]+\"\}\}';", block), location
        assert "X-Correlation-ID" not in block and "Strict-Transport-Security" not in block
    metrics = _nginx_location(conf, "^~ /health/metrics")
    assert "default_type application/json;" in metrics and """return 404 '{"error":{"code":"NOT_FOUND",""" in metrics
    # The comment over these answers says which of the application's headers they do not carry, and why.
    comment = conf[conf.index("# Answers NGINX writes itself") : conf.index("error_page 400 408 414 431 494 /__ingress/400;")]
    assert "no X-Correlation-ID" in comment and "no Strict-Transport-Security" in comment
    assert "the headers the application would have sent" not in conf
    # The container job asks the real NGINX for the metrics path and checks the status, the type and the body.
    workflow = (ROOT / ".github" / "workflows" / "enterprise-quality.yml").read_text(encoding="utf-8")
    assert "http://127.0.0.1:5000/health/metrics" in workflow and "= '404 application/json'" in workflow


def test_nginx_waits_as_long_as_the_largest_analysis_budget():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    read = int(re.search(r"^    proxy_read_timeout (\d+)s;$", conf, flags=re.M).group(1))
    # gunicorn.conf.py bounds the worker timeout by SOCIFY_REQUEST_TIMEOUT (at most 900 s) and the analysis budget (at
    # most 600 s plus 15 s for the answer), so NGINX outlasts the larger of the two.
    assert read > 900
    assert "proxy_read_timeout 75s;" not in _nginx_location(conf, "/")
    for directive in ("client_header_timeout 15s;", "keepalive_timeout 15s;"):
        assert directive in conf


def test_every_service_rotates_its_container_log():
    services = _compose()["services"]
    for name, service in services.items():
        assert service.get("logging") == {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}, name


def test_every_ci_job_has_a_time_limit_and_documentation_pushes_are_still_checked():
    workflows = {path.name: yaml.safe_load(path.read_text(encoding="utf-8")) for path in (ROOT / ".github" / "workflows").glob("*.yml")}
    for name, workflow in workflows.items():
        for job, definition in workflow["jobs"].items():
            assert 1 <= int(definition.get("timeout-minutes", 0)) <= 120, f"{name}:{job}"
    # PyYAML reads the bare key "on" as true.
    quality, documentation = workflows["enterprise-quality.yml"], workflows["documentation.yml"]
    assert set(quality[True]["push"]["paths-ignore"]) == set(documentation[True]["push"]["paths"]) == {"**.md", "docs/**"}
    steps = [step.get("run", "") for step in documentation["jobs"]["documentation"]["steps"]]
    # The documentation job runs every test that reads a published document, chosen by marker, so a documentation push
    # that breaks one is caught at once (test_every_test_that_reads_a_document_runs_in_the_documentation_job).
    assert "python -m pytest -q -m documentation tests" in steps
    assert "git diff --exit-code docs/api/openapi.yaml" in steps
    # The container job also starts the optional services, and checks the remote-model overlay as Compose reads it.
    modes = {entry["mode"]: entry["compose"] for entry in quality["jobs"]["container"]["strategy"]["matrix"]["include"]}
    assert modes["profiles"] == "--profile egress --profile ai"
    container_steps = " ".join(step.get("run", "") for step in quality["jobs"]["container"]["steps"])
    assert "-f docker-compose.ai-remote.yml --profile ai config --quiet" in container_steps


# A test reads a published document when it joins "docs" into a path (or walks that folder), names one of the documents
# at the root, or lists the Markdown files of a folder.
DOCUMENT_READ = re.compile(
    r'"docs"\s*[/)]|Path\("docs/|"(?:README(?:\.en)?|CHANGELOG|CONTRIBUTING|SECURITY|CODE_OF_CONDUCT|THIRD_PARTY_NOTICES)\.md"|\.r?glob\("\*\.md"\)'
)


def _marked(decorators) -> bool:
    import ast

    return any(isinstance(node, ast.Attribute) and node.attr == "documentation" for decorator in decorators for node in ast.walk(decorator))


def test_every_test_that_reads_a_document_runs_in_the_documentation_job():
    import ast

    unmarked = []
    for path in sorted((ROOT / "tests").rglob("test_*.py")):
        if "e2e" in path.parts:
            continue
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        module_marked = any(
            isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "pytestmark" for target in node.targets)
            and _marked([node.value])
            for node in tree.body
        )
        for node in ast.walk(tree):
            reads = isinstance(node, ast.FunctionDef) and node.name.startswith("test_") and DOCUMENT_READ.search(ast.get_source_segment(source, node) or "")
            if reads and not (module_marked or _marked(node.decorator_list)):
                unmarked.append(f"{path.relative_to(ROOT).as_posix()}::{node.name}")
    assert unmarked == [], unmarked


BROWSER_MODE = ["-m", "e2e", "-n", "4", "--dist", "loadscope", "-o", "testpaths=tests/e2e"]


@pytest.mark.parametrize(
    "arguments",
    [
        ["-k", "containment"],
        ["tests/e2e/test_containment_panel.py", "-x"],
        # Paths the runner once mistook for none (so it added the whole suite): pytest decides what a path is.
        ["./tests/e2e/test_containment_panel.py"],
        ["/work/tests/e2e/test_containment_panel.py::test_x"],
        ["--deselect", "tests/e2e/test_containment_panel.py::test_x"],
    ],
)
def test_the_browser_mode_of_the_test_runner_runs_a_given_path_alone(arguments):
    import os
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    environment = {**os.environ, "SOCIFY_TESTS_SHOW_ARGS": "1", "SOCIFY_E2E_WORKERS": "4"}
    # A fixed command running this repository's own script; it only prints the arguments it built.
    shown = subprocess.run([bash, "scripts/run_tests_docker.sh", "e2e", *arguments], cwd=ROOT, capture_output=True, text=True, check=True, env=environment)  # noqa: S603
    assert shown.stdout.splitlines() == [*BROWSER_MODE, *arguments]


def test_testpaths_names_the_browser_suite_only_when_no_path_is_given():
    import subprocess
    import sys

    # What the runner relies on: pytest collects testpaths only when the command line names no path of its own.
    command = [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "-m", "e2e or not e2e", "-o", "testpaths=tests/e2e"]
    # A fixed command running pytest on this repository's own tests.
    collected = subprocess.run([*command, "./tests/unit/test_release_version.py"], cwd=ROOT, capture_output=True, text=True, check=False)  # noqa: S603
    ids = [line for line in collected.stdout.splitlines() if "::" in line]
    assert ids and all(line.startswith("tests/unit/test_release_version.py::") for line in ids), collected.stdout


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (["e2e", "tests\\e2e\\test_containment_panel.py", "-x"], [*BROWSER_MODE, "tests/e2e/test_containment_panel.py", "-x"]),
        (["e2e", ".\\tests\\e2e\\test_x.py::test_y"], [*BROWSER_MODE, "tests/e2e/test_x.py::test_y"]),
        (["fast", "tests\\unit\\test_domain.py", "-k", "a\\b"], ["tests/unit/test_domain.py", "-k", "a\\b"]),
    ],
)
def test_the_windows_runner_passes_paths_typed_the_windows_way_with_forward_slashes(arguments, expected):
    import os
    import shutil
    import subprocess

    shell = shutil.which("pwsh") or shutil.which("powershell")
    if shell is None:
        # The quality job in CI requires PowerShell (SOCIFY_TESTS_REQUIRE_POWERSHELL=1), so there a missing shell fails;
        # the Linux test image has none, so a local container run skips these three.
        if os.environ.get("SOCIFY_TESTS_REQUIRE_POWERSHELL") == "1":
            pytest.fail("SOCIFY_TESTS_REQUIRE_POWERSHELL=1 but neither pwsh nor powershell is installed")
        pytest.skip("PowerShell is not installed (the CI quality job runs these cases)")
    environment = {**os.environ, "SOCIFY_TESTS_SHOW_ARGS": "1", "SOCIFY_E2E_WORKERS": "4"}
    # A fixed command running this repository's own script; it only prints the arguments it built.
    shown = subprocess.run(  # noqa: S603
        [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/run_tests_docker.ps1", *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        env=environment,
    )
    assert shown.stdout.splitlines() == expected


# Stand-ins for docker and python: every call is logged, every call writes a progress line to stderr as compose does,
# "ps" names a container, "exec" (pytest) ends with status 3, and the snapshot step leaves an empty file.
_FAKE_DOCKER = """import os, sys
with open(os.environ["FAKE_DOCKER_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(sys.argv[1:]) + "\\n")
print("progress", file=sys.stderr)
if sys.argv[1:2] == ["cp"]:
    sys.stdin.buffer.read()
elif "ps" in sys.argv:
    print("fake-container")
elif "exec" in sys.argv:
    sys.exit(3)
"""
_FAKE_PYTHON = "import sys\nopen(sys.argv[-1], 'wb').close()\n"


def _launcher(directory: Path, name: str, script: Path) -> None:
    import os
    import sys

    if os.name == "nt":
        (directory / f"{name}.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        launcher = directory / name
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        launcher.chmod(0o755)


def test_the_windows_runner_cleans_up_and_returns_pytests_status_when_compose_writes_to_stderr(tmp_path):
    import os
    import shutil
    import subprocess

    shells = [shell for shell in (shutil.which("powershell"), shutil.which("pwsh")) if shell]
    if not shells:
        if os.environ.get("SOCIFY_TESTS_REQUIRE_POWERSHELL") == "1":
            pytest.fail("SOCIFY_TESTS_REQUIRE_POWERSHELL=1 but neither pwsh nor powershell is installed")
        pytest.skip("PowerShell is not installed (the CI quality job runs this case)")
    fakes = tmp_path / "bin"
    fakes.mkdir()
    (tmp_path / "docker.py").write_text(_FAKE_DOCKER, encoding="utf-8")
    (tmp_path / "python.py").write_text(_FAKE_PYTHON, encoding="utf-8")
    _launcher(fakes, "docker", tmp_path / "docker.py")
    _launcher(fakes, "python", tmp_path / "python.py")
    # Windows PowerShell 5.1 is the shell that turned the clean-up's stderr into a terminating error; pwsh runs it too.
    for shell in shells:
        temporary = tmp_path / f"temp-{Path(shell).stem}"
        temporary.mkdir()
        log = tmp_path / f"docker-{Path(shell).stem}.log"
        environment = {k: v for k, v in os.environ.items() if k != "SOCIFY_TESTS_SHOW_ARGS"}
        environment.update(
            PATH=f"{fakes}{os.pathsep}{os.environ['PATH']}", FAKE_DOCKER_LOG=str(log), TEMP=str(temporary), TMP=str(temporary), TMPDIR=str(temporary)
        )
        # A fixed command running this repository's own script against the stand-ins above; nothing real is started.
        ran = subprocess.run(  # noqa: S603
            [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/run_tests_docker.ps1", "fast", "tests/unit/test_domain.py"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            env=environment,
            timeout=120,
        )
        assert ran.returncode == 3, (shell, ran.stdout, ran.stderr)
        assert (
            log.read_text(encoding="utf-8").splitlines()[-1] == "compose --project-name socify-test -f docker-compose.test.yml down --volumes --remove-orphans"
        )
        assert "NativeCommandError" not in ran.stderr
        assert not list(temporary.iterdir()), "the snapshot directory was left behind"


def _fake_tools(tmp_path: Path) -> Path:
    fakes = tmp_path / "bin"
    fakes.mkdir()
    (tmp_path / "docker.py").write_text(_FAKE_DOCKER, encoding="utf-8")
    (tmp_path / "python.py").write_text(_FAKE_PYTHON, encoding="utf-8")
    _launcher(fakes, "docker", tmp_path / "docker.py")
    _launcher(fakes, "python", tmp_path / "python.py")
    return fakes


def test_the_windows_runner_leaves_the_session_as_it_found_it_and_builds_with_a_named_ca_bundle(tmp_path):
    import base64
    import os
    import shutil
    import subprocess

    shells = [shell for shell in (shutil.which("powershell"), shutil.which("pwsh")) if shell]
    if not shells:
        if os.environ.get("SOCIFY_TESTS_REQUIRE_POWERSHELL") == "1":
            pytest.fail("SOCIFY_TESTS_REQUIRE_POWERSHELL=1 but neither pwsh nor powershell is installed")
        pytest.skip("PowerShell is not installed (the CI quality job runs this case)")
    fakes = _fake_tools(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    script = ROOT / "scripts" / "run_tests_docker.ps1"
    # Run inside one session, as from a prompt: whatever the script leaves set, the commands after it see.
    command = (
        f"Set-Location -LiteralPath '{elsewhere}'; & '{script}' fast tests/unit/test_domain.py; "
        'Write-Output "status=$LASTEXITCODE"; Write-Output "location=$((Get-Location).Path)"; Write-Output "project=$env:COMPOSE_PROJECT_NAME"'
    )
    # Encoded, so no shell between this process and PowerShell rewrites its quotes.
    encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
    for shell in shells:
        for bundle in (None, str(tmp_path / "trusted-ca-bundle.pem")):
            log = tmp_path / f"docker-{Path(shell).stem}-{bundle is not None}.log"
            environment = {k: v for k, v in os.environ.items() if k not in {"SOCIFY_TESTS_SHOW_ARGS", "COMPOSE_PROJECT_NAME", "SOCIFY_BUILD_CA"}}
            environment.update(PATH=f"{fakes}{os.pathsep}{os.environ['PATH']}", FAKE_DOCKER_LOG=str(log))
            if bundle is not None:
                environment["SOCIFY_BUILD_CA"] = bundle
            # A fixed command running this repository's own script against stand-ins for docker and python.
            ran = subprocess.run(  # noqa: S603
                [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                capture_output=True,
                text=True,
                check=False,
                env=environment,
                timeout=120,
            )
            shown = ran.stdout.splitlines()
            assert shown[-3:] == ["status=3", f"location={elsewhere}", "project="], (shell, ran.stdout, ran.stderr)
            files = "-f docker-compose.test.yml" + (" -f docker-compose.test.build-ca.yml" if bundle else "")
            calls = [line for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("compose ")]
            assert calls and all(line.startswith(f"compose --project-name socify-test {files} ") for line in calls), calls


@pytest.mark.parametrize("bundle", [False, True])
def test_the_runner_builds_the_test_images_with_the_ca_bundle_socify_build_ca_names(tmp_path, bundle):
    import os
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None or os.name == "nt":
        pytest.skip("runs the Bash runner on Linux (the test image and CI)")
    fakes = _fake_tools(tmp_path)
    log = tmp_path / "docker.log"
    environment = {k: v for k, v in os.environ.items() if k not in {"SOCIFY_TESTS_SHOW_ARGS", "SOCIFY_BUILD_CA"}}
    environment.update(PATH=f"{fakes}{os.pathsep}{os.environ['PATH']}", FAKE_DOCKER_LOG=str(log), TMPDIR=str(tmp_path))
    if bundle:
        environment["SOCIFY_BUILD_CA"] = str(tmp_path / "trusted-ca-bundle.pem")
    # A fixed command running this repository's own script against stand-ins for docker and python.
    command = [bash, "scripts/run_tests_docker.sh", "fast", "tests/unit/test_domain.py"]
    ran = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False, env=environment)  # noqa: S603
    assert ran.returncode == 3, ran.stderr
    files = "-f docker-compose.test.yml" + (" -f docker-compose.test.build-ca.yml" if bundle else "")
    calls = [line for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("compose ")]
    assert calls[0] == f"compose {files} build --quiet" and calls[-1] == f"compose {files} down --volumes --remove-orphans"
    assert all(line.startswith(f"compose {files} ") for line in calls), calls


@pytest.mark.documentation
def test_the_build_ca_overlays_give_every_built_image_the_secret():
    for stack, overlay in (("docker-compose.yml", "docker-compose.build-ca.yml"), ("docker-compose.test.yml", "docker-compose.test.build-ca.yml")):
        built = {name for name, service in _compose(stack)["services"].items() if "build" in service}
        added = _compose(overlay)
        assert {name for name, service in added["services"].items() if service == {"build": {"secrets": ["build_ca"]}}} == built, overlay
        assert set(added) == {"services", "secrets"}
        assert added["secrets"] == {"build_ca": {"file": "${SOCIFY_BUILD_CA:?set SOCIFY_BUILD_CA to the path of the CA bundle}"}}
    # The Dockerfile's download steps read the secret by this id.
    assert "--mount=type=secret,id=build_ca" in (ROOT / "Dockerfile").read_text(encoding="utf-8")
    # The guide gives the Compose form first and says the test runners read the same variable.
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    section = operations.split("## شهادة بناء مؤسسية", 1)[1].split("\n## ", 1)[0]
    assert "docker compose -f docker-compose.yml -f docker-compose.build-ca.yml build" in section
    assert section.index("docker-compose.build-ca.yml build") < section.index("docker build --secret id=build_ca")
    assert "`docker-compose.test.build-ca.yml`" in section and "`scripts/run_tests_docker.sh`" in section
    # The contributor guide sends someone behind a re-signing proxy to the same variable before the test runner.
    assert "`SOCIFY_BUILD_CA`" in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")


def _seconds(value: str) -> int:
    return int(re.fullmatch(r"(\d+)s", value).group(1))


def _default(environment: dict, name: str) -> int:
    return int(re.fullmatch(r"\$\{" + name + r":-(\d+)\}", environment[name]).group(1))


@pytest.mark.documentation
def test_each_worker_has_time_to_finish_the_job_it_holds_before_it_is_killed():
    services = _compose()["services"]
    margin = 20
    # The model call (one deadline for the whole exchange), and a report waiting for the analysis service (its budget
    # plus 5 s for the answer, socify/analysis_transport.py).
    ai = services["ai-worker"]
    assert _seconds(ai["stop_grace_period"]) >= _default(ai["environment"], "SOCIFY_AI_TIMEOUT_SECONDS") + margin
    case_worker = services["autopsy-worker"]
    assert _seconds(case_worker["stop_grace_period"]) >= _default(case_worker["environment"], "SOCIFY_ANALYSIS_TIMEOUT_SECONDS") + 5 + margin
    # A containment order: up to three connector calls of up to 20 s each (scripts/run_egress_worker.py).
    assert _seconds(services["egress"]["stop_grace_period"]) >= 3 * 20 + margin
    # A backup run has no fixed bound; five minutes covers a large database, and the docs say what happens past it.
    assert _seconds(services["backup"]["stop_grace_period"]) >= 300
    # The rule for a raised budget is written where operators look for it, with the numbers the file holds.
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    for name in ("ai-worker", "autopsy-worker", "egress", "backup"):
        assert f"{_seconds(services[name]['stop_grace_period'])} ثانية لـ`{name}`" in operations, name
    assert "فارفع مهلة إيقاف الخدمة معها" in operations


def test_the_quality_job_requires_powershell_so_the_windows_runner_cases_never_skip_there():
    quality = yaml.safe_load((ROOT / ".github" / "workflows" / "enterprise-quality.yml").read_text(encoding="utf-8"))["jobs"]["quality"]
    pytest_steps = [step for step in quality["steps"] if step.get("run", "").startswith("python -m pytest")]
    assert pytest_steps and all(step.get("env", {}).get("SOCIFY_TESTS_REQUIRE_POWERSHELL") == "1" for step in pytest_steps)


HARDENING = {"read_only": True, "init": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}


def test_the_migrate_service_runs_once_alone_before_anything_opens_the_database():
    services = _compose()["services"]
    migrate = services["migrate"]
    for key, value in HARDENING.items():
        assert migrate[key] == value, key
    assert {"mem_limit", "cpus", "pids_limit", "logging"} <= set(migrate)
    assert migrate["tmpfs"][0].endswith(",noexec,nosuid,nodev")
    # The migration sorts in memory, never in /tmp: it gets the memory the web service's start-up migration has, and
    # only a small /tmp.
    assert re.search(r'^\s*connection\.execute\("PRAGMA temp_store = MEMORY"\)$', (ROOT / "socify" / "db.py").read_text(encoding="utf-8"), flags=re.M)
    assert migrate["mem_limit"] == services["socify"]["mem_limit"]
    assert len(migrate["tmpfs"]) == 1 and migrate["tmpfs"][0].split(":", 1)[1] == "size=16m,noexec,nosuid,nodev"
    # It needs neither key nor network, creates the database on the first start and never restarts on its own.
    assert migrate["environment"] == {"SOCIFY_DATABASE": "/data/socify.db"}
    assert migrate["command"] == ["python", "-m", "scripts.migrate", "--create"]
    assert migrate["network_mode"] == "none" and "networks" not in migrate
    assert migrate["restart"] == "no" and migrate["healthcheck"] == {"disable": True}
    assert migrate["image"] == services["socify"]["image"] and migrate["volumes"] == ["socify-data:/data"]
    assert services["socify"]["depends_on"]["migrate"] == {"condition": "service_completed_successfully"}

    # Every other service that opens the case database waits for the migration, directly or through another service.
    def waits_for_migrate(name: str, seen: frozenset = frozenset()) -> bool:
        needs = services[name].get("depends_on") or {}
        return "migrate" in needs or any(waits_for_migrate(other, seen | {name}) for other in needs if other not in seen)

    users = [
        name for name, service in services.items() if name != "migrate" and any(volume.startswith("socify-data:") for volume in service.get("volumes", []))
    ]
    assert users and all(waits_for_migrate(name) for name in users), users


def _slow_transfer_totals() -> int:
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    return sum(
        max(int(value) for value in re.findall(rf"^\s*limit_conn {zone} (\d+);$", conf, flags=re.M)) for zone in ("downloads_total", "large_streams_total")
    )


@pytest.mark.parametrize(("workers", "threads", "warned"), [(None, None, False), ("1", None, True), ("1", "8", False), ("2", "3", True), ("4", "2", False)])
def test_gunicorn_warns_at_start_when_slow_transfers_could_hold_every_thread(monkeypatch, workers, threads, warned):
    import runpy

    for name, value in (("SOCIFY_WORKERS", workers), ("SOCIFY_THREADS", threads)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    settings = runpy.run_path(str(ROOT / "gunicorn.conf.py"))
    # The threshold is the ingress totals plus two threads for everything else, read from the NGINX configuration.
    assert settings["SLOW_TRANSFER_THREADS"] == _slow_transfer_totals() + 2 == 8
    lines = []
    settings["on_starting"](type("Server", (), {"log": type("Log", (), {"warning": staticmethod(lambda text, *values: lines.append(text % values))})})())
    assert bool(lines) is warned
    if warned:
        assert "SOCIFY_WORKERS x SOCIFY_THREADS" in lines[0] and "downloads_total and large_streams_total" in lines[0]


@pytest.mark.parametrize(
    ("workers", "threads", "pids_max", "warned"),
    [
        (None, None, "128", None),
        ("2", "59", "128", None),
        ("4", "29", "128", None),
        ("8", "14", "128", None),
        ("2", "60", "128", (130, 128)),
        ("4", "32", "128", (140, 128)),
        ("16", "8", "128\n", (152, 128)),
        ("4", "32", "max", None),
        ("4", "32", None, None),
    ],
)
def test_gunicorn_warns_at_start_when_its_threads_would_pass_the_container_process_limit(monkeypatch, tmp_path, workers, threads, pids_max, warned):
    import runpy

    for name, value in (("SOCIFY_WORKERS", workers), ("SOCIFY_THREADS", threads)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    settings = runpy.run_path(str(ROOT / "gunicorn.conf.py"))
    limit_file = tmp_path / "pids.max"
    if pids_max is not None:
        limit_file.write_text(pids_max, encoding="ascii")
    settings["on_starting"].__globals__["PIDS_MAX"] = str(limit_file)
    lines = []
    settings["on_starting"](type("Server", (), {"log": type("Log", (), {"warning": staticmethod(lambda text, *values: lines.append(text % values))})})())
    limit_lines = [line for line in lines if "process limit" in line]
    if warned is None:
        assert limit_lines == []
    else:
        assert limit_lines == [
            f"SOCIFY_WORKERS x (SOCIFY_THREADS + 1) + 8 is {warned[0]}, above the container's process limit of {warned[1]} (pids_limit): "
            "under load the service cannot start a thread and requests fail; lower the two settings or raise pids_limit (docs/operations.md)"
        ]


def test_the_web_service_process_limit_holds_the_default_workers_and_threads():
    gunicorn = (ROOT / "gunicorn.conf.py").read_text(encoding="utf-8")
    workers = int(re.search(r'_setting\("SOCIFY_WORKERS", (\d+),', gunicorn).group(1))
    threads = int(re.search(r'_setting\("SOCIFY_THREADS", (\d+),', gunicorn).group(1))
    web = _compose()["services"]["socify"]
    assert workers * (threads + 1) + 8 <= int(web["pids_limit"])
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "SOCIFY_WORKERS x (SOCIFY_THREADS + 1) + 8 must not exceed it" in compose.split("pids_limit: 128", 1)[0].rsplit("cpus: 2", 1)[1]


@pytest.mark.documentation
def test_the_documents_tie_the_thread_count_to_the_ingress_totals():
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    streams = conf[: conf.index("zone=large_streams_total")]
    downloads = conf[conf.index("# Downloads:") : conf.index("limit_conn downloads_total")]
    assert "SOCIFY_WORKERS x SOCIFY_THREADS" in streams[-700:] and "8 or more" in downloads
    row = next(line for line in (ROOT / "docs" / "operations.md").read_text(encoding="utf-8").splitlines() if line.startswith("| `SOCIFY_WORKERS`"))
    assert "`downloads_total`" in row and "`large_streams_total`" in row and "8 أو أكثر" in row and "تحذيرًا" in row
    # The same row states the container's process limit the threads count against, and how to raise it.
    assert "حاصل العمليات × (الخيوط + 1) مضافًا إليه 8 يجب ألا يتجاوز حد العمليات للحاوية (`pids_limit`، وهو 128" in row
    assert "`mem_limit`" in row


@pytest.mark.documentation
def test_the_update_instructions_keep_the_running_overlays_and_profiles():
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    update = operations.split("## تحديث التطبيق والكتالوج", 1)[1].split("\n## ", 1)[0]
    # A bare `up -d --build` leaves the old ai-worker and egress running against the migrated database.
    assert "-f docker-compose.tls-proxy.yml --profile egress --profile ai up -d --build" in update
    assert "--profile egress --profile ai stop" in update
    for name in ("README.md", "README.en.md"):
        row = next(line for line in (ROOT / name).read_text(encoding="utf-8").splitlines() if "git pull" in line and "up -d --build" in line)
        assert "--profile" in row and "-f" in row and "operations.md#تحديث-التطبيق-والكتالوج" in row, name


def test_the_web_service_is_given_time_to_migrate_before_its_dependants_give_up():
    web = _compose()["services"]["socify"]
    check = web["healthcheck"]
    # The image's own readiness check, with a start period long enough for a large migration at start-up.
    assert check["test"] == ["CMD", "python", "/app/scripts/healthcheck.py", "http", "http://127.0.0.1:5000/health/ready"]
    assert _seconds(check["start_period"]) >= 600 and _seconds(check["start_interval"]) <= 5
    # Gunicorn loads the application, and so runs the start-up migration, once in its master process: no worker waits
    # behind another's migration and no worker timeout cuts it short.
    gunicorn = (ROOT / "gunicorn.conf.py").read_text(encoding="utf-8")
    assert re.search(r"^preload_app = True$", gunicorn, flags=re.M)


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["--profile", "egress", "--profile", "ai"],
        ["-f", "docker-compose.yml", "-f", "docker-compose.tls-proxy.yml"],
        ["-f", "docker-compose.yml", "-f", "docker-compose.ai-remote.yml", "--profile", "ai"],
        ["-f", "docker-compose.yml", "-f", "docker-compose.build-ca.yml", "--profile", "egress", "--profile", "ai"],
        ["-f", "docker-compose.test.yml", "-f", "docker-compose.test.build-ca.yml"],
    ],
)
def test_compose_reads_the_stack_with_every_overlay_and_profile(arguments):
    import os
    import shutil
    import subprocess

    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("Docker is not installed (the CI quality job has it)")
    # Throwaway keys only so the required settings resolve; nothing is started.
    # Any file stands for the CA bundle the build overlays name.
    environment = {**os.environ, "SOCIFY_SECRET_KEY": "s" * 48, "SOCIFY_CREDENTIAL_KEY": "c" * 48, "SOCIFY_BUILD_CA": str(ROOT / "Dockerfile")}
    # A fixed command reading this repository's own compose files.
    checked = subprocess.run([docker, "compose", *arguments, "config", "--quiet"], cwd=ROOT, capture_output=True, text=True, check=False, env=environment)  # noqa: S603
    assert checked.returncode == 0, checked.stderr


def test_the_web_tmp_holds_the_uploads_the_application_accepts_at_once():
    from socify.request_limits import LARGE_UPLOAD_LIMITS

    web = _compose()["services"]["socify"]
    conf = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    mount, options = web["tmpfs"][0].split(":", 1)
    assert mount.strip("/") == "tmp"
    tmp = int(re.fullmatch(r"size=(\d+)m,noexec,nosuid,nodev", options).group(1)) * 1024 * 1024
    memory = int(re.fullmatch(r"(\d+)m", web["mem_limit"]).group(1))
    body = int(re.search(r"^    client_max_body_size (\d+)m;$", conf, flags=re.M).group(1)) * 1024 * 1024
    streams = int(re.search(r"limit_conn large_streams_total (\d+);", conf).group(1))
    gunicorn = (ROOT / "gunicorn.conf.py").read_text(encoding="utf-8")
    threads = int(re.search(r'_setting\("SOCIFY_WORKERS", (\d+),', gunicorn).group(1)) * int(
        re.search(r'_setting\("SOCIFY_THREADS", (\d+),', gunicorn).group(1)
    )
    # The web server writes each uploaded file part over 500 KiB to /tmp while its request runs: the capsules NGINX
    # streams at once at their limit, and a general-limit body on every other thread, fit together.
    assert tmp >= streams * LARGE_UPLOAD_LIMITS["/api/cases/import-capsule"] + (threads - streams) * body
    # The tmpfs counts against the memory limit, which keeps the application's own share beside it.
    assert memory - tmp // (1024 * 1024) >= 960


@pytest.mark.documentation
def test_the_restore_steps_show_the_safety_copy_with_and_without_the_backup_key():
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    step = operations.split("2. احفظ نسخة من الملفين الحاليين", 1)[1].split("\n3. ", 1)[0]
    assert "/backups/before-restore-socify.db.enc --source /data/socify.db --encrypt" in step
    assert "/backups/before-restore-outbox.db.enc --source /outbox/outbox.db --outbox --encrypt" in step
    assert "/backups/before-restore-socify.db --source /data/socify.db\n" in step
    assert "/backups/before-restore-outbox.db --source /outbox/outbox.db --outbox\n" in step


SCAN_ACTION = ROOT / ".github" / "actions" / "image-scan" / "action.yml"
SCAN_WORKFLOW = ROOT / ".github" / "workflows" / "image-scan.yml"


def test_the_image_scan_reports_on_the_images_compose_builds_and_never_fails_the_job():
    action = yaml.safe_load(SCAN_ACTION.read_text(encoding="utf-8"))
    script = " ".join(step.get("run", "") for step in action["runs"]["steps"])
    # The scanner is pinned by tag and multi-platform index digest together, never by a tag that can move.
    assert re.search(r"'aquasec/trivy:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}'", script)
    # The three images it scans are the ones docker-compose.yml builds and names.
    scanned = set(re.search(r"for name in ([a-z -]+); do", script).group(1).split())
    built = {service["image"].removesuffix(":local") for service in _compose()["services"].values() if "build" in service}
    assert scanned == built == {"socify-runtime", "socify-analysis", "socify-ingress"}
    # Report only: findings never set the exit status, and a scanner that cannot run leaves a warning, not a failure.
    assert "--exit-code 0" in script and "--severity HIGH,CRITICAL" in script and "--ignore-unfixed" in script
    assert "::warning::image scan did not run" in script
    # The scanner reads saved archives mounted read-only, with no privileges; it is never given the Docker socket.
    assert '--volume "${archives}:/scan:ro"' in script
    assert "--cap-drop ALL --security-opt no-new-privileges" in script
    for path in (SCAN_ACTION, SCAN_WORKFLOW):
        assert "docker.sock" not in path.read_text(encoding="utf-8")


def _uses(document: dict) -> list[str]:
    steps = document.get("runs", {}).get("steps", []) + [step for job in document.get("jobs", {}).values() for step in job["steps"]]
    return [step["uses"] for step in steps if "uses" in step]


def test_the_image_scan_runs_weekly_with_read_only_access_and_in_the_container_job():
    action = yaml.safe_load(SCAN_ACTION.read_text(encoding="utf-8"))
    weekly = yaml.safe_load(SCAN_WORKFLOW.read_text(encoding="utf-8"))
    # Every action outside this repository is pinned to a full commit.
    for reference in _uses(action) + _uses(weekly):
        assert reference.startswith("./") or re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", reference), reference
    # PyYAML reads the bare key "on" as true.
    assert set(weekly[True]) == {"schedule", "workflow_dispatch"} and len(weekly[True]["schedule"]) == 1
    assert weekly["permissions"] == {"contents": "read"}
    assert "./.github/actions/image-scan" in _uses(weekly)
    quality = yaml.safe_load((ROOT / ".github" / "workflows" / "enterprise-quality.yml").read_text(encoding="utf-8"))
    steps = quality["jobs"]["container"]["steps"]
    scan = next(index for index, step in enumerate(steps) if step.get("uses") == "./.github/actions/image-scan")
    healthy = next(index for index, step in enumerate(steps) if step.get("name") == "Every service still reports healthy after the acceptance run")
    # Once, in the loopback mode, after the images are built and checked, before the logs and the teardown.
    assert steps[scan]["if"] == "matrix.mode == 'loopback'" and healthy < scan
    assert all(step.get("if") == "always()" for step in steps[scan + 1 :])


def test_the_container_job_runs_both_acceptances_in_the_loopback_mode_before_the_health_check():
    quality = yaml.safe_load((ROOT / ".github" / "workflows" / "enterprise-quality.yml").read_text(encoding="utf-8"))
    steps = quality["jobs"]["container"]["steps"]
    found = {}
    for index, step in enumerate(steps):
        for script in ("verify_autopsy", "verify_recovery"):
            if f"tests/container/{script}.py" in step.get("run", "") or f"tests.container.{script}" in step.get("run", ""):
                found[script] = index
    assert set(found) == {"verify_autopsy", "verify_recovery"}
    assert all(steps[index]["if"] == "matrix.mode == 'loopback'" for index in found.values())
    healthy = next(index for index, step in enumerate(steps) if step.get("name") == "Every service still reports healthy after the acceptance run")
    assert found["verify_autopsy"] < found["verify_recovery"] < healthy
    # The recovery acceptance restarts services, and refuses any project but its own; the job names that project.
    keys = next(step["run"] for step in steps if step.get("name") == "Generate ephemeral keys for every container step")
    assert "COMPOSE_PROJECT_NAME=socify-v3-verification" in keys
    assert 'default="socify-v3-verification"' in (ROOT / "tests" / "container" / "verify_recovery.py").read_text(encoding="utf-8")


def test_the_container_job_checks_the_one_shot_migration_exited_cleanly():
    quality = yaml.safe_load((ROOT / ".github" / "workflows" / "enterprise-quality.yml").read_text(encoding="utf-8"))
    runs = [step.get("run", "") for step in quality["jobs"]["container"]["steps"]]
    assert any("ps --all --format '{{.Service}} {{.State}} {{.ExitCode}}'" in run and "'migrate exited 0'" in run for run in runs)


def _summarise(tmp_path, reports: dict) -> str:
    import importlib.util

    for name, report in reports.items():
        (tmp_path / f"{name}.json").write_text(report if isinstance(report, str) else json.dumps(report), encoding="utf-8")
    specification = importlib.util.spec_from_file_location("image_scan_summary", SCAN_ACTION.parent / "summarise.py")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module.summary(tmp_path)


def test_the_scan_summary_lists_each_finding_and_says_when_an_image_has_none_or_was_not_scanned(tmp_path):
    finding = {"PkgName": "libssl3", "InstalledVersion": "3.0.15-1", "FixedVersion": "3.0.16-1", "VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH"}
    critical = {**finding, "PkgName": "zlib1g", "VulnerabilityID": "CVE-2026-0002", "Severity": "CRITICAL"}
    hostile = {**finding, "PkgName": "name|with\nbreak", "VulnerabilityID": "CVE-2026-0003"}
    text = _summarise(
        tmp_path,
        {
            "socify-runtime": {"Results": [{"Vulnerabilities": [finding, critical, finding]}, {"Target": "no findings"}]},
            "socify-analysis": {"Results": [{"Vulnerabilities": [hostile]}]},
            "socify-ingress": "not json",
        },
    )
    runtime, analysis, ingress = (text.split(f"### {name}:local", 1)[1].split("###", 1)[0] for name in ("socify-runtime", "socify-analysis", "socify-ingress"))
    # One row per finding, critical first, duplicates once.
    assert runtime.count("| CVE-2026-0001 |") == 1 and runtime.index("CVE-2026-0002") < runtime.index("CVE-2026-0001")
    assert "| libssl3 | 3.0.15-1 | 3.0.16-1 | CVE-2026-0001 | HIGH |" in runtime
    # A value from the report cannot open a column or break the table.
    assert "| name\\|with break |" in analysis
    assert "The scan did not run for this image." in ingress
    assert "No fixable HIGH or CRITICAL finding." in _summarise(tmp_path, {"socify-runtime": {"Results": None}}).split("### socify-analysis")[0]


@pytest.mark.documentation
def test_the_catalog_update_has_a_compose_form_that_reaches_the_database_volume():
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    update = operations.split("## تحديث التطبيق والكتالوج", 1)[1].split("\n## ", 1)[0]
    # The web container has a read-only root and no bind mount: the bundle is copied into the data volume, loaded into
    # the service's own database (its default), and removed.
    web = _compose()["services"]["socify"]
    assert web["read_only"] is True and "socify-data:/data" in web["volumes"] and web["environment"]["SOCIFY_DATABASE"] == "/data/socify.db"
    steps = (
        "docker compose cp enterprise-attack.json socify:/data/enterprise-attack.json",
        "docker compose exec socify python -m scripts.load_attack_snapshot \\\n  /data/enterprise-attack.json --version 20.1",
        "docker compose exec socify rm /data/enterprise-attack.json",
    )
    positions = [update.replace("\r\n", "\n").index(step) for step in steps]
    assert positions == sorted(positions)
    assert "scripts/load_attack_snapshot.py" in (ROOT / "Dockerfile").read_text(encoding="utf-8")


@pytest.mark.documentation
def test_the_example_environment_does_not_send_the_operator_to_overwrite_their_env():
    # The README's key commands write a whole new .env; the example file must not tell the operator to copy it to .env
    # first and then run them, which would overwrite either the settings edited in the copy or the keys.
    for name, command in (("README.md", "Out-File -Encoding ascii .env"), ("README.en.md", "} > .env && chmod 600 .env")):
        assert command in (ROOT / name).read_text(encoding="utf-8"), name
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    header = " ".join(line.lstrip("# ") for line in example.splitlines()[:4])
    assert "Copy to .env" not in example and "fill the keys" not in example
    assert "create .env beside docker-compose.yml with the keys already filled" in header
    assert "Do not copy this file over that .env: it lists the settings you may add to it, one line each" in header
    assert "keep a safe copy of it: SOCIFY_CREDENTIAL_KEY encrypts evidence and reports" in header
    assert "# The two keys (written by the README commands):\nSOCIFY_SECRET_KEY=\nSOCIFY_CREDENTIAL_KEY=\n" in example


@pytest.mark.documentation
def test_the_documents_say_what_the_deployment_needs_and_what_it_does_today():
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    readmes = {name: (ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "README.en.md")}
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    # The health checks use start_interval and connectors.env is optional through the long env_file form: the documents
    # name the releases that read them.
    assert "start_interval:" in compose and "required: false" in compose
    for text in (operations, *readmes.values()):
        assert "25.0" in text and "2.24" in text
    # Only containment orders and enrichment lookups leave today; webhook and mail delivery are reserved.
    assert re.search(r"reserved\s+(?:#\s+)?for a later release", compose) and "reserved for a later release" in readmes["README.en.md"]
    assert "محجوز لإصدار لاحق" in readmes["README.md"] and operations.count("محجوز لإصدار لاحق") >= 2
    assert "جاهزة للـWebhooks" not in readmes["README.md"] and "ready for signed webhooks" not in readmes["README.en.md"]
    # Every variable the code reads from the operator is written down.
    for name in ("SOCIFY_BOOTSTRAP_PASSWORD", "SOCIFY_HOST", "SOCIFY_PORT", "SOCIFY_DEBUG", "SOCIFY_DEMO_MODE", "SOCIFY_REQUIRE_MFA_FOR_MANAGERS"):
        assert f"`{name}" in operations and name in example, name
    # Raising the upload limit names every temporary space sized for it.
    upload = next(line for line in operations.splitlines() if line.startswith("| `SOCIFY_MAX_UPLOAD_BYTES`"))
    assert all(size in upload for size in ("(64 MiB)", "(192 MiB)", "عامل الاستيراد"))
    # The restore's refusal of an open database is a best effort, and the guide says why services must be stopped.
    assert "رفض القاعدة المفتوحة محاولة لا ضمان" in operations
