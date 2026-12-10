"""The pinned outbound transport.

send_https (the egress service's HTTPS client) and the AI provider's connection resolve a name once and connect only to
the addresses that were checked: a DNS answer that changes between the check and the connection is never used. The
HTTPS client also refuses redirects, caps the response, bounds the whole exchange by one deadline, refuses private
addresses unless the host is listed as internal, and never allows loopback. A local TLS server with a generated
certificate stands in for the destination; a resolver stub and a socket that records its real destination show which
address was used."""

import datetime
import http.server
import json
import socket
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from socify import ai_provider
from socify.outbound import policy_address, request_not_sent, send_https
from socify.validation import ValidationError

HOST = "relay.example.test"


def _certificate(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    certificate_path, key_path = directory / "relay.pem", directory / "relay.key"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(certificate_path), str(key_path)


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def _answer(self):
        self.server.seen.append((self.command, self.path))  # type: ignore[attr-defined]
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://elsewhere.example.test/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/big":
            self.send_response(200)
            self.send_header("Content-Length", "4096")
            self.end_headers()
            self.wfile.write(b"x" * 4096)
        elif self.path == "/slow":
            # Each byte arrives well inside any per-read timeout; only a deadline for the whole exchange stops it.
            self.wfile.write(b"HTTP/1.1 200 OK\r\n")
            self.wfile.flush()
            for _ in range(30):
                time.sleep(0.2)
                self.wfile.write(b"X")
                self.wfile.flush()
        elif self.path == "/v1/chat/completions":
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            content = json.dumps({"verdict": "needs_investigation", "confidence": 0.2})
            body = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"hello")

    do_GET = _answer
    do_POST = _answer


def _serve(context: ssl.SSLContext | None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    server.seen = []  # type: ignore[attr-defined]
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def relay(tmp_path):
    certificate, key = _certificate(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    server = _serve(context)
    yield server, certificate
    server.shutdown()
    server.server_close()


@pytest.fixture
def network(monkeypatch):
    """A resolver stub (answers in order, the last one repeating) and sockets that reach the local server whatever
    address they are given, recording the address they were asked for."""
    state = {"answers": [], "lookups": 0, "connected": [], "port": None}

    def resolve(host, port, *args, **kwargs):
        state["lookups"] += 1
        address = state["answers"][min(state["lookups"], len(state["answers"])) - 1]
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (address, port) if family == socket.AF_INET else (address, port, 0, 0))]

    real = socket.socket

    class Redirecting(real):
        def connect(self, address):
            state["connected"].append(address[0])
            if address[0] not in {"127.0.0.1", "8.8.8.8", "10.0.0.5"}:
                raise OSError("unreachable in this test")
            return real.connect(self, ("127.0.0.1", state["port"]))

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "socket", Redirecting)
    return state


def _send(certificate, path, **options):
    options.setdefault("allowed_hosts", {HOST})
    return send_https("GET", f"https://{HOST}{path}", cafile=certificate, **options)


def test_the_checked_address_is_the_one_connected_to(relay, network):
    server, certificate = relay
    network.update(port=server.server_address[1], answers=["8.8.8.8", "203.0.113.66"])
    answer = _send(certificate, "/ok")
    assert (answer.status, answer.body) == (200, b"hello")
    assert network["lookups"] == 1 and network["connected"] == ["8.8.8.8"]
    assert server.seen == [("GET", "/ok")]


def test_a_redirect_is_refused_and_the_response_is_capped(relay, network):
    server, certificate = relay
    network.update(port=server.server_address[1], answers=["8.8.8.8"])
    with pytest.raises(ValidationError):
        _send(certificate, "/redirect")
    with pytest.raises(ValidationError):
        _send(certificate, "/big", limit=1024)
    assert _send(certificate, "/big", limit=8192).body == b"x" * 4096


def test_one_deadline_covers_the_whole_exchange(relay, network):
    server, certificate = relay
    network.update(port=server.server_address[1], answers=["8.8.8.8"])
    started = time.monotonic()
    with pytest.raises((TimeoutError, OSError, ValidationError)):
        _send(certificate, "/slow", timeout=1.5)
    assert time.monotonic() - started < 4


def test_a_failure_before_the_request_is_sent_is_marked_and_one_after_it_is_not(relay, network):
    """A containment order is sent again only when it provably never left (socify.containment.connectors._change)."""
    server, certificate = relay
    network.update(port=server.server_address[1], answers=["8.8.8.8"])
    # The host is not allowlisted, the TLS handshake fails, or the connection is refused: nothing reached the server.
    with pytest.raises(ValidationError) as refused:
        _send(certificate, "/ok", allowed_hosts={"other.example.test"})
    with pytest.raises(ssl.SSLError) as handshake:
        send_https("POST", f"https://{HOST}/ok", allowed_hosts={HOST}, body=b"{}")
    network.update(answers=["1.1.1.1"], lookups=0)
    with pytest.raises(OSError) as unreachable:
        _send(certificate, "/ok")
    assert request_not_sent(refused.value) and request_not_sent(handshake.value) and request_not_sent(unreachable.value)
    assert server.seen == []
    # Sent, then the answer did not arrive in time, or was a redirect: it may have been acted on.
    network.update(answers=["8.8.8.8"], lookups=0)
    with pytest.raises((TimeoutError, OSError, ValidationError)) as slow:
        _send(certificate, "/slow", timeout=1.0)
    with pytest.raises(ValidationError) as redirected:
        _send(certificate, "/redirect")
    assert not request_not_sent(slow.value) and not request_not_sent(redirected.value)
    assert server.seen == [("GET", "/slow"), ("GET", "/redirect")]


def test_a_private_address_needs_the_host_listed_as_internal_and_loopback_never_passes(relay, network):
    server, certificate = relay
    network.update(port=server.server_address[1], answers=["10.0.0.5"])
    with pytest.raises(ValidationError):
        _send(certificate, "/ok")
    assert network["connected"] == []
    assert _send(certificate, "/ok", private_hosts=frozenset({HOST})).status == 200
    network.update(answers=["127.0.0.1"], lookups=0)
    with pytest.raises(ValidationError):
        _send(certificate, "/ok", private_hosts=frozenset({HOST}))


@pytest.mark.parametrize("listed", [HOST.upper(), HOST + ".", "Relay.Example.Test."])
def test_an_internal_host_is_matched_in_the_same_form_as_the_allowlist(relay, network, listed):
    """Case and a trailing dot never decide the policy: an internal host listed as "Relay.Example.Test." is the host
    the URL names, so its private address is allowed, and loopback stays refused."""
    server, certificate = relay
    network.update(port=server.server_address[1], answers=["10.0.0.5"])
    assert _send(certificate, "/ok", allowed_hosts={listed}, private_hosts=frozenset({listed})).status == 200
    network.update(answers=["127.0.0.1"], lookups=0)
    with pytest.raises(ValidationError):
        _send(certificate, "/ok", allowed_hosts={listed}, private_hosts=frozenset({listed}))


def test_a_mapped_address_is_judged_as_the_ipv4_address_it_carries(relay, network):
    """::ffff:a.b.c.d reaches a.b.c.d, so a mapped loopback or metadata address
    is refused even for a host listed as internal."""
    server, certificate = relay
    for answer in ("::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0"):
        network.update(port=server.server_address[1], answers=[answer], lookups=0)
        with pytest.raises(ValidationError):
            _send(certificate, "/ok", private_hosts=frozenset({HOST}))
    assert network["connected"] == []
    assert str(policy_address("::ffff:10.0.0.5")) == "10.0.0.5" and str(policy_address("fe80::1%eth0")) == "fe80::1"


def test_every_address_policy_reads_a_mapped_address_as_ipv4(monkeypatch):
    from scripts.run_egress_worker import PermanentFailure, vetted_address
    from socify.enrichment.providers import sendable

    assert sendable("ip", "8.8.8.8") and sendable("ip", "::ffff:8.8.8.8")
    assert not any(sendable("ip", value) for value in ("::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"))

    def mapped(host, port, *args, **kwargs):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.1", port, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", mapped)
    with pytest.raises(PermanentFailure):
        vetted_address("hooks.example.test", 443, frozenset({"hooks.example.test"}))


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "::ffff:127.0.0.1"])
def test_loopback_is_allowed_for_a_local_model_only(relay, network, address):
    """Loopback is a valid home for a local AI model (ai_provider.local_address) and for nothing else: the HTTPS client
    refuses it even for a host listed as internal, the egress service refuses the host, and enrichment never sends it."""
    from scripts.run_egress_worker import PermanentFailure, vetted_address
    from socify.enrichment import skip_reason
    from socify.enrichment.providers import sendable

    server, certificate = relay
    network.update(port=server.server_address[1], answers=[address], lookups=0)
    assert ai_provider.local_address(address)
    with pytest.raises(ValidationError):
        _send(certificate, "/ok", private_hosts=frozenset({HOST}))
    with pytest.raises(PermanentFailure):
        vetted_address(HOST, 443, frozenset({HOST}))
    assert not sendable("ip", address) and skip_reason("ip", address, []) == "private_address"
    assert network["connected"] == []


def test_the_certificate_and_host_name_are_still_checked(relay, network):
    server, _certificate_path = relay
    network.update(port=server.server_address[1], answers=["8.8.8.8"])
    # Without the relay's own CA the self-signed certificate is not trusted.
    with pytest.raises(ssl.SSLError):
        send_https("GET", f"https://{HOST}/ok", allowed_hosts={HOST})


# The AI provider --------------------------------------------------------------------------------------------------------


@pytest.fixture
def model():
    server = _serve(None)
    yield server
    server.shutdown()
    server.server_close()


def _config(port, **extra):
    return {"AI_ENDPOINT": f"http://model.lab.test:{port}", "AI_MODEL": "local-model", "AI_TIMEOUT_SECONDS": 5, "AI_ALLOW_REMOTE": False, **extra}


def test_the_model_address_checked_as_local_is_the_one_used(model, network):
    port = model.server_address[1]
    # A resolver that answers with a local address for the check and a public one afterwards (DNS rebinding).
    network.update(port=port, answers=["127.0.0.1", "8.8.8.8"])
    result = ai_provider._local(_config(port), {"items": []})
    assert result["verdict"] == "needs_investigation"
    assert network["lookups"] == 1 and network["connected"] == ["127.0.0.1"]
    assert model.seen == [("POST", "/v1/chat/completions")]


def test_a_public_model_address_is_refused_unless_allowed(model, network):
    port = model.server_address[1]
    network.update(port=port, answers=["8.8.8.8"])
    with pytest.raises(ai_provider.ProviderError, match="AI_ENDPOINT_NOT_LOCAL"):
        ai_provider._local(_config(port), {"items": []})
    assert network["connected"] == [] and model.seen == []


def test_an_allowed_remote_model_must_use_https(relay, network, monkeypatch):
    """Allowing a remote model never sends the evidence or the API key in clear text: plain HTTP to a public address is
    refused before any connection, and HTTPS still checks the certificate and the host name."""
    server, certificate = relay
    port = server.server_address[1]
    network.update(port=port, answers=["8.8.8.8"])
    remote = {"AI_ALLOW_REMOTE": True, "AI_API_KEY": "model-key"}  # pragma: allowlist secret - a placeholder key
    with pytest.raises(ai_provider.ProviderError, match="AI_ENDPOINT_NOT_HTTPS"):
        ai_provider._local(_config(port, **remote), {"items": []})
    assert network["connected"] == [] and server.seen == []
    https = _config(port, **remote, AI_ENDPOINT=f"https://{HOST}:{port}")
    # The relay's own certificate authority is not trusted by default, so the TLS handshake fails before any request.
    with pytest.raises(ai_provider.ProviderError, match="AI_ENDPOINT_UNREACHABLE"):
        ai_provider._local(https, {"items": []})
    assert server.seen == []
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda: ssl.create_default_context(cafile=certificate))
    assert ai_provider._local(https, {"items": []})["confidence"] == 0.2
    assert set(network["connected"]) == {"8.8.8.8"} and server.seen == [("POST", "/v1/chat/completions")]


def test_a_local_model_keeps_plain_http_when_remote_models_are_allowed(model, network):
    port = model.server_address[1]
    network.update(port=port, answers=["10.0.0.5"])
    assert ai_provider._local(_config(port, AI_ALLOW_REMOTE=True), {"items": []})["confidence"] == 0.2
    assert network["connected"] == ["10.0.0.5"] and model.seen == [("POST", "/v1/chat/completions")]


# The unspecified address is the point here: a model "at" 0.0.0.0 must be refused.
UNSPECIFIED = "0.0.0.0"  # noqa: S104  # nosec B104


@pytest.mark.parametrize("address", ["169.254.169.254", "fe80::1", UNSPECIFIED, "::", "::ffff:8.8.8.8", "::ffff:169.254.169.254", "224.0.0.1", "240.0.0.1"])
def test_a_metadata_unspecified_or_mapped_public_address_is_not_local(model, network, address):
    """The cloud metadata service, the unspecified address and a mapped public
    address are not where a local model runs, so case data is never sent there."""
    port = model.server_address[1]
    network.update(port=port, answers=[address])
    with pytest.raises(ai_provider.ProviderError, match="AI_ENDPOINT_NOT_LOCAL"):
        ai_provider._local(_config(port), {"items": []})
    assert network["connected"] == [] and model.seen == []


@pytest.mark.parametrize("address", ["169.254.169.254", "fe80::1", UNSPECIFIED, "::", "::ffff:169.254.169.254", "224.0.0.1", "ff02::1", "240.0.0.1"])
def test_an_allowed_remote_model_never_reaches_metadata_unspecified_multicast_or_reserved_addresses(relay, network, address):
    """SOCIFY_AI_ALLOW_REMOTE opens public addresses only: the cloud metadata service and the other addresses no model
    runs on stay refused, over HTTPS too, before any connection is made."""
    server, _certificate = relay
    port = server.server_address[1]
    network.update(port=port, answers=[address])
    config = _config(port, AI_ENDPOINT=f"https://{HOST}:{port}", AI_ALLOW_REMOTE=True)
    with pytest.raises(ai_provider.ProviderError, match="AI_ENDPOINT_FORBIDDEN"):
        ai_provider._local(config, {"items": []})
    assert network["connected"] == [] and server.seen == []
    assert ai_provider.forbidden_address(address)


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "10.0.0.5", "172.17.0.1", "192.168.1.20", "fd00::5", "::ffff:10.0.0.5", "::ffff:127.0.0.1"])
def test_loopback_and_private_model_addresses_stay_local(address):
    assert ai_provider.local_address(address)
    assert not ai_provider.forbidden_address(address)


@pytest.mark.parametrize("address", ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700:4700::1111"])
def test_a_public_model_address_is_remote_but_not_forbidden(address):
    assert not ai_provider.local_address(address) and not ai_provider.forbidden_address(address)
    assert ai_provider.forbidden_address("model.example.test")
