"""HTTPS source transport bound to the addresses approved by network policy."""

import http.client
import io
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import urlparse

from .validation import ValidationError


class ResolutionError(ValidationError):
    """The host name did not resolve: a network condition worth retrying, unlike a policy refusal."""


# send_https sets this attribute on an error raised before any byte of the request left: the allowlist or address
# policy refused the host, the name did not resolve, or the connection or its TLS handshake failed. The error itself is
# raised unchanged, so a caller that does not need the distinction sees exactly what it saw before.
NOT_SENT = "socify_request_not_sent"


def request_not_sent(error: BaseException | None) -> bool:
    """Whether ``error`` (or an error it was raised from) failed a send_https call before the request was sent: only
    then may a request that changes something at the destination be sent again without risk of doing it twice."""
    while error is not None:
        if getattr(error, NOT_SENT, False):
            return True
        error = error.__cause__
    return False


@dataclass(frozen=True)
class ExternalTarget:
    hostname: str
    port: int
    path: str
    addresses: tuple[tuple[Any, ...], ...]


def _remaining_time(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Source request timed out")
    return remaining


class DeadlineReader(io.RawIOBase):
    """A connection's incoming bytes until one deadline: each underlying receive, buffered header and chunk line reads
    included, waits only for what is left of it, so a peer sending a byte at a time cannot stretch a read for ever."""

    def __init__(self, connection: socket.socket, deadline: float):
        super().__init__()
        self.connection = connection
        self.deadline = deadline
        self.stream: io.RawIOBase | None = None
        self.stream = cast(io.RawIOBase, connection.makefile("rb", buffering=0))

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int | None:
        if self.stream is None or self.closed:
            raise ValueError("Source response is closed")
        self.connection.settimeout(_remaining_time(self.deadline))
        return self.stream.readinto(buffer)

    def close(self) -> None:
        try:
            if self.stream is not None:
                self.stream.close()
        finally:
            super().close()


NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
# The private networks an operator's own service may sit on (RFC 1918 and RFC 4193 unique local addresses). Python's
# is_private is wider: it also covers shared, documentation, benchmarking and tunnelling ranges that are not a LAN.
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


def policy_address(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """The address a network policy is decided on. An IPv4-mapped IPv6 address (::ffff:a.b.c.d), an address in the
    well-known NAT64 prefix (64:ff9b::a.b.c.d, which a NAT64 gateway forwards to a.b.c.d), a 6to4 address
    (2002:aabb:ccdd::) and a Teredo address (2001::/32, whose client address it carries) reach the IPv4 address they
    embed, so they are judged as that address; a scope suffix (fe80::1%eth0) is dropped. Raises ValueError for anything
    that is not an address."""
    ip = ipaddress.ip_address(str(value).split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in NAT64_PREFIX:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip.teredo is not None:
            return ip.teredo[1]
    return ip


def private_network_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for an address on a private LAN (PRIVATE_NETWORKS); loopback, link-local, shared (CGNAT) and every other
    special range are not."""
    return any(ip in network for network in PRIVATE_NETWORKS)


def resolve_external_target(endpoint: str, allowed_hosts: set[str], *, private_hosts: frozenset[str] = frozenset()) -> ExternalTarget:
    """Check an HTTPS endpoint against the allowlist and DNS; returns the addresses to pin the connection to.

    Every address must be public, except for hosts the operator listed in ``private_hosts`` (internal containment
    connectors such as a Wazuh manager), which may resolve to private ranges; loopback, link-local (including cloud
    metadata), multicast, reserved and unspecified addresses are refused for every host.
    """
    try:
        if not isinstance(endpoint, str) or any(character.isspace() or ord(character) < 32 for character in endpoint):
            raise ValueError("invalid URL characters")
        parsed = urlparse(endpoint)
        port = 443 if parsed.port is None else parsed.port
        if parsed.scheme != "https" or not parsed.hostname or not 1 <= port <= 65535:
            raise ValueError("invalid authority")
        hostname = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError) as exc:
        raise ValidationError("يلزم عنوان HTTPS صالح") from exc
    if parsed.username is not None or parsed.password is not None:
        raise ValidationError("بيانات الاعتماد غير مسموحة داخل عنوان المصدر")
    if hostname not in {host.lower().rstrip(".") for host in allowed_hosts}:
        raise ValidationError("المضيف غير موجود في قائمة السماح")
    # Internal hosts are compared in the same form as the allowlist, so "Wazuh.Example.Test." still names the host.
    internal_hosts = {host.lower().rstrip(".") for host in private_hosts}
    try:
        addresses = tuple(socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM))
    except OSError as exc:
        raise ResolutionError("تعذر حل اسم المضيف") from exc
    if not addresses:
        raise ResolutionError("تعذر حل اسم المضيف")
    for family, _kind, _protocol, _name, address in addresses:
        try:
            ip = policy_address(address[0])
        except ValueError as exc:
            raise ValidationError("عنوان المضيف محجوب بواسطة سياسة الشبكة") from exc
        internal = hostname in internal_hosts and private_network_address(ip)
        if family not in {socket.AF_INET, socket.AF_INET6} or not (ip.is_global or internal) or ip.is_multicast or ip.is_reserved:
            raise ValidationError("عنوان المضيف محجوب بواسطة سياسة الشبكة")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return ExternalTarget(hostname, port, path, addresses)


class _ApprovedAddresses:
    """Connect only to the addresses already checked (``target.addresses``), never resolving the name again, and bound
    every step of the exchange by one deadline. Mixed into the standard HTTP and HTTPS connections, which keep their
    own behaviour otherwise: an HTTPS connection still checks the certificate and the host name (SNI) as usual."""

    target: ExternalTarget
    deadline: float
    transport_socket: socket.socket | None
    sock: Any
    response_class: type[http.client.HTTPResponse]

    def _pin(self, target: ExternalTarget, deadline: float) -> None:
        self.target = target
        self.deadline = deadline
        self.transport_socket = None
        self._create_connection = self._connect_approved

        class DeadlineResponse(http.client.HTTPResponse):
            def __init__(self, sock, debuglevel=0, method=None, url=None):
                super().__init__(sock, debuglevel=debuglevel, method=method, url=url)
                original = self.fp
                self.fp = io.BufferedReader(DeadlineReader(sock, deadline))
                if original is not None:
                    original.close()

        self.response_class = DeadlineResponse

    def _remaining(self) -> float:
        return _remaining_time(self.deadline)

    def _connect_approved(self, address, timeout=5, source_address=None):
        if address != (self.target.hostname, self.target.port) or source_address is not None:
            raise ValueError("Unexpected source transport destination")
        failure: OSError = OSError("Unable to connect to source")
        for family, kind, protocol, _name, sockaddr in self.target.addresses:
            connection = socket.socket(family, kind, protocol)
            try:
                connection.settimeout(self._remaining())
                connection.connect(sockaddr)
                # HTTPSConnection wraps this socket immediately. Handshake time
                # must use what remains after TCP, not restart the initial budget.
                connection.settimeout(self._remaining())
                return connection
            except OSError as exc:
                connection.close()
                failure = exc
        raise failure

    def connect(self) -> None:
        super().connect()  # type: ignore[misc]
        self.transport_socket = self.sock
        self.limit_read_time()

    def limit_read_time(self) -> None:
        if self.transport_socket is not None:
            self.transport_socket.settimeout(self._remaining())


class _PinnedHTTPSConnection(_ApprovedAddresses, http.client.HTTPSConnection):
    def __init__(self, target: ExternalTarget, deadline: float, context: ssl.SSLContext | None = None):
        http.client.HTTPSConnection.__init__(self, target.hostname, port=target.port, timeout=5, context=context)
        self._pin(target, deadline)


class _PinnedHTTPConnection(_ApprovedAddresses, http.client.HTTPConnection):
    """Plain HTTP pinned the same way, for a model server on the operator's own network (socify.ai_provider)."""

    def __init__(self, target: ExternalTarget, deadline: float):
        http.client.HTTPConnection.__init__(self, target.hostname, port=target.port, timeout=5)
        self._pin(target, deadline)


def pinned_connection(target: ExternalTarget, scheme: str, timeout: float) -> http.client.HTTPConnection:
    """A connection to ``target`` over ``scheme`` that uses only its checked addresses, within ``timeout`` seconds."""
    deadline = time.monotonic() + timeout
    return _PinnedHTTPSConnection(target, deadline) if scheme == "https" else _PinnedHTTPConnection(target, deadline)


def fetch_source_bytes(endpoint: str, headers: dict[str, str], allowed_hosts: set[str], limit: int) -> tuple[bytes, str]:
    target = resolve_external_target(endpoint, allowed_hosts)
    connection = _PinnedHTTPSConnection(target, time.monotonic() + 5)
    try:
        # Direct connections prevent ambient proxy settings from changing the approved destination.
        connection.request("GET", target.path, headers={"Accept": "application/json, text/plain", "Connection": "close", **headers})
        connection.limit_read_time()
        with connection.getresponse() as response:
            if 300 <= response.status < 400:
                raise ValidationError("رابط المصدر يعيد التوجيه؛ حدّثه إلى الرابط المباشر")
            if response.status == 429:
                raise ValidationError("المصدر يقيّد معدل الطلبات؛ أعد المحاولة لاحقًا")
            if not 200 <= response.status < 300:
                raise ValidationError("تعذر سحب السجلات من المصدر؛ تحقق من الاتصال والصلاحيات")
            body = bytearray()
            while len(body) <= limit and not response.isclosed():
                connection.limit_read_time()
                chunk = response.read1(min(65536, limit + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
            if len(body) > limit:
                raise ValidationError("رد المصدر يتجاوز الحجم المسموح للسحب")
            if response.length not in {None, 0}:
                raise ValidationError("انقطع رد المصدر قبل اكتماله؛ أعد المحاولة")
            return bytes(body), str(response.headers.get("Content-Type", "application/octet-stream"))
    except http.client.HTTPException as exc:
        raise ValidationError("تعذر سحب السجلات من المصدر؛ تحقق من الاتصال والصلاحيات") from exc
    finally:
        connection.close()


@dataclass(frozen=True)
class OutboundResponse:
    status: int
    content_type: str
    body: bytes


def send_https(
    method: str,
    endpoint: str,
    *,
    allowed_hosts: set[str],
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    limit: int = 1024 * 1024,
    timeout: float = 10.0,
    private_hosts: frozenset[str] = frozenset(),
    cafile: str | None = None,
) -> OutboundResponse:
    """One HTTPS request with the same guarantees as source pulls, for the egress service.

    The host must be allowlisted and every DNS answer public; the connection is pinned to those addresses, TLS checks
    the certificate and host name, redirects are refused, one deadline covers the whole exchange, and the response is
    capped at `limit` bytes. Any non-redirect status is returned for the caller to judge. An error raised before the
    request was sent carries the NOT_SENT mark (request_not_sent); any later one may have reached the destination.
    """
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        raise ValueError("unsupported outbound method")
    try:
        target = resolve_external_target(endpoint, allowed_hosts, private_hosts=private_hosts)
        # A connector with an internal certificate authority names its CA file; verification and host checks stay on.
        context = ssl.create_default_context(cafile=cafile) if cafile else None
    except (OSError, ValidationError) as exc:
        setattr(exc, NOT_SENT, True)
        raise
    connection = _PinnedHTTPSConnection(target, time.monotonic() + timeout, context)
    try:
        # Connected (and the TLS handshake done) before the request is written, so a failure up to here is known to have
        # sent nothing; request() then reuses this connection.
        connection.connect()
    except OSError as exc:
        setattr(exc, NOT_SENT, True)
        connection.close()
        raise
    try:
        connection.request(method, target.path, body=body, headers={"Connection": "close", **(headers or {})})
        connection.limit_read_time()
        with connection.getresponse() as response:
            if 300 <= response.status < 400:
                raise ValidationError("الوجهة تعيد التوجيه؛ استخدم العنوان المباشر")
            received = bytearray()
            while len(received) <= limit and not response.isclosed():
                connection.limit_read_time()
                chunk = response.read1(min(65536, limit + 1 - len(received)))
                if not chunk:
                    break
                received.extend(chunk)
            if len(received) > limit:
                raise ValidationError("رد الوجهة يتجاوز الحد المسموح")
            return OutboundResponse(response.status, str(response.headers.get("Content-Type", "application/octet-stream")), bytes(received))
    except http.client.HTTPException as exc:
        raise ValidationError("تعذر إكمال الطلب إلى الوجهة") from exc
    finally:
        connection.close()
