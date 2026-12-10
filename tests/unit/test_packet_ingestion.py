"""Packet capture metadata from untrusted bytes: the DNS question and TLS server-name readers
stop on every malformed length instead of reading past the frame, and the capture reader refuses unsupported links,
oversized frames and too many packets, keeps a bad frame as a per-frame parse error and turns a broken file into one
refusal."""

import io
import struct

import dpkt
import pytest

from socify.packet_ingestion import _dns_question, _tls_name, packet_records
from socify.validation import ValidationError, public_error_message

HEADER = b"\x12\x34\x01\x00" + b"\x00\x01" + b"\x00" * 6  # one question


def _label(text: bytes) -> bytes:
    return bytes([len(text)]) + text


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (HEADER + _label(b"www") + _label(b"example") + _label(b"com") + b"\x00\x00\x01\x00\x01", "www.example.com"),
        (HEADER[:12], None),  # shorter than a header with a question
        (b"\x12\x34\x01\x00\x00\x00" + b"\x00" * 6 + b"\x00", None),  # no question
        (HEADER + _label(b"www"), None),  # ends inside the name
        (HEADER + b"\x40" + b"a" * 64 + b"\x00", None),  # a label longer than 63
        (HEADER + b"\x0a" + b"abc", None),  # a label longer than what is left
        (HEADER + _label(b"bad label") + b"\x00", None),  # a character no host name has
        (HEADER + b"\x00", None),  # an empty name
        (HEADER + (_label(b"a" * 63) * 5) + b"\x00", None),  # longer than 253 characters
        (HEADER + _label(b"a") * 130, None),  # never ends within the label budget
    ],
)
def test_the_dns_question_reader_stops_on_every_malformed_length(data, expected):
    assert _dns_question(data) == expected


def _client_hello(extensions: bytes, *, session: bytes = b"", ciphers: bytes = b"\x13\x01", compression: bytes = b"\x00") -> bytes:
    body = b"\x03\x03" + b"\x11" * 32
    body += bytes([len(session)]) + session
    body += struct.pack("!H", len(ciphers)) + ciphers
    body += bytes([len(compression)]) + compression
    body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _server_name(name: bytes, *, declared: int | None = None, kind: int = 0) -> bytes:
    entry = bytes([kind]) + struct.pack("!H", len(name) if declared is None else declared) + name
    listing = struct.pack("!H", len(entry)) + entry
    return b"\x00\x00" + struct.pack("!H", len(listing)) + listing


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (_client_hello(_server_name(b"portal.example.com")), "portal.example.com"),
        (_client_hello(b"\x00\x17\x00\x00" + _server_name(b"mail.example.com")), "mail.example.com"),  # after another extension
        (_client_hello(_server_name(b"x.example.com"), session=b"\x22" * 32), "x.example.com"),
        (b"\x15" + _client_hello(_server_name(b"a.example"))[1:], None),  # not a handshake record
        (_client_hello(_server_name(b"a.example"))[:40], None),  # cut before the session id
        (_client_hello(b"", ciphers=b""), None),  # no extensions at all
        (_client_hello(b"\x00\x00\x0f\xff" + b"\x00" * 8), None),  # an extension longer than what is left
        (_client_hello(_server_name(b"a.example", declared=200)), None),  # a name length past its extension
        (_client_hello(_server_name(b"")), None),  # an empty name
        (_client_hello(_server_name("سجل.example".encode())), None),  # not ASCII
        (_client_hello(_server_name(b"a.example", kind=1)), None),  # not a host name entry
        (_client_hello(b"\x00\x17\x00\x00" * 70), None),  # more extensions than the reader looks at
    ],
)
def test_the_tls_server_name_reader_stops_on_every_malformed_length(data, expected):
    assert _tls_name(data) == expected


def _capture(frames: list[bytes], linktype: int = dpkt.pcap.DLT_EN10MB) -> bytes:
    stream = io.BytesIO()
    writer = dpkt.pcap.Writer(stream, snaplen=2**21, linktype=linktype)
    for number, frame in enumerate(frames):
        writer.writepkt(frame, ts=1764590400 + number)
    return stream.getvalue()


def _dns_packet() -> bytes:
    query = HEADER + _label(b"example") + _label(b"org") + b"\x00\x00\x01\x00\x01"
    udp = dpkt.udp.UDP(sport=53000, dport=53, data=query)
    udp.ulen = len(udp)
    ip = dpkt.ip.IP(src=bytes([10, 0, 0, 5]), dst=bytes([10, 0, 0, 53]), p=dpkt.ip.IP_PROTO_UDP, data=udp)
    ip.len = len(ip)
    return bytes(ip)


def _udp_dns_frame() -> bytes:
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=dpkt.ip.IP(_dns_packet())))


def test_a_dns_query_becomes_one_flow_record():
    (record,) = packet_records(_capture([_udp_dns_frame()]), "lab", 10)
    assert (record["source_ip"], record["destination_ip"], record["normalized_fields"]["protocol"]) == ("10.0.0.5", "10.0.0.53", "udp")
    assert record["normalized_fields"]["dns_question"] == "example.org"


def test_a_frame_that_is_not_ip_is_skipped():
    arp = bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\xff" * 6, type=dpkt.ethernet.ETH_TYPE_ARP, data=b"\x00" * 28))
    records = list(packet_records(_capture([arp, _udp_dns_frame()]), "lab", 10))
    assert [record["normalized_fields"]["frame_number"] for record in records] == [2]


def test_a_broken_frame_is_kept_as_its_parse_error_and_the_next_one_is_read():
    records = list(packet_records(_capture([b"\x45\x00\x00", _dns_packet()], linktype=dpkt.pcap.DLT_RAW), "lab", 10))
    assert records[0]["__parse_error"] == "تعذرت قراءة الإطار؛ قد يكون تالفًا أو مقطوعًا"
    # Reported at its frame: the import stores a rejected row at its provenance row.
    assert records[0]["provenance"]["frame_number"] == records[0]["provenance"]["row"] == 1
    assert records[1]["source_ip"] == "10.0.0.5" and records[1]["normalized_fields"]["dns_question"] == "example.org"


@pytest.mark.parametrize(
    ("content", "maximum", "reason"),
    [
        (_capture([_udp_dns_frame()], linktype=dpkt.pcap.DLT_NULL), 10, "نوع الربط في الالتقاط غير مدعوم؛ يبقى الالتقاط الأصلي محفوظًا"),
        (_capture([_udp_dns_frame()] * 3), 2, "عدد الحزم يتجاوز حد السجلات المضبوط"),
        (_capture([_udp_dns_frame()[:14] + b"\x00" * 1048577]), 10, "إطار ملتقط يتجاوز 1 MiB"),
        (b"\xd4\xc3\xb2\xa1" + b"\x00" * 10, 10, None),  # a truncated file header
        (b"not a capture at all, just text", 10, None),
    ],
    ids=["link-type", "packet-count", "frame-size", "truncated-header", "not-a-capture"],
)
def test_a_capture_that_cannot_be_read_safely_is_refused(content, maximum, reason):
    with pytest.raises(ValueError) as refused:
        list(packet_records(content, "lab", maximum))
    # A refusal written for the analyst reaches the import with its own words; a file the reader cannot parse at all
    # takes the import's general message (socify.ingestion), never the library's.
    assert isinstance(refused.value, ValidationError) == (reason is not None)
    assert public_error_message(refused.value, "fallback") == (reason or "fallback")
