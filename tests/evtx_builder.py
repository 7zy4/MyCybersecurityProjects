"""Small Windows event log (EVTX) files written for tests, any number of records long.

The fixture in tests/fixtures/windows holds one record, so it cannot show what happens to the second. This writes the
same binary format: a file header, one chunk, and one record per event, each record carrying its own template whose
values are written in place (no substitutions), which is enough for the EVTX reader to give back each event's XML.
"""

import struct
import zlib
from dataclasses import dataclass, field

FILE_HEADER_SIZE = 0x1000
CHUNK_SIZE = 0x10000
CHUNK_RECORDS_START = 0x200
FRAGMENT_HEADER = b"\x0f\x01\x01\x00"


@dataclass
class Element:
    name: str
    attributes: dict[str, str] = field(default_factory=dict)
    children: list["Element"] = field(default_factory=list)
    text: str | None = None


def sysmon_event(event_id: int, computer: str, time: str, data: dict[str, str], channel: str = "Microsoft-Windows-Sysmon/Operational") -> Element:
    """An event as Sysmon writes it: its System block and one Data element per named value."""
    system = Element(
        "System",
        children=[
            Element("EventID", text=str(event_id)),
            Element("Channel", text=channel),
            Element("Computer", text=computer),
            Element("TimeCreated", attributes={"SystemTime": time}),
        ],
    )
    values = Element("EventData", children=[Element("Data", attributes={"Name": name}, text=value) for name, value in data.items()])
    return Element("Event", children=[system, values])


def _utf16(text: str) -> bytes:
    return text.encode("utf-16-le")


def _name(chunk: bytearray, name: str) -> None:
    encoded = _utf16(name)
    chunk += struct.pack("<IHH", 0, 0, len(encoded) // 2) + encoded + b"\x00\x00"


def _value(chunk: bytearray, text: str) -> None:
    encoded = _utf16(text)
    chunk += struct.pack("<BBH", 0x05, 0x01, len(encoded) // 2) + encoded


def _element(chunk: bytearray, element: Element) -> None:
    start = len(chunk)
    # Token, dependency, size of what follows the size field, and the offset of the name, written right after.
    chunk += struct.pack("<BHII", 0x41 if element.attributes else 0x01, 0xFFFF, 0, start + 11)
    _name(chunk, element.name)
    if element.attributes:
        size_at = len(chunk)
        chunk += b"\x00\x00\x00\x00"
        for index, (name, value) in enumerate(element.attributes.items()):
            more = index < len(element.attributes) - 1
            attribute = len(chunk)
            chunk += struct.pack("<BI", 0x46 if more else 0x06, attribute + 5)
            _name(chunk, name)
            _value(chunk, value)
        struct.pack_into("<I", chunk, size_at, len(chunk) - size_at - 4)
    if element.text is None and not element.children:
        chunk += b"\x03"
    else:
        chunk += b"\x02"
        if element.text is not None:
            _value(chunk, element.text)
        for child in element.children:
            _element(chunk, child)
        chunk += b"\x04"
    struct.pack_into("<I", chunk, start + 3, len(chunk) - start - 7)


def _record(chunk: bytearray, number: int, event: Element) -> None:
    start = len(chunk)
    chunk += struct.pack("<IIQQ", 0x2A2A, 0, number, 133_000_000_000_000_000 + number)
    chunk += FRAGMENT_HEADER
    instance = len(chunk)
    template = instance + 10
    chunk += struct.pack("<BBII", 0x0C, 0x01, number, template)
    # The template: next offset, a GUID whose first four bytes are its ID, and the length of its data.
    chunk += struct.pack("<II", 0, number) + bytes(12) + struct.pack("<I", 0)
    data = len(chunk)
    chunk += FRAGMENT_HEADER
    _element(chunk, event)
    chunk += b"\x00"
    struct.pack_into("<I", chunk, template + 0x14, len(chunk) - data)
    chunk += struct.pack("<I", 0)  # no substitution values: every value is written in the template
    while (len(chunk) - start + 4) % 8:
        chunk += b"\x00"
    size = len(chunk) - start + 4
    chunk += struct.pack("<I", size)
    struct.pack_into("<I", chunk, start + 4, size)


def evtx_file(events: list[Element]) -> bytes:
    """An EVTX file holding the events in order, numbered from 1."""
    chunk = bytearray(CHUNK_RECORDS_START)
    last = CHUNK_RECORDS_START
    for number, event in enumerate(events, 1):
        last = len(chunk)
        _record(chunk, number, event)
    following = len(chunk)
    if following > CHUNK_SIZE:
        raise ValueError("the events do not fit in one chunk")
    chunk += bytes(CHUNK_SIZE - following)
    count = len(events)
    struct.pack_into("<8sQQQQIIII", chunk, 0, b"ElfChnk\x00", 1, count, 1, count, 0x80, last, following, zlib.crc32(chunk[CHUNK_RECORDS_START:following]))
    struct.pack_into("<I", chunk, 0x7C, zlib.crc32(bytes(chunk[:0x78]) + bytes(chunk[0x80:CHUNK_RECORDS_START])))
    header = bytearray(FILE_HEADER_SIZE)
    struct.pack_into("<8sQQQIHHHH", header, 0, b"ElfFile\x00", 0, 0, count + 1, 0x80, 1, 3, FILE_HEADER_SIZE, 1)
    struct.pack_into("<I", header, 0x7C, zlib.crc32(bytes(header[:0x78])))
    return bytes(header) + bytes(chunk)
