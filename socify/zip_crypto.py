"""A one-file ZIP archive protected with the traditional PKWARE password (ZipCrypto), the form malware samples are
exchanged in: with the conventional password "infected", an analyst's antivirus does not remove the sample on download
and nobody opens it by a double click, while 7-Zip, unzip and the Windows file explorer still extract it.

ZipCrypto is not confidentiality: the password is public by convention. The sample stays encrypted at rest in SOCify
with the credential key; this wrapping only makes the downloaded file inert. Python's zipfile reads these archives
but cannot write them, so the format is written here (APPNOTE.TXT, section 6.1).
"""

import os
import struct
import zlib
from datetime import datetime

SAMPLE_ARCHIVE_PASSWORD = "infected"  # noqa: S105  # nosec B105  # pragma: allowlist secret - the public sample-archive convention


def _crc_table() -> tuple[int, ...]:
    """The CRC-32 table ZipCrypto updates its keys with (the same polynomial as the archive's checksum)."""
    table = []
    for index in range(256):
        value = index
        for _ in range(8):
            value = (value >> 1) ^ 0xEDB88320 if value & 1 else value >> 1
        table.append(value)
    return tuple(table)


_TABLE = _crc_table()
# The keystream byte depends only on the low 16 bits of key2: ((k | 2) * ((k | 2) ^ 1)) >> 8, precomputed once.
_STREAM = bytes(((((low | 2) * ((low | 2) ^ 1)) >> 8) & 0xFF) for low in range(65536))


def _encrypt(stream: bytes, password: bytes) -> bytes:
    """ZipCrypto over ``stream`` (the 12-byte encryption header followed by the data), keys set from ``password``.

    One loop turn per byte, run inside the download request: measured in the application image at about 0.65 seconds
    of one core per MiB of data that does not compress (a packed or encrypted sample, the usual case), so about 7
    seconds for the largest sample (MAX_SAMPLE_BYTES, 10 MiB). The request is not cut off (the workers' timeout watches
    the process, not one request), and the other requests of that worker are served more slowly meanwhile. Accepted
    rather than kept: storing the wrapped archive would keep a second copy of the sample on disk under a public
    password, and moving the work to another process is a job type for a rare action."""
    table, keystream = _TABLE, _STREAM
    key0, key1, key2 = 0x12345678, 0x23456789, 0x34567890
    for byte in password:
        key0 = (key0 >> 8) ^ table[(key0 ^ byte) & 0xFF]
        key1 = ((key1 + (key0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        key2 = (key2 >> 8) ^ table[(key2 ^ (key1 >> 24)) & 0xFF]
    output = bytearray(len(stream))
    for position, byte in enumerate(stream):
        output[position] = byte ^ keystream[key2 & 0xFFFF]
        key0 = (key0 >> 8) ^ table[(key0 ^ byte) & 0xFF]
        key1 = ((key1 + (key0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        key2 = (key2 >> 8) ^ table[(key2 ^ (key1 >> 24)) & 0xFF]
    return bytes(output)


def _dos_time(moment: datetime) -> tuple[int, int]:
    year = min(max(moment.year, 1980), 2107)
    return (moment.hour << 11) | (moment.minute << 5) | (moment.second // 2), ((year - 1980) << 9) | (moment.month << 5) | moment.day


def encrypted_zip(name: str, content: bytes, moment: datetime, password: str = SAMPLE_ARCHIVE_PASSWORD) -> bytes:
    """A ZIP holding ``content`` as ``name`` (ASCII), deflated and then encrypted with ``password``. The name is one plain
    file name: no directory part, no "." or "..", no control character."""
    if (
        not name
        or not name.isascii()
        or "/" in name
        or "\\" in name
        or name in {".", ".."}
        or any(ord(character) < 32 or ord(character) == 127 for character in name)
        or len(name) > 200
    ):
        raise ValueError("archive member name must be a short plain ASCII file name")
    crc = zlib.crc32(content) & 0xFFFFFFFF
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = compressor.compress(content) + compressor.flush()
    # The header's last byte repeats the CRC's high byte, so a reader can tell a wrong password before extracting.
    header = os.urandom(11) + bytes([crc >> 24])
    payload = _encrypt(header + deflated, password.encode("ascii"))
    clock, date = _dos_time(moment)
    encoded = name.encode("ascii")
    flags, method, version = 0x0001, 8, 20
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, version, flags, method, clock, date, crc, len(payload), len(content), len(encoded), 0) + encoded
    central = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII", 0x02014B50, version, version, flags, method, clock, date, crc, len(payload), len(content), len(encoded), 0, 0, 0, 0, 0, 0
        )
        + encoded
    )
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local) + len(payload), 0)
    return local + payload + central + end
