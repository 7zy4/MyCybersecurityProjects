"""Messages deliberately authored for users, separated from internal exceptions, and identifier patterns shared by
every module that checks them."""

import re
from typing import Any

# An ATT&CK technique or sub-technique id. ASCII digits only: ``\d`` also matches Arabic-Indic and other digits, which
# no catalogue id contains.
TECHNIQUE_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
TECHNIQUE_IN_TEXT = re.compile(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b")

# The bidirectional formatting characters: the Arabic letter mark, the left-to-right and right-to-left marks, the
# embeddings and overrides, and the isolates. Every module that keeps them out of a page, a report, a file name or a
# provider's text uses this one set, so none of them misses one the others catch.
BIDI_CONTROL_CHARS = "\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
BIDI_CONTROLS = re.compile(f"[{BIDI_CONTROL_CHARS}]")

# A surrogate code point left alone in decoded text: what a JSON "\ud800" escape becomes, typically a field cut in the
# middle of an emoji or a Windows name with a broken UTF-16 unit. A valid escaped pair decodes to one character, so any
# surrogate still in a string is unpaired, and UTF-8 (the database, a hash, a page) cannot encode it.
UNPAIRED_SURROGATE = re.compile("[\ud800-\udfff]")


def replace_unpaired_surrogates(value: Any) -> tuple[Any, int]:
    """A decoded JSON value with every unpaired surrogate, in strings and object keys at any depth, replaced with
    U+FFFD, and how many were replaced; the value itself, uncopied, when there was none. Machine batches (alerts,
    events) keep their records this way rather than being refused whole for one broken string, as a capsule restore
    does with stray characters in event text."""
    if isinstance(value, str):
        return UNPAIRED_SURROGATE.subn("\ufffd", value)
    if isinstance(value, list):
        items = [replace_unpaired_surrogates(item) for item in value]
        replaced = sum(count for _item, count in items)
        return ([item for item, _count in items] if replaced else value), replaced
    if isinstance(value, dict):
        pairs = [(replace_unpaired_surrogates(key), replace_unpaired_surrogates(item)) for key, item in value.items()]
        replaced = sum(key_count + item_count for (_key, key_count), (_item, item_count) in pairs)
        return ({key: item for (key, _key_count), (item, _item_count) in pairs} if replaced else value), replaced
    return value, 0


def ascii_integer(value: object, digits: int = 19) -> int | None:
    """``value`` as a non-negative integer when it is text of 1 to ``digits`` ASCII digits, else None.

    Request text is checked against [0-9] only: str.isdigit() and str.isdecimal() also accept superscripts and other
    scripts' digits, and int() then either fails on them (an unhandled error) or silently reads them."""
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9]{{1,{int(digits)}}}", value):
        return None
    return int(value)


class ValidationError(ValueError):
    """A refusal whose message is written for the person who sent the request. ``row`` is the line (or record) of an
    imported file the refusal is about, kept beside the message rather than in it, so the message stays one fixed
    sentence the interface can read in either language and the place is still reported."""

    def __init__(self, message: str, row: int | None = None):
        super().__init__(message)
        self.public_message = message
        self.row = row


def public_error_message(error: BaseException, fallback: str) -> str:
    """Never serialize database, parser, filesystem, or other library exceptions."""
    if isinstance(error, ValidationError):
        return error.public_message[:500]
    return fallback
