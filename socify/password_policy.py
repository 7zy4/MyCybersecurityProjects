"""What makes a password easy to guess beyond its length (socify.security.password_error checks the length first).

The minimum is twelve characters, longer than almost every entry of the public lists of common passwords, so a copy of
such a list would refuse little. What still passes the length rule is structure, and structural rules catch whole
families at once:

- the person's own details: the email's local part, a word of their name or team name (four characters or more), or
  the product's name;
- a short unit repeated (``abcabcabcabc``);
- mostly a run of letters, digits or keys along a keyboard row or column (``qwerty123456``, ``1qaz2wsx3edc``);
- a common word or phrase, alone or repeated, with nothing but digits and symbols around it (``Password2026!``,
  ``Welcome@2026``, ``Dragon!Dragon!99``).

Each rule looks at the password case-folded, with spaces removed and with the usual letter-for-digit swaps undone
(``p@ssw0rd`` reads as ``password``). The swaps replace one character with one character, so a position in a swapped
reading is the same position in the password as typed.
"""

import re
from collections.abc import Iterable

PRODUCT_NAME = "socify"

# Written for this project: words and phrases people build passwords from, ordered loosely by theme. A base here is
# refused only with digits and symbols around it, so a long passphrase that merely contains one of them still passes.
COMMON_BASES = frozenset(
    {
        # Passwords about passwords and accounts
        "password", "passphrase", "passcode", "passwd", "letmein", "welcome", "welcomeback", "changeme", "changeit",
        "default", "secret", "topsecret", "access", "login", "logon", "signin", "admin", "administrator", "root", "toor",
        "superuser", "sysadmin", "user", "username", "guest", "master", "temp", "temporary", "test", "testing", "demo",
        "trustno", "trustnoone", "whatever", "nothing", "secure", "security", "private",
        # Keyboard patterns, kept here as well as in the run rule below
        "qwerty", "qwertz", "azerty", "asdf", "zxcv", "abc", "abcd", "qazwsx", "1qaz2wsx", "zaq12wsx", "1q2w3e4r",
        "1q2w3e4r5t", "1q2w3e4r5t6y", "q1w2e3r4", "q1w2e3r4t5", "q1w2e3r4t5y6", "a1b2c3d4", "a1b2c3d4e5",
        # Affection and everyday words
        "iloveyou", "loveyou", "love", "lovely", "hello", "helloworld", "freedom", "happy", "happybirthday", "birthday",
        "family", "mother", "father", "baby", "angel", "blessed", "princess", "prince", "sunshine", "flower", "friend",
        "forever", "money", "lucky",
        # Popular culture, sport and animals
        "dragon", "monkey", "shadow", "starwars", "superman", "batman", "spiderman", "pokemon", "matrix", "football",
        "soccer", "baseball", "basketball", "hockey", "liverpool", "chelsea", "arsenal", "barcelona", "realmadrid",
        "manchester", "juventus", "killer", "hunter", "ranger", "buster", "tigger", "tiger", "lion", "eagle", "falcon",
        "phoenix", "panther", "mustang", "ferrari", "porsche",
        # Food and colours
        "cookie", "chocolate", "cheese", "coffee", "banana", "orange", "purple", "silver", "golden", "diamond",
        # Seasons, months and days
        "summer", "winter", "spring", "autumn", "january", "february", "march", "april", "june", "july", "august",
        "september", "october", "november", "december", "monday", "friday", "sunday", "weekend", "holiday",
        "christmas", "newyear", "ramadan",
        # Work, technology and the kind of team that runs this product
        "computer", "internet", "google", "facebook", "microsoft", "windows", "linux", "ubuntu", "oracle", "server",
        "network", "cyber", "cybersecurity", "hacker", "firewall", "company", "office", "business", "manager",
        "support", "service", "system", "analyst", "incident", "alert",
        # Common names and places
        "michael", "jordan", "thomas", "robert", "daniel", "jennifer", "jessica", "ashley", "charlie", "mohammed",
        "muhammad", "mohammad", "ahmed", "abdullah", "khalid", "faisal", "sultan", "fahad", "omar", "bismillah",
        "allah", "saudi", "saudiarabia", "riyadh", "jeddah", "makkah", "dubai", "egypt", "london",
    }
)  # fmt: skip

# Letter-for-digit swaps people use to dress up a word. "1" stands for both "i" and "l", so there are two readings.
_SWAPS = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "@": "a", "$": "s", "!": "i"}
_READINGS = (str.maketrans({**_SWAPS, "1": "i"}), str.maketrans({**_SWAPS, "1": "l"}))
# What a run is read along: the alphabet and the digits, each keyboard row, each column of a US keyboard read from the
# digit down (``1qaz``, and ``!qaz`` with Shift held on the digit), the shifted digit row, and the zigzag between the
# digit row and the row below it (``1q2w3e``, ``q1w2e3``). Column walks such as ``1qaz2wsx3edc`` and ``zaq12wsxcde3``
# are on every list of common passwords, so a password made mostly of them is a run like ``qwerty123456``.
_COLUMNS = ("1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik,", "9ol.", "0p;/")
_SHIFTED_DIGITS = "!@#$%^&*()"
_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    *_COLUMNS,
    *(shifted + column[1:] for shifted, column in zip(_SHIFTED_DIGITS, _COLUMNS, strict=True)),
    _SHIFTED_DIGITS,
    "1q2w3e4r5t6y7u8i9o0p",
    "q1w2e3r4t5y6u7i8o9p0",
)

PERSONAL = "كلمة المرور تحتوي بريدك أو اسمك أو اسم فريقك أو اسم المنتج؛ اختر كلمة لا يعرفها غيرك"
REPEATED = "كلمة المرور تكرار لمقطع قصير؛ اختر كلمة أكثر تنوعًا"
RUN = "كلمة المرور في معظمها تسلسل أحرف أو أرقام أو مفاتيح متجاورة؛ اختر كلمة أكثر تنوعًا"
COMMON = "كلمة المرور كلمة شائعة لا يحيط بها إلا أرقام ورموز؛ اختر عبارة لا يسهل تخمينها"


def _words(value: object) -> list[str]:
    """The words of a name, team name or email local part, case-folded, four characters or more."""
    if not isinstance(value, str):
        return []
    return [word for word in re.split(r"[\W_]+", value.casefold()) if len(word) >= 4]


def personal_words(*, email: object = None, name: object = None, team: object = None) -> set[str]:
    """What a password must not contain: the email's local part and its words, the words of the name and team name,
    and the product's name."""
    words = {PRODUCT_NAME}
    if isinstance(email, str) and "@" in email:
        local = email.rsplit("@", 1)[0].casefold()
        if len(local) >= 4:
            words.add(local)
        words.update(_words(local))
    for value in (name, team):
        words.update(_words(value))
    return words


def _repeated(text: str) -> bool:
    return any(text == (text[:size] * (len(text) // size + 1))[: len(text)] for size in range(1, min(6, len(text) - 1) + 1))


def _run_share(text: str) -> int:
    """How many characters belong to a run of three or more successive letters, digits or keys in a row, forwards or
    backwards."""
    covered = [False] * len(text)
    for sequence in _SEQUENCES:
        for step in (1, -1):
            start = 0
            for index in range(1, len(text) + 1):
                successive = (
                    index < len(text)
                    and text[index - 1] in sequence
                    and text[index] in sequence
                    and sequence.index(text[index]) - sequence.index(text[index - 1]) == step
                )
                if not successive:
                    if index - start >= 3:
                        covered[start:index] = [True] * (index - start)
                    start = index
    return sum(covered)


def _only_digits_and_symbols(text: str) -> bool:
    return not any(character.isalpha() for character in text)


def _repeats_end(typed: str, reading: str, base: str, end: int) -> int:
    """Where ``base``, found ending at ``end``, stops repeating; digits and symbols may sit between the repeats
    (``Dragon!Dragon!99``)."""
    scan = end
    while scan < len(typed):
        if reading.startswith(base, scan):
            end = scan = scan + len(base)
        elif typed[scan].isalpha():
            break
        else:
            scan += 1
    return end


def _common_base(typed: str, readings: Iterable[str]) -> bool:
    """A common base (or the same base repeated) with nothing but digits and symbols before and after it.

    A base is matched only where the person typed at least one letter of it: a word dressed up with swaps keeps some of
    its letters (``p@ssw0rd``), while digits that merely read as a word (``7357`` as ``test``) are part of a numeric or
    generated password, not a word, and must not be refused as one."""
    for reading in readings:
        for base in COMMON_BASES:
            start = reading.find(base)
            while start != -1:
                end = _repeats_end(typed, reading, base, start + len(base))
                spelled = not _only_digits_and_symbols(typed[start : start + len(base)])
                if spelled and _only_digits_and_symbols(typed[:start]) and _only_digits_and_symbols(typed[end:]):
                    return True
                start = reading.find(base, start + 1)
    return False


def guessable(password: str, *, email: object = None, name: object = None, team: object = None) -> str | None:
    """Why ``password`` is easy to guess, or None. ``email``, ``name`` and ``team`` describe the account it is for; any of
    them may be left out where the caller does not know it."""
    typed = "".join(password.casefold().split())
    readings = [typed, *(typed.translate(table) for table in _READINGS)]
    if any(word in reading for word in personal_words(email=email, name=name, team=team) for reading in readings):
        return PERSONAL
    if _repeated(typed):
        return REPEATED
    if _run_share(typed) * 2 > len(typed):
        return RUN
    if _common_base(typed, readings):
        return COMMON
    return None
