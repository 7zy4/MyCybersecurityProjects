"""Passwords long enough but easy to guess are refused by structure: the person's own details, a short repeated unit, a
run of keys, or a common word with only digits and symbols around it. Long, varied passphrases still pass."""

import pytest

from socify import password_policy
from socify.password_policy import COMMON, PERSONAL, REPEATED, RUN, guessable
from socify.security import password_error


@pytest.mark.parametrize(
    "password,reason",
    [
        ("123456789012", RUN),
        ("qwerty123456", RUN),
        ("zyxwvu987654", RUN),
        # Keyboard columns and zigzags, with or without Shift: the walks people type as a "random" password.
        ("1q2w3e4r5t6y", RUN),
        ("1q2w3e4r5t6y7u", RUN),
        ("1qaz@WSX3edc", RUN),
        ("!QAZ2wsx#EDC", RUN),
        ("1qaz2wsx3edc", RUN),
        ("zaq12wsxcde3", RUN),
        ("abcabcabcabc", REPEATED),
        ("aaaaaaaaaaaa", REPEATED),
        ("Password12345", COMMON),
        ("p@ssw0rd2026!", COMMON),
        ("Welcome@2026", COMMON),
        ("Dragon!Dragon!99", COMMON),
        ("2026-Ramadan-2026", COMMON),
        ("L0nd0n-2026-#", COMMON),
        ("Socify-2026-Strong!", PERSONAL),
        ("S0c1fy-Lantern-Quartz", PERSONAL),
    ],
)
def test_guessable_passwords_are_refused_with_the_reason(password, reason):
    assert guessable(password) == reason


@pytest.mark.parametrize(
    "password",
    [
        "Demo-Safe-Password-2026!",
        "Long-Unique-Sample-Password-2026",
        "Granite-Harbor-Lantern-2026!",
        "correct horse battery staple",
        "my dragon sleeps under the bridge",
        "Tq7#vL2!pW9$zR4",
        # Digits and symbols only: a common word read into them by letter swaps (3 for e, 7 for t) is no word typed.
        "83!7357#2961$",
        "9234913!5520#",
    ],
)
def test_long_varied_passwords_pass(password):
    assert guessable(password) is None


def test_the_persons_address_name_and_team_are_refused_and_short_words_are_not():
    context = {"email": "Noura.Alharbi@example.test", "name": "Noura Al Harbi", "team": "Blue Falcon SOC"}
    for password in ("noura.alharbi-2026!", "Alharbi-Lantern-77", "N0ura-Lantern-Quartz", "Lantern-Quartz-Falcon", "Lantern Quartz Blue Falcon"):
        assert guessable(password, **context) == PERSONAL, password
    # "al", "soc" and "blue" are shorter than four characters or too common to say anything about the person.
    assert password_policy.personal_words(**context) == {"socify", "noura.alharbi", "noura", "alharbi", "harbi", "blue", "falcon"}
    assert guessable("Lantern-Quartz-Glacier-2026", **context) is None


def test_the_context_may_be_missing_or_of_any_type():
    assert password_policy.personal_words(email=None, name=None, team=None) == {"socify"}
    assert password_policy.personal_words(email=123, name=["x"], team={"y": 1}) == {"socify"}
    assert password_policy.personal_words(email="ab@example.test") == {"socify"}


def test_password_error_checks_the_length_first_then_how_guessable_it_is():
    assert password_error("Short-1!") is not None and password_error("Short-1!") != RUN
    assert password_error("qwerty123456") == RUN
    assert password_error("Lantern-Quartz-Glacier", name="Glacier Team") == PERSONAL
    assert password_error("Lantern-Quartz-Glacier-2026") is None


def test_the_length_refusals_name_the_real_limits():
    # The lower bound is in characters; the upper one is the hash function's 72 bytes, so 73 Latin letters or 37 Arabic
    # ones are over it although both are well under 128 characters.
    short = "يجب ألا تقل كلمة المرور عن 12 محرفًا دون احتساب المسافات"
    assert password_error("Short-1!") == short
    # Spaces are not counted toward the minimum or the distinct characters: five letters padded to twelve are refused,
    # while a pass phrase of words, whose letters alone reach twelve, passes with its spaces kept.
    assert password_error("   Ab9!x   ") == short and password_error("Ab9!x" + " " * 20) == short
    assert password_error("a b c d e f g h i j k") == short
    assert password_error("aaaa bbbb cccc dddd") == "كلمة المرور شائعة أو سهلة التخمين"
    assert password_error("lantern quartz glacier harbor") is None
    over = "يجب ألا تتجاوز كلمة المرور 72 بايت بترميز UTF-8"
    assert password_error("Lantern-Quartz-" + "x" * 58) == over
    assert password_error("فانوس-مرفأ-" + "ب" * 27) == over
    assert password_error("Lantern-Quartz-" + "x" * 200) == over
    assert password_error("Lantern-Quartz-Glacier-Harbor-Falcon-Meadow-Copper-Willow-Ember-River-91") is None
