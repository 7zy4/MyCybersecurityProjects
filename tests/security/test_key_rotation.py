import base64
import hashlib
import sqlite3

import pytest
from cryptography.fernet import InvalidToken

from socify import create_app
from socify.key_rotation import ENCRYPTED_COLUMNS, RotationError, rotate, survey
from socify.security import decrypt_bytes, decrypt_secret, encrypt_bytes, encrypt_secret, fernet_for

OLD, NEW = "previous-credential-key", "current-credential-key"  # pragma: allowlist secret


def _app(app, key, previous=None):
    base = {name: app.config[name] for name in ("DATABASE", "TESTING", "WTF_CSRF_ENABLED", "SECRET_KEY")}
    return create_app({**base, "CREDENTIAL_KEY": key, "CREDENTIAL_KEY_PREVIOUS": previous})


def test_every_ciphertext_column_in_the_schema_is_rotated(database):
    found = set()
    for (table,) in database.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
        for column in database.execute(f"PRAGMA table_info({table})").fetchall():
            if "ciphertext" in column[1]:
                found.add((table, column[1]))
    assert found | {("autopsy_report_files", "content")} == set(ENCRYPTED_COLUMNS)


def test_previous_key_reads_old_values_and_new_values_use_the_current_key(app):
    with _app(app, OLD).app_context():
        text, binary = encrypt_secret("source credential"), encrypt_bytes(b"\x00raw evidence\xff")
    with _app(app, NEW).app_context():
        with pytest.raises(ValueError, match="cannot be decrypted"):
            decrypt_secret(text)
        with pytest.raises(ValueError, match="cannot be decrypted"):
            decrypt_bytes(binary)
    with _app(app, NEW, OLD).app_context():
        assert decrypt_secret(text) == "source credential" and decrypt_bytes(binary) == b"\x00raw evidence\xff"
        fresh = encrypt_secret("written during rotation")
    with _app(app, NEW).app_context():
        assert decrypt_secret(fresh) == "written during rotation"


def test_binary_evidence_is_stored_once_and_legacy_base64_rows_still_open(app):
    content = bytes(range(256)) * 400
    with app.app_context():
        stored = encrypt_bytes(content)
        legacy = encrypt_secret(base64.b64encode(content).decode())
        assert decrypt_bytes(stored) == content and decrypt_bytes(legacy) == content
        assert len(stored) < 0.8 * len(legacy)
        # Content that is itself base64 text must come back unchanged, not decoded a second time.
        assert decrypt_bytes(encrypt_bytes(b"QUJDRA==")) == b"QUJDRA=="


def test_rotation_moves_every_value_to_the_current_key_and_keeps_plaintext_and_triggers(app, database, user_ids):
    key = app.config["CREDENTIAL_KEY"]
    evidence = b"\x00\x01 rotation evidence \xfe\xff"
    with app.app_context():
        from socify.security import cipher

        secret, marked, sample = encrypt_secret("JBSWY3DPEHPK3PXP"), encrypt_bytes(evidence), cipher().encrypt(evidence)
    database.execute("PRAGMA foreign_keys = OFF")  # the rows below stand alone; rotation never follows references
    for user, value in ((user_ids["analyst"], secret), (user_ids["admin"], marked)):
        database.execute("INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at) VALUES (?, ?, 1, '2026-01-01T00:00:00Z')", (user, value))
    database.execute(
        "INSERT INTO autopsy_samples(case_id, evidence_id, filename, sha256, size, ciphertext, created_by, created_at) VALUES (1, 1, 'rotation.bin', ?, ?, ?, ?, '2026-01-01T00:00:00Z')",
        (hashlib.sha256(evidence).hexdigest(), len(evidence), sample, user_ids["admin"]),
    )
    triggers = database.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall()
    before = survey(database, key)
    assert before["mfa_enrollments.secret_ciphertext"] == {"current": 2, "previous": 0} and before["autopsy_samples.ciphertext"] == {
        "current": 1,
        "previous": 0,
    }
    waiting = survey(database, NEW)
    assert waiting["mfa_enrollments.secret_ciphertext"] == {"current": 0, "previous": 2}

    report = rotate(database, NEW, key)
    assert report["mfa_enrollments.secret_ciphertext"] == {"rotated": 2, "already_current": 0}
    assert report["autopsy_samples.ciphertext"] == {"rotated": 1, "already_current": 0}
    assert all(counts["previous"] == 0 for counts in survey(database, NEW).values())
    assert database.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall() == triggers
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        database.execute("UPDATE autopsy_samples SET filename = 'changed'")
    stored = database.execute("SELECT ciphertext FROM autopsy_samples WHERE filename = 'rotation.bin'").fetchone()[0]
    assert isinstance(stored, bytes) and fernet_for(NEW).decrypt(stored) == evidence
    rows = dict(database.execute("SELECT user_id, secret_ciphertext FROM mfa_enrollments").fetchall())
    with _app(app, NEW).app_context():
        assert decrypt_secret(rows[user_ids["analyst"]]) == "JBSWY3DPEHPK3PXP"
        assert rows[user_ids["admin"]].startswith("b1:") and decrypt_bytes(rows[user_ids["admin"]]) == evidence
    assert rotate(database, NEW, key)["autopsy_samples.ciphertext"] == {"rotated": 0, "already_current": 1}


def test_rotation_changes_nothing_when_a_value_fits_neither_key(app, database, user_ids):
    key = app.config["CREDENTIAL_KEY"]
    with app.app_context():
        good = encrypt_secret("JBSWY3DPEHPK3PXP")
    database.execute(
        "INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at) VALUES (?, ?, 1, '2026-01-01T00:00:00Z')", (user_ids["analyst"], good)
    )
    foreign = fernet_for("some-other-key").encrypt(b"lost").decode()
    database.execute(
        "INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at) VALUES (?, ?, 1, '2026-01-01T00:00:00Z')", (user_ids["admin"], foreign)
    )
    with pytest.raises(RotationError, match="mfa_enrollments.secret_ciphertext"):
        rotate(database, NEW, key)
    rows = dict(database.execute("SELECT user_id, secret_ciphertext FROM mfa_enrollments").fetchall())
    assert rows == {user_ids["analyst"]: good, user_ids["admin"]: foreign}
    assert not database.in_transaction


class _CountingConnection:
    """The connection rotate() is given, counting the rows each read of a column hands back."""

    def __init__(self, connection):
        self.connection = connection
        self.rows_per_read = []

    def execute(self, sql, parameters=()):
        cursor = self.connection.execute(sql, parameters)
        return _CountingCursor(cursor, self.rows_per_read) if sql.startswith("SELECT rowid") else cursor

    def __getattr__(self, name):
        return getattr(self.connection, name)


class _CountingCursor:
    def __init__(self, cursor, counts):
        self.cursor, self.counts = cursor, counts
        counts.append(0)

    def __iter__(self):
        for row in self.cursor:
            self.counts[-1] += 1
            yield row

    def fetchall(self):
        rows = self.cursor.fetchall()
        self.counts[-1] += len(rows)
        return rows

    def close(self):
        self.cursor.close()


def _samples(database, user_ids, key, count):
    """``count`` quarantined samples encrypted with ``key``, in rowid order; the table refuses updates by trigger."""
    database.execute("PRAGMA foreign_keys = OFF")  # the rows below stand alone; rotation never follows references
    stored = []
    for number in range(count):
        evidence = f"sample {number}".encode()
        value = fernet_for(key).encrypt(evidence)
        database.execute(
            "INSERT INTO autopsy_samples(case_id, evidence_id, filename, sha256, size, ciphertext, created_by, created_at) VALUES (1, 1, ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')",
            (f"page-{number}.bin", hashlib.sha256(evidence).hexdigest(), len(evidence), value, user_ids["admin"]),
        )
        stored.append((value, evidence))
    return stored


def _under(database, key):
    """For each sample in rowid order, whether ``key`` opens it."""
    opened = []
    for (value,) in database.execute("SELECT ciphertext FROM autopsy_samples WHERE filename LIKE 'page-%' ORDER BY rowid"):
        try:
            fernet_for(key).decrypt(value)
        except InvalidToken:
            opened.append(False)
        else:
            opened.append(True)
    return opened


def test_rotation_reads_and_commits_in_bounded_pages_and_rotates_everything(app, database, user_ids):
    key = app.config["CREDENTIAL_KEY"]
    stored = _samples(database, user_ids, key, 7)
    triggers = database.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall()
    counting = _CountingConnection(database)
    report = rotate(counting, NEW, key, batch_rows=2)
    assert report["autopsy_samples.ciphertext"] == {"rotated": 7, "already_current": 0}
    # No read of a column ever hands back more than one page: memory holds one page of values at a time.
    assert counting.rows_per_read and max(counting.rows_per_read) <= 2
    assert _under(database, NEW) == [True] * 7
    rows = [
        fernet_for(NEW).decrypt(value) for (value,) in database.execute("SELECT ciphertext FROM autopsy_samples WHERE filename LIKE 'page-%' ORDER BY rowid")
    ]
    assert rows == [evidence for _, evidence in stored]
    assert database.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall() == triggers
    assert not database.in_transaction


def test_a_failure_in_a_later_page_keeps_earlier_pages_and_a_second_run_finishes(app, database, user_ids, monkeypatch):
    from socify import key_rotation

    key = app.config["CREDENTIAL_KEY"]
    stored = _samples(database, user_ids, key, 7)
    triggers = database.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall()
    failing, split = stored[4][0], key_rotation._token

    def broken(value):
        # The fifth sample, the first row of the third page of two, cannot be handled this time.
        if value == failing:
            raise RotationError("autopsy_samples.ciphertext row 5 failed")
        return split(value)

    monkeypatch.setattr(key_rotation, "_token", broken)
    with pytest.raises(RotationError, match="row 5"):
        rotate(database, NEW, key, batch_rows=2)
    # The first two pages are committed under the new key; the failed page and the ones after it are untouched.
    assert _under(database, NEW) == [True, True, True, True, False, False, False]
    assert _under(database, key) == [False, False, False, False, True, True, True]
    # The immutability triggers are back after the failed page, and nothing is left open.
    assert database.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall() == triggers
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        database.execute("UPDATE autopsy_samples SET filename = 'changed'")
    assert not database.in_transaction
    # Run again: what is already under the new key is skipped, and the rest is rotated.
    monkeypatch.setattr(key_rotation, "_token", split)
    assert rotate(database, NEW, key, batch_rows=2)["autopsy_samples.ciphertext"] == {"rotated": 3, "already_current": 4}
    assert _under(database, NEW) == [True] * 7
    assert database.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall() == triggers
