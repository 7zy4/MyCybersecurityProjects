"""Case references are numbered per team: one team's numbers never reveal another team's case
volume, two creations at once never collide, searches by reference stay inside the team, and a database whose
references were unique across every team is upgraded without changing any reference."""

import sqlite3
import threading
from pathlib import Path

import pytest

from socify.db import connect_path
from socify.migrations import MIGRATIONS
from socify.schema import case_reference_rebuild_needed, ensure_schema
from socify.timeutils import utc_now
from tests.conftest import create_team, issue_session

PASSWORD = "A-long-unique-pass-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential
CASE = {"title": "Phishing triage", "reason": "alert_review", "objective": "Establish impact from retained evidence"}


def _team_client(app, email, team):
    manager = create_team(app, email, "Team Lead", team, PASSWORD)
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    try:
        workspace = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
    finally:
        connection.close()
    browser = app.test_client()
    with browser.session_transaction() as state:
        state.update(user_id=manager, workspace_id=workspace, user_role="soc_manager", session_id=issue_session(app, manager, workspace))
    return browser


def _create(browser, title="Phishing triage"):
    created = browser.post("/api/cases", json={**CASE, "title": title})
    assert created.status_code == 201, created.json
    return created.json


def test_each_team_numbers_its_own_cases(app, client, login_as):
    prefix = f"CASE-{utc_now().year}-"
    login_as("analyst")
    first = _create(client)["reference"]
    second = _create(client)["reference"]
    assert int(second.removeprefix(prefix)) == int(first.removeprefix(prefix)) + 1
    other = _team_client(app, "lead@second-team.test", "Second team")
    assert _create(other)["reference"] == f"{prefix}000001"
    assert _create(other)["reference"] == f"{prefix}000002"
    # The first team's numbering went on from its own count, untouched by the second team's cases.
    assert _create(client)["reference"] == f"{prefix}{int(second.removeprefix(prefix)) + 1:06d}"


def test_two_creations_at_once_in_one_team_never_collide(app):
    browsers = [_team_client(app, "lead@busy-team.test", "Busy team")]
    with browsers[0].session_transaction() as state:
        copied = dict(state)
    second = app.test_client()
    with second.session_transaction() as state:
        state.update(copied)
    browsers.append(second)
    answers: list = []
    threads = [threading.Thread(target=lambda browser=browser: answers.append(browser.post("/api/cases", json=CASE))) for browser in browsers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(answer.status_code for answer in answers) == [201, 201]
    prefix = f"CASE-{utc_now().year}-"
    assert sorted(answer.json["reference"] for answer in answers) == [f"{prefix}000001", f"{prefix}000002"]


def test_a_search_by_reference_stays_inside_the_team(app, client, login_as):
    login_as("soc_manager")
    for _ in range(2):
        _create(client, "First team incident")
    other = _team_client(app, "lead@third-team.test", "Third team")
    mine = _create(other, "Second team incident")["reference"]
    for path in (f"/api/cases?q={mine}", f"/api/incidents?q={mine}"):
        found = other.get(path).json["items"]
        assert [item["title"] for item in found] == ["Second team incident"], path
        assert all(item["title"] != "Second team incident" for item in client.get(path).json["items"])


def test_a_removed_number_is_never_given_again(app, client, login_as, database):
    login_as("analyst")
    last = _create(client)
    # The newest case no longer holds its number (as if it were removed): the number is still not given again.
    database.execute("UPDATE incident_cases SET reference = 'REMOVED-' || id WHERE id = ?", (last["id"],))
    following = _create(client)["reference"]
    assert following != last["reference"] and following > last["reference"]


# Upgrading a database created before references were numbered per team -----------------------------------------------


def _old_shape(path: Path) -> None:
    """Turn a fresh database back into the old shape: references unique across every team, schema version 1."""
    connection = sqlite3.connect(path, isolation_level=None)
    try:
        connection.execute("PRAGMA foreign_keys = OFF")
        definition = connection.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'incident_cases'").fetchone()[0]
        attached = [
            row[0] for row in connection.execute("SELECT sql FROM sqlite_master WHERE tbl_name = 'incident_cases' AND sql IS NOT NULL AND type != 'table'")
        ]
        assert "reference TEXT NOT NULL," in definition
        connection.execute("DROP TABLE incident_cases")
        connection.execute(definition.replace("reference TEXT NOT NULL,", "reference TEXT NOT NULL UNIQUE,", 1))
        for statement in attached:
            if "idx_cases_workspace_reference" not in statement:
                connection.execute(statement)
        connection.execute("DROP TABLE case_reference_counters")
        now = "2026-11-01T00:00:00Z"
        connection.execute("INSERT INTO workspaces (id, public_id, name, created_at) VALUES (2, 'TEAM-B', 'Team B', ?)", (now,))
        creators = {}
        for workspace in (1, 2):
            creators[workspace] = connection.execute(
                "INSERT INTO users (email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
                "VALUES (?, 'x', 'Lead', 'soc_manager', 'Team', ?, ?, ?, 1)",
                (f"lead-{workspace}@example.test", workspace, now, now),
            ).lastrowid
        for identifier, reference, workspace in (
            (1, "CASE-2026-000001", 1),
            (2, "CASE-2026-000002", 2),
            (3, "CASE-2026-000003", 1),
            (4, "CASE-2025-000007", 1),
        ):
            connection.execute(
                "INSERT INTO incident_cases (id, reference, workspace_id, title, creator, created_at, updated_at) VALUES (?, ?, ?, 'Case', ?, ?, ?)",
                (identifier, reference, workspace, creators[workspace], now, now),
            )
        connection.execute(
            "INSERT INTO case_history (case_id, actor_id, action, correlation_id, created_at) VALUES (3, ?, 'created', 'c', ?)", (creators[1], now)
        )
        connection.execute("UPDATE sqlite_sequence SET seq = 50 WHERE name = 'incident_cases'")
        connection.execute("PRAGMA user_version = 1")
    finally:
        connection.close()


def test_an_old_database_is_upgraded_without_changing_a_reference(tmp_path):
    fresh, old = tmp_path / "fresh.db", tmp_path / "old.db"
    for path in (fresh, old):
        connection = connect_path(str(path), True)
        ensure_schema(connection)
        connection.close()
    _old_shape(old)
    connection = connect_path(str(old), True)
    try:
        assert case_reference_rebuild_needed(connection)
        ensure_schema(connection)
        assert not case_reference_rebuild_needed(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == MIGRATIONS[-1][0]
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        references = connection.execute("SELECT id, reference, workspace_id FROM incident_cases ORDER BY id").fetchall()
        assert [tuple(row) for row in references] == [
            (1, "CASE-2026-000001", 1),
            (2, "CASE-2026-000002", 2),
            (3, "CASE-2026-000003", 1),
            (4, "CASE-2025-000007", 1),
        ]
        assert connection.execute("SELECT case_id FROM case_history").fetchone()[0] == 3
        counters = {(row[0], row[1]): row[2] for row in connection.execute("SELECT workspace_id, year, last FROM case_reference_counters")}
        assert counters == {(1, 2026): 3, (2, 2026): 2, (1, 2025): 7}
        assert connection.execute("SELECT seq FROM sqlite_sequence WHERE name = 'incident_cases'").fetchone()[0] == 50
        # The reference is unique within a team now, not across teams.
        creator = {row[1]: row[0] for row in connection.execute("SELECT id, workspace_id FROM users")}
        insert = (
            "INSERT INTO incident_cases (reference, workspace_id, title, creator, created_at, updated_at) VALUES ('CASE-2026-000003', ?, 'Case', ?, 'x', 'x')"
        )
        connection.execute(insert, (2, creator[2]))
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(insert, (1, creator[1]))
    finally:
        connection.close()
    # Stored exactly as a fresh database stores it, so later upgrades see one schema.
    shapes = []
    for path in (fresh, old):
        probe = sqlite3.connect(path)
        shapes.append(
            sorted(probe.execute("SELECT type, name, sql FROM sqlite_master WHERE tbl_name IN ('incident_cases', 'case_reference_counters')").fetchall())
        )
        probe.close()
    assert shapes[0] == shapes[1]
