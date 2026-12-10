"""Numbered migrations: versioning, refusal of newer databases, atomic failure and concurrent start-up."""

import gzip
import json
import multiprocessing
import sqlite3
import threading
from pathlib import Path

import pytest

from socify import create_app, migrations
from socify.db import connect_path
from socify.migrations import MIGRATIONS, SchemaVersionError, schema_version
from socify.schema import ensure_schema
from tests.security import test_mssp_isolation as isolation
from tests.security.test_mssp_isolation import _grant

FIXTURE = Path(__file__).parents[1] / "fixtures" / "v2" / "synthetic-v2.db.gz"
NEWEST = MIGRATIONS[-1][0]
# The provider and client teams of the MSSP isolation tests, shared as the same fixture.
mssp_setup = isolation.mssp_setup


def _objects(path):
    connection = sqlite3.connect(path)
    try:
        return sorted(connection.execute("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall())
    finally:
        connection.close()


def _columns(path):
    connection = sqlite3.connect(path)
    try:
        tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
        return {table: sorted((row[1], row[2], row[3], row[4], row[5]) for row in connection.execute(f"PRAGMA table_info({table})")) for table in tables}
    finally:
        connection.close()


def _migrate(path):
    connection = connect_path(str(path), True)
    try:
        ensure_schema(connection)
        return schema_version(connection)
    finally:
        connection.close()


def test_steps_are_numbered_from_one_without_gaps():
    assert [number for number, _description, _step in MIGRATIONS] == list(range(1, len(MIGRATIONS) + 1))


def test_new_database_records_the_newest_version_and_reopening_changes_nothing(tmp_path):
    path = tmp_path / "fresh.db"
    assert _migrate(path) == NEWEST
    created = _objects(path)
    assert _migrate(path) == NEWEST and _migrate(path) == NEWEST
    assert _objects(path) == created


def test_database_from_before_numbering_is_upgraded_to_the_same_schema(tmp_path):
    fresh, unnumbered = tmp_path / "fresh.db", tmp_path / "unnumbered.db"
    _migrate(fresh)
    _migrate(unnumbered)
    connection = sqlite3.connect(unnumbered)
    connection.execute("PRAGMA user_version = 0")  # what every database created before this release contains
    connection.close()
    assert _migrate(unnumbered) == NEWEST
    assert _objects(unnumbered) == _objects(fresh)


def test_v2_fixture_upgrade_has_the_fresh_schema(tmp_path):
    fresh, upgraded = tmp_path / "fresh.db", tmp_path / "v2.db"
    _migrate(fresh)
    upgraded.write_bytes(gzip.decompress(FIXTURE.read_bytes()))
    assert _migrate(upgraded) == NEWEST
    # Columns added to an existing table by ALTER TABLE sit at its end, so compare definitions, not the CREATE text.
    assert _columns(upgraded) == _columns(fresh)
    indexes_and_triggers = [row for row in _objects(fresh) if row[0] in {"index", "trigger", "view"}]
    assert [row for row in _objects(upgraded) if row[0] in {"index", "trigger", "view"}] == indexes_and_triggers


def test_database_from_a_newer_release_is_refused(tmp_path):
    path = tmp_path / "newer.db"
    _migrate(path)
    before = _objects(path)
    connection = sqlite3.connect(path)
    connection.execute(f"PRAGMA user_version = {NEWEST + 1}")
    connection.close()
    with pytest.raises(SchemaVersionError, match=rf"version {NEWEST + 1} is newer than this SOCify release supports \({NEWEST}\)"):
        create_app({"DATABASE": str(path), "TESTING": True, "SECRET_KEY": "s", "CREDENTIAL_KEY": "c"})
    assert _objects(path) == before
    connection = sqlite3.connect(path)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == NEWEST + 1
    connection.close()


@pytest.mark.parametrize("start", ["new", "current"])
def test_failed_step_leaves_no_partial_schema_and_no_version_change(tmp_path, monkeypatch, start):
    path = tmp_path / "failing.db"
    if start == "current":
        _migrate(path)
    before_objects = _objects(path) if path.exists() else []
    before_version = NEWEST if start == "current" else 0

    def failing_step(connection):
        connection.execute("CREATE TABLE half_applied (id INTEGER)")
        connection.execute("INSERT INTO half_applied VALUES (1)")
        raise RuntimeError("step failed after changing the schema")

    monkeypatch.setattr(migrations, "MIGRATIONS", [*MIGRATIONS, (NEWEST + 1, "Failing step", failing_step)])
    with pytest.raises(RuntimeError, match="step failed after changing the schema"):
        _migrate(path)
    assert _objects(path) == before_objects
    connection = sqlite3.connect(path)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == before_version
    connection.close()
    monkeypatch.setattr(migrations, "MIGRATIONS", MIGRATIONS)
    assert _migrate(path) == NEWEST


def test_opening_a_new_database_waits_while_another_connection_writes(tmp_path):
    path = tmp_path / "fresh.db"
    writer = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    writer.execute("BEGIN IMMEDIATE")
    release = threading.Timer(0.3, writer.execute, ("COMMIT",))
    release.start()
    try:
        connection = connect_path(str(path))
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        connection.close()
    finally:
        release.join()
        writer.close()


def _start(path, barrier, results):
    barrier.wait(timeout=60)
    try:
        create_app({"DATABASE": path, "TESTING": False, "SECRET_KEY": "s" * 32, "CREDENTIAL_KEY": "c" * 32})
        results.put("ok")
    except Exception as error:  # reported to the parent test
        results.put(f"{type(error).__name__}: {error}")


@pytest.mark.parametrize("existing", [False, True], ids=["empty", "existing"])
def test_five_processes_starting_together_agree_on_one_schema(tmp_path, existing):
    path = tmp_path / "shared.db"
    reference = tmp_path / "reference.db"
    _migrate(reference)
    if existing:
        _migrate(path)
    context = multiprocessing.get_context("spawn")
    barrier, results = context.Barrier(5), context.Queue()
    processes = [context.Process(target=_start, args=(str(path), barrier, results)) for _ in range(5)]
    for process in processes:
        process.start()
    outcomes = [results.get(timeout=120) for _ in processes]
    for process in processes:
        process.join(timeout=30)
    assert outcomes == ["ok"] * 5, outcomes
    assert all(process.exitcode == 0 for process in processes)
    assert _objects(path) == _objects(reference)
    connection = sqlite3.connect(path)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == NEWEST
    assert connection.execute("SELECT COUNT(*) FROM workspaces").fetchone()[0] == 1
    connection.close()


def test_the_task_and_sign_in_lookups_use_their_indexes(tmp_path):
    connection = connect_path(str(tmp_path / "plans.db"), True)
    ensure_schema(connection)
    names = {row[1] for table in ("case_tasks", "login_attempts") for row in connection.execute(f"PRAGMA index_list({table})")}
    assert {"idx_case_tasks_case_status", "idx_case_tasks_assignee_status", "idx_login_attempts_address"} <= names
    plan = " ".join(
        row[3]
        for row in connection.execute(
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM login_attempts WHERE ip_address = ? AND succeeded = 0 AND occurred_at >= ? AND kind = 'sign_in'",
            ("198.51.100.7", "2026"),
        )
    )
    assert "idx_login_attempts_address" in plan
    tasks = " ".join(
        row[3]
        for row in connection.execute(
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM case_tasks t WHERE t.case_id = ? AND t.status NOT IN ('completed', 'reviewed')", (1,)
        )
    )
    assert "idx_case_tasks_case_status" in tasks
    connection.close()


def test_the_upgrade_keys_alert_reviews_by_case_and_leaves_one_owner_per_case(app, client, login_as, database, user_ids):
    from socify.db import get_db

    login_as("soc_manager")
    case_id = client.post("/api/cases", json={"title": "Opened before the upgrade", "assignee": user_ids["analyst"]}).json["id"]
    # What an earlier release left behind: the previous owner still marked owner beside the assignee, and alert reviews
    # keyed by the alert alone.
    for user in ("analyst", "instructor"):
        database.execute(
            "INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'owner', ?, '2026-11-01T00:00:00Z') "
            "ON CONFLICT(case_id, user_id) DO UPDATE SET responsibility = 'owner'",
            (case_id, user_ids[user], user_ids["soc_manager"]),
        )
    alert_id = database.execute(
        "INSERT INTO alerts(alert_id, workspace_id, rule_id, rule_version, reason, evidence, severity, confidence, detected_at, mitre_technique_ids, dedup_key, trace) "
        "VALUES ('ALT-upgrade', 1, (SELECT MIN(id) FROM rules), 1, 'Upgrade fixture', '{}', 'low', 0.5, '2026-11-01T00:00:00Z', '[]', 'upgrade-fixture', '{}')"
    ).lastrowid
    database.execute("DROP TABLE autopsy_alert_reviews")
    database.execute(
        "CREATE TABLE autopsy_alert_reviews(alert_id INTEGER PRIMARY KEY REFERENCES alerts(id), case_id INTEGER NOT NULL REFERENCES incident_cases(id), "
        "version INTEGER NOT NULL DEFAULT 1, payload TEXT NOT NULL CHECK(json_valid(payload)), changed_by INTEGER NOT NULL, changed_at TEXT NOT NULL)"
    )
    database.execute(
        "INSERT INTO autopsy_alert_reviews VALUES (?, ?, 2, '{\"verdict\":\"benign\"}', ?, '2026-11-01T00:00:00Z')",
        (alert_id, case_id, user_ids["soc_manager"]),
    )
    database.execute("PRAGMA user_version = 5")
    with app.app_context():
        ensure_schema(get_db())
        assert schema_version(get_db()) == NEWEST
    keyed_by = [row[1] for row in sorted(database.execute("PRAGMA table_info(autopsy_alert_reviews)"), key=lambda row: row[5]) if row[5]]
    assert keyed_by == ["case_id", "alert_id"]
    assert tuple(database.execute("SELECT case_id, version, payload FROM autopsy_alert_reviews WHERE alert_id = ?", (alert_id,)).fetchone()) == (
        case_id,
        2,
        '{"verdict":"benign"}',
    )
    responsibilities = dict(database.execute("SELECT user_id, responsibility FROM autopsy_case_members WHERE case_id = ?", (case_id,)).fetchall())
    assert responsibilities[user_ids["analyst"]] == "owner" and responsibilities[user_ids["instructor"]] == "investigator"


def test_the_upgrade_remembers_the_grants_a_client_team_withdrew(app, client, database, mssp_setup):
    from socify import mssp
    from socify.db import get_db, transaction

    withdrawn = _grant(client, app, mssp_setup).json["id"]
    with app.app_context(), transaction():
        mssp.revoke(get_db().execute("SELECT * FROM tenant_grants WHERE id = ?", (withdrawn,)).fetchone(), None, origin="client")
        # Linked again, so the provider may grant the same person once more.
        mssp.link(get_db(), mssp_setup["provider"], 1)
    ended_by_provider = _grant(client, app, mssp_setup).json["id"]
    with app.app_context(), transaction():
        mssp.revoke(get_db().execute("SELECT * FROM tenant_grants WHERE id = ?", (ended_by_provider,)).fetchone(), mssp_setup["manager"])
    # A database from the release before: none of the new columns exist yet.
    for statement in (
        "ALTER TABLE tenant_grants DROP COLUMN withdrawn_by_client",
        "ALTER TABLE users DROP COLUMN must_change_password",
        "ALTER TABLE event_sources DROP COLUMN retired_at",
        "ALTER TABLE intake_integrations DROP COLUMN retired_at",
    ):
        database.execute(statement)
    database.execute("PRAGMA user_version = 6")
    with app.app_context():
        ensure_schema(get_db())
        assert schema_version(get_db()) == NEWEST
    flags = dict(database.execute("SELECT id, withdrawn_by_client FROM tenant_grants").fetchall())
    assert flags == {withdrawn: 1, ended_by_provider: 0}
    assert {row[0] for row in database.execute("SELECT must_change_password FROM users")} == {0}
    assert database.execute("SELECT COUNT(*) FROM event_sources WHERE retired_at IS NOT NULL").fetchone()[0] == 0


def test_the_upgrade_adds_the_excluded_response_time_and_names_every_analyst_member_by_a_responsibility_the_form_offers(
    app, client, login_as, database, user_ids
):
    from socify.db import get_db

    login_as("soc_manager")
    assigned = client.post("/api/cases", json={"title": "Assigned before the upgrade", "assignee": user_ids["analyst"]}).json["id"]
    owned = client.post("/api/cases", json={"title": "Owned before the upgrade", "assignee": user_ids["analyst"]}).json["id"]
    # What an earlier release wrote: the creator and the assignee of a new case both as 'analyst', with no owner member.
    database.execute("UPDATE autopsy_case_members SET responsibility = 'analyst' WHERE case_id = ?", (assigned,))
    database.execute(
        "INSERT INTO autopsy_case_members(case_id, user_id, responsibility, assigned_by, assigned_at) VALUES (?, ?, 'analyst', ?, '2026-11-01T00:00:00Z')",
        (assigned, user_ids["instructor"], user_ids["soc_manager"]),
    )
    # A case that already has its owner keeps it; its other 'analyst' member becomes an investigator.
    database.execute("UPDATE autopsy_case_members SET responsibility = 'analyst' WHERE case_id = ? AND user_id = ?", (owned, user_ids["soc_manager"]))
    database.execute("ALTER TABLE incident_cases DROP COLUMN sla_excluded_seconds")
    database.execute("PRAGMA user_version = 7")
    with app.app_context():
        ensure_schema(get_db())
        assert schema_version(get_db()) == NEWEST

    def responsibilities(case_id):
        return dict(database.execute("SELECT user_id, responsibility FROM autopsy_case_members WHERE case_id = ?", (case_id,)).fetchall())

    assert responsibilities(assigned) == {user_ids["analyst"]: "owner", user_ids["soc_manager"]: "investigator", user_ids["instructor"]: "investigator"}
    assert responsibilities(owned) == {user_ids["analyst"]: "owner", user_ids["soc_manager"]: "investigator"}
    assert {row[0] for row in database.execute("SELECT sla_excluded_seconds FROM incident_cases")} == {0}


# A team seeded before held the built-in rule with the retired technique, or with none where seeding dropped the
# unknown one.
@pytest.mark.parametrize("seeded_with", [["T1070.001"], []])
def test_the_upgrade_moves_rule_conditions_on_labelled_hashes_and_names_the_log_clearing_technique(app, database, user_ids, seeded_with):
    from socify.db import get_db

    def stored_rule(name, dsl):
        text = json.dumps(dsl)
        return database.execute(
            "INSERT INTO rules (name, condition_type, condition_value, dsl_json, created_by, created_at) VALUES (?, 'dsl', ?, ?, ?, '2026-11-01T00:00:00Z')",
            (name, text, text, user_ids["soc_manager"]),
        ).lastrowid

    labelled = stored_rule(
        "Labelled hashes",
        {
            "condition": {
                "logic": "or",
                "conditions": [
                    {"field": "file_hash", "operator": "contains", "value": "SHA256=" + "ab" * 32},
                    {"field": "file_hash", "operator": "in", "value": ["imphash=" + "cd" * 16, "other"]},
                    {"logic": "not", "conditions": [{"field": "file_hash", "operator": "starts_with", "value": " Md5="}]},
                    {"field": "file_hash", "operator": "equals", "value": "ab" * 32},
                    {"field": "process_name", "operator": "contains", "value": "SHA1=deadbeef"},
                ],
            },
            "sequence": [
                {"field": "file_hash", "operator": "contains", "value": "SHA1=" + "ef" * 20},
                {"field": "file_hash", "operator": "exists", "value": True},
            ],
            "window": {"seconds": 60, "threshold": 1, "group_by": ["file_hash"]},
            "mitre_ids": [],
        },
    )
    bare = stored_rule("Bare digest", {"condition": {"field": "file_hash", "operator": "equals", "value": "ab" * 32}, "mitre_ids": []})
    bare_text = database.execute("SELECT dsl_json FROM rules WHERE id = ?", (bare,)).fetchone()[0]
    seeded = [row[0] for row in database.execute("SELECT id FROM rules WHERE name = '[SOCify] Security Audit Log Cleared'")]
    assert seeded
    for rule_id in seeded:
        dsl = json.loads(database.execute("SELECT dsl_json FROM rules WHERE id = ?", (rule_id,)).fetchone()[0])
        dsl["mitre_ids"] = seeded_with
        database.execute("UPDATE rules SET dsl_json = ?, condition_value = ? WHERE id = ?", (json.dumps(dsl), json.dumps(dsl), rule_id))
    database.execute("PRAGMA user_version = 8")
    with app.app_context():
        ensure_schema(get_db())
        assert schema_version(get_db()) == NEWEST

    for column in ("dsl_json", "condition_value"):
        moved = json.loads(database.execute(f"SELECT {column} FROM rules WHERE id = ?", (labelled,)).fetchone()[0])
        leaves = moved["condition"]["conditions"]
        assert [leaves[0]["field"], leaves[1]["field"], leaves[2]["conditions"][0]["field"], leaves[3]["field"], leaves[4]["field"]] == [
            "hashes",
            "hashes",
            "hashes",
            "file_hash",
            "process_name",
        ]
        assert [step["field"] for step in moved["sequence"]] == ["hashes", "file_hash"]
        # Nothing else in the rule changes: the values, the operators, the window.
        assert leaves[0]["value"] == "SHA256=" + "ab" * 32 and leaves[1]["operator"] == "in" and moved["window"]["group_by"] == ["file_hash"]
    assert database.execute("SELECT dsl_json FROM rules WHERE id = ?", (bare,)).fetchone()[0] == bare_text
    for rule_id in seeded:
        for column in ("dsl_json", "condition_value"):
            assert json.loads(database.execute(f"SELECT {column} FROM rules WHERE id = ?", (rule_id,)).fetchone()[0])["mitre_ids"] == ["T1685.005"]


def test_the_upgrade_records_the_kind_of_each_limiter_attempt_and_takes_earlier_rows_as_sign_ins(tmp_path):
    path = tmp_path / "attempts.db"
    connection = connect_path(str(path), True)
    try:
        ensure_schema(connection)
        # A database migrated to 8 has no kind column; its rows were written without one.
        connection.execute("ALTER TABLE login_attempts DROP COLUMN kind")
        connection.execute(
            "INSERT INTO login_attempts (identifier_hash, ip_address, succeeded, occurred_at) VALUES ('h', '198.51.100.7', 0, '2026-10-26T00:00:00Z')"
        )
        connection.execute("PRAGMA user_version = 8")
        connection.commit()
        ensure_schema(connection)
        assert schema_version(connection) == NEWEST
        column = next(row for row in connection.execute("PRAGMA table_info(login_attempts)") if row[1] == "kind")
        assert (column[2], column[3], column[4]) == ("TEXT", 1, "'sign_in'")
        assert [row[0] for row in connection.execute("SELECT kind FROM login_attempts")] == ["sign_in"]
    finally:
        connection.close()
