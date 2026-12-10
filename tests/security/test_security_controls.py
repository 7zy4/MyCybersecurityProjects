import sqlite3
import subprocess  # nosec B404  # git ls-files with fixed arguments
import time
from collections.abc import Callable
from pathlib import Path

import bcrypt
import pytest
from flask import Flask
from flask.testing import FlaskClient

from socify.config import build_config
from socify.security import totp_code
from socify.timeutils import iso_now
from tests.conftest import DEMO_LOGIN_VALUE

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def test_e2e_02_login_session_logout_and_expiry(client: FlaskClient, database: sqlite3.Connection) -> None:
    login = client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE})
    assert login.status_code == 200
    assert login.json["user"]["role"] == "analyst"
    assert client.get("/api/auth/me").status_code == 200
    sessions = client.get("/api/auth/sessions")
    assert sessions.status_code == 200
    assert len(sessions.json["items"]) == 1
    session_id = sessions.json["items"][0]["id"]
    database.execute("UPDATE auth_sessions SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?", (session_id,))
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}).status_code == 200
    assert client.post("/api/auth/logout", json={}).status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_e2e_03_registration_cannot_elevate_role(client: FlaskClient, database: sqlite3.Connection, invite: Callable[..., str]) -> None:
    account = {
        "email": "new.analyst@example.test",
        "name": "New Analyst",
        "password": "Harbor-Lantern-Quartz-2026!",
        "invitation_token": invite("new.analyst@example.test"),
    }
    for field, value in (("role", "admin"), ("workspace_id", 999), ("is_active", False)):
        refused = client.post("/api/auth/register", json={**account, field: value})
        assert refused.status_code == 422 and refused.json["error"]["code"] == "UNKNOWN_FIELDS" and refused.json["error"]["details"]["fields"] == [field]
    assert database.execute("SELECT COUNT(*) FROM users WHERE email = 'new.analyst@example.test'").fetchone()[0] == 0
    registered = client.post("/api/auth/register", json=account)
    assert registered.status_code == 201
    row = database.execute("SELECT role, workspace_id, is_active FROM users WHERE email = 'new.analyst@example.test'").fetchone()
    assert dict(row) == {"role": "analyst", "workspace_id": 1, "is_active": 1}


def test_e2e_04_password_change_invalidates_old_value(
    client: FlaskClient,
    login_as: Callable[[str], None],
) -> None:
    login_as("analyst")
    assert (
        client.post(
            "/api/profile/password",
            json={"current_password": "Wrong-Sample-Value!", "new_password": "Updated-Sample-Value-2026!"},
        ).status_code
        == 403
    )
    changed = client.post(
        "/api/profile/password",
        json={"current_password": DEMO_LOGIN_VALUE, "new_password": "Updated-Sample-Value-2026!"},
    )
    assert changed.status_code == 200
    client.post("/api/auth/logout", json={})
    assert client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": "Updated-Sample-Value-2026!"}).status_code == 200


def test_e2e_05_mfa_enrollment_login_backup_code_and_revoke(
    client: FlaskClient,
    login_as: Callable[[str], None],
    totp_moment: int,
) -> None:
    login_as("analyst")
    enrollment = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE})
    assert enrollment.status_code == 200
    # The enrollment consumes its code (the previous window's), so the current window's code is fresh for the login below.
    code = totp_code(enrollment.json["secret"], totp_moment - 30)
    verified = client.post("/api/auth/mfa/verify", json={"code": code})
    assert verified.status_code == 200
    assert len(verified.json["backup_codes"]) == 10
    backup = verified.json["backup_codes"][0]
    client.post("/api/auth/logout", json={})
    required = client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE})
    assert required.status_code == 428
    assert required.json["error"]["code"] == "MFA_REQUIRED"
    with_backup = client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE, "mfa_code": backup})
    assert with_backup.status_code == 200
    client.post("/api/auth/logout", json={})
    assert client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE, "mfa_code": backup}).status_code == 401
    valid_code = totp_code(enrollment.json["secret"], totp_moment)
    assert client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE, "mfa_code": valid_code}).status_code == 200
    # The code that signed in is used up: it cannot turn MFA off as well; the next one can.
    replayed = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": valid_code})
    assert replayed.status_code == 403
    next_code = totp_code(enrollment.json["secret"], totp_moment + 30)
    disabled = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": next_code})
    assert disabled.status_code == 204


def test_login_form_opens_mfa_after_password_challenge(client, login_as):
    login_as("analyst")
    enrollment = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE})
    code = totp_code(enrollment.json["secret"], int(time.time()))
    verified = client.post("/api/auth/mfa/verify", json={"code": code})
    recovery = verified.json["backup_codes"][0]
    client.post("/api/auth/logout", json={})
    response = client.post("/login", data={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE})
    assert response.status_code == 302 and "mfa=1" in response.location
    assert b'class="auth-mfa" open' in client.get(response.location).data
    authenticated = client.post("/login", data={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE, "mfa_code": recovery})
    assert authenticated.status_code == 302 and "mfa=1" not in authenticated.location
    assert client.get("/api/auth/me").status_code == 200


def test_login_rate_limit_is_deterministic(client: FlaskClient) -> None:
    for _ in range(3):
        assert client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": "Invalid-Sample-Value"}).status_code == 401
    limited = client.post("/api/auth/login", json={"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE})
    assert limited.status_code == 429
    assert limited.json["error"]["code"] == "LOGIN_RATE_LIMITED"


def test_csrf_is_enforced_and_valid_token_is_accepted(
    app: Flask,
    client: FlaskClient,
    login_as: Callable[[str], None],
) -> None:
    app.config["WTF_CSRF_ENABLED"] = True
    login_as("analyst")
    missing = client.post("/api/incidents", json={"title": "CSRF must reject this request"})
    assert missing.status_code == 400
    assert missing.json["error"]["code"] == "CSRF_VALIDATION_FAILED"
    token = client.get("/api/auth/csrf").json["csrf_token"]
    accepted = client.post("/api/incidents", headers={"X-CSRFToken": token}, json={"title": "CSRF protected request"})
    assert accepted.status_code == 201


def test_security_headers_and_standard_errors(client: FlaskClient) -> None:
    response = client.get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert response.headers["Cross-Origin-Embedder-Policy"] == "require-corp"
    assert "unsafe-inline" not in response.headers["Content-Security-Policy"]
    missing = client.get("/api/does-not-exist")
    assert missing.status_code == 404
    assert missing.json["error"]["code"] == "NOT_FOUND"
    assert missing.json["correlation_id"] == missing.headers["X-Correlation-ID"]


def test_production_requires_external_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.delenv("SOCIFY_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="SOCIFY_SECRET_KEY"):
        build_config()


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("get", "/api/admin/users", None),
        ("get", "/api/audit", None),
        ("post", "/api/sources", {"name": "Denied", "type": "file"}),
    ],
)
def test_e2e_43_analyst_cannot_call_administrative_operations(
    client: FlaskClient,
    login_as: Callable[[str], None],
    method: str,
    path: str,
    payload: dict[str, object] | None,
) -> None:
    login_as("analyst")
    response = getattr(client, method)(path, json=payload) if payload is not None else getattr(client, method)(path)
    assert response.status_code == 403
    assert response.json["error"]["code"] == "PERMISSION_DENIED"


def test_e2e_44_cross_workspace_case_and_event_ids_are_hidden(
    client: FlaskClient,
    login_as: Callable[[str], None],
    database: sqlite3.Connection,
    user_ids: dict[str, int],
) -> None:
    database.execute("INSERT INTO workspaces (id, public_id, name, created_at) VALUES (2, 'workspace-two', 'Workspace Two', ?)", (iso_now(),))
    password_hash = bcrypt.hashpw(b"Isolated-Workspace-Password!", bcrypt.gensalt(rounds=4)).decode()
    database.execute(
        "INSERT INTO users (email, password_hash, name, role, workspace_id, created_at, is_active) VALUES ('other@example.test', ?, 'Other Analyst', 'analyst', 2, ?, 1)",
        (password_hash, iso_now()),
    )
    other_user = database.execute("SELECT id FROM users WHERE email = 'other@example.test'").fetchone()[0]

    def add_event(reference: str, workspace: int, creator: int) -> int:
        cursor = database.execute(
            "INSERT INTO security_events (event_id, workspace_id, source, source_type, severity, category, event_type, title, event_time, ingested_at, timestamp, raw_data, normalized_fields, tags, mitre_ids, status, created_by, parser_version, raw_hash, provenance) VALUES (?, ?, 'fixture', 'synthetic', 'low', 'test', 'test', 'Workspace event', ?, ?, ?, '{}', '{}', '[]', '[]', 'open', ?, 'test', 'hash', '{}')",
            (reference, workspace, iso_now(), iso_now(), iso_now(), creator),
        )
        return int(cursor.lastrowid)

    other_event = add_event("EVT-OTHER", 2, other_user)
    own_event = add_event("EVT-OWN", 1, user_ids["admin"])
    missing_event = other_event + 1000
    database.execute(
        "INSERT INTO incident_cases (reference, workspace_id, title, description, severity, priority, status, creator, reporter, tags, mitre_ids, created_at, updated_at) VALUES ('CASE-OTHER', 2, 'Other case', '', 'low', 'low', 'new', ?, ?, '[]', '[]', ?, ?)",
        (other_user, other_user, iso_now(), iso_now()),
    )
    other_case = database.execute("SELECT id FROM incident_cases WHERE reference = 'CASE-OTHER'").fetchone()[0]
    login_as("admin")
    assert _refusal(client.get(f"/api/incidents/{other_case}")) == (404, "CASE_NOT_FOUND")
    # The team's own event is attached to its case and read there; another team's event, named by its id, gets exactly
    # the answer of an id that does not exist, on every route that takes an event id.
    own_case = client.post("/api/incidents", json={"title": "Own workspace case"}).json["id"]
    attach = f"/api/incidents/{own_case}/events"
    assert client.post(attach, json={"event_id": own_event}).status_code == 201
    assert client.get(f"/api/cases/{own_case}/logs/{own_event}").status_code == 200
    for event_id in (other_event, missing_event):
        assert _refusal(client.post(attach, json={"event_id": event_id})) == (404, "EVENT_NOT_FOUND")
        assert _refusal(client.get(f"/api/cases/{own_case}/logs/{event_id}")) == (404, "EVENT_NOT_FOUND")
        assert _refusal(client.post(f"/api/cases/{own_case}/logs/{event_id}/exhibit")) == (404, "EVENT_NOT_FOUND")
    assert database.execute("SELECT COUNT(*) FROM case_events WHERE case_id = ?", (own_case,)).fetchone()[0] == 1


def _refusal(response) -> tuple[int, str | None]:
    """The status and error code of a refusal, so a test names the guard that answered (None when it was no refusal)."""
    return response.status_code, ((response.json or {}).get("error") or {}).get("code")


def test_source_secret_is_encrypted_and_redacted_from_audit(
    client: FlaskClient,
    login_as: Callable[[str], None],
    database: sqlite3.Connection,
) -> None:
    login_as("admin")
    credential_value = "acceptance-private-credential"
    created = client.post("/api/sources", json={"name": "Secret source", "type": "file", "credential": credential_value})
    assert created.status_code == 201
    row = database.execute("SELECT api_key, credential_ciphertext FROM event_sources WHERE id = ?", (created.json["id"],)).fetchone()
    assert row["api_key"] is None
    assert row["credential_ciphertext"] != credential_value
    assert credential_value not in row["credential_ciphertext"]
    assert credential_value not in client.get("/api/sources").get_data(as_text=True)
    assert credential_value not in client.get("/api/audit").get_data(as_text=True)


def test_ssrf_local_endpoint_is_blocked_without_connecting(
    client: FlaskClient,
    login_as: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", "localhost")
    login_as("admin")
    source = client.post("/api/sources", json={"name": "Blocked local target", "type": "http", "endpoint": "https://localhost/latest/meta-data"})
    assert source.status_code == 201
    tested = client.post(f"/api/sources/{source.json['id']}/test", json={})
    assert tested.status_code == 422
    assert tested.json["status"] == "failed"
    assert "محجوب" in tested.json["message"]


def test_xxe_binary_and_oversized_uploads_fail_safely(
    app: Flask,
    client: FlaskClient,
    autopsy_case: int,
) -> None:
    xml = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Event>&xxe;</Event>'
    rejected = client.post(f"/api/cases/{autopsy_case}/imports/preview", json={"filename": "event.xml", "format": "sysmon_xml", "content": xml})
    assert rejected.status_code == 422
    assert rejected.json["error"]["message"] == "تعريفات نوع المستند والكيانات غير مسموحة في XML"
    binary = client.post(f"/api/cases/{autopsy_case}/imports/preview", json={"filename": "events.csv", "format": "csv", "content": "header\u0000value"})
    assert binary.status_code == 422
    app.config["MAX_CONTENT_LENGTH"] = 128
    oversized = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "events.json", "format": "json", "content": "x" * 1024})
    assert oversized.status_code == 413


def test_static_text_files_contain_no_secret_material() -> None:
    # Every file the server hands out from static/, subfolders included, apart from the fonts, which are binary. Any
    # other file is read as text, so a new kind of file is checked too (or fails here if it is not text).
    static = REPOSITORY_ROOT / "static"
    texts = [path for path in sorted(static.rglob("*")) if path.is_file() and path.suffix not in {".woff2", ".ttf"}]
    assert any(path.parent != static for path in texts)
    static_text = "\n".join(path.read_text(encoding="utf-8") for path in texts)
    forbidden = ["SOCIFY_SECRET_KEY=", "BEGIN PRIVATE KEY", "ghp_", "sk-live-"]
    assert not any(value in static_text for value in forbidden)


def test_environment_file_is_not_tracked() -> None:
    # The quick start creates .env beside docker-compose.yml, so a checkout may well have one: what must hold is that the
    # repository never carries it and that git ignores it.
    assert ".env" not in _tracked_files()
    assert ".env" in (REPOSITORY_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()


def _tracked_files() -> frozenset[str]:
    """The repository's files: git's list in a checkout; in the test container, which receives the working tree without
    the repository, the list tools/test_snapshot.py writes beside it."""
    manifest = REPOSITORY_ROOT / ".socify-snapshot-files"
    if not (REPOSITORY_ROOT / ".git").exists() and manifest.is_file():
        return frozenset(manifest.read_text(encoding="utf-8").splitlines())
    listed = subprocess.run(["git", "ls-files"], cwd=REPOSITORY_ROOT, capture_output=True, text=True, check=True)  # noqa: S607 # nosec B603 B607
    return frozenset(listed.stdout.splitlines())


def test_codespaces_generates_untracked_runtime_secrets() -> None:
    configuration = Path(".devcontainer/devcontainer.json").read_text(encoding="utf-8")
    assert "codespace-development-session-key" not in configuration
    assert "codespace-development-credential-key" not in configuration
    assert "scripts/setup_devcontainer.sh" in configuration
    assert "scripts.prepare_codespace" in Path("scripts/setup_devcontainer.sh").read_text()
