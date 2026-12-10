import hashlib
import io
import json
import sqlite3
import stat
import zipfile

import pytest

from socify.autopsy_capsules import inspect_capsule


def upload_capsule(client, content):
    return client.post("/api/cases/import-capsule", data={"file": (io.BytesIO(content), "case.zip")})


def test_capsule_team_backup_restore_provenance_and_no_foreign_authority(autopsy_case, client, login_as, database):
    base = f"/api/cases/{autopsy_case}"
    for visibility in ("private", "team"):
        assert (
            client.post(
                base + "/records/war_room", json={"title": "Decision", "body": f"Synthetic {visibility} decision", "visibility": visibility}
            ).status_code
            == 201
        )
    original = b'[{"title":"Retained synthetic source","source_ip":"192.0.2.8"}]'
    assert client.post(base + "/imports", json={"filename": "original.json", "content": original.decode()}).status_code == 201
    login_as("soc_manager")
    exported = client.get(base + "/capsule?profile=team")
    assert exported.status_code == 200, exported.json
    assert exported.headers["X-Content-SHA256"] == hashlib.sha256(exported.data).hexdigest()
    manifest, snapshot, files = inspect_capsule(exported.data)
    assert manifest["profile"] == "team"
    assert "Synthetic private decision" not in files["data.json"].decode()
    assert "Synthetic team decision" in files["data.json"].decode()
    assert any(value == original for key, value in files.items() if key.startswith("originals/"))
    restored = upload_capsule(client, exported.data)
    assert restored.status_code == 201, restored.json
    case_id, archive_id = restored.json["case_id"], restored.json["capsule_id"]
    assert case_id != autopsy_case
    assert restored.json["foreign_approvals_trusted"] is False
    assert client.get(f"/api/cases/{case_id}").json["status"] == "open"
    restored_logs = client.get(f"/api/cases/{case_id}/logs").json
    assert restored_logs["total"] == 1
    assert restored_logs["items"][0]["id"] != snapshot["events"][0]["id"]
    archived = f"/api/cases/{case_id}/capsules/{archive_id}"
    assert client.get(archived + "/snapshot?section=autopsy_records").json["total"] == 1
    assert client.get(archived + "/snapshot?section=manifest").json["total"] == len(files)
    assert client.get(archived + "/snapshot?section=unknown").status_code == 422
    assert client.get(archived + "/snapshot?limit=0").status_code == 422
    original_path = next(key for key in files if key.startswith("originals/"))
    assert client.get(archived + "/file/" + original_path).data == original
    assert client.get(archived + "/file/originals/99999.bin").status_code == 404
    assert len(client.get(f"/api/cases/{case_id}/capsules").json["items"]) == 1
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        database.execute("DELETE FROM autopsy_capsule_archives WHERE id=?", (archive_id,))
    complete = client.get(base + "/capsule?profile=backup")
    assert complete.status_code == 200
    assert "Synthetic private decision" in inspect_capsule(complete.data)[2]["data.json"].decode()
    assert upload_capsule(client, complete.data).status_code == 201
    login_as("analyst")
    assert client.get(base + "/capsule?profile=backup").status_code == 403
    assert upload_capsule(client, complete.data).status_code == 403
    assert client.get(archived + "/snapshot").status_code == 404


def rewrite_archive(content, mutation):
    with zipfile.ZipFile(io.BytesIO(content)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    mutation(files)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for key, value in files.items():
            archive.writestr(key, value)
    return output.getvalue()


@pytest.mark.parametrize("attack", ["digest", "unlisted", "traversal", "duplicate_json", "type", "missing", "symlink", "duplicate_member"])
def test_capsule_rejects_tampering_traversal_and_invalid_schema_without_partial_restore(autopsy_case, client, login_as, database, attack):
    login_as("soc_manager")
    content = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team").data
    before = database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0]

    def mutate(files):
        if attack == "digest":
            files["data.json"] += b" "
        elif attack in {"unlisted", "traversal"}:
            files["unlisted.txt" if attack == "unlisted" else "../outside"] = b"synthetic"
        elif attack == "duplicate_json":
            files["manifest.json"] = b'{"version":1,"version":1}'
        elif attack == "type":
            manifest = json.loads(files["manifest.json"])
            manifest["version"] = True
            files["manifest.json"] = json.dumps(manifest).encode()
        elif attack == "missing":
            files.pop("data.json")

    content = rewrite_archive(content, mutate)
    if attack in {"symlink", "duplicate_member"}:
        output = io.BytesIO(content)
        with zipfile.ZipFile(output, "a") as archive:
            entry = zipfile.ZipInfo("originals/123.bin" if attack == "symlink" else "manifest.json")
            entry.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(entry, b"/etc/passwd")
        content = output.getvalue()
    response = upload_capsule(client, content)
    assert response.status_code == 422, response.json
    assert database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0] == before


def test_batch_access_blocks_indirect_disclosure_and_filters_all_log_paths(autopsy_case, client, login_as, user_ids):
    base = f"/api/cases/{autopsy_case}"
    login_as("soc_manager")
    jobs = []
    for label in ("Visible batch", "Restricted batch"):
        response = client.post(base + "/imports", json={"filename": "batch.json", "content": json.dumps([{"title": label, "source_ip": "192.0.2.8"}])})
        assert response.status_code == 201
        jobs.append(response.json["id"])
    policy = {"restricted": True, "members": [], "reason": "Confidential batch segregation"}
    assert client.put(base + f"/imports/{jobs[1]}/access", json=policy).status_code == 200
    login_as("analyst")
    summary = client.get(base).json
    assert summary["full_case_access"] is False
    assert summary["counts"]["events"] == 1
    assert not summary["evidence"] and not summary["history"]
    assert len(client.get(base + "/imports").json["items"]) == 1
    assert client.get(base + f"/imports/{jobs[1]}").status_code == 404
    logs = client.get(base + "/logs").json
    assert logs["total"] == 1 and logs["items"][0]["title"] == "Visible batch"
    assert client.get(base + "/timeline").json["total"] == 1
    assert "Restricted batch" not in client.get(base + "/logs/export?format=json").text
    for path in ("/records", "/custody", "/graph", "/observables", "/samples", "/capsules", "/workflow", "/alerts"):
        assert client.get(base + path).status_code == 403, path
    assert client.post(base + "/reports", json={"version": summary["version"]}).status_code == 403
    login_as("soc_manager")
    assert client.put(base + f"/imports/{jobs[1]}/access", json={**policy, "members": [user_ids["analyst"]]}).status_code == 200
    login_as("analyst")
    assert client.get(base).json["full_case_access"] is True
    assert client.get(base + "/logs").json["total"] == 2


def test_derived_activation_preserves_original_and_history(autopsy_case, client, login_as):
    base = f"/api/cases/{autopsy_case}"
    content = '[{"title":"Derived source"}]'
    old = client.post(base + "/imports", json={"filename": "source.json", "content": content}).json
    new = client.post(base + "/imports", json={"filename": "source.json", "content": content, "source_timezone": "Asia/Riyadh"}).json
    assert client.get(base + "/logs").json["total"] == 1
    assert client.get(base + f"/logs?job_id={old['id']}").json["total"] == 1
    login_as("soc_manager")
    activated = client.post(
        base + f"/imports/{old['id']}/activate", json={"version": client.get(base).json["version"], "reason": "Restore independently reviewed derivation"}
    )
    assert activated.status_code == 200
    assert client.get(base + "/logs").json["items"][0]["id"] != client.get(base + f"/logs?job_id={new['id']}").json["items"][0]["id"]
    assert client.get(base + f"/imports/{old['id']}/original").data == content.encode()


def test_a_case_holding_an_event_another_case_imported_exports_a_capsule_that_restores(autopsy_case, client, login_as, database):
    content = json.dumps([{"title": "Borrowed event", "source_ip": "192.0.2.31"}])
    assert client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "first.json", "content": content}).status_code == 201
    event_id = client.get(f"/api/cases/{autopsy_case}/logs").json["items"][0]["id"]
    borrowing = client.post("/api/cases", json={"title": "Case that borrows the event", "event_ids": [event_id]})
    assert borrowing.status_code == 201, borrowing.json
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{borrowing.json['id']}/capsule?profile=team")
    assert exported.status_code == 200, exported.json
    assert [event["import_job_id"] for event in inspect_capsule(exported.data)[1]["events"]] == [None]
    restored = upload_capsule(client, exported.data)
    assert restored.status_code == 201, restored.json
    assert [item["title"] for item in client.get(f"/api/cases/{restored.json['case_id']}/logs").json["items"]] == ["Borrowed event"]


def test_a_restored_alert_evidence_reference_names_the_archive_not_a_local_alert(autopsy_case, client, login_as, database, user_ids):
    database.execute(
        "INSERT INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'alert', '1', 'Alert from the source installation', ?, '{}', ?, '2026-11-01T00:00:00Z')",
        (autopsy_case, "a" * 64, user_ids["analyst"]),
    )
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team")
    restored = upload_capsule(client, exported.data)
    assert restored.status_code == 201, restored.json
    row = database.execute(
        "SELECT reference_id, provenance FROM case_evidence WHERE case_id = ? AND evidence_type = 'alert'", (restored.json["case_id"],)
    ).fetchone()
    assert row["reference_id"] == f"capsule:{restored.json['sha256']}:1"
    provenance = json.loads(row["provenance"])
    assert (provenance["source_evidence_type"], provenance["source_reference_id"]) == ("alert", "1")


def test_a_capsule_names_the_people_in_the_case_not_the_whole_team(autopsy_case, client, login_as, user_ids):
    login_as("soc_manager")
    actors = {actor["id"] for actor in inspect_capsule(client.get(f"/api/cases/{autopsy_case}/capsule?profile=team").data)[1]["actors"]}
    assert user_ids["analyst"] in actors
    assert user_ids["auditor"] not in actors and user_ids["instructor"] not in actors


def test_the_same_capsule_is_restored_once_and_a_retry_gets_the_first_case(autopsy_case, client, login_as):
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team").data
    retry = {"Idempotency-Key": "capsule-retry-0001"}

    def post(content, headers=None):
        return client.post("/api/cases/import-capsule", data={"file": (io.BytesIO(content), "case.zip")}, headers=headers or {})

    first = post(exported, retry)
    assert first.status_code == 201, first.json
    again = post(exported, retry)
    assert again.status_code == 201 and again.json["case_id"] == first.json["case_id"] and again.json["capsule_id"] == first.json["capsule_id"]
    twice = post(exported)
    assert twice.status_code == 409 and twice.json["error"]["code"] == "CAPSULE_ALREADY_RESTORED"
    assert twice.json["error"]["details"]["case_id"] == first.json["case_id"]
    other = client.get(f"/api/cases/{autopsy_case}/capsule?profile=backup").data
    conflict = post(other, retry)
    assert conflict.status_code == 409 and conflict.json["error"]["code"] == "CASE_REQUEST_CONFLICT"


def test_archive_pages_and_downloads_read_one_member_without_inspecting_the_whole_archive(autopsy_case, client, login_as, monkeypatch):
    import socify.autopsy_capsules as capsules

    original = b'[{"title":"Archived original","source_ip":"192.0.2.32"}]'
    assert client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "kept.json", "content": original.decode()}).status_code == 201
    login_as("soc_manager")
    restored = upload_capsule(client, client.get(f"/api/cases/{autopsy_case}/capsule?profile=team").data).json
    archived = f"/api/cases/{restored['case_id']}/capsules/{restored['capsule_id']}"

    def refuse(_content):
        raise AssertionError("the archive was inspected again")

    monkeypatch.setattr(capsules, "inspect_capsule", refuse)
    assert client.get(archived + "/snapshot?section=events").json["total"] == 1
    path = next(item["path"] for item in client.get(archived + "/snapshot?section=manifest&limit=100").json["items"] if item["path"].startswith("originals/"))
    assert client.get(archived + "/file/" + path).data == original


def reseal(content, change):
    """The archive with its case data and members changed by ``change(data, files)``, and its manifest written again to
    match, as a hand-made capsule would be."""
    with zipfile.ZipFile(io.BytesIO(content)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    manifest = json.loads(files.pop("manifest.json"))
    data = json.loads(files["data.json"])
    change(data, files)
    files["data.json"] = json.dumps(data).encode()
    manifest["members"] = [{"path": path, "size": len(value), "sha256": hashlib.sha256(value).hexdigest()} for path, value in sorted(files.items())]
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest).encode())
        for path, value in files.items():
            archive.writestr(path, value)
    return output.getvalue()


def backup_with_sample(autopsy_case, client, login_as, content=b"Synthetic specimen; never execute"):
    uploaded = client.post(f"/api/cases/{autopsy_case}/samples", data={"file": (io.BytesIO(content), "specimen.exe")})
    assert uploaded.status_code == 201, uploaded.json
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=backup")
    assert exported.status_code == 200, exported.json
    return uploaded.json, exported.data


def test_a_sample_in_an_imported_capsule_leaves_in_the_encrypted_archive(autopsy_case, client, login_as, database):
    content = b"Synthetic specimen; never execute"
    sample, exported = backup_with_sample(autopsy_case, client, login_as, content)
    restored = upload_capsule(client, exported)
    assert restored.status_code == 201, restored.json
    member = f"samples/{sample['id']}.bin"
    answer = client.get(f"/api/cases/{restored.json['case_id']}/capsules/{restored.json['capsule_id']}/file/{member}")
    assert answer.status_code == 200
    assert answer.mimetype == "application/zip"
    assert answer.headers["X-SOCify-Quarantined"] == "true"
    # The conventional password of a quarantined sample archive, the one a sample download gives.
    assert answer.headers["X-SOCify-Archive-Password"] == "infected"  # pragma: allowlist secret
    assert answer.headers["X-Content-SHA256"] == hashlib.sha256(content).hexdigest()
    assert "quarantined-" in answer.headers["Content-Disposition"] and ".zip" in answer.headers["Content-Disposition"]
    assert content not in answer.data
    with zipfile.ZipFile(io.BytesIO(answer.data)) as archive:
        (entry,) = archive.infolist()
        assert entry.flag_bits & 1
        assert archive.read(entry, pwd=b"infected") == content
    details = database.execute(
        "SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'capsule_member_downloaded' ORDER BY id DESC LIMIT 1", (restored.json["case_id"],)
    ).fetchone()["details"]
    assert json.loads(details) == {
        "archive_id": restored.json["capsule_id"],
        "member": member,
        "sha256": hashlib.sha256(content).hexdigest(),
        "archive": "zip-infected",
    }


def oversized_sample(data, files):
    sample = data["samples"][0]
    content = b"x" * (10 * 1024 * 1024 + 1)
    files[f"samples/{sample['id']}.bin"] = content
    sample["sha256"] = hashlib.sha256(content).hexdigest()
    for row in data["tables"]["case_evidence"]:
        if row["id"] == sample["evidence_id"]:
            row["sha256"] = sample["sha256"]


def other_evidence_type(data, _files):
    for row in data["tables"]["case_evidence"]:
        if row["id"] == data["samples"][0]["evidence_id"]:
            row["evidence_type"] = "note"


def other_evidence_digest(data, _files):
    for row in data["tables"]["case_evidence"]:
        if row["id"] == data["samples"][0]["evidence_id"]:
            row["sha256"] = "b" * 64


@pytest.mark.parametrize("change", [oversized_sample, other_evidence_type, other_evidence_digest])
def test_a_restored_sample_is_held_to_what_an_upload_accepts(autopsy_case, client, login_as, database, change):
    _, exported = backup_with_sample(autopsy_case, client, login_as)
    before = database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0]
    answer = upload_capsule(client, reseal(exported, change))
    assert answer.status_code == 422, answer.json
    assert database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0] == before


def imported_events(autopsy_case, client, rows):
    answer = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "events.json", "content": json.dumps(rows)})
    assert answer.status_code == 201, answer.json


def test_a_capsule_whose_event_lists_ingestion_would_not_store_is_refused(autopsy_case, client, login_as, database):
    imported_events(autopsy_case, client, [{"title": "Encoded PowerShell", "source_ip": "192.0.2.40"}])
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team").data

    def technique_object(data, _files):
        data["events"][0]["mitre_ids"] = json.dumps([{"id": "T1059"}])

    before = database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0]
    answer = upload_capsule(client, reseal(exported, technique_object))
    assert answer.status_code == 422, answer.json
    assert database.execute("SELECT COUNT(*) FROM incident_cases").fetchone()[0] == before


def test_event_text_with_control_characters_exports_and_restores_with_the_count(autopsy_case, client, login_as, database):
    imported_events(autopsy_case, client, [{"title": "Colour \u001b[31mcode", "description": "line one\r\nline two\u0007", "source_ip": "192.0.2.41"}])
    stored = database.execute(
        "SELECT e.title, e.description FROM security_events e JOIN case_events c ON c.event_id = e.id WHERE c.case_id = ?", (autopsy_case,)
    ).fetchone()
    assert "\u001b" in stored["title"] and "\r\n" in stored["description"]
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team")
    assert exported.status_code == 200, exported.json
    retry = {"Idempotency-Key": "capsule-control-0001"}
    restored = client.post("/api/cases/import-capsule", data={"file": (io.BytesIO(exported.data), "case.zip")}, headers=retry)
    assert restored.status_code == 201, restored.json
    assert restored.json["characters_replaced"] == 2
    event = client.get(f"/api/cases/{restored.json['case_id']}/logs").json["items"][0]
    assert event["title"] == "Colour \ufffd[31mcode"
    details = database.execute("SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'capsule_imported'", (restored.json["case_id"],)).fetchone()[
        "details"
    ]
    assert json.loads(details)["characters_replaced"] == 2
    again = client.post("/api/cases/import-capsule", data={"file": (io.BytesIO(exported.data), "case.zip")}, headers=retry)
    assert again.status_code == 201 and again.json["characters_replaced"] == 2


def test_the_export_refuses_a_case_its_own_restore_would_refuse(autopsy_case, client, login_as, database, user_ids):
    database.execute(
        "INSERT INTO case_evidence(case_id, evidence_type, reference_id, title, sha256, provenance, added_by, added_at) VALUES (?, 'alert', '1', ?, ?, '{}', ?, '2026-11-01T00:00:00Z')",
        (autopsy_case, "Bell \u0007 in the title", "a" * 64, user_ids["analyst"]),
    )
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team")
    assert exported.status_code == 422, exported.status_code
    assert exported.json["error"]["code"] == "CAPSULE_EXPORT_FAILED"


def test_a_restore_hashes_the_archive_once_and_reads_each_table_layout_once(autopsy_case, client, login_as, monkeypatch):
    import socify.autopsy_capsules as capsules

    imported_events(autopsy_case, client, [{"title": f"Event {number}", "source_ip": f"192.0.2.{50 + number}"} for number in range(4)])
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team").data
    hashed, layouts = [], []
    digest, get_db = capsules.digest, capsules.get_db

    def counting_digest(content):
        if content == exported:
            hashed.append(len(content))
        return digest(content)

    class Counting:
        def __init__(self, connection):
            self.connection = connection

        def execute(self, statement, *values):
            if statement.startswith("PRAGMA table_info"):
                layouts.append(statement)
            return self.connection.execute(statement, *values)

        def __getattr__(self, name):
            return getattr(self.connection, name)

    monkeypatch.setattr(capsules, "digest", counting_digest)
    monkeypatch.setattr(capsules, "get_db", lambda: Counting(get_db()))
    restored = upload_capsule(client, exported)
    assert restored.status_code == 201, restored.json
    assert len(hashed) == 1
    assert layouts and len(layouts) == len(set(layouts))
