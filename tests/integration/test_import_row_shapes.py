"""Rows the importer meets in real files: a CSV row longer than its header, an EVTX file cut before its header ends, a row naming its
own source, and a row whose time cannot be read. Each is stored or rejected as a row, at its line and with what it
held; none ends the import, the preview or the worker with an error. A Zeek row that does not match its header ends the
reading of the file there, and is reported at its line as well."""

import io
import json

from socify import ingestion, sources
from socify.db import get_db
from socify.import_worker import run_import_worker_once

# A row longer than the header (two extra values), a row ending in the delimiter every line of some exports carries, and
# an ordinary row.
RAGGED_CSV = "title,hostname\nLonger row,ws-01,extra,more\nTrailing delimiter,ws-02,\nPlain row,ws-03\n"


def _case_events(database, case_id):
    return database.execute("SELECT title, source, raw_data, provenance FROM security_events WHERE owner_case_id = ? ORDER BY id", (case_id,)).fetchall()


def test_a_csv_row_longer_than_its_header_is_previewed_and_stored_with_every_value(autopsy_case, client, database):
    body = {"filename": "export.csv", "format": "csv", "content": RAGGED_CSV}
    preview = client.post(f"/api/cases/{autopsy_case}/imports/preview", json=body)
    assert preview.status_code == 200, preview.json
    rows = preview.json["preview"]
    assert [row["title"] for row in rows] == ["Longer row", "Trailing delimiter", "Plain row"]
    assert rows[0]["extra_values"] == ["extra", "more"] and "extra_values" not in rows[1] and "extra_values" not in rows[2]
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json=body)
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"], imported.json["status"]) == (3, 0, "completed")
    stored = {row["title"]: json.loads(row["raw_data"]) for row in _case_events(database, autopsy_case)}
    assert stored["Longer row"]["extra_values"] == ["extra", "more"]


def test_a_column_named_like_the_extra_values_keeps_its_own_value(autopsy_case, client):
    content = "title,extra_values\nNamed column,kept,spilled\n"
    preview = client.post(f"/api/cases/{autopsy_case}/imports/preview", json={"filename": "named.csv", "format": "csv", "content": content})
    assert preview.status_code == 200, preview.json
    [row] = preview.json["preview"]
    assert row["extra_values"] == "kept" and row["_extra_values"] == ["spilled"]


def test_the_import_worker_stores_a_csv_row_longer_than_its_header(autopsy_case, client, app):
    app.config["IMPORT_INLINE_EXECUTION"] = False
    queued = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "export.csv", "format": "csv", "content": RAGGED_CSV})
    assert queued.status_code == 202, queued.json
    with app.app_context():
        assert run_import_worker_once(get_db(), "ragged-worker", lease_seconds=10) == queued.json["id"]
    job = client.get(f"/api/cases/{autopsy_case}/imports/{queued.json['id']}").json
    assert (job["status"], job["accepted"], job["rejected"]) == ("completed", 3, 0)


def test_an_evtx_file_shorter_than_its_header_is_refused_as_damaged_never_as_a_server_error(autopsy_case, client, database):
    # The file signature alone: detected as EVTX, but the library cannot read the header it names.
    content = b"ElfFile\x00"
    preview = client.post(f"/api/cases/{autopsy_case}/imports/preview", data={"file": (io.BytesIO(content), "Security.evtx")})
    assert preview.status_code == 422, preview.json
    assert preview.json["error"]["code"] == "IMPORT_PREVIEW_FAILED"
    # The import reads an EVTX file record by record, inside the job: it is created, and the damage met at the first
    # record ends the reading as one rejected row with the parser's sentence.
    imported = client.post(f"/api/cases/{autopsy_case}/imports", data={"file": (io.BytesIO(content), "Security.evtx")})
    assert imported.status_code == 201, imported.json
    job = client.get(f"/api/cases/{autopsy_case}/imports/{imported.json['id']}").json
    assert (job["status"], job["accepted"], job["rejected"]) == ("completed_with_errors", 0, 1), job
    assert [error["message"] for error in job["errors"]] == ["ملف EVTX تالف أو ناقص"], job
    assert database.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 0


def test_a_zeek_row_that_does_not_match_its_header_is_reported_at_its_line_in_the_preview_and_the_import(autopsy_case, client):
    # Three header lines and a good row; the row on line 5, the second record, is missing a value. The message is one
    # sentence the interface reads in either language; the line travels beside it.
    content = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.resp_h\n#types\ttime\tstring\taddr\taddr\n1790000000\tC1\t10.0.0.2\t203.0.113.9\n1790000001\tC2\t10.0.0.3\n"
    body = {"filename": "conn.log", "format": "zeek_tsv", "content": content}
    mismatch = "سطر Zeek لا يطابق ترويستي الحقول والأنواع"
    preview = client.post(f"/api/cases/{autopsy_case}/imports/preview", json=body)
    assert preview.status_code == 422, preview.json
    assert preview.json["error"] == {"code": "IMPORT_PREVIEW_FAILED", "message": mismatch, "details": {"row": 5}}
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json=body)
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"]) == (1, 1)
    [error] = client.get(f"/api/cases/{autopsy_case}/imports/{imported.json['id']}").json["errors"]
    # At its line in the file, not at its place among the records (the second).
    assert error == {"row_number": 5, "error_code": "PARSE_ERROR", "message": mismatch}


def test_a_row_keeps_the_source_it_names_and_the_batch_label_is_kept_beside_it(autopsy_case, client, database):
    rows = [
        {"title": "Firewall row", "source": "fw-01", "event_time": "2026-11-01T10:00:00Z"},
        {"title": "Unnamed row", "event_time": "2026-11-01T10:01:00Z"},
        {"title": "Claims the detector", "source": "RULES_ENGINE", "event_time": "2026-11-01T10:02:00Z"},
        {"title": "Overlong source", "source": "x" * 101, "event_time": "2026-11-01T10:03:00Z"},
    ]
    content = "\n".join(json.dumps(row) for row in rows)
    imported = client.post(
        f"/api/cases/{autopsy_case}/imports", json={"filename": "rows.jsonl", "format": "jsonl", "content": content, "source_label": "Edge collector"}
    )
    assert imported.status_code == 201, imported.json
    stored = {row["title"]: (row["source"], json.loads(row["provenance"])) for row in _case_events(database, autopsy_case)}
    assert {title: source for title, (source, _) in stored.items()} == {
        "Firewall row": "fw-01",
        "Unnamed row": "Edge collector",
        "Claims the detector": "Edge collector",
        "Overlong source": "Edge collector",
    }
    assert {provenance["import_label"] for _, provenance in stored.values()} == {"Edge collector"}


def test_the_detectors_own_source_name_is_refused_as_an_import_label(autopsy_case, client):
    for label in ("rules_engine", " Rules_Engine "):
        refused = client.post(
            f"/api/cases/{autopsy_case}/imports", json={"filename": "rows.jsonl", "format": "jsonl", "content": '{"title":"Row"}', "source_label": label}
        )
        assert refused.status_code == 422, label


def test_a_registered_source_names_its_events_whatever_a_row_says(autopsy_case, client, login_as, database):
    login_as("admin")
    source = client.post("/api/sources", json={"name": "Branch firewall", "type": "file", "default_case_id": autopsy_case})
    assert source.status_code == 201, source.json
    login_as("analyst")
    content = json.dumps([{"title": "Named elsewhere", "source": "fw-02", "event_time": "2026-11-01T10:00:00Z"}])
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "rows.json", "content": content, "source_id": source.json["id"]})
    assert imported.status_code == 201, imported.json
    [row] = _case_events(database, autopsy_case)
    assert row["source"] == "Branch firewall"


def test_a_row_whose_time_cannot_be_read_is_reported_at_its_line_with_what_it_held(autopsy_case, client, database):
    # Line 1 is the header, line 2 a good row, line 3 blank, line 4 the row whose time cannot be read.
    content = "when,caption\n2026-11-01T10:00:00Z,Readable time\n\nnot a time at all,Unreadable time\n"
    imported = client.post(
        f"/api/cases/{autopsy_case}/imports",
        json={"filename": "times.csv", "format": "csv", "content": content, "mapping": {"when": "event_time", "caption": "title"}},
    )
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"]) == (1, 1)
    [error] = database.execute("SELECT row_number, message, sample FROM ingestion_errors WHERE job_id = ?", (imported.json["id"],)).fetchall()
    assert error["row_number"] == 4
    assert error["message"] == "وقت المصدر غير صالح أو ملتبس أو غير موجود"
    assert "not a time at all" in error["sample"] and "Unreadable time" in error["sample"]


def _refusing(original, title):
    """The event store, refusing one row with the TypeError a value of the wrong kind raises."""

    def store(connection, record, *args, **kwargs):
        if record.get("title") == title:
            raise TypeError("'<' not supported between instances of 'NoneType' and 'str'")
        return original(connection, record, *args, **kwargs)

    return store


def test_a_row_the_store_refuses_with_a_type_error_is_rejected_and_the_rest_of_the_file_is_kept(autopsy_case, client, monkeypatch):
    monkeypatch.setattr(ingestion, "ingest_event", _refusing(ingestion.ingest_event, "Odd row"))
    content = json.dumps([{"title": "First row"}, {"title": "Odd row"}, {"title": "Last row"}])
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "rows.json", "content": content})
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"]) == (2, 1)


def test_a_pushed_record_the_store_refuses_with_a_type_error_is_rejected_and_the_rest_of_the_batch_is_kept(client, login_as, monkeypatch):
    login_as("soc_manager")
    created = client.post("/api/sources", json={"name": "Gateway syslog", "type": "syslog", "generate_ingest_key": True})
    assert created.status_code == 201, created.json
    monkeypatch.setattr(sources, "ingest_event", _refusing(sources.ingest_event, "Odd record"))
    batch = {"events": [{"title": "First record"}, {"title": "Odd record"}, {"title": "Last record"}]}
    pushed = client.post(f"/api/sources/{created.json['id']}/ingest", headers={"X-SOCify-Source-Key": created.json["ingest_key"]}, json=batch)
    assert pushed.status_code == 201, pushed.json
    assert (pushed.json["accepted"], pushed.json["rejected"]) == (2, 1)


def test_a_pushed_batch_with_text_that_cannot_be_encoded_keeps_its_records(client, login_as, database):
    login_as("soc_manager")
    created = client.post("/api/sources", json={"name": "Gateway feed", "type": "syslog", "generate_ingest_key": True})
    assert created.status_code == 201, created.json
    # A collector's JSON with a field cut in the middle of an emoji: the escaped half of a surrogate pair is left alone.
    body = b'{"events": [{"title": "Login from \\ud83d", "username": "svc\\udc00"}, {"title": "Plain record"}]}'
    headers = {"X-SOCify-Source-Key": created.json["ingest_key"], "Content-Type": "application/json"}
    pushed = client.post(f"/api/sources/{created.json['id']}/ingest", headers=headers, data=body)
    assert pushed.status_code == 201, pushed.json
    assert (pushed.json["accepted"], pushed.json["rejected"], pushed.json["characters_replaced"]) == (2, 0, 2)
    stored = database.execute("SELECT title, username, provenance FROM security_events WHERE source = 'Gateway feed' ORDER BY id").fetchall()
    assert [(row["title"], row["username"]) for row in stored] == [("Login from \ufffd", "svc\ufffd"), ("Plain record", None)]
    assert json.loads(stored[0]["provenance"])["characters_replaced"] == 2 and "characters_replaced" not in json.loads(stored[1]["provenance"])
    audit = database.execute("SELECT details FROM security_audit_logs WHERE action = 'ingest' AND resource_type = 'source'").fetchone()[0]
    assert json.loads(audit)["characters_replaced"] == 2
    plain = client.post(f"/api/sources/{created.json['id']}/ingest", headers=headers, data=b'{"events": [{"title": "Another record"}]}')
    assert plain.status_code == 201 and "characters_replaced" not in plain.json


def test_an_imported_row_with_text_that_cannot_be_encoded_is_stored_with_the_character_replaced(autopsy_case, client, database):
    content = '[{"title": "Cut \\ud83d"}, {"title": "Plain row"}]'
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "rows.json", "content": content})
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"]) == (2, 0)
    assert [row["title"] for row in _case_events(database, autopsy_case)] == ["Cut \ufffd", "Plain row"]
    provenance = [json.loads(row["provenance"]) for row in _case_events(database, autopsy_case)]
    assert provenance[0]["characters_replaced"] == 1 and "characters_replaced" not in provenance[1]
