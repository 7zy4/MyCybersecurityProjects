import io
import json

import pytest

from socify.seeding import _rule


def test_multipart_import_preserves_source_metrics_and_preview_limit(autopsy_case, client, login_as, database):
    login_as("admin")
    source = client.post("/api/sources", json={"name": "Import regression", "type": "file", "default_case_id": autopsy_case})
    assert source.status_code == 201, source.json
    source = source.json
    login_as("analyst")
    records = [{"event_type": "boundary_event", "title": f"Synthetic row {i}"} for i in range(25)]
    content = json.dumps(records).encode()
    preview = client.post(f"/api/cases/{autopsy_case}/imports/preview", data={"file": (io.BytesIO(content), "events.json"), "source_id": str(source["id"])})
    assert preview.status_code == 200
    assert len(preview.json["preview"]) == 20
    assert database.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 0
    imported = client.post(f"/api/cases/{autopsy_case}/imports", data={"file": (io.BytesIO(content), "events.json"), "source_id": str(source["id"])})
    assert imported.status_code == 201
    assert imported.json["accepted"] == 25
    detail = client.get(f"/api/cases/{autopsy_case}/imports/{imported.json['id']}")
    assert detail.json["errors"] == []
    assert len(client.get(f"/api/cases/{autopsy_case}/imports").json["items"]) == 1
    stored_source = database.execute("SELECT rows_ingested, error_rate, status FROM event_sources WHERE id = ?", (source["id"],)).fetchone()
    assert tuple(stored_source) == (25, 0, "connected")


@pytest.mark.parametrize("suffix", ["", "/preview"])
def test_import_rejects_bad_upload_and_unknown_fields(autopsy_case, client, suffix):
    path = f"/api/cases/{autopsy_case}/imports{suffix}"
    assert client.post(path, json={}).status_code == 422
    assert client.post(path, data={"other": (io.BytesIO(b"{}"), "events.json")}).status_code == 422
    assert client.post(path, data={"file": (io.BytesIO(b"{}"), "events.json"), "source_id": "bad"}).status_code == 422
    assert client.post(path, json={"filename": "events.json", "content": "{}", "unknown": 99999}).status_code == 422


def test_import_records_validation_and_parse_errors(autopsy_case, client, login_as, database):
    login_as("admin")
    assert client.get(f"/api/cases/{autopsy_case}/imports/99999").status_code == 404
    assert client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "events.json", "content": "{}", "source_id": 99999}).status_code == 404
    assert client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "events.json", "content": "{}", "format": "unsupported"}).status_code == 422
    invalid = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "invalid.json", "content": '{"severity":"invalid"}'})
    assert invalid.status_code == 201
    assert invalid.json["accepted"] == 0
    assert invalid.json["rejected"] == 1
    assert client.get(f"/api/cases/{autopsy_case}/imports/{invalid.json['id']}").json["errors"][0]["error_code"] == "VALIDATION_ERROR"
    malformed = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "malformed.json", "content": "{"})
    assert malformed.status_code == 201
    assert malformed.json["status"] == "completed_with_errors"
    assert client.get(f"/api/cases/{autopsy_case}/imports/{malformed.json['id']}").json["errors"][0]["error_code"] == "PARSE_ERROR"
    assert database.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 0


def test_import_row_budget_is_enforced(autopsy_case, app, client, login_as):
    login_as("admin")
    app.config["MAX_IMPORT_ROWS"] = 1
    result = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "limit.json", "content": '[{"title":"First"},{"title":"Second"}]'})
    assert result.status_code == 201
    assert result.json["accepted"] == 1
    assert result.json["rejected"] == 1
    errors = client.get(f"/api/cases/{autopsy_case}/imports/{result.json['id']}").json["errors"]
    assert errors[0]["error_code"] == "ROW_LIMIT"
    assert client.get(f"/api/cases/{autopsy_case}/logs").json["total"] == 1


def test_auto_detection_uses_content_and_sanitizes_filename(autopsy_case, client, login_as, database):
    login_as("admin")
    payload = b'{"source":"content-sniff","event_type":"safe","title":"Content wins"}'
    imported = client.post(
        f"/api/cases/{autopsy_case}/imports",
        data={"file": (io.BytesIO(payload), "../../misleading.evtx"), "format": "auto"},
    )
    assert imported.status_code == 201
    assert imported.json["format"] == "json"
    stored = database.execute("SELECT filename FROM ingestion_jobs WHERE id = ?", (imported.json["id"],)).fetchone()[0]
    assert stored == "misleading.evtx"


def test_accepted_import_runs_detection_and_preserves_explorer_provenance(autopsy_case, client, database, user_ids):
    _rule(
        database,
        user_ids["admin"],
        "Imported pipeline detection",
        "Matches the imported event type",
        {"condition": {"field": "event_type", "operator": "equals", "value": "pipeline_event"}},
        {"severity": "medium"},
    )
    imported = client.post(
        f"/api/cases/{autopsy_case}/imports",
        json={
            "filename": "pipeline.jsonl",
            "format": "jsonl",
            "content": '{"source":"pipeline-import","event_type":"pipeline_event","title":"Pipeline event"}',
        },
    )
    assert imported.status_code == 201
    explorer = client.get(f"/api/cases/{autopsy_case}/logs")
    assert explorer.json["total"] == 1
    event_id = explorer.json["items"][0]["id"]
    raw = client.get(f"/api/cases/{autopsy_case}/logs/{event_id}").json
    assert raw["provenance"]["file_sha256"] == imported.json["content_hash"]
    assert database.execute("SELECT COUNT(*) FROM detection_matches WHERE event_id = ?", (event_id,)).fetchone()[0] == 1


def test_import_timestamps_normalize_or_expose_explicit_assumption(autopsy_case, client, login_as):
    legacy = client.post(
        f"/api/cases/{autopsy_case}/imports/preview",
        json={
            "filename": "legacy.log",
            "format": "syslog",
            "content": "<34>Oct 19 10:00:00 host sshd[1]: Accepted publickey for analyst from 198.51.100.2",
        },
    )
    assert legacy.status_code == 200
    # This year, or last year's October when this year's is still more than a day away.
    assert legacy.json["preview"][0]["timestamp_assumption"] in {"current_year_utc", "previous_year_utc"}

    naive = client.post(
        f"/api/cases/{autopsy_case}/imports",
        json={
            "filename": "naive.jsonl",
            "format": "jsonl",
            "content": '{"source":"time-fixture","event_time":"2026-10-19T10:00:00","title":"Naive"}',
        },
    )
    # A case import declares the source timezone (UTC unless stated), so a timestamp without an offset is read in it.
    assert (naive.json["accepted"], naive.json["rejected"]) == (1, 0)
    assert client.get(f"/api/cases/{autopsy_case}/logs").json["items"][0]["event_time"] == "2026-10-19T10:00:00Z"

    unix = client.post(
        f"/api/cases/{autopsy_case}/imports",
        json={
            "filename": "unix.jsonl",
            "format": "jsonl",
            "content": '{"source":"time-fixture","event_time":0,"title":"Unix"}',
        },
    )
    assert unix.json["accepted"] == 1
    assert "1970-01-01T00:00:00Z" in [item["event_time"] for item in client.get(f"/api/cases/{autopsy_case}/logs").json["items"]]


def _syslog(lines):
    return "\n".join(lines)


def test_one_malformed_line_is_one_rejected_row_and_the_rest_of_the_text_log_is_read(autopsy_case, client, login_as, database):
    login_as("analyst")
    lines = [f"<34>Jan {day:2d} 10:00:00 host-{day} sshd[1]: Accepted publickey for analyst from 198.51.100.{day}" for day in range(1, 21)]
    lines[4] = "this line is not syslog at all"
    imported = client.post(
        f"/api/cases/{autopsy_case}/imports", json={"filename": "auth.log", "format": "syslog", "content": _syslog(lines), "source_year": 2025}
    )
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"], imported.json["total"]) == (19, 1, 20)
    errors = client.get(f"/api/cases/{autopsy_case}/imports/{imported.json['id']}").json["errors"]
    assert [error["row_number"] for error in errors] == [5]
    assert client.get(f"/api/cases/{autopsy_case}/logs").json["total"] == 19
    # The preview shows the bad line as an error in its place, and the lines after it.
    preview = client.post(f"/api/cases/{autopsy_case}/imports/preview", json={"filename": "auth.log", "format": "syslog", "content": _syslog(lines)}).json
    assert len(preview["preview"]) == 20 and preview["preview"][4]["provenance"]["row"] == 5 and "__parse_error" in preview["preview"][4]
    assert "__parse_error" not in preview["preview"][5]


def test_a_bad_line_after_blank_lines_is_reported_at_its_own_line_with_the_parser_message(autopsy_case, client, login_as):
    login_as("analyst")
    lines = [f"<34>Jan {day:2d} 10:00:00 host-{day} sshd[1]: Accepted publickey for analyst from 198.51.100.{day}" for day in range(1, 5)]
    # Line 1 and 2 are records, lines 3 and 4 are blank, line 5 is the bad one, lines 6 and 7 are records again.
    content = "\n".join([lines[0], lines[1], "", "   ", "this line is not syslog at all", lines[2], lines[3]])
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "auth.log", "format": "syslog", "content": content, "source_year": 2025})
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"]) == (4, 1)
    [error] = client.get(f"/api/cases/{autopsy_case}/imports/{imported.json['id']}").json["errors"]
    assert error["row_number"] == 5
    assert error["message"] == "السطر ليس سجل syslog بصيغة RFC 3164 أو RFC 5424"


def test_a_row_that_fails_validation_is_reported_at_its_line_in_the_file(autopsy_case, client, login_as):
    login_as("analyst")
    rows = [json.dumps({"title": "Kept record", "event_time": "2026-11-01T10:00:00Z"}), "", "", json.dumps({"title": "Bad severity", "severity": "urgent"})]
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "rows.jsonl", "format": "jsonl", "content": "\n".join(rows)})
    assert imported.status_code == 201, imported.json
    assert (imported.json["accepted"], imported.json["rejected"]) == (1, 1)
    [error] = client.get(f"/api/cases/{autopsy_case}/imports/{imported.json['id']}").json["errors"]
    # The second record sits on line 4, after two blank lines.
    assert (error["row_number"], error["error_code"]) == (4, "VALIDATION_ERROR")


@pytest.mark.parametrize("fmt", ["syslog", "linux_auth"])
def test_29_february_without_a_year_takes_the_declared_year_and_is_refused_only_when_that_year_has_none(autopsy_case, client, login_as, fmt):
    login_as("analyst")
    line = ("<34>" if fmt == "syslog" else "") + "Feb 29 10:00:00 host sshd[1]: Failed password for analyst from 198.51.100.7 port 22 ssh2"
    leap = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "leap.log", "format": fmt, "content": line, "source_year": 2024})
    assert (leap.json["accepted"], leap.json["rejected"]) == (1, 0), leap.json
    assert client.get(f"/api/cases/{autopsy_case}/logs").json["items"][0]["event_time"] == "2024-02-29T10:00:00Z"
    common = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "common.log", "format": fmt, "content": line, "source_year": 2023})
    assert (common.json["accepted"], common.json["rejected"], common.json["status"]) == (0, 1, "completed_with_errors"), common.json
    errors = client.get(f"/api/cases/{autopsy_case}/imports/{common.json['id']}").json["errors"]
    assert [(error["row_number"], error["error_code"]) for error in errors] == [(1, "VALIDATION_ERROR")]


def test_a_file_in_no_known_format_still_fails_whole(autopsy_case, client, login_as):
    login_as("analyst")
    content = "\n".join(f"free text line {index} with no log format" for index in range(30))
    preview = client.post(f"/api/cases/{autopsy_case}/imports/preview", json={"filename": "notes.txt", "content": content})
    assert preview.status_code == 422 and preview.json["error"]["code"] == "IMPORT_PREVIEW_FAILED"
    imported = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "notes.txt", "content": content})
    # One error for the file, not a rejected row for each of its lines.
    assert (imported.json["accepted"], imported.json["rejected"], imported.json["total"]) == (0, 1, 1), imported.json
    errors = client.get(f"/api/cases/{autopsy_case}/imports/{imported.json['id']}").json["errors"]
    assert [(error["row_number"], error["error_code"]) for error in errors] == [(1, "PARSE_ERROR")]


def test_the_import_list_counts_and_pages_every_batch_of_the_case(autopsy_case, client):
    ids = []
    for index in range(3):
        made = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": f"batch-{index}.json", "content": json.dumps([{"title": f"Batch {index}"}])})
        assert made.status_code == 201, made.json
        ids.append(made.json["id"])
    first = client.get(f"/api/cases/{autopsy_case}/imports?page_size=2").json
    assert (first["total"], [item["id"] for item in first["items"]], first["page"], first["has_more"]) == (3, [ids[2], ids[1]], 1, True)
    second = client.get(f"/api/cases/{autopsy_case}/imports?page=2&page_size=2").json
    assert (second["total"], [item["id"] for item in second["items"]], second["has_more"]) == (3, [ids[0]], False)
    assert client.get(f"/api/cases/{autopsy_case}/imports").json["page_size"] == 100
    for query in ("page=0", "page_size=101", "page_size=x"):
        refused = client.get(f"/api/cases/{autopsy_case}/imports?{query}")
        assert refused.status_code == 422 and refused.json["error"]["code"] == "INVALID_PAGINATION", query


def _errors(client, case_id, job_id):
    return [(error["row_number"], error["error_code"], error["message"]) for error in client.get(f"/api/cases/{case_id}/imports/{job_id}").json["errors"]]


def test_the_row_past_the_limit_is_reported_at_its_line_in_the_file(autopsy_case, app, client):
    app.config["MAX_IMPORT_ROWS"] = 2
    # A header line, then one record per line: the first record past the limit is on line 4.
    result = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "limit.csv", "content": "title,host\nFirst,a\nSecond,b\nThird,c\n"})
    assert (result.json["accepted"], result.json["rejected"], result.json["status"]) == (2, 1, "completed_with_errors"), result.json
    assert _errors(client, autopsy_case, result.json["id"]) == [(4, "ROW_LIMIT", "يتجاوز الملف أقصى عدد من السجلات يقبله الاستيراد")]


def test_a_row_the_parser_refuses_just_past_the_limit_still_ends_the_job_as_over_the_limit(autopsy_case, app, client):
    app.config["MAX_IMPORT_ROWS"] = 1
    # The second row does not match the header: a fault of the file the parser raises, read only to learn the file goes on.
    body = "#separator \\x09\n#fields\tts\tuid\n#types\ttime\tstring\n1790000000\tC1\n1790000001\n"
    result = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "conn.log", "content": body})
    assert result.status_code == 201, result.json
    assert (result.json["accepted"], result.json["rejected"], result.json["status"]) == (1, 1, "completed_with_errors"), result.json
    assert _errors(client, autopsy_case, result.json["id"]) == [(5, "ROW_LIMIT", "يتجاوز الملف أقصى عدد من السجلات يقبله الاستيراد")]


def test_a_record_its_own_checks_refuse_is_one_rejected_row_and_the_records_after_it_are_read(autopsy_case, client):
    deep: object = {"value": 1}
    for _ in range(14):
        deep = {"next": deep}
    base = f"/api/cases/{autopsy_case}/imports"
    array = client.post(base, json={"filename": "array.json", "content": json.dumps([{"title": "One"}, deep, {"title": "Three"}])})
    assert (array.json["accepted"], array.json["rejected"]) == (2, 1), array.json
    assert _errors(client, autopsy_case, array.json["id"]) == [(2, "VALIDATION_ERROR", "تداخل JSON في السجل يتجاوز 12 مستوى")]
    # A JSON Lines line keeps the reason that applies to it, not a general sentence about the line.
    lines = client.post(base, json={"filename": "lines.jsonl", "content": json.dumps(deep) + '\n{"title": "Two"}\n'})
    assert (lines.json["accepted"], lines.json["rejected"]) == (1, 1), lines.json
    assert _errors(client, autopsy_case, lines.json["id"]) == [(1, "VALIDATION_ERROR", "تداخل JSON في السجل يتجاوز 12 مستوى")]
    # A CSV row whose sensor value is not a number: its line, the sensor's sentence, and the next row stored.
    csv_body = "uid,id.orig_h,id.resp_h,orig_bytes\nC1,10.0.0.1,10.0.0.2,5\nC2,10.0.0.1,10.0.0.2,abc\nC3,10.0.0.1,10.0.0.2,7\n"
    rows = client.post(base, json={"filename": "conn.csv", "content": csv_body})
    assert (rows.json["accepted"], rows.json["rejected"]) == (2, 1), rows.json
    assert _errors(client, autopsy_case, rows.json["id"]) == [(3, "VALIDATION_ERROR", "حقل رقمي في سجل المستشعر غير صالح")]


def test_a_csv_value_as_long_as_an_accepted_line_is_read(autopsy_case, client):
    # Longer than the CSV reader's own default field limit (128 KiB), within the 1 MiB a line may hold.
    long_value = "x" * 200_000
    result = client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "wide.csv", "content": f"title,note\nWide,{long_value}\nNext,short\n"})
    assert (result.json["accepted"], result.json["rejected"]) == (2, 0), result.json
