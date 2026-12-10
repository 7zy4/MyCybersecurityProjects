"""Text no column can store: an unpaired surrogate, which a JSON escape for half of a pair (a string cut in the middle of
an emoji) decodes to. A JSON body holding one is refused before any work is done, and text from a body parsed elsewhere
(an uploaded file) that reaches a write is refused the same way, never as a server error."""

import io
import json
import logging

import pytest

from socify.request_limits import TextEncodingError, validate_json_structure

LONE = "\ud83d"


def _refused(response):
    assert response.status_code == 422, response.get_data(as_text=True)
    assert response.json["error"]["code"] == "INVALID_TEXT_ENCODING"
    assert response.json["error"]["message"] == "النص يحتوي محارف لا يقبلها الترميز؛ أعد إدخاله"


@pytest.mark.parametrize("value", [f"Feed {LONE}", {"key": [f"{LONE} deep"]}, {f"key{LONE}": "value"}, "\udc00 alone"])
def test_the_structure_check_finds_the_character_in_any_string_or_key(value):
    with pytest.raises(TextEncodingError):
        validate_json_structure({"outer": value}, check_text=True)
    validate_json_structure({"outer": value})


def test_a_paired_surrogate_escape_is_ordinary_text():
    validate_json_structure(json.loads('{"title": "Login \\ud83d\\ude00"}'), check_text=True)


def test_a_json_body_with_the_character_is_refused_before_anything_is_written(app, client, database, login_as, autopsy_case, caplog):
    login_as("soc_manager")
    sources = database.execute("SELECT COUNT(*) FROM event_sources").fetchone()[0]
    with caplog.at_level(logging.WARNING, logger=app.logger.name):
        _refused(client.post("/api/sources", json={"name": f"Feed {LONE}", "type": "http"}))
    assert database.execute("SELECT COUNT(*) FROM event_sources").fetchone()[0] == sources
    assert "error_type=TextEncodingError" in caplog.text and "correlation_id=" in caplog.text
    # As escapes in the body, as a key, and in the free text of a report, a containment request and the team's branding.
    _refused(client.post("/api/sources", data=b'{"name": "Feed", "type": "http", "description": "cut \\udc00"}', content_type="application/json"))
    _refused(client.post("/api/sources", data=b'{"name": "Feed", "type": "http", "k\\ud800": 1}', content_type="application/json"))
    _refused(client.put(f"/api/cases/{autopsy_case}/quick-report", json={"answers": {}, "note": f"Seen {LONE}"}))
    _refused(client.post(f"/api/cases/{autopsy_case}/containment", json={"action": "block_ip", "reason": f"Contain {LONE}"}))
    _refused(client.put("/api/team/branding", json={"display_name": f"Client {LONE}"}))
    assert client.get("/api/team/branding").json["display_name"] is None


def test_an_uploaded_file_whose_text_cannot_be_stored_is_refused_and_keeps_what_was_there(client, database, login_as, caplog, app):
    from tests.integration.test_enrichment import KEV

    login_as("soc_manager")
    stored = client.post("/api/enrichment/kev", data={"file": (io.BytesIO(json.dumps(KEV).encode()), "kev.json")}, content_type="multipart/form-data")
    assert stored.status_code == 201 and stored.json["kev"]["entry_count"] == 1
    broken = {**KEV, "vulnerabilities": [{**KEV["vulnerabilities"][0], "cveID": "CVE-2025-0282", "vendorProject": f"Vendor {LONE}"}]}
    with caplog.at_level(logging.WARNING, logger=app.logger.name):
        _refused(client.post("/api/enrichment/kev", data={"file": (io.BytesIO(json.dumps(broken).encode()), "kev.json")}, content_type="multipart/form-data"))
    assert "error_type=UnicodeEncodeError" in caplog.text
    assert [row[0] for row in database.execute("SELECT cve_id FROM kev_entries")] == ["CVE-2024-3400"]
