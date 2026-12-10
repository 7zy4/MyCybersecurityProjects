import base64
import hashlib
import io
import json
from pathlib import Path

import pytest

from tests.evtx_builder import evtx_file, sysmon_event


@pytest.mark.parametrize(
    "filename,kind,content,event_type",
    [
        ("rfc5424.log", "syslog", b"<34>1 2026-10-19T10:00:00Z host app 1 ID47 - Retained syslog evidence", "syslog"),
        ("rfc3164.log", "syslog", b"<34>Oct 19 10:00:00 host sshd[1]: Accepted publickey for analyst from 198.51.100.2", "syslog"),
        ("auth.log", "linux_auth", b"Oct 19 10:00:00 host sshd[1]: Failed password for analyst from 198.51.100.2", "failed_login"),
        ("access.log", "web", b'198.51.100.2 - analyst [19/Oct/2026:10:00:00 +0000] "GET /internal HTTP/1.1" 200 12', "web_request"),
        (
            "events.xml",
            "sysmon_xml",
            b'<Event><System><EventID>1</EventID><Computer>host</Computer><TimeCreated SystemTime="2026-10-19T10:00:00Z"/></System><EventData><Data Name="Image">cmd.exe</Data></EventData></Event>',
            "sysmon_1",
        ),
    ],
)
def test_real_case_parser_import_search_timeline_original_and_custody(autopsy_case, client, filename, kind, content, event_type):
    base = f"/api/cases/{autopsy_case}"
    result = client.post(base + "/imports", data={"file": (io.BytesIO(content), filename), "format": kind, "source_timezone": "UTC"})
    assert result.status_code == 201, result.json
    assert result.json["accepted"] == 1 and result.json["rejected"] == 0
    original = client.get(base + f"/imports/{result.json['id']}/original")
    assert original.data == content
    assert original.headers["X-Evidence-SHA256"] == hashlib.sha256(content).hexdigest()
    events = client.get(base + "/logs").json
    assert events["total"] == 1 and events["items"][0]["event_type"] == event_type
    assert client.get(base + "/timeline").json["items"][0]["id"] == events["items"][0]["id"]
    assert client.get(base + "/custody").json["integrity_valid"] is True


def _evtx_record_count(content, tmp_path):
    """How many records the EVTX reader itself finds in the file."""
    from Evtx.Evtx import Evtx

    path = tmp_path / "count.evtx"
    path.write_bytes(content)
    with Evtx(str(path)) as log:
        return sum(1 for _ in log.records())


def _case_events(database, case_id):
    return database.execute(
        "SELECT e.* FROM security_events e JOIN case_events ce ON ce.event_id = e.id WHERE ce.case_id = ? ORDER BY e.id", (case_id,)
    ).fetchall()


DIGEST = "AB" * 32
IMPHASH = "CD" * 16
LABELLED = f"SHA256={DIGEST},IMPHASH={IMPHASH}"
EVTX_EVENTS = [
    sysmon_event(1, "ws-01", "2026-10-19T10:00:00.000000Z", {"Image": "cmd.exe", "Hashes": LABELLED}),
    sysmon_event(3, "ws-02", "2026-10-19T10:01:00.000000Z", {"Image": "powershell.exe", "DestinationIp": "203.0.113.9"}),
    sysmon_event(1, "ws-03", "2026-10-19T10:02:00.000000Z", {"Image": "rundll32.exe", "Hashes": "MD5=" + "EF" * 16}),
]
SIGMA_ON_HASHES = """title: Labelled hash
description: Synthetic fixture rule, not threat coverage
logsource:
  product: windows
  service: sysmon
detection:
  selected:
    Hashes|contains: '{value}'
  condition: selected
level: high
"""


def test_real_evtx_case_roundtrip_keeps_binary_original_and_parsed_evidence(autopsy_case, client, tmp_path):
    base = f"/api/cases/{autopsy_case}"
    content = base64.b64decode(Path("tests/fixtures/windows/sysmon-sample.evtx.b64").read_bytes())
    result = client.post(base + "/imports", data={"file": (io.BytesIO(content), "retained.evtx"), "format": "evtx", "source_timezone": "UTC"})
    assert result.status_code == 201, result.json
    # Every record the file holds is stored, one event each.
    assert result.json["accepted"] == _evtx_record_count(content, tmp_path) and result.json["rejected"] == 0
    assert client.get(base + f"/imports/{result.json['id']}/original").data == content
    assert client.get(base + "/logs").json["total"] == result.json["accepted"]
    assert client.get(base + "/custody").json["integrity_valid"] is True


def test_every_record_of_an_evtx_file_is_its_own_event_at_its_own_row(autopsy_case, client, database, tmp_path):
    content = evtx_file(EVTX_EVENTS)
    assert _evtx_record_count(content, tmp_path) == 3
    result = client.post(f"/api/cases/{autopsy_case}/imports", data={"file": (io.BytesIO(content), "three.evtx"), "format": "evtx", "source_timezone": "UTC"})
    assert result.status_code == 201, result.json
    assert (result.json["accepted"], result.json["rejected"]) == (3, 0)
    rows = _case_events(database, autopsy_case)
    assert [row["hostname"] for row in rows] == ["ws-01", "ws-02", "ws-03"]
    assert [json.loads(row["provenance"])["row"] for row in rows] == [1, 2, 3]
    # The file hash is the SHA-256 alone, in lower case, as every other source stores it; the labelled list Sysmon wrote
    # is kept whole as the rule field hashes. A list that names no SHA-256 leaves the file hash empty.
    assert rows[0]["file_hash"] == DIGEST.lower()
    assert json.loads(rows[0]["normalized_fields"])["hashes"] == LABELLED
    assert rows[1]["file_hash"] is None and "hashes" not in json.loads(rows[1]["normalized_fields"])
    assert rows[2]["file_hash"] is None and json.loads(rows[2]["normalized_fields"])["hashes"] == "MD5=" + "EF" * 16
    # Importing the same file again stores nothing twice.
    again = client.post(
        f"/api/cases/{autopsy_case}/imports", data={"file": (io.BytesIO(content), "three-again.evtx"), "format": "evtx", "source_timezone": "UTC"}
    )
    assert again.status_code in {200, 201} and len(_case_events(database, autopsy_case)) == 3


def test_a_sigma_rule_on_hashes_matches_the_labelled_list_sysmon_wrote(autopsy_case, client, database):
    from socify.detection import _condition_matches, _event_dict
    from socify.sigma_subset import compile_sigma

    result = client.post(
        f"/api/cases/{autopsy_case}/imports", data={"file": (io.BytesIO(evtx_file(EVTX_EVENTS)), "rule.evtx"), "format": "evtx", "source_timezone": "UTC"}
    )
    assert result.status_code == 201, result.json
    labelled, unlabelled, _ = (_event_dict(row) for row in _case_events(database, autopsy_case))
    # An event stored while the parser kept the list as the file hash, with no hashes field: it still matches.
    earlier = {**labelled, "file_hash": LABELLED, "normalized_fields": {}}
    for value in (f"SHA256={DIGEST}", f"IMPHASH={IMPHASH}"):
        compiled = compile_sigma(SIGMA_ON_HASHES.format(value=value))
        assert '"field":"hashes"' in json.dumps(compiled["dsl"], separators=(",", ":"))
        assert _condition_matches(compiled["dsl"]["condition"], labelled)[0] is True, value
        assert _condition_matches(compiled["dsl"]["condition"], earlier)[0] is True, value
        assert _condition_matches(compiled["dsl"]["condition"], unlabelled)[0] is False, value


def test_a_file_hash_stored_as_a_labelled_list_stands_for_its_sha256_in_the_graph_and_the_lookups(autopsy_case, client, database):
    base = f"/api/cases/{autopsy_case}"
    # A JSON file keeps a file hash as written, the way the Sysmon parser stored the labelled list before.
    content = json.dumps([{"title": "Stored with a labelled hash", "event_time": "2026-10-19T10:00:00Z", "file_hash": LABELLED}])
    result = client.post(base + "/imports", json={"filename": "earlier.json", "content": content})
    assert result.status_code == 201, result.json
    nodes = [node for node in client.get(base + "/graph").json["nodes"] if node["type"] == "FileHash"]
    assert [node["label"] for node in nodes] == [DIGEST.lower()]
    lookups = {tuple(row) for row in database.execute("SELECT type, value FROM autopsy_observables WHERE case_id = ?", (autopsy_case,))}
    assert ("sha256", DIGEST.lower()) in lookups
