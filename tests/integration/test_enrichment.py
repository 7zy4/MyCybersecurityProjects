"""Indicator enrichment: off by default, private and internal values never leave, lookups through egress, cached claims, KEV."""

import io
import json

import pytest

from scripts import run_egress_worker
from socify.config import EgressSettings
from socify.outbox import connect_outbox, validate_message

SHA = "b" * 64
KEV = {
    "catalogVersion": "2026.11.20",
    "dateReleased": "2026-11-20T15:00:00.000Z",
    "count": 1,
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-3400",
            "vendorProject": "Palo Alto Networks",
            "product": "PAN-OS",
            "vulnerabilityName": "PAN-OS Command Injection Vulnerability",
            "dateAdded": "2024-04-12",
            "shortDescription": "Command injection.",
            "requiredAction": "Apply mitigations per vendor instructions.",
            "dueDate": "2024-04-19",
            "knownRansomwareCampaignUse": "Unknown",
        }
    ],
}


@pytest.fixture
def enrichment(app, tmp_path):
    app.config.update(ENRICHMENT_PROVIDERS=["virustotal", "abuseipdb"], OUTBOX_DATABASE=str(tmp_path / "outbox.db"))
    return app


def _indicators(client, case_id):
    for kind, value in (
        ("ip", "8.8.8.8"),
        ("ip", "10.0.0.5"),
        ("domain", "evil-example.com"),
        ("domain", "files.corp.example.sa"),
        ("domain", "printer.local"),
        ("sha256", SHA),
        ("cve", "cve-2024-3400"),
        ("url", "https://evil-example.com/login"),
    ):
        created = client.post(
            f"/api/cases/{case_id}/records/indicator", json={"type": kind, "value": value, "classification": "observable", "source": "Proxy log"}
        )
        assert created.status_code == 201, (kind, created.json)


def _settings(transport_answers):
    return EgressSettings(
        outbox="",
        allowlist=frozenset({"www.virustotal.com", "api.abuseipdb.com", "www.cisa.gov"}),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        enrichment_keys={"virustotal": "vt-key", "abuseipdb": "ab-key"},  # pragma: allowlist secret - synthetic keys
    )


def _deliver(app, monkeypatch, answer):
    sent = []

    def fake_transport(settings, limit=256 * 1024, timeout=20.0):
        def transport(method, url, headers, body):
            sent.append((method, url, headers))
            return answer(url)

        return transport

    monkeypatch.setattr(run_egress_worker, "enrichment_transport", fake_transport)
    settings = _settings(None)
    outbox = connect_outbox(app.config["OUTBOX_DATABASE"])
    try:
        while run_egress_worker.deliver_one(outbox, settings):
            pass
    finally:
        outbox.close()
    return sent


def test_enrichment_is_off_until_egress_and_the_manager_turn_it_on(enrichment, client, login_as, autopsy_case):
    login_as("analyst")
    _indicators(client, autopsy_case)
    view = client.get(f"/api/cases/{autopsy_case}/enrichment").json
    assert view["egress_enabled"] is False and view["providers"] == []
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True}).json["error"]["code"] == "EGRESS_DISABLED"
    login_as("soc_manager")
    settings = client.get("/api/enrichment/settings").json
    assert [(item["name"], item["enabled"]) for item in settings["providers"]] == [("virustotal", False), ("abuseipdb", False)]
    refused = client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "EGRESS_DISABLED"
    enrichment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True}).json["error"]["code"] == "ENRICHMENT_DISABLED"
    assert client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []}).status_code == 403
    login_as("soc_manager")
    for bad in ({"providers": ["shodan"], "internal_domains": []}, {"providers": [], "internal_domains": ["bad domain"]}, {"providers": []}):
        assert client.put("/api/enrichment/settings", json=bad).status_code == 422, bad


def test_only_public_values_leave_and_answers_come_back_as_cached_claims(enrichment, client, login_as, autopsy_case, monkeypatch, database):
    enrichment.config.update(EGRESS_ENABLED=True)
    login_as("soc_manager")
    saved = client.put("/api/enrichment/settings", json={"providers": ["virustotal", "abuseipdb"], "internal_domains": ["corp.example.sa"]})
    assert saved.status_code == 200 and saved.json["internal_domains"] == ["corp.example.sa"]
    login_as("analyst")
    _indicators(client, autopsy_case)
    view = client.get(f"/api/cases/{autopsy_case}/enrichment").json
    reasons = {(item["type"], item["value"]): item["skip_reason"] for item in view["items"]}
    assert reasons == {
        ("ip", "8.8.8.8"): None,
        ("ip", "10.0.0.5"): "private_address",
        ("domain", "evil-example.com"): None,
        ("domain", "files.corp.example.sa"): "internal_domain",
        ("domain", "printer.local"): "internal_domain",
        ("sha256", SHA): None,
        ("cve", "CVE-2024-3400"): None,
    }
    queued = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    assert queued.status_code == 202 and queued.json == {"queued": 4, "fresh": 0, "skipped": 4, "truncated": 0}
    outbox = connect_outbox(enrichment.config["OUTBOX_DATABASE"])
    payloads = [json.loads(row["payload"]) for row in outbox.execute("SELECT payload FROM outbox_messages WHERE kind = 'enrichment' ORDER BY id")]
    outbox.close()
    sent_values = {item["indicator_value"] for item in payloads}
    assert sent_values == {"8.8.8.8", "evil-example.com", SHA}
    assert not {"10.0.0.5", "files.corp.example.sa", "printer.local", "CVE-2024-3400"} & sent_values

    def answer(url):
        if "abuseipdb" in url:
            return 200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
        if url.endswith("/domains/evil-example.com"):
            return 404, None
        return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 0, "harmless": 60, "undetected": 5}}}}

    sent = _deliver(enrichment, monkeypatch, answer)
    assert len(sent) == 4 and all(headers.get("x-apikey") == "vt-key" or headers.get("Key") == "ab-key" for _method, _url, headers in sent)
    results = {
        (item["value"], result["provider"]): result for item in client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"] for result in item["results"]
    }
    assert results[(SHA, "virustotal")]["state"] == "found" and results[(SHA, "virustotal")]["summary"]["malicious"] == 9
    assert results[("evil-example.com", "virustotal")]["state"] == "not_found" and results[("8.8.8.8", "abuseipdb")]["fresh"] is True
    again = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"type": "ip", "value": "8.8.8.8"}).json
    assert again == {"queued": 0, "fresh": 2, "skipped": 0, "truncated": 0}
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"type": "ip", "value": "9.9.9.9"}).json["error"]["code"] == "INDICATOR_NOT_IN_CASE"
    custody = database.execute(
        "SELECT COUNT(*) FROM autopsy_custody WHERE case_id = ? AND action = 'indicators_enrichment_requested'", (autopsy_case,)
    ).fetchone()[0]
    assert custody == 1
    login_as("instructor")
    assert client.get(f"/api/cases/{autopsy_case}/enrichment").status_code == 404


def test_a_failed_lookup_is_recorded_and_can_be_requested_again(enrichment, client, login_as, autopsy_case, monkeypatch):
    enrichment.config.update(EGRESS_ENABLED=True, ENRICHMENT_PROVIDERS=["virustotal"])
    login_as("soc_manager")
    client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []})
    login_as("analyst")
    client.post(f"/api/cases/{autopsy_case}/records/indicator", json={"type": "sha256", "value": SHA, "classification": "observable", "source": "EDR"})
    client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    _deliver(enrichment, monkeypatch, lambda url: (401, None))
    result = client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"][0]["results"][0]
    assert result["state"] == "failed" and result["error_code"] == "ENRICHMENT_AUTH_FAILED" and result["fresh"] is False
    assert client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True}).json["queued"] == 1


def test_a_request_past_the_teams_pending_lookups_is_refused_whole_and_other_teams_do_not_count(
    enrichment, client, login_as, autopsy_case, monkeypatch, database
):
    from socify import enrichment as module
    from socify.timeutils import iso_now

    monkeypatch.setattr(module, "MAX_PENDING_LOOKUPS", 6)
    enrichment.config.update(EGRESS_ENABLED=True)
    login_as("soc_manager")
    client.put("/api/enrichment/settings", json={"providers": ["virustotal", "abuseipdb"], "internal_domains": ["corp.example.sa"]})
    login_as("analyst")
    # "All" asks for four lookups: the public address at both providers, the domain and the hash at VirusTotal.
    _indicators(client, autopsy_case)
    other = database.execute("INSERT INTO workspaces(public_id, name, created_at) VALUES ('other-soc', 'Other SOC', '2026-11-01T00:00:00Z')").lastrowid

    def waiting(workspace, count):
        for number in range(count):
            database.execute(
                "INSERT INTO enrichment_results(workspace_id, provider, indicator_type, indicator_value, state, requested_at) "
                "VALUES (?, 'virustotal', 'domain', ?, 'pending', ?)",
                (workspace, f"queued-{number}.example", iso_now()),
            )

    def pending(workspace):
        return database.execute("SELECT COUNT(*) FROM enrichment_results WHERE workspace_id = ? AND state = 'pending'", (workspace,)).fetchone()[0]

    def messages():
        outbox = connect_outbox(enrichment.config["OUTBOX_DATABASE"])
        try:
            return outbox.execute("SELECT COUNT(*) FROM outbox_messages").fetchone()[0]
        finally:
            outbox.close()

    waiting(other, 50)
    waiting(1, 3)
    refused = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    assert (refused.status_code, refused.json["error"]["code"]) == (429, "ENRICHMENT_QUEUE_FULL")
    assert (pending(1), messages()) == (3, 0)
    # Under the cap (two waiting and four asked for), the whole request queues; the other team's fifty never counted.
    database.execute("DELETE FROM enrichment_results WHERE workspace_id = 1 AND indicator_value = 'queued-0.example'")
    queued = client.post(f"/api/cases/{autopsy_case}/enrichment", json={"all": True})
    assert (queued.status_code, queued.json["queued"]) == (202, 4)
    assert (pending(1), pending(other), messages()) == (6, 50, 4)


def test_the_pending_lookup_cap_holds_every_indicator_of_one_case():
    from socify.enrichment import MAX_PENDING_LOOKUPS
    from socify.enrichment.providers import PROVIDERS

    # case_values offers at most 200 values of a case; the widest type is asked of this many providers.
    widest = max(sum(kind in spec["types"] for spec in PROVIDERS.values()) for kind in ("ip", "domain", "sha256"))
    assert 200 * widest <= MAX_PENDING_LOOKUPS


def test_the_kev_catalogue_comes_from_an_upload_or_through_egress_and_marks_case_cves(enrichment, client, login_as, autopsy_case, monkeypatch):
    login_as("analyst")
    client.post(
        f"/api/cases/{autopsy_case}/records/indicator", json={"type": "cve", "value": "CVE-2024-3400", "classification": "observable", "source": "Scanner"}
    )
    upload = {"file": (io.BytesIO(json.dumps(KEV).encode()), "known_exploited_vulnerabilities.json")}
    assert client.post("/api/enrichment/kev", data=upload, content_type="multipart/form-data").status_code == 403
    login_as("soc_manager")
    bad = {"file": (io.BytesIO(b'{"vulnerabilities": []}'), "kev.json")}
    assert client.post("/api/enrichment/kev", data=bad, content_type="multipart/form-data").status_code == 422
    upload = {"file": (io.BytesIO(json.dumps(KEV).encode()), "known_exploited_vulnerabilities.json")}
    stored = client.post("/api/enrichment/kev", data=upload, content_type="multipart/form-data")
    assert stored.status_code == 201 and stored.json["kev"]["entry_count"] == 1 and stored.json["kev"]["source"] == "upload"
    item = client.get(f"/api/cases/{autopsy_case}/enrichment").json["items"][0]
    assert item["kev"]["name"] == "PAN-OS Command Injection Vulnerability" and item["kev"]["due_date"] == "2024-04-19"
    assert client.post("/api/enrichment/kev/sync").json["error"]["code"] == "EGRESS_DISABLED"
    enrichment.config.update(EGRESS_ENABLED=True)
    assert client.post("/api/enrichment/kev/sync").json["kev"]["state"] == "pending"
    assert client.post("/api/enrichment/kev/sync").json["error"]["code"] == "KEV_SYNC_RUNNING"
    newer = {**KEV, "catalogVersion": "2026.11.27", "vulnerabilities": [*KEV["vulnerabilities"], {**KEV["vulnerabilities"][0], "cveID": "CVE-2025-0282"}]}
    sent = _deliver(enrichment, monkeypatch, lambda url: (200, newer))
    assert sent[0][1] == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    kev = client.get("/api/enrichment/settings").json["kev"]
    assert kev["state"] == "ready" and kev["source"] == "egress" and kev["entry_count"] == 2 and kev["catalog_version"] == "2026.11.27"


@pytest.mark.parametrize(
    "payload",
    [
        {"provider": "virustotal", "indicator_type": "ip", "indicator_value": "10.1.2.3"},
        {"provider": "virustotal", "indicator_type": "ip", "indicator_value": 134744072},
        {"provider": "abuseipdb", "indicator_type": "domain", "indicator_value": "example.com"},
        {"provider": "virustotal", "indicator_type": "url", "indicator_value": "https://example.com/"},
        {"provider": "virustotal", "indicator_type": "sha256", "indicator_value": SHA, "case": "CASE-1"},
    ],
)
def test_the_outbox_refuses_enrichment_messages_that_could_leak(payload):
    with pytest.raises(ValueError):
        validate_message("enrichment", payload["provider"], payload)
    with pytest.raises(ValueError):
        validate_message("enrichment", "cisa_kev", {"operation": "kev_sync", "extra": 1})


def test_a_finished_kev_sync_read_by_two_requests_is_stored_and_audited_once(enrichment, client, login_as, monkeypatch, database, user_ids):
    """Two pages open at once read the same finished catalogue message. Only the request that claims the pending
    catalogue stores it; before the fix both replaced the entries and both wrote a kev_updated audit entry."""
    from flask import g

    from socify import enrichment as module
    from socify import outbox

    login_as("soc_manager")
    enrichment.config.update(EGRESS_ENABLED=True)
    assert client.post("/api/enrichment/kev/sync").json["kev"]["state"] == "pending"
    _deliver(enrichment, monkeypatch, lambda url: (200, KEV))
    # Delivery is done, but nothing has read the result back yet.
    assert database.execute("SELECT state FROM kev_catalogs WHERE workspace_id = 1").fetchone()[0] == "pending"
    original = outbox.connect_outbox
    started, nested = [], []

    def other_request_first(path):
        if not started:
            started.append(True)
            nested.append(module.sync_results(1))
        return original(path)

    monkeypatch.setattr(outbox, "connect_outbox", other_request_first)
    with enrichment.test_request_context():
        g.current_user = {"id": user_ids["soc_manager"], "workspace_id": 1, "role": "soc_manager"}
        assert module.sync_results(1) == 0
    assert nested == [1]
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'kev_updated'").fetchone()[0] == 1
    assert database.execute("SELECT state, entry_count FROM kev_catalogs WHERE workspace_id = 1").fetchone()[:] == ("ready", 1)


ZONED = "2001:4860:4860::8888%customer Acme breach"


def test_an_address_with_a_zone_is_never_an_indicator_and_never_leaves(enrichment, app, client, database, login_as, autopsy_case):
    from socify.enrichment import normalize, skip_reason
    from socify.enrichment.providers import sendable

    # The zone is free text a case member typed: the address alone is global, the whole value is not an address to send.
    assert normalize("ip", ZONED) is None and normalize("ip", "2001:4860:4860::8888") == ("ip", "2001:4860:4860::8888")
    assert skip_reason("ip", ZONED, []) == "invalid_value" and skip_reason("ip", "2001:4860:4860::8888", []) is None
    assert not sendable("ip", ZONED) and sendable("ip", "2001:4860:4860::8888")
    with pytest.raises(ValueError):
        validate_message("enrichment", "virustotal", {"provider": "virustotal", "indicator_type": "ip", "indicator_value": ZONED})
    refused = client.post(
        f"/api/cases/{autopsy_case}/records/indicator", json={"type": "ip", "value": ZONED, "classification": "observable", "source": "Proxy log"}
    )
    assert refused.status_code == 422, refused.json
    assert database.execute("SELECT COUNT(*) FROM autopsy_records WHERE case_id = ? AND kind = 'indicator'", (autopsy_case,)).fetchone()[0] == 0
    # A log naming the address with its zone keeps it in the event, and no observable is made of it.
    imported = client.post(
        f"/api/cases/{autopsy_case}/imports", json={"filename": "zoned.json", "content": json.dumps([{"title": "Zoned", "source_ip": "fe80::1%eth0"}])}
    )
    assert imported.status_code == 201, imported.json
    assert [row["value"] for row in client.get(f"/api/cases/{autopsy_case}/observables").json["items"] if row["type"] == "ip"] == []
    # One kept with its zone by an earlier version is refused when enriched, not answered with a server error.
    event_id = database.execute("SELECT id FROM security_events WHERE owner_case_id = ?", (autopsy_case,)).fetchone()[0]
    database.execute(
        "INSERT INTO autopsy_observables(case_id, type, value, occurrences, first_event_id, enrichment) VALUES (?, 'ip', ?, 1, ?, '{}')",
        (autopsy_case, ZONED, event_id),
    )
    database.commit()
    legacy = database.execute("SELECT id FROM autopsy_observables WHERE value = ?", (ZONED,)).fetchone()[0]
    answer = client.post(f"/api/cases/{autopsy_case}/observables/{legacy}/enrich")
    assert answer.status_code == 422 and answer.json["error"]["code"] == "INVALID_OBSERVABLE"


def test_a_synced_catalogue_the_database_cannot_store_leaves_the_team_s_copy_as_it_was(enrichment, client, login_as, database, monkeypatch):
    login_as("soc_manager")
    upload = {"file": (io.BytesIO(json.dumps(KEV).encode()), "known_exploited_vulnerabilities.json")}
    assert client.post("/api/enrichment/kev", data=upload, content_type="multipart/form-data").status_code == 201
    enrichment.config.update(EGRESS_ENABLED=True)
    assert client.post("/api/enrichment/kev/sync").json["kev"]["state"] == "pending"
    # A catalogue whose JSON carries half of a surrogate pair: read, checked and handed back, but no text column takes it.
    entry = {**KEV["vulnerabilities"][0], "cveID": "CVE-2025-0282", "vendorProject": "Ivanti " + chr(0xD83D)}
    _deliver(enrichment, monkeypatch, lambda url: (200, {**KEV, "catalogVersion": "2026.11.27", "vulnerabilities": [entry]}))
    kev = client.get("/api/enrichment/settings").json["kev"]
    assert (kev["state"], kev["error_code"], kev["source"], kev["entry_count"]) == ("failed", "KEV_INVALID", "upload", 1)
    assert [row[0] for row in database.execute("SELECT cve_id FROM kev_entries WHERE workspace_id = 1")] == ["CVE-2024-3400"]
