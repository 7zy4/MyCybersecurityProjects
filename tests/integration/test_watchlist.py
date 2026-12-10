import json


def test_watchlist_crud_normalization_and_rbac(app, client, login_as):
    app.config.update(REQUIRE_CASE_APPROVAL=False, REQUIRE_INVESTIGATION_SELECTION=False)
    login_as("analyst")

    # Add suspicious email, IPv4-mapped IPv6 IP, and CIDR range
    r_email = client.post(
        "/api/watchlist",
        json={"indicator_type": "email", "value": "  Attacker@Evil-Drop.Example ", "severity": "high", "note": "BEC sender"},
    )
    assert r_email.status_code == 201, r_email.json
    assert r_email.json["value"] == "attacker@evil-drop.example"

    r_ip = client.post(
        "/api/watchlist",
        json={"indicator_type": "ip", "value": "::ffff:198.51.100.77", "severity": "critical", "note": "C2 node"},
    )
    assert r_ip.status_code == 201, r_ip.json
    assert r_ip.json["value"] == "198.51.100.77"

    r_cidr = client.post(
        "/api/watchlist",
        json={"indicator_type": "cidr", "value": "203.0.113.45/24", "severity": "high", "note": "Bulletproof subnet"},
    )
    assert r_cidr.status_code == 201, r_cidr.json
    assert r_cidr.json["value"] == "203.0.113.0/24"

    # Reject malformed IP / email
    bad = client.post("/api/watchlist", json={"indicator_type": "ip", "value": "999.999.1.1"})
    assert bad.status_code == 422

    listed = client.get("/api/watchlist")
    assert listed.status_code == 200
    assert listed.json["total"] == 3

    # Auditor can read watchlist but cannot modify it
    entry_id = r_ip.json["id"]
    login_as("auditor")
    assert client.get("/api/watchlist").status_code == 200
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.9"}).status_code == 403
    assert client.delete(f"/api/watchlist/{entry_id}").status_code == 403

    # Switching an indicator off or on, or removing it, is the intelligence owner's call.
    login_as("analyst")
    refused = client.patch(f"/api/watchlist/{entry_id}", json={"is_active": False})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "PERMISSION_DENIED"
    login_as("soc_manager")
    toggled = client.patch(f"/api/watchlist/{entry_id}", json={"is_active": False, "note": "Archived C2"})
    assert toggled.status_code == 200
    assert toggled.json["is_active"] is False
    # Adding the switched-off value again would switch it back on: refused to the analyst as well.
    login_as("analyst")
    again = client.post("/api/watchlist", json={"indicator_type": "ip", "value": "198.51.100.77", "severity": "critical"})
    assert again.status_code == 403 and again.json["error"]["code"] == "PERMISSION_DENIED"
    assert client.delete(f"/api/watchlist/{entry_id}").status_code == 403
    login_as("soc_manager")
    deleted = client.delete(f"/api/watchlist/{entry_id}")
    assert deleted.status_code == 200


def test_watchlist_auto_alerts_on_log_import_and_retroactive_case_scan(app, client, login_as):
    app.config.update(REQUIRE_CASE_APPROVAL=False, REQUIRE_INVESTIGATION_SELECTION=False)
    login_as("analyst")

    # Watchlist CIDR and suspicious email before importing logs
    w_cidr = client.post(
        "/api/watchlist",
        json={"indicator_type": "cidr", "value": "203.0.113.0/24", "severity": "high", "note": "Known phishing proxy net"},
    ).json
    w_email = client.post(
        "/api/watchlist",
        json={"indicator_type": "email", "value": "lure@malicious-invoice.example", "severity": "critical", "note": "Invoice fraud sender"},
    ).json

    case_id = client.post("/api/cases", json={"title": "Watchlist correlation case"}).json["id"]
    events_payload = json.dumps(
        [
            {
                "title": "VPN login from IPv4-mapped address",
                "source_ip": "::ffff:203.0.113.55",
                "username": "ahmed",
                "description": "Remote VPN session established",
            },
            {
                "title": "Inbound mail relay log",
                "source_ip": "192.0.2.199",
                "username": "lure@malicious-invoice.example",
                "description": "SMTP message delivered from lure@malicious-invoice.example to finance@corp.example",
            },
        ]
    )
    imp = client.post(f"/api/cases/{case_id}/imports", json={"filename": "gateway.json", "content": events_payload})
    assert imp.status_code == 201, imp.json
    assert imp.json["accepted"] == 2

    # Both watchlist indicators automatically produced case alerts & incremented hits_count!
    alerts = client.get(f"/api/cases/{case_id}/alerts").json["items"]
    watchlist_reasons = [a["reason"] for a in alerts if "Watchlist" in a["reason"]]
    assert any("203.0.113.0/24" in r for r in watchlist_reasons), alerts
    assert any("lure@malicious-invoice.example" in r for r in watchlist_reasons), alerts

    wl_items = {item["id"]: item for item in client.get("/api/watchlist").json["items"]}
    assert wl_items[w_cidr["id"]]["hits_count"] >= 1
    assert wl_items[w_email["id"]]["hits_count"] >= 1

    # Now analyst adds 192.0.2.199 AFTER the logs were already imported, and runs retroactive watchlist scan!
    w_late = client.post(
        "/api/watchlist",
        json={"indicator_type": "ip", "value": "192.0.2.199", "severity": "high", "note": "Discovered relay IP"},
    ).json
    retro = client.post(f"/api/cases/{case_id}/watchlist-scan", json={})
    assert retro.status_code == 200, retro.json
    assert retro.json["alerts_created"] >= 1
    assert any(m["watchlist_id"] == w_late["id"] for m in retro.json["matches"])

    # Re-running retroactive scan is idempotent (does not duplicate alerts for the same event+watchlist entry)
    retro_again = client.post(f"/api/cases/{case_id}/watchlist-scan", json={})
    assert retro_again.status_code == 200
    assert retro_again.json["alerts_created"] == 0


def _fill_watchlist(database, user_id, count, prefix):
    """Indicators written straight to the table, as a list built before the active limit existed would hold them."""
    database.executemany(
        "INSERT INTO watchlist_entries(workspace_id, indicator_type, value, severity, note, is_active, created_by, created_at, updated_at) "
        "VALUES (1, 'domain', ?, 'low', '', 1, ?, '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z')",
        [(f"{prefix}-{index}.example", user_id) for index in range(count)],
    )


def test_the_active_watchlist_is_capped_where_indicators_are_added_or_switched_on(client, login_as, monkeypatch):
    import socify.watchlist as watchlist

    monkeypatch.setattr(watchlist, "MAX_ACTIVE_ENTRIES", 2)
    login_as("soc_manager")
    first = client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.61"}).json
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.62"}).status_code == 201
    refused = client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.63"})
    assert refused.status_code == 409
    assert refused.json["error"]["code"] == "WATCHLIST_LIMIT_REACHED" and refused.json["error"]["details"] == {"limit": 2}
    # Switching one off makes room; switching it back on, by either path, is held to the same limit.
    assert client.patch(f"/api/watchlist/{first['id']}", json={"is_active": False}).status_code == 200
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.63"}).status_code == 201
    switched_on = client.patch(f"/api/watchlist/{first['id']}", json={"is_active": True})
    assert switched_on.status_code == 409 and switched_on.json["error"]["code"] == "WATCHLIST_LIMIT_REACHED"
    added_again = client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.61"})
    assert added_again.status_code == 409 and added_again.json["error"]["code"] == "WATCHLIST_LIMIT_REACHED"
    assert client.get("/api/watchlist?active_only=1").json["total"] == 2


def test_every_active_indicator_is_checked_against_a_new_event(client, login_as, database, user_ids, store_event, event_payload):
    login_as("soc_manager")
    _fill_watchlist(database, user_ids["soc_manager"], 1000, "earlier")
    # The thousand-and-first active indicator, the newest one.
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.64"}).status_code == 409
    database.execute(
        "INSERT INTO watchlist_entries(workspace_id, indicator_type, value, severity, is_active, created_by, created_at, updated_at) "
        "VALUES (1, 'ip', '192.0.2.64', 'high', 1, ?, '2026-11-02T00:00:00Z', '2026-11-02T00:00:00Z')",
        (user_ids["soc_manager"],),
    )
    event_id = store_event({**event_payload, "source_type": "firewall", "source_ip": "192.0.2.64"})
    reasons = [
        row[0] for row in database.execute("SELECT a.reason FROM alerts a JOIN alert_events ae ON ae.alert_id = a.id WHERE ae.event_id = ?", (event_id,))
    ]
    assert any("192.0.2.64" in reason for reason in reasons), reasons


def test_the_watchlist_reports_its_real_size_and_pages_through_it(client, login_as, database, user_ids):
    login_as("analyst")
    _fill_watchlist(database, user_ids["soc_manager"], 600, "paged")
    first = client.get("/api/watchlist").json
    assert (first["total"], len(first["items"]), first["page"], first["page_size"], first["has_more"]) == (600, 500, 1, 500, True)
    assert first["active_limit"] == 1000
    second = client.get("/api/watchlist?page=2").json
    assert (len(second["items"]), second["has_more"]) == (100, False)
    assert not {item["id"] for item in first["items"]} & {item["id"] for item in second["items"]}
    for query in ("page=0", "page_size=501", "page=x"):
        refused = client.get(f"/api/watchlist?{query}")
        assert refused.status_code == 422 and refused.json["error"]["code"] == "INVALID_PAGINATION", query


def test_a_retroactive_scan_covers_team_events_attached_to_the_case_a_page_at_a_time(client, login_as, store_event, event_payload, monkeypatch):
    import socify.watchlist as watchlist

    login_as("analyst")
    first_event = store_event({**event_payload, "source_type": "firewall", "source_ip": "192.0.2.71", "title": "First team event"})
    second_event = store_event({**event_payload, "source_type": "firewall", "source_ip": "192.0.2.72", "title": "Second team event"})
    created = client.post("/api/cases", json={"title": "Case built from the team queue", "event_ids": [first_event, second_event]})
    assert created.status_code == 201, created.json
    case_id = created.json["id"]
    for address in ("192.0.2.71", "192.0.2.72"):
        assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": address}).status_code == 201
    monkeypatch.setattr(watchlist, "SCAN_PAGE", 1)
    first = client.post(f"/api/cases/{case_id}/watchlist-scan", json={}).json
    assert (first["events_scanned"], first["alerts_created"], first["truncated"], first["next_after_id"]) == (1, 1, True, first_event)
    second = client.post(f"/api/cases/{case_id}/watchlist-scan", json={"after_id": first["next_after_id"]}).json
    assert (second["events_scanned"], second["alerts_created"], second["truncated"], second["next_after_id"]) == (1, 1, False, None)
    assert {item["id"] for item in client.get(f"/api/cases/{case_id}/alerts").json["items"]} >= {
        match["alert_id"] for match in first["matches"] + second["matches"]
    }
    for body, code in (
        ({"after_id": "x"}, "INVALID_WATCHLIST_SCAN"),
        ({"after_id": -1}, "INVALID_WATCHLIST_SCAN"),
        ({"after_id": True}, "INVALID_WATCHLIST_SCAN"),
        ({"page": 2}, "UNKNOWN_FIELDS"),
        ([], "INVALID_WATCHLIST_SCAN"),
    ):
        refused = client.post(f"/api/cases/{case_id}/watchlist-scan", json=body)
        assert refused.status_code == 422 and refused.json["error"]["code"] == code, body


def _watchlist_updates(database, entry_id):
    rows = database.execute(
        "SELECT actor_id, details FROM security_audit_logs WHERE action = 'update' AND resource_type = 'watchlist' AND resource_id = ? ORDER BY id",
        (str(entry_id),),
    )
    return [(row["actor_id"], json.loads(row["details"])) for row in rows]


def test_only_the_intelligence_owner_lowers_an_indicator_or_rewrites_anothers_note(client, login_as, database, user_ids):
    login_as("analyst")
    entry = client.post("/api/watchlist", json={"indicator_type": "ip", "value": "198.51.100.90", "severity": "high", "note": "C2 beacon seen on WS-12"})
    assert entry.status_code == 201, entry.json
    path = f"/api/watchlist/{entry.json['id']}"
    # The instructor may update cases but holds no intel.manage.
    login_as("instructor")
    lowered = client.patch(path, json={"severity": "low"})
    assert lowered.status_code == 403 and lowered.json["error"]["code"] == "PERMISSION_DENIED"
    for note in ("Benign scanner", ""):
        rewritten = client.patch(path, json={"note": note})
        assert rewritten.status_code == 403 and rewritten.json["error"]["code"] == "PERMISSION_DENIED", note
    raised = client.patch(path, json={"severity": "critical"})
    assert raised.status_code == 200 and raised.json["severity"] == "critical"
    # Adding the same value again never lowers it nor replaces the note someone else wrote.
    again = client.post("/api/watchlist", json={"indicator_type": "ip", "value": "198.51.100.90", "severity": "low", "note": "Benign scanner"})
    assert again.status_code == 200 and again.json["severity"] == "critical" and again.json["note"] == "C2 beacon seen on WS-12"
    # The author edits their own note; the intelligence owner may lower the severity and rewrite any note.
    login_as("analyst")
    assert client.patch(path, json={"note": "C2 beacon seen on WS-12 and WS-14"}).status_code == 200
    login_as("soc_manager")
    assert client.patch(path, json={"severity": "medium", "note": "Sinkholed since Monday"}).status_code == 200
    changes = [
        (actor, details["severity"], details["previous_severity"], details["note"], details["previous_note"])
        for actor, details in _watchlist_updates(database, entry.json["id"])
    ]
    assert changes == [
        (user_ids["instructor"], "critical", "high", "C2 beacon seen on WS-12", "C2 beacon seen on WS-12"),
        (user_ids["instructor"], "critical", "critical", "C2 beacon seen on WS-12", "C2 beacon seen on WS-12"),
        (user_ids["analyst"], "critical", "critical", "C2 beacon seen on WS-12 and WS-14", "C2 beacon seen on WS-12"),
        (user_ids["soc_manager"], "medium", "critical", "Sinkholed since Monday", "C2 beacon seen on WS-12 and WS-14"),
    ]


def test_a_retroactive_scan_attaches_a_match_the_team_queue_already_raised_and_counts_it_apart(client, login_as, store_event, event_payload, database):
    login_as("analyst")
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.73"}).status_code == 201
    # The team queue raised the match when the event was stored, before any case held the event.
    event_id = store_event({**event_payload, "source_type": "firewall", "source_ip": "192.0.2.73", "title": "Queued team event"})
    [raised] = [row[0] for row in database.execute("SELECT alert_id FROM alert_events WHERE event_id = ?", (event_id,))]
    created = client.post("/api/cases", json={"title": "Case built from the queued event", "event_ids": [event_id]})
    assert created.status_code == 201, created.json
    case_id = created.json["id"]
    scan = client.post(f"/api/cases/{case_id}/watchlist-scan", json={})
    assert scan.status_code == 200, scan.json
    assert (scan.json["alerts_created"], scan.json["alerts_attached"]) == (0, 1)
    assert [(match["alert_id"], match["existing"]) for match in scan.json["matches"]] == [(raised, True)]
    assert raised in {item["id"] for item in client.get(f"/api/cases/{case_id}/alerts").json["items"]}
    # Its evidence entry is written as for an alert the scan raises, and a second scan finds nothing new.
    assert database.execute("SELECT COUNT(*) FROM autopsy_custody WHERE case_id = ? AND action = 'watchlist_retroactive_scan'", (case_id,)).fetchone()[0] == 1
    again = client.post(f"/api/cases/{case_id}/watchlist-scan", json={}).json
    assert (again["alerts_created"], again["alerts_attached"], again["matches"]) == (0, 0, [])


def test_an_address_or_range_with_a_zone_is_not_a_watched_indicator(client, login_as, database):
    # A zone names an interface of one machine. ipaddress keeps it on some forms and drops it on others (an IPv4-mapped
    # address, a range with host bits), so each form is refused as an invalid address or range, and nothing is stored.
    login_as("analyst")
    for kind, value in (
        ("ip", "fe80::1%eth0"),
        ("ip", "[fe80::1%25eth0]"),
        ("ip", "::ffff:198.51.100.7%eth0"),
        ("cidr", "fe80::%eth0/64"),
        ("cidr", "fe80::1%eth0/64"),
    ):
        refused = client.post("/api/watchlist", json={"indicator_type": kind, "value": value})
        assert refused.status_code == 422, (value, refused.json)
        assert refused.json["error"]["code"] == "INVALID_WATCHLIST_INDICATOR"
        assert refused.json["error"]["message"] == ("عنوان IP غير صالح" if kind == "ip" else "نطاق CIDR غير صالح")
    assert database.execute("SELECT COUNT(*) FROM watchlist_entries WHERE value LIKE 'fe80%' OR value = '198.51.100.7'").fetchone()[0] == 0
    # The same addresses without a zone are watched as before.
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "fe80::1"}).json["value"] == "fe80::1"
    assert client.post("/api/watchlist", json={"indicator_type": "cidr", "value": "fe80::1/64"}).json["value"] == "fe80::/64"
