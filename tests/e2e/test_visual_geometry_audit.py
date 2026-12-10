"""Visual geometry and bidi audit of every screen, in Arabic and English, light and dark, on a desktop and a phone.

It fails on what a reviewer would otherwise have to catch by eye:
1. occlusion: the selection toolbar, sidebar footer, top bar or MSSP banner overlapping a case card or panel, or a card's
   checkbox or Open button not being the element under its own centre;
2. sliced badges and buttons: content taller or wider than the box that clips it;
3. uneven case cards: cards on one row ending at different heights, or Open buttons of different heights;
4. sidebar: a repeated group label, the last link not clear of the account footer when the navigation is scrolled down,
   or, on the first screen, a link cut at the navigation's lower edge with no fade saying more links follow (or a fade
   with nothing below it); on a phone the open drawer is modal (the workspace behind it inert, the drawer inside the
   viewport with nothing clipped or under its footer) and Escape closes it with focus back on the menu button;
5. raw keys and bidi leaks: a visible ``snake_case`` key, a permission or role shown by its internal name, a
   placeholder delegate address, a regulator code glued to a colon, a formatted time outside its own ``<time>``, facts
   joined with " | " in one text run, sideways page overflow, or an axe violation;
6. runtime: an uncaught error, a console error, a server error (5xx) or a request storm on any page;
7. a word of a table cell broken letter by letter across lines (only a long hash, URL or key may break inside itself),
   or a code or identifier in one (SHA-256, CASE-2026-000076, PRC-WS-06) broken anywhere, even at its hyphens;
8. on a phone, a stacked table (a list of cards) cut by a height cap or trapped in a scroll box of its own;
9. a role shown by a retired label instead of its SCyWF job title ("محلل L1", "مدير الفريق", "Team manager"...);
10. text smaller than 12px, or Arabic text smaller than 13px in the Arabic interface;
11. a table frame that is a keyboard stop without scrolling, or scrolls without being one.
12. on the case timeline's activity chart: words on its plot, a pin outside the canvas or on top of another pin, a
    line for a marker that is not emphasised, the guide across a bar, or anything past the chart's card.

With SOCIFY_GEOMETRY_SHOTS set to a folder, every audited screen is saved there for review.
"""

import contextlib
import json
import os
import re
import sqlite3
import time
from pathlib import Path

import pytest
from conftest import DEMO_LOGIN_VALUE, create_team

from socify import mssp
from socify.containment import connectors
from socify.db import get_db
from socify.security import ROLE_PERMISSIONS
from tests.e2e.browser_helpers import assert_accessible, keep_request_interception, launch_browser, next_frames, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until

PROVIDER_PASSWORD = "A-long-unique-pass-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential
FEED_NAME = "Geometry partner feed"
VIEWPORTS = {"desktop": {"width": 1440, "height": 900}, "mobile": {"width": 390, "height": 844}}

AUDIT = r"""
() => {
  const problems = [];
  const INTERNAL_KEYS = new Set(__INTERNAL_KEYS__);
  const shown = (element) => {
    if (!element.isConnected) return false;
    const box = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    return box.width > 0 && box.height > 0 && style.visibility !== "hidden" && style.display !== "none" && Number(style.opacity) > 0;
  };
  const describe = (element) => `${element.tagName.toLowerCase()}.${[...element.classList].join(".")} "${(element.innerText || element.value || "").trim().replace(/\s+/g, " ").slice(0, 50)}"`;
  const overlap = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1;

  // 0. The navigation drawer. Below the compact breakpoint the open drawer is modal: the workspace behind its shade is
  //    inert, and the drawer itself must fit the viewport with nothing clipped or under its account footer. Closed, or
  //    on a wide screen, the workspace is never inert and the account footer never sits on a panel or a visible link.
  const workspace = document.getElementById("workspace");
  const navigation = document.getElementById("workspace-navigation");
  const compact = matchMedia(document.body.classList.contains("autopsy-shell") ? "(max-width:1099px)" : "(max-width:900px)").matches;
  const drawerOpen = Boolean(compact && navigation && navigation.classList.contains("open"));
  const foot = navigation && navigation.querySelector(".sidebar-foot");
  if (workspace && workspace.inert !== drawerOpen) problems.push(`inert: #workspace inert=${workspace.inert} while the navigation drawer is ${drawerOpen ? "open" : "closed"}`);
  if (drawerOpen) {
    const shade = document.querySelector(".navigation-shade");
    if (!shade || !shown(shade)) problems.push("drawer: the navigation shade is not shown behind the open drawer");
    const box = navigation.getBoundingClientRect();
    if (box.left < -1 || box.right > window.innerWidth + 1 || box.top < -1 || box.bottom > window.innerHeight + 1) problems.push(`drawer: the open drawer leaves the viewport at ${Math.round(box.left)},${Math.round(box.top)} to ${Math.round(box.right)},${Math.round(box.bottom)}`);
    if (navigation.scrollWidth > navigation.clientWidth + 1) problems.push(`drawer: the open drawer overflows sideways: ${navigation.scrollWidth} > ${navigation.clientWidth}`);
    const footBox = foot && shown(foot) ? foot.getBoundingClientRect() : null;
    const nav = document.getElementById("primary-nav");
    const navBox = nav.getBoundingClientRect();
    for (const item of [...navigation.querySelectorAll("#primary-nav a, .sidebar-head .brand, .investigation-context select")].filter(shown)) {
      const own = item.getBoundingClientRect();
      // A link scrolled out of the navigation list is hidden by the list, not clipped: measure only what is visible.
      const visible = nav.contains(item) ? { left: own.left, right: own.right, top: Math.max(own.top, navBox.top), bottom: Math.min(own.bottom, navBox.bottom) } : own;
      if (visible.bottom - visible.top <= 1) continue;
      if (item.scrollWidth > item.clientWidth + 2 && getComputedStyle(item).display !== "inline") problems.push(`drawer: clipped ${describe(item)}`);
      if (own.left < box.left - 1 || own.right > box.right + 1) problems.push(`drawer: ${describe(item)} runs outside the drawer`);
      if (footBox && overlap(visible, footBox)) problems.push(`drawer: ${describe(item)} is under the account footer`);
    }
  } else if (foot && shown(foot)) {
    const footBox = foot.getBoundingClientRect();
    const nav = document.getElementById("primary-nav");
    const navBox = nav.getBoundingClientRect();
    for (const link of [...nav.querySelectorAll("a")].filter(shown)) {
      const own = link.getBoundingClientRect();
      const visible = { left: own.left, right: own.right, top: Math.max(own.top, navBox.top), bottom: Math.min(own.bottom, navBox.bottom) };
      if (visible.bottom - visible.top > 1 && overlap(visible, footBox)) problems.push(`overlap: ${describe(foot)} covers the link ${describe(link)}`);
    }
  }
  // 4b. The sidebar as it first appears (not scrolled): a link only partly in view at the navigation's lower edge must
  //     sit under the fade that says more links follow; a fade with nothing below it would hide the last link.
  const firstNav = document.getElementById("primary-nav");
  if (firstNav && shown(firstNav) && (!compact || drawerOpen)) {
    const saved = firstNav.scrollTop;
    firstNav.scrollTop = 0;
    const style = getComputedStyle(firstNav);
    const fading = [style.maskImage, style.webkitMaskImage].some((value) => value && value !== "none");
    const more = firstNav.scrollTop + firstNav.clientHeight < firstNav.scrollHeight - 2;
    const edge = firstNav.getBoundingClientRect().bottom;
    for (const link of [...firstNav.querySelectorAll("a")].filter(shown)) {
      const own = link.getBoundingClientRect();
      if (own.top < edge - 1 && own.bottom > edge + 1 && !fading) problems.push(`sidebar: the link ${describe(link)} is cut at the navigation's lower edge (${Math.round(own.top)} to ${Math.round(own.bottom)}, edge ${Math.round(edge)}) with no fade`);
    }
    if (fading && !more) problems.push("sidebar: the navigation fades out although no link follows below");
    firstNav.scrollTop = saved;
  }

  // 1. Occlusion at the top of the page. The inert workspace behind an open drawer is not compared with the drawer.
  window.scrollTo(0, 0);
  const behindDrawer = (element) => drawerOpen && workspace && workspace.contains(element);
  const overlays = [...document.querySelectorAll(".case-chooser-bar, .sidebar-foot, .topbar, .mssp-banner")].filter(shown).filter((element) => !behindDrawer(element));
  const blocks = [...document.querySelectorAll(".case-selection-card, .panel")].filter(shown).filter((element) => !behindDrawer(element));
  for (const overlay of overlays) {
    for (const block of blocks) {
      if (overlay.contains(block) || block.contains(overlay)) continue;
      if (overlap(overlay.getBoundingClientRect(), block.getBoundingClientRect())) problems.push(`overlap: ${describe(overlay)} covers ${describe(block)}`);
    }
  }

  // 2. Sliced badges and buttons.
  for (const element of document.querySelectorAll(".badge, .compliance-badge, .button")) {
    if (!shown(element) || getComputedStyle(element).display === "inline") continue;
    if (element.scrollHeight > element.clientHeight + 2 || element.scrollWidth > element.clientWidth + 2) {
      problems.push(`sliced: ${describe(element)} content ${element.scrollWidth}x${element.scrollHeight} in ${element.clientWidth}x${element.clientHeight}`);
    }
  }

  // 3. Case cards: one bottom line per row, one button height.
  const cards = [...document.querySelectorAll(".case-selection-card")].filter(shown);
  const rows = new Map();
  for (const card of cards) {
    const box = card.getBoundingClientRect();
    const key = Math.round(box.top + window.scrollY);
    if (!rows.has(key)) rows.set(key, []);
    rows.get(key).push(box.bottom);
  }
  for (const [top, bottoms] of rows) {
    if (Math.max(...bottoms) - Math.min(...bottoms) > 1) problems.push(`uneven cards in the row at ${top}: bottoms ${bottoms.map(Math.round).join(", ")}`);
  }
  const opens = [...document.querySelectorAll(".case-card-foot .button")].filter(shown);
  const heights = opens.map((button) => button.getBoundingClientRect().height);
  if (heights.length && (Math.max(...heights) - Math.min(...heights) > 1 || Math.max(...heights) > 36)) problems.push(`open buttons: heights ${heights.join(", ")}`);
  const footBottoms = new Map();
  for (const button of opens) {
    const card = button.closest(".case-selection-card");
    const key = Math.round(card.getBoundingClientRect().top + window.scrollY);
    if (!footBottoms.has(key)) footBottoms.set(key, []);
    footBottoms.get(key).push(button.getBoundingClientRect().bottom);
  }
  for (const [top, bottoms] of footBottoms) {
    if (Math.max(...bottoms) - Math.min(...bottoms) > 1) problems.push(`open buttons not on one line in the row at ${top}`);
  }

  // 1b. Each card's checkbox and Open button is the element at its own centre, wherever the page is scrolled.
  for (const control of [...document.querySelectorAll(".case-selection-card input[type=checkbox], .case-card-foot .button")].filter(shown).filter((element) => !behindDrawer(element))) {
    control.scrollIntoView({ block: "center", inline: "center" });
    const box = control.getBoundingClientRect();
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    if (!hit || !(hit === control || control.contains(hit) || (hit.tagName === "LABEL" && hit.control === control))) {
      problems.push(`occluded control: ${describe(control)} is under ${hit ? describe(hit) : "nothing"}`);
    }
  }
  window.scrollTo(0, 0);

  // 5. Raw keys, delegate placeholders, regulator codes with colons, sideways overflow.
  const text = document.body.innerText;
  if (text.includes("@delegate.invalid")) problems.push("a linked account's placeholder address is visible");
  if (/:\s*(SAMA|NCA)\b|\b(SAMA|NCA)\s*:/.test(text)) problems.push("a regulator code is joined to a colon");
  for (const badge of [...document.querySelectorAll(".compliance-badge")].filter(shown)) {
    if (badge.innerText.includes(":")) problems.push(`colon inside ${describe(badge)}`);
  }
  // 6. Bidi leaks in the interface's own text (not what a person typed): a formatted time outside its own <time> or
  //    another isolate, whose "UTC" the bidi algorithm can move, and facts joined into one run with " | ", where a
  //    Latin reference or name swaps places with its Arabic neighbours (a meta line isolates each part instead).
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let item;
  while ((item = walker.nextNode())) {
    const value = item.textContent.trim();
    const parent = item.parentElement;
    if (!value || !parent || !shown(parent) || parent.closest("script, style, code, pre, .mono, .raw-log, [data-user-content], option, select, textarea")) continue;
    if (/\d{1,2}:\d{2}.*\bUTC\b/.test(value) && !parent.closest("time, bdi")) problems.push(`time outside <time>: "${value.slice(0, 48)}" in ${describe(parent)}`);
    if (value.includes(" | ")) problems.push(`joined with " | ": "${value.slice(0, 60)}" in ${describe(parent)}`);
    // A permission or role shown by its internal name ("cases.read", "instructor"), even inside a left-to-right isolate.
    if (INTERNAL_KEYS.has(value)) problems.push(`internal key "${value}" in ${describe(parent)}`);
    if (!/^[a-z]+_[a-z_]+$/.test(value) || parent.closest("bdi[dir=ltr]")) continue;
    problems.push(`raw key "${value}" in ${describe(parent)}`);
  }
  // 7. Words broken letter by letter in a table cell. Only a long unbroken token (a hash, URL or key, which table()
  //    marks .token-cell) may break inside itself; a word of the interface or a name wraps between words. A line may
  //    end after the hyphen of an ordinary word ("gateway-export-" then "1.json"), so each part between hyphens is
  //    checked on its own: a part split between two of its letters is still reported. A code or identifier (letters
  //    and digits joined by hyphens, as app.js keeps whole: SHA-256, CASE-2026-000076, PRC-WS-06) is one word: it is
  //    reported when it lies on more than one line at all.
  const IDENTIFIER = __IDENTIFIER__;
  for (const cell of [...document.querySelectorAll("td, th")].filter(shown)) {
    if (cell.closest(".token-cell, code, pre, .mono, .raw-log")) continue;
    const cells = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = cells.nextNode())) {
      if (!node.parentElement || !shown(node.parentElement) || node.parentElement.closest(".mono, code, pre")) continue;
      for (const match of node.textContent.matchAll(IDENTIFIER)) {
        if (match[0].length >= 24) continue;
        const range = document.createRange();
        range.setStart(node, match.index);
        range.setEnd(node, match.index + match[0].length);
        const lines = new Set([...range.getClientRects()].filter((rect) => rect.width > 0).map((rect) => Math.round(rect.top)));
        if (lines.size > 1) problems.push(`identifier split: "${match[0]}" breaks across ${lines.size} lines in ${describe(cell)}`);
      }
      for (const match of node.textContent.matchAll(/[\p{L}\p{N}][\p{L}\p{N}\p{M}_'’]{3,22}(?![\p{L}\p{N}\p{M}_'’])/gu)) {
        const range = document.createRange();
        range.setStart(node, match.index);
        range.setEnd(node, match.index + match[0].length);
        const lines = new Set([...range.getClientRects()].filter((rect) => rect.width > 0).map((rect) => Math.round(rect.top)));
        if (lines.size > 1) problems.push(`word split: "${match[0]}" breaks across ${lines.size} lines in ${describe(cell)}`);
      }
    }
  }
  // 8. On a phone a stacked table is a list of cards in the page's flow: never cut by a height cap or scrolled inside.
  if (matchMedia("(max-width:700px)").matches) {
    for (const stacked of [...document.querySelectorAll(".table-wrap.assignment-table")].filter(shown)) {
      const style = getComputedStyle(stacked);
      if (stacked.scrollHeight > stacked.clientHeight + 1 && style.overflowY !== "visible") problems.push(`stacked table clipped: ${stacked.scrollHeight}px of cards in a ${stacked.clientHeight}px box (${describe(stacked)})`);
    }
  }
  // 9. Roles read as their SCyWF job titles; none of the retired labels may appear.
  for (const retired of ["محلل L1", "مستجيب L2", "مسؤول المنصة", "مدير الفريق", "مدير مركز العمليات", "L1 analyst", "L2 responder", "Team manager", "SOC manager", "Platform administrator"]) {
    if (text.includes(retired)) problems.push(`retired role label "${retired}" is visible`);
  }
  if (document.documentElement.scrollWidth > window.innerWidth) problems.push(`page overflows sideways: ${document.documentElement.scrollWidth} > ${window.innerWidth}`);
  // 10. Text size: no visible text under 12px, and no Arabic text under 13px in the Arabic interface.
  const arabicPage = document.documentElement.lang === "ar";
  const measured = new Set();
  const sizes = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let piece;
  while ((piece = sizes.nextNode())) {
    const parent = piece.parentElement;
    const value = piece.textContent.trim();
    if (!value || !parent || measured.has(parent) || !shown(parent) || parent.closest("script, style, option, .sr-only")) continue;
    measured.add(parent);
    const size = parseFloat(getComputedStyle(parent).fontSize);
    if (size < 11.9 || (arabicPage && /[؀-ۿ]/.test(value) && size < 12.9)) problems.push(`small text: ${size}px "${value.slice(0, 40)}" in ${describe(parent)}`);
  }
  // 11. A table frame is a keyboard stop exactly while its table scrolls inside it: never an empty stop, never a
  //     scrolling table a keyboard cannot reach.
  //     A frame inside a closed <details> keeps a layout box but is not drawn (checkVisibility() says so): skipped.
  for (const frame of [...document.querySelectorAll(".table-wrap")].filter(shown).filter((frame) => typeof frame.checkVisibility !== "function" || frame.checkVisibility())) {
    const scrolls = frame.scrollWidth > frame.clientWidth + 1 || frame.scrollHeight > frame.clientHeight + 1;
    const stop = frame.getAttribute("tabindex") === "0";
    if (scrolls !== stop) problems.push(`table frame: ${stop ? "a keyboard stop that does not scroll" : "scrolls but is no keyboard stop"} (${describe(frame)})`);
    if (stop && (frame.getAttribute("role") !== "region" || !frame.getAttribute("aria-label"))) problems.push(`table frame: a keyboard stop without a named region (${describe(frame)})`);
  }
  // 12. The case timeline's activity chart: no words on its plot (only the axes carry any), every pin on the track
  //     within the canvas (the track runs 6 pixels past each end, a pin's half beyond it), no two pins on top of each
  //     other, the dashed guide only for the emphasised marker and never across a bar, and nothing of the chart past
  //     its card.
  for (const canvas of [...document.querySelectorAll(".activity-canvas")].filter(shown)) {
    const area = canvas.getBoundingClientRect();
    const chart = canvas.closest(".activity-chart");
    if (canvas.textContent.trim()) problems.push(`activity chart: words on the plot "${canvas.textContent.trim().slice(0, 40)}"`);
    const pins = [...canvas.querySelectorAll(".activity-pin")].filter(shown);
    pins.forEach((pin, index) => {
      const box = pin.getBoundingClientRect();
      if (box.left < area.left - 7 || box.right > area.right + 7) problems.push(`activity chart: a pin of ${describe(pin.parentElement)} leaves the canvas`);
      for (const other of pins.slice(index + 1)) {
        if (overlap(box, other.getBoundingClientRect())) problems.push(`activity chart: a pin of ${describe(pin.parentElement)} overlaps a pin of ${describe(other.parentElement)}`);
      }
    });
    if (canvas.querySelector(".activity-marker-line:not(.emphasis)")) problems.push("activity chart: a line for a marker that is not emphasised");
    const bars = [...canvas.querySelectorAll(".activity-bar")].map((bar) => bar.getBoundingClientRect());
    for (const line of canvas.querySelectorAll(".activity-marker-line")) {
      const box = line.getBoundingClientRect();
      if (bars.some((bar) => overlap(box, bar) || (box.left > bar.left && box.left < bar.right && box.bottom > bar.top + 1))) problems.push("activity chart: the guide runs across a bar");
    }
    const card = chart.getBoundingClientRect();
    for (const element of chart.querySelectorAll("*")) {
      if (!shown(element) || element.closest(".sr-only, details:not([open]) > :not(summary)")) continue;
      const box = element.getBoundingClientRect();
      if (box.left < card.left - 1 || box.right > card.right + 1 || box.top < card.top - 1 || box.bottom > card.bottom + 1) problems.push(`activity chart: ${describe(element)} past its card`);
    }
  }
  return problems;
}
"""
# Every permission and role by its internal name: the interface shows each by its label.
INTERNAL_KEYS = sorted((set().union(*ROLE_PERMISSIONS.values()) | set(ROLE_PERMISSIONS)) - {"*"})
AUDIT = AUDIT.replace("__INTERNAL_KEYS__", json.dumps(INTERNAL_KEYS))
# The identifier pattern is the one the interface keeps whole (static/app.js), read from there so the two cannot drift.
INTERFACE_SCRIPT = (Path(__file__).resolve().parents[2] / "static" / "app.js").read_text(encoding="utf-8")
AUDIT = AUDIT.replace("__IDENTIFIER__", re.search(r"^const IDENTIFIER = (/.+/gu);$", INTERFACE_SCRIPT, re.M)[1])

SIDEBAR = r"""
() => {
  const problems = [];
  const shown = (element) => { const box = element.getBoundingClientRect(); const style = getComputedStyle(element); return box.width > 0 && box.height > 0 && style.visibility !== "hidden" && style.display !== "none"; };
  const labels = [...document.querySelectorAll("#workspace-navigation .nav-group-label, #workspace-navigation .scope-caption")].filter(shown).map((label) => label.innerText.trim());
  const repeated = labels.filter((label, index) => labels.indexOf(label) !== index);
  if (repeated.length) problems.push(`repeated sidebar labels: ${repeated.join(", ")} in ${labels.join(" / ")}`);
  const nav = document.getElementById("primary-nav");
  nav.scrollTop = nav.scrollHeight;
  const links = [...nav.querySelectorAll("a")].filter(shown);
  const last = links[links.length - 1];
  const foot = document.querySelector(".sidebar-foot");
  if (last && foot && shown(foot)) {
    const linkBox = last.getBoundingClientRect(), footBox = foot.getBoundingClientRect();
    if (linkBox.bottom > footBox.top - 4) problems.push(`last link "${last.innerText.trim()}" ends at ${Math.round(linkBox.bottom)}, footer starts at ${Math.round(footBox.top)}`);
  }
  nav.scrollTop = 0;
  return { problems, labels };
}
"""


def _seed(app, client, login_as, user_ids, database):
    """Cases with regulatory deadlines and badges, a pending containment request, an MSSP provider with a grant."""
    # Bound to the client team: once the provider team exists the server has two, and an unbound connector is offered to none.
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS), "teams": frozenset({1})}})
    login_as("soc_manager")
    settings = {
        "regulators": ["nca", "sama"],
        "cloud_role": "none",
        "deadlines": {"nca": {"initial": 60, "report": 4320, "closure": 43200}, "sama": {"initial": 30, "report": 7200, "closure": None}},
    }
    assert client.put("/api/compliance/settings", json=settings).status_code == 200
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    # An uploaded STIX 2.1 feed that names the case indicator below: the indicators page must say which feed matched.
    feed = client.post(
        "/api/autopsy/intelligence",
        json={
            "name": FEED_NAME,
            "version": "1",
            "source": "Uploaded file",
            "license": "TLP:CLEAR",
            "expires_at": "2030-01-01T00:00:00Z",
            "format": "stix21",
            "content": {
                "type": "bundle",
                "id": "bundle--0b6f5f0e-6a7e-4b55-9d1e-2f8c1b6d9a01",
                "objects": [
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": "indicator--6f1b9a4e-2c3d-4e5f-8a9b-0c1d2e3f4a5b",
                        "pattern": "[ipv4-addr:value = '198.51.100.40']",
                        "pattern_type": "stix",
                        "valid_from": "2026-01-01T00:00:00Z",
                        "confidence": 85,
                    }
                ],
            },
        },
    )
    assert feed.status_code == 201, feed.json
    assert client.post(f"/api/autopsy/intelligence/{feed.json['id']}/activate").status_code == 200
    login_as("analyst")
    titles = [
        ("Suspicious invoice message INV-042 with a deliberately long title that wraps onto a second line", "critical"),
        ("Account activity linked to the invoice campaign", "high"),
        ("Independent backup review", "low"),
        ("Mail gateway review request", "medium"),
    ]
    cases = []
    for title, severity in titles:
        created = client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Scope the impact from retained evidence"})
        assert created.status_code == 201, created.json
        cases.append(created.json["id"])
        database.execute("UPDATE incident_cases SET severity = ?, assignee = ? WHERE id = ?", (severity, user_ids["analyst"], created.json["id"]))
    asset = client.post(f"/api/cases/{cases[0]}/records/asset", json={"name": "FIN-WS-07", "type": "workstation", "role": "affected", "importance": "high"})
    assert asset.status_code == 201, asset.json
    indicator = client.post(
        f"/api/cases/{cases[0]}/records/indicator",
        json={"value": "198.51.100.40", "type": "ip", "classification": "observable", "confidence": 80, "source": "Mail gateway"},
    )
    assert indicator.status_code == 201, indicator.json
    # The investigation tab's activity chart on the audited case: logs with known times over more than two hours and one
    # without a time, bookmarks with long Arabic and English titles, and a recorded clock start inside the logs' window.
    rows = [
        {"title": f"Gateway connection {minute:03d}", "timestamp": f"2026-11-02T{8 + minute // 60:02d}:{minute % 60:02d}:00Z", "hostname": "FIN-WS-07"}
        for minute in range(0, 150, 3)
    ]
    rows.append({"title": "Gateway record without a source time", "hostname": "FIN-WS-07"})
    imported = client.post(f"/api/cases/{cases[0]}/imports", json={"filename": "geometry-activity.json", "content": json.dumps(rows)})
    assert imported.status_code == 201, imported.json
    for moment, title in (
        ("2026-11-02T08:30:00", "مراجعة الاتصال الخارجي من محطة العمل إلى خدمة التخزين السحابية قبل عزل الجهاز"),
        ("2026-11-02T09:45:00", "Outbound transfer from FIN-WS-07 to the external storage service flagged for manual review"),
    ):
        log = client.get(f"/api/cases/{cases[0]}/timeline", query_string={"start": moment + "Z", "end": moment + ".999999Z", "limit": 1}).json["items"][0]
        marked = client.post(f"/api/cases/{cases[0]}/records/bookmark", json={"event_id": log["id"], "title": title, "color": "orange", "visibility": "team"})
        assert marked.status_code == 201, marked.json
    clock = client.put(
        f"/api/cases/{cases[0]}/compliance", json={"version": 0, "clock_started_at": "2026-11-02T09:00:00Z", "reason": "Detected by the gateway alert"}
    )
    assert clock.status_code == 200, clock.json
    request = client.post(
        f"/api/cases/{cases[0]}/containment",
        json={
            "action": "isolate_host",
            "connector": "edge-fw",
            "target_type": "host",
            "target_value": "FIN-WS-07",
            "record_id": asset.json["id"],
            "reason": "Ransomware spreading from the workstation",
        },
    )
    assert request.status_code == 201, request.json
    # An MSSP provider whose manager holds a grant in this team, so the Clients page has a client to show.
    provider_manager = create_team(app, "lead@geometry-mssp.test", "Provider Lead", "Geometry Managed SOC", PROVIDER_PASSWORD)
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    provider = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (provider_manager,)).fetchone()[0]
    connection.close()
    with app.app_context():
        mssp.link(get_db(), provider, 1)
        get_db().commit()
    from tests.conftest import issue_session

    with client.session_transaction() as browser:
        browser.clear()
        browser.update({"user_id": provider_manager, "workspace_id": provider, "user_role": "soc_manager", "session_id": issue_session(app, provider_manager)})
    granted = client.post("/api/mssp/grants", json={"tenant_workspace_id": 1, "user_id": provider_manager, "role": "l2_responder"})
    assert granted.status_code == 201, granted.json
    return cases


# More API requests than this for one page load is a request storm (a render that calls itself, a poll without a bound).
REQUEST_STORM = 80


def _watch(page, where, problems):
    """Runtime health of every page: no uncaught error, no console error, no server error and no request storm. ``where``
    is a one-item list holding the page being audited, so each problem names it."""
    requests = {"count": 0}
    page.on("pageerror", lambda error: problems.append(f"{where[0]}: uncaught {error}"))
    page.on("console", lambda message: problems.append(f"{where[0]}: console error {message.text[:160]}") if message.type == "error" else None)
    page.on("response", lambda response: problems.append(f"{where[0]}: HTTP {response.status} {response.url}") if response.status >= 500 else None)

    def counted(request):
        if "/api/" in request.url:
            requests["count"] += 1

    page.on("request", counted)
    return requests


# The page has stopped moving: its fonts are in, and no transition or finite animation is still running (a spinner that
# loops for ever does not count). Waiting on this state replaces fixed pauses, which are too short on a loaded machine.
SETTLED = (
    "document.fonts.status === 'loaded' && document.getAnimations().every((animation) => "
    "animation.playState !== 'running' || animation.effect?.getComputedTiming().iterations === Infinity)"
)


def _settle(page, timeout=20.0):
    """Wait until SETTLED holds, checking from Python. page.wait_for_function() polls by evaluating its expression with
    eval() inside the page after its first check, which the page's Content-Security-Policy (no 'unsafe-eval') refuses;
    page.evaluate() is not subject to it."""
    deadline = time.monotonic() + timeout
    while not page.evaluate(SETTLED):
        if time.monotonic() > deadline:
            raise AssertionError("the page did not settle: fonts still loading or a finite animation still running")
        page.wait_for_timeout(50)


def _open(page, base, path, where=None, requests=None):
    if where is not None:
        where[0] = path
    if requests is not None:
        requests["count"] = 0
    page.goto(base + path)
    page.locator('#workspace[aria-busy="false"]').wait_for()
    page.wait_for_load_state("networkidle")
    _settle(page)
    if requests is not None and requests["count"] > REQUEST_STORM:
        raise AssertionError(f"{path}: request storm, {requests['count']} API requests for one page load")


def _login(browser, base, email, password, language, viewport, theme):
    context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport=VIEWPORTS[viewport], color_scheme=theme)
    # The interface opens dark when nothing is saved: the theme is set explicitly so both are audited.
    context.add_init_script(
        f"try{{localStorage.setItem('socify-interface-language','{language}');localStorage.setItem('socify-interface-theme','{theme}')}}catch(e){{}}"
    )
    page = context.new_page()
    page.set_default_timeout(20000)
    page.add_init_script(path="node_modules/axe-core/axe.min.js")
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(password)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")
    return context, page


def _check(page, where, problems):
    found = page.evaluate(AUDIT)
    problems.extend(f"{where}: {problem}" for problem in found)
    try:
        assert_accessible(page)
    except AssertionError as error:
        problems.append(f"{where}: axe {error}")


WORKSPACE_INERT = "document.getElementById('workspace').inert"


def _sidebar(page, where, viewport, problems):
    toggle = page.locator("#menu-toggle")
    if viewport == "mobile":
        assert page.evaluate(WORKSPACE_INERT) is False, f"{where}: the workspace is inert before the drawer opens"
        toggle.click()
        page.locator(".sidebar.open").wait_for()
        _settle(page)
        # The open drawer is modal: the page behind it is inert, and the drawer passes the audit on its own.
        assert page.evaluate(WORKSPACE_INERT) is True, f"{where}: the workspace stays interactive behind the open drawer"
        problems.extend(f"{where} (drawer open): {problem}" for problem in page.evaluate(AUDIT))
    result = page.evaluate(SIDEBAR)
    problems.extend(f"{where}: {problem}" for problem in result["problems"])
    if viewport == "mobile":
        page.keyboard.press("Escape")
        page.wait_for_function("!document.querySelector('.sidebar.open')")
        assert page.evaluate(WORKSPACE_INERT) is False, f"{where}: the workspace stays inert after the drawer closes"
        assert page.evaluate("document.activeElement && document.activeElement.id") == "menu-toggle", f"{where}: Escape did not return focus to the menu button"
        _settle(page)
    return result["labels"]


# Every page of the shell. The case tabs are audited separately, on a case chosen into the investigation.
PAGES = (
    "/my-tasks",
    "/monitoring",
    "/log-management",
    "/endpoint-security",
    "/threat-intel",
    "/email-security",
    "/sandbox",
    "/reports",
    "/analysis-library",
    "/performance",
    "/playbooks",
    "/team",
    "/integrations",
    "/audit",
    "/admin",
    "/profile",
)
CASE_TABS = ("summary", "investigation", "response", "compliance", "reports", "activity")


def _shot(page, where, language, theme, viewport):
    """With SOCIFY_GEOMETRY_SHOTS set to a folder, the audited screen is also saved there, after its checks passed."""
    folder = os.environ.get("SOCIFY_GEOMETRY_SHOTS")
    if not folder:
        return
    slug = re.sub(r"[^a-z0-9]+", "-", where.lower()).strip("-") or "root"
    Path(folder).mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(Path(folder) / f"{slug}-{language}-{theme}-{viewport}.png"), full_page=True)


@pytest.mark.e2e
@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("viewport", ["desktop", "mobile"])
@pytest.mark.parametrize("language", ["ar", "en"])
def test_every_screen_passes_the_geometry_and_bidi_audit(app, client, login_as, user_ids, database, language, viewport, theme):
    cases = _seed(app, client, login_as, user_ids, database)
    # The production setting: the case list is the card chooser, and a case opens once chosen into the investigation.
    app.config.update(WTF_CSRF_ENABLED=True, REQUIRE_INVESTIGATION_SELECTION=True)
    server = serve_app(app)
    problems: list[str] = []
    where = ["/login"]

    def check(label):
        _check(page, label, problems)
        _shot(page, label, language, theme, viewport)

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context, page = _login(browser, base, "manager@socify.local", DEMO_LOGIN_VALUE, language, viewport, theme)
            requests = _watch(page, where, problems)
            assert page.evaluate("document.documentElement.dataset.theme") == theme
            # The case list with nothing chosen, then with one case chosen: the toolbar appears above the cards.
            _open(page, base, "/cases", where, requests)
            page.locator(".case-selection-card .compliance-badge").first.wait_for()
            assert page.locator(".case-chooser-bar").is_hidden()
            check("/cases (none chosen)")
            labels = _sidebar(page, "/cases", viewport, problems)
            expected = (
                ["مساحة العمل", "التحقيق النشط", "موارد الفريق", "الإدارة"]
                if language == "ar"
                else ["Workspace", "Active case", "Team resources", "Administration"]
            )
            assert labels == expected, labels
            page.locator(f".case-selection-card input[type=checkbox][value='{cases[0]}']").check()
            bar = page.locator(".case-chooser-bar")
            assert bar.is_visible()
            grid_top = page.locator(".case-selection-grid").bounding_box()["y"]
            bar_box = bar.bounding_box()
            assert bar_box["y"] + bar_box["height"] <= grid_top + 0.5, (bar_box, grid_top)
            check("/cases (one chosen)")
            bar.locator(".button.primary").click()
            page.wait_for_url(f"**/cases/{cases[0]}")
            for tab in CASE_TABS:
                _open(page, base, f"/cases/{cases[0]}?tab={tab}", where, requests)
                check(f"/cases/{cases[0]}?tab={tab}")
            for path in PAGES:
                _open(page, base, path, where, requests)
                if path == "/threat-intel":
                    # The local match names its feed, isolated as the feed's own text.
                    feed = page.locator(".enrichment-list bdi[data-user-content]", has_text=FEED_NAME)
                    feed.first.wait_for()
                    assert feed.first.is_visible(), "the matched local feed is not named on the indicators page"
                check(path)
                if viewport == "desktop":
                    _sidebar(page, path, viewport, problems)
            context.close()
            # The provider's Clients page, then acting in the client team with the banner on every page.
            context, page = _login(browser, base, "lead@geometry-mssp.test", PROVIDER_PASSWORD, language, viewport, theme)
            requests = _watch(page, where, problems)
            _open(page, base, "/mssp", where, requests)
            assert page.locator(".mssp-tenant").count() == 1
            check("/mssp")
            page.locator(".mssp-tenant .button.primary").click()
            page.wait_for_url("**/cases")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            page.locator(".mssp-banner").wait_for()
            where[0] = "/cases (acting for a client)"
            check("/cases (acting for a client)")
            for path in ("/team", "/profile"):
                _open(page, base, path, where, requests)
                page.locator(".mssp-banner").wait_for()
                check(f"{path} (acting for a client)")
            # The banner never depends on the context call alone: with that call failing, the linked account still sees
            # it with the way back, and the failure is reported instead of swallowed.
            before = len(problems)
            keep_request_interception(page)
            page.route("**/api/mssp/context", lambda route: route.abort())
            _open(page, base, "/cases", where, requests)
            banner = page.locator(".mssp-banner")
            banner.wait_for()
            assert banner.locator(".button").is_visible()
            assert banner.locator("bdi[data-user-content]", has_text="Geometry Managed SOC").count() == 1
            reported = [problem for problem in problems[before:] if "MSSP_CONTEXT_UNAVAILABLE" in problem]
            assert reported, "a failed MSSP context call must be reported"
            problems[before:] = [problem for problem in problems[before:] if "MSSP_CONTEXT_UNAVAILABLE" not in problem and "net::ERR_FAILED" not in problem]
            page.unroute("**/api/mssp/context")
            context.close()
            browser.close()
    finally:
        server.shutdown()
    assert not problems, "\n".join(problems)


def test_the_audit_covers_the_reported_defects():
    """The checks above name each defect the owner reported, so a regression cannot pass unnoticed."""
    for clause in (
        "overlap:",
        "sliced:",
        "uneven cards",
        "open buttons",
        "occluded control",
        "repeated sidebar labels",
        "last link",
        "raw key",
        "@delegate.invalid",
        "regulator code",
        "overflows sideways",
        "inert:",
        "drawer: the navigation shade",
        "drawer: clipped",
        "under the account footer",
        "time outside <time>",
        'joined with " | "',
        "internal key",
        "word split:",
        "identifier split:",
        "small text:",
        "table frame:",
        "activity chart: words on the plot",
        "past its card",
    ):
        assert clause in AUDIT + SIDEBAR, clause
    assert re.search(r"scrollHeight > element\.clientHeight \+ 2", AUDIT)
    # Runtime health and coverage: both themes, every page and case tab, and the watchers that fail a page.
    source = Path(__file__).read_text(encoding="utf-8")
    for clause in ("uncaught", "console error", "response.status >= 500", "request storm", '"theme", ["light", "dark"]'):
        assert clause in source, clause
    assert {"/profile", "/my-tasks", "/reports", "/sandbox", "/analysis-library"} <= set(PAGES)
    assert "activity" in CASE_TABS
    assert {"cases.read", "users.read", "instructor", "soc_manager"} <= set(INTERNAL_KEYS)
    assert "__INTERNAL_KEYS__" not in AUDIT and "__IDENTIFIER__" not in AUDIT


def _covered_by_message(page, presses=45):
    """Tab through the workspace from its heading and return the stops the page-wide message covered when reached."""
    page.locator("#workspace h1").first.focus()
    page.evaluate("window.scrollTo(0, 0)")
    covered = []
    for _ in range(presses):
        page.keyboard.press("Tab")
        found = page.evaluate(
            """() => {
              const active = document.activeElement, box = document.getElementById("global-message");
              if (!active || active === document.body || !document.getElementById("workspace").contains(active) || !active.getClientRects().length) return null;
              const rect = active.getBoundingClientRect();
              const hit = document.elementFromPoint(Math.min(Math.max(rect.left + rect.width / 2, 1), innerWidth - 1), Math.min(Math.max(rect.top + rect.height / 2, 1), innerHeight - 1));
              return hit && box.contains(hit) ? `${active.tagName.toLowerCase()} "${(active.getAttribute("aria-label") || active.textContent || active.name || "").trim().slice(0, 40)}"` : null;
            }"""
        )
        if found:
            covered.append(found)
    return covered


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_focus_stays_clear_of_the_message_list_fields_clear_their_toggle_and_graph_labels_fit(app, client, login_as, language):
    login_as("soc_manager")
    case = client.post("/api/cases", json={"title": "Gateway review", "reason": "alert_review", "objective": "Scope the impact from retained evidence"}).json[
        "id"
    ]
    # Entities with long, wide names in both scripts, so the graph has labels to cut.
    logs = [
        {
            "title": "تسجيل دخول مشبوه من شبكة خارجية غير موثوقة إلى بوابة الفرع الرئيسي",
            "hostname": "WWW-MMM-WWW-MMM-WWW-MMM-WWW-MMM-GATEWAY.EXAMPLE",
            "username": "مشرف.الشبكات.والأنظمة.المركزية",
            "source_ip": "203.0.113.77",
            "timestamp": "2026-11-02T09:00:00Z",
        },
        {"title": "MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM", "hostname": "شششششششششششششششششششششش.example", "timestamp": "2026-11-02T09:05:00Z"},
    ]
    imported = client.post(f"/api/cases/{case}/imports", json={"filename": "wide.json", "content": json.dumps(logs)})
    assert imported.status_code == 201, imported.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context, page = _login(browser, base, "manager@socify.local", DEMO_LOGIN_VALUE, language, "mobile", "light")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))

            # 1. With an error kept on screen, every stop Tab reaches on a long form stays clear of it on a phone. The
            #    same walk with the page's room for the message taken away finds stops underneath, so the walk is able
            #    to see what it checks.
            _open(page, base, "/team")
            long_error = "رسالة خطأ طويلة تبقى ظاهرة حتى يغلقها الشخص وتلتف على أكثر من سطر في الهاتف " * 2
            page.evaluate("text => showMessage(text, 'error')", long_error)
            page.locator("#global-message").wait_for()
            assert page.evaluate("document.documentElement.classList.contains('has-global-message')")
            # (Through the CSS object model: the page's Content-Security-Policy refuses an inline style sheet.)
            page.evaluate("document.documentElement.style.setProperty('scroll-padding-block-end', '0px', 'important')")
            assert _covered_by_message(page), "the walk found no stop under the message even without room kept for it"
            page.evaluate("document.documentElement.style.removeProperty('scroll-padding-block-end')")
            covered = _covered_by_message(page)
            assert not covered, covered
            # The room follows the message's height when the window changes width.
            page.set_viewport_size({"width": 320, "height": 700})
            measure = "() => [parseFloat(getComputedStyle(document.documentElement).scrollPaddingBlockEnd), document.getElementById('global-message').getBoundingClientRect().height]"
            # A resize observer keeps the room; wait for it to follow the taller message, then report the two sizes.
            with contextlib.suppress(TimeoutError):
                wait_until(lambda: page.evaluate(f"() => {{ const [room, height] = ({measure})(); return room >= height; }}"), 10, pause=playwright_pause(page))
            room, height = page.evaluate(measure)
            assert room >= height, (room, height)
            page.set_viewport_size(VIEWPORTS["mobile"])
            page.locator(".global-message-close").click()
            context.close()

            # 2. Under a finger the list toggle grows to 44px: a choice field's text stops clear of it.
            touch = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport=VIEWPORTS["mobile"], has_touch=True, is_mobile=True)
            touch.add_init_script(f"try{{localStorage.setItem('socify-interface-language','{language}')}}catch(e){{}}")
            phone = touch.new_page()
            phone.set_default_timeout(20000)
            phone.goto(base + "/login")
            phone.locator("#email").fill("manager@socify.local")
            phone.locator("#password").fill(DEMO_LOGIN_VALUE)
            phone.locator("button[type=submit]").click()
            phone.wait_for_url("**/cases")
            _open(phone, base, "/team")
            assert phone.evaluate("matchMedia('(pointer: coarse)').matches")
            overlaps = phone.evaluate(
                """() => [...document.querySelectorAll(".choice-control")].filter((control) => control.getClientRects().length).map((control) => {
                  const input = control.querySelector(".search-choice"), toggle = control.querySelector(".choice-toggle");
                  const field = input.getBoundingClientRect(), style = getComputedStyle(input), button = toggle.getBoundingClientRect();
                  const start = field.left + parseFloat(style.paddingLeft) + parseFloat(style.borderLeftWidth);
                  const end = field.right - parseFloat(style.paddingRight) - parseFloat(style.borderRightWidth);
                  return Math.min(end, button.right) - Math.max(start, button.left);
                })"""
            )
            assert overlaps and max(overlaps) <= 0, overlaps
            touch.close()

            # 3. Graph labels are cut to the room the type leaves, measured in the font the page draws: a label never
            #    runs into its type or out of its box.
            context, page = _login(browser, base, "manager@socify.local", DEMO_LOGIN_VALUE, language, "desktop", "light")
            _open(page, base, f"/cases/{case}?tab=investigation")
            page.locator(".graph-node").first.wait_for()
            # The page fits the labels in the frame after its fonts arrive; two frames on, it has.
            page.evaluate("document.fonts.ready.then(() => true)")
            next_frames(page)
            problems = page.evaluate(
                """() => [...document.querySelectorAll(".graph-node")].flatMap((group) => {
                  const rect = group.querySelector("rect").getBBox(), kind = group.querySelector(".graph-kind").getBBox(), label = group.querySelector(".graph-label").getBBox();
                  const issues = [];
                  if (Math.min(kind.x + kind.width, label.x + label.width) - Math.max(kind.x, label.x) > 0) issues.push(`overlap: ${group.querySelector(".graph-label").textContent}`);
                  for (const box of [kind, label]) if (box.x < rect.x - 0.5 || box.x + box.width > rect.x + rect.width + 0.5) issues.push(`outside: ${group.querySelector(".graph-label").textContent}`);
                  return issues;
                })"""
            )
            assert not problems, problems
            assert page.locator(".graph-label").evaluate_all("labels => labels.some(label => label.textContent.endsWith('…'))")
            assert not errors, errors
            context.close()
            browser.close()
    finally:
        server.shutdown()
