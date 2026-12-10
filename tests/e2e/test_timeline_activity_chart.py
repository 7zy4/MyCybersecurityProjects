"""The activity chart above the case timeline, in a browser: it draws what the list's filters select in both languages
and themes with the case's own moments as pins on a track (no words on the plot, no tooltip over it: the legend names
the detection, a pin is read in the line under the plot, which wraps rather than cuts and keeps its tallest height, and
is described by its full text), a bar narrows the list to exactly its own logs and the reset restores them, the bars
and the pins are one keyboard stop each, the frame keeps one height whatever the markers and a short box says why
nothing is drawn, an older answer never replaces a newer one nor moves focus, close markers join one pin and an alert
beside the detection is named with it and counted in the legend, only the detection keeps a guide, which stops at the
bar it meets, the colours are the platform's, the markers kept are the ones inside the period, every rung of the axis
ticks on round times, a short count in Arabic reads number then word, nothing leaves the card at any width, a finger
reads a bar or a pin before acting on it, and a member limited to some batches is shown only what they may read."""

import json
import re
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import expect

from socify import autopsy_ingestion
from socify.autopsy_domain import custody
from socify.db import get_db
from tests.conftest import DEMO_LOGIN_VALUE
from tests.e2e.browser_helpers import assert_accessible, keep_request_interception, next_frames
from tests.e2e.test_batch_boundary_journeys import restrict_batch
from tests.e2e.test_case_continuity_journeys import panel
from tests.e2e.test_followup_handoff_journeys import manager_case
from tests.e2e.test_performance_charts_browser import appearance
from tests.e2e.test_review_workflow import review_session
from tests.e2e.test_timeline_decision_journeys import window_in_url

START = datetime(2026, 11, 2, 8, 0, tzinfo=UTC)
# Logs per minute in the spike; every other minute of the 80 holds one to three.
SPIKE = {48: 6, 49: 14, 50: 22, 51: 19, 52: 12, 53: 8, 54: 5}
LONG_TITLE = "Outbound transfer from FIN-WS-07 to the external storage service flagged by the proxy for manual review"
MARKUP_TITLE = '<img src=x onerror="window.activityInjected=1"><b>Pivot</b>'
ARABIC_TITLE = "بداية الاتصال بالخادم المشبوه"
LONG_ARABIC_TITLE = "نقل ملفات كبيرة من محطة العمل إلى خدمة التخزين السحابية الخارجية قبل عزل الجهاز وإيقاف حساب المستخدم"
ENGLISH_TITLE = "Last connection from FIN-WS-07"
# The same moments in each language's notation: 24-hour in English, 12-hour with ص and م in Arabic, as the list writes.
CLOCK = {
    "en": {"08:00": "08:00", "08:01": "08:01", "08:50": "08:50", "09:19": "09:19", "08:50:00": "08:50:00", "08:50:59": "08:50:59"},
    "ar": {"08:00": "8:00 ص", "08:01": "8:01 ص", "08:50": "8:50 ص", "09:19": "9:19 ص", "08:50:00": "8:50:00 ص", "08:50:59": "8:50:59 ص"},
}
# Two pins drawn over each other: their boxes (a diamond's is its turned square's) share more than a hair.
PIN_OVERLAPS = """chart => {
  const pins = [...chart.querySelectorAll(".activity-pin")].map((pin) => pin.getBoundingClientRect());
  const found = [];
  pins.forEach((a, i) => pins.slice(i + 1).forEach((b) => {
    if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 0.5 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 0.5) found.push([a.left, b.left]);
  }));
  return found;
}"""
# Anything of the chart drawn past its card (a closed list's entries and the screen-reader lines aside).
PAST_THE_CARD = """chart => {
  const card = chart.getBoundingClientRect();
  return [...chart.querySelectorAll("*")].filter((element) => {
    if (element.closest(".sr-only") || element.closest("details:not([open]) > :not(summary)")) return false;
    const box = element.getBoundingClientRect();
    if (!box.width || !box.height) return false;
    return box.left < card.left - 0.5 || box.right > card.right + 0.5 || box.top < card.top - 0.5 || box.bottom > card.bottom + 0.5;
  }).map((element) => `${element.className || element.tagName}: ${element.textContent.slice(0, 40)}`);
}"""
# Words that are not whole: an element showing less than its text needs.
CUT_TEXT = """elements => elements.filter((element) => element.scrollWidth > element.clientWidth + 0.5).map((element) => element.textContent)"""
# Words broken over lines: an element taller than one line of its text.
TWO_LINES = """elements => elements.filter((element) => element.getBoundingClientRect().height > parseFloat(getComputedStyle(element).lineHeight) + 0.5).map((element) => element.textContent)"""
# A separator showing at the end of a wrapped meta line: its neighbours sit on two lines.
WRAPPED_SEPARATORS = """chart => [...chart.querySelectorAll(".meta-separator")].filter((separator) => {
  const before = separator.previousElementSibling?.getBoundingClientRect();
  const after = separator.nextElementSibling?.getBoundingClientRect();
  return before && after && before.height && after.height && getComputedStyle(separator).visibility !== "hidden" && after.top >= before.bottom - 1;
}).map((separator) => separator.parentElement.textContent)"""


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def spike_rows():
    """Eighty minutes of proxy logs from one workstation with a clear spike, and one log without a source time."""
    rows = []
    for minute in range(80):
        for index in range(SPIKE.get(minute, 1 + (minute * 7) % 3)):
            rows.append(
                {
                    "title": f"FIN-WS-07 outbound connection {minute:02d}.{index:02d}",
                    "timestamp": stamp(START + timedelta(minutes=minute, seconds=index * 2)),
                    "hostname": "FIN-WS-07",
                    "source_ip": "10.20.4.17",
                    "destination_ip": "203.0.113.50",
                    "severity": "high" if minute in SPIKE else "low",
                }
            )
    rows.append({"title": "Mail gateway record without a source time", "hostname": "MAIL-GW-01", "severity": "medium"})
    return rows


def rows_over(begin, span, count, title="Gateway sample"):
    """``count`` logs spread evenly from ``begin`` over ``span``."""
    step = span / max(1, count - 1)
    return [{"title": f"{title} {index:03d}", "timestamp": stamp(begin + step * index), "hostname": "GW-01"} for index in range(count)]


def call(journey, path, method="GET", body=None):
    """The page's own API call, as the signed-in member."""
    return journey.page.evaluate(
        "async ({path, method, body}) => api(path, body === null ? {method} : {method, body})", {"path": path, "method": method, "body": body}
    )


def new_case(journey, title, rows=None):
    """A case of the signed-in member, with these logs imported when given."""
    created = call(journey, "/api/cases", "POST", {"title": title, "reason": "alert_review", "objective": "Scope the impact from retained evidence"})
    if rows is not None:
        call(journey, f"/api/cases/{created['id']}/imports", "POST", {"filename": "activity.json", "content": json.dumps(rows)})
    return created["id"]


def log_at(journey, case_id, moment):
    """The log stamped at this exact second."""
    window = f"start={stamp(moment)}&end={stamp(moment)[:-1]}.999999Z&limit=1"
    return call(journey, f"/api/cases/{case_id}/timeline?{window}")["items"][0]["id"]


def bookmark(journey, case_id, moment, title):
    body = {"event_id": log_at(journey, case_id, moment), "title": title, "color": "orange", "visibility": "team"}
    return call(journey, f"/api/cases/{case_id}/records/bookmark", "POST", body)


def add_alert(database, case_id, detected_at, rule_name=None):
    """An alert linked to the case, from the first rule or from a new rule of this name."""
    if rule_name is None:
        rule, name = database.execute("SELECT id, name FROM rules ORDER BY id LIMIT 1").fetchone()
    else:
        author = database.execute("SELECT id FROM users WHERE role = 'soc_manager' ORDER BY id LIMIT 1").fetchone()[0]
        rule = database.execute(
            "INSERT INTO rules(name,created_by,created_at) VALUES (?,?,'2026-11-01T00:00:00Z') RETURNING id", (rule_name, author)
        ).fetchone()[0]
        name = rule_name
    key = f"activity-chart-{case_id}-{detected_at}"
    database.execute(
        "INSERT INTO alerts(alert_id,workspace_id,rule_id,rule_version,reason,evidence,severity,confidence,detected_at,dedup_key,trace,owner_case_id) VALUES (?,1,?,1,'Proxy spike','[]','high',.9,?,?,'{}',?)",
        (key, rule, stamp(detected_at), key, case_id),
    )
    return name


def add_confirmed_containment(app, database, case_id, executed_at, action="isolate_host", target="FIN-WS-07"):
    """An action the connector carried out, confirmed by the case's custody chain (written by its own function)."""
    manager = database.execute("SELECT id FROM users WHERE role = 'soc_manager' ORDER BY id LIMIT 1").fetchone()[0]
    identifier = database.execute(
        "INSERT INTO containment_actions(workspace_id,case_id,connector,action,target_type,target_value,criticality,blast_radius,reason,rollback_plan,dry_run,state,requested_by,requested_at,executed_at,updated_at) "
        "VALUES (1,?,'edr',?,'host',?,'high','{}','Contain the workstation','rollback',0,'succeeded',?,?,?,?) RETURNING id",
        (case_id, action, target, manager, stamp(executed_at - timedelta(minutes=2)), stamp(executed_at), stamp(executed_at)),
    ).fetchone()[0]
    with app.test_request_context():
        custody(case_id, "containment_succeeded", {"containment_action_id": identifier}, actor=manager)
        get_db().commit()


def start_clock(journey, case_id, moment):
    call(
        journey,
        f"/api/cases/{case_id}/compliance",
        "PUT",
        {"version": 0, "clock_started_at": stamp(moment), "reason": "Detected by the proxy alert on FIN-WS-07"},
    )


def seed_spike_case(app, database, journey, bookmarks=((30, ARABIC_TITLE), (79, ENGLISH_TITLE))):
    """The analyst's case: the spike, its bookmarks, a linked alert, a recorded detection time and a confirmed isolation.
    Returns the alert rule's name."""
    case_id = journey.case_id
    call(journey, f"/api/cases/{case_id}/imports", "POST", {"filename": "fin-ws-07-proxy.json", "content": json.dumps(spike_rows())})
    for minute, title in bookmarks:
        bookmark(journey, case_id, START + timedelta(minutes=minute), title)
    rule = add_alert(database, case_id, START + timedelta(minutes=48, seconds=20))
    start_clock(journey, case_id, START + timedelta(minutes=50))
    add_confirmed_containment(app, database, case_id, START + timedelta(minutes=60))
    return rule


def timeline(j):
    return panel(j, "الخط الزمني الموحد للسجلات")


def chart(j):
    return timeline(j).locator("section.activity-chart")


def open_chart(j, case_id=None, query="timeline_scope=logs"):
    j.page.goto(f"{j.base}/cases/{case_id or j.case_id}?tab=investigation&{query}")
    j.settle()
    expect(chart(j).locator(".activity-frame")).not_to_have_attribute("aria-busy", "true")
    next_frames(j.page)


def count_text(j, count, forms="LOG_FORMS"):
    return j.page.evaluate(f"n => countText(n, {forms})", count)


def unknown_note(j, count):
    return j.page.evaluate("n => countText(n, UNKNOWN_TIME_FORMS)", count)


def list_count(j):
    return timeline(j).locator(".action-row > p")


def readout(j):
    return chart(j).locator(".activity-readout-text")


def status(j):
    return chart(j).locator("[role=status]")


def summary(j):
    return chart(j).locator(".activity-chart-head > p").first


def marker(j, text):
    """The pin whose accessible name holds these words."""
    return chart(j).locator(".activity-marker-rail").get_by_role("button", name=text)


def described(pin):
    """A pin's full text: the element its accessible description points to."""
    return pin.evaluate("pin => document.getElementById(pin.getAttribute('aria-describedby'))?.textContent ?? ''")


def legend(j):
    return chart(j).locator(".activity-legend > li")


def ticks(j):
    """Each tick's lines, joined by a slash."""
    return chart(j).locator(".activity-tick").evaluate_all("ticks => ticks.map((tick) => [...tick.children].map((line) => line.textContent).join('/'))")


def apply_filters(j):
    timeline(j).get_by_role("button", name=j.text("تطبيق الفلاتر"), exact=True).click()


def active(j):
    """What has focus: a bar, a pin, the reset button, a marker's list entry, or something else."""
    return j.page.evaluate(
        """() => {
          const element = document.activeElement;
          if (element.classList.contains("activity-bucket")) return "bar";
          if (element.classList.contains("activity-marker")) return "marker";
          if (element.closest(".activity-marker-list")) return `entry: ${element.textContent}`;
          if (element.closest(".activity-chart-head")) return `head: ${element.textContent}`;
          if (element.closest(".activity-state")) return `state: ${element.textContent}`;
          return element.closest(".activity-chart") ? "chart" : element.closest(".timeline-filters") ? `filters: ${element.textContent}` : "outside";
        }"""
    )


def inside(box, outer, slack=1):
    return (
        box["x"] >= outer["x"] - slack
        and box["x"] + box["width"] <= outer["x"] + outer["width"] + slack
        and box["y"] >= outer["y"] - slack
        and box["y"] + box["height"] <= outer["y"] + outer["height"] + slack
    )


def frame_height(j):
    return chart(j).locator(".activity-frame").bounding_box()["height"]


# The frame's height: the markers' track (24 pixels, 44 under a finger, none without a marker drawn), the bars' area
# (160, 120 on a phone) and the axis (36).
FRAME = {"marked": 220, "bare": 196, "phone marked": 180, "touch marked": 200, "short": 96}


def drawn_markers(answer):
    """The markers of an answer that lie inside its axis."""
    return [item for item in answer["markers"] if item.get("at") and answer["axis"]["start"] <= item["at"] <= answer["axis"]["end"]]


def resolved(j, value):
    """A colour as the page computes it (a token, a mix of tokens or a system colour)."""
    return j.page.evaluate(
        """value => {
          const probe = document.createElement("span");
          probe.style.color = value;
          document.querySelector("section.activity-chart").append(probe);
          const colour = getComputedStyle(probe).color;
          probe.remove();
          return colour;
        }""",
        value,
    )


def channels(colour):
    """Red, green, blue (0 to 1) and alpha of a computed colour: rgb(), rgba() or color(srgb ...)."""
    numbers = [float(part) for part in re.findall(r"[\d.]+", colour)]
    if colour.startswith("color("):
        return numbers[:3], (numbers[3] if len(numbers) > 3 else 1.0)
    return [value / 255 for value in numbers[:3]], (numbers[3] if len(numbers) > 3 else 1.0)


def over(top, alpha, ground):
    return [alpha * a + (1 - alpha) * b for a, b in zip(top, ground, strict=True)]


def contrast(first, second):
    def luminance(rgb):
        linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in rgb]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


# Every colour the chart's own parts compute (text, grounds, edges drawn, SVG fill and stroke, shadows, outlines drawn),
# their drawn ::before and ::after included, the platform's buttons and the markers list's entries aside.
CHART_COLOURS = r"""chart => {
  const found = new Set();
  const take = (value) => { if (value && value !== "none") found.add(value); };
  const paint = (style) => {
    take(style.backgroundColor);
    for (const side of ["Top", "Right", "Bottom", "Left"]) if (parseFloat(style[`border${side}Width`]) > 0 && style[`border${side}Style`] !== "none") take(style[`border${side}Color`]);
    if (style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0) take(style.outlineColor);
    for (const shadow of (style.boxShadow === "none" ? [] : style.boxShadow.match(/(rgba?|color)\([^)]*\)/g) || [])) take(shadow);
  };
  for (const element of [chart, ...chart.querySelectorAll("*")]) {
    if (element.closest(".button, .activity-marker-list, .sr-only")) continue;
    const style = getComputedStyle(element);
    if (style.display === "none" || style.visibility === "hidden") continue;
    if (element.closest("svg")) {
      // A line paints its stroke only.
      if (element.tagName !== "svg") { if (element.tagName !== "line") take(style.fill); if (style.stroke !== "none") take(style.stroke); }
      continue;
    }
    if (element.textContent.trim() && element.childNodes.length) take(style.color);
    paint(style);
    for (const pseudo of ["::before", "::after"]) {
      const drawn = getComputedStyle(element, pseudo);
      if (drawn.content !== "none" && drawn.content !== "normal" && drawn.display !== "none") paint(drawn);
    }
  }
  return [...found];
}"""
# Where a short count's number and its Arabic word are drawn ([left, right] of each), measured on the label's own text.
NUMBER_AND_WORD = r"""label => {
  const text = document.createTreeWalker(label, NodeFilter.SHOW_TEXT).nextNode();
  const box = (pattern) => {
    const found = pattern.exec(text.textContent);
    if (!found) return null;
    const range = document.createRange();
    range.setStart(text, found.index);
    range.setEnd(text, found.index + found[0].length);
    const rect = range.getBoundingClientRect();
    return [rect.left, rect.right];
  };
  return { text: text.textContent, number: box(/[0-9][0-9.,]*/), word: box(/[؀-ۿ]+/) };
}"""
# The moments (a time, or one end of a period) that a wrapped line split over two lines.
BROKEN_MOMENTS = """chart => [...chart.querySelectorAll(".activity-unbroken")].filter((part) => new Set([...part.getClientRects()].map((rect) => Math.round(rect.top))).size > 1).map((part) => part.textContent)"""
# A column's wash and its cap and foot, drawn by its ::before: the ground, the shadows and the drawn width.
WASH = "element => { const style = getComputedStyle(element, '::before'); return [style.backgroundColor, style.boxShadow, parseFloat(style.width)]; }"
# The design's token list: what the chart may compute, with the page's selection wash.
CHART_TOKENS = ["--text", "--muted", "--faint", "--panel", "--panel-2", "--line", "--line-soft", "--chart-2", "--chart-grid", "--focus"]


def activity_requests(j):
    requests = []
    j.page.on("request", lambda request: requests.append(request.url) if "/timeline/activity" in request.url else None)
    return requests


@pytest.mark.e2e
@pytest.mark.parametrize(("language", "theme"), [("ar", "light"), ("en", "dark")])
def test_the_chart_draws_the_listed_logs_and_marks_the_cases_moments_in_both_languages_and_themes(app, database, language, theme):
    with review_session(app, language, f"activity-chart-{theme}") as (j, manager, result):
        appearance(j, language, theme)
        titles = ((0, "First proxy connection"), (10, LONG_TITLE), (20, MARKUP_TITLE), (30, ARABIC_TITLE), (40, LONG_ARABIC_TITLE), (79, ENGLISH_TITLE))
        rule = seed_spike_case(app, database, j, titles)
        open_chart(j)
        total = len(spike_rows())
        answer = call(j, f"/api/cases/{j.case_id}/timeline/activity?scope=logs&q=")
        assert (answer["total"], answer["bucket"]["unit"], len(answer["buckets"]), answer["not_drawn"]["unknown_time"]) == (total, "minute", 80, 1)
        # Title by the length of one bar; the summary's count is the list's own count line; the range is in the list's
        # notation (12-hour in Arabic).
        expect(chart(j).locator("h3")).to_have_text(j.text("السجلات في الدقيقة"))
        expect(summary(j)).to_contain_text(count_text(j, total))
        expect(summary(j)).to_contain_text(f"{CLOCK[language]['08:00']} – {CLOCK[language]['09:19']} UTC")
        expect(list_count(j)).to_contain_text(count_text(j, total, "ITEM_FORMS"))
        expect(chart(j).locator(".activity-bar")).to_have_count(80)
        expect(chart(j).locator(".activity-bucket")).to_have_count(80)
        expect(chart(j).locator(".activity-y-axis > span:not(.activity-y-sizer)")).to_have_text(["30", "20", "10", "0"])
        expected_ticks = {
            "en": ["08:00/2 Nov", "08:15", "08:30", "08:45", "09:00", "09:15"],
            "ar": ["8:00 ص/2 نوفمبر", "8:15 ص", "8:30 ص", "8:45 ص", "9:00 ص", "9:15 ص"],
        }
        assert ticks(j) == expected_ticks[language], ticks(j)
        # What is not drawn is said with its count first, above the frame, before the list moves.
        expect(chart(j).locator(".activity-notes > li")).to_have_text([unknown_note(j, 1)])
        assert unknown_note(j, 1).startswith(count_text(j, 1))
        expect(chart(j).locator(".activity-notes")).to_have_class(re.compile(r"\bnotice\b"))
        # Time runs left to right in both languages.
        assert chart(j).locator(".activity-plot").evaluate("element => getComputedStyle(element).direction") == "ltr"
        spike = chart(j).locator(".activity-bar").nth(50).bounding_box()
        quiet = chart(j).locator(".activity-bar").nth(10).bounding_box()
        assert spike["height"] > quiet["height"] * 5 and spike["x"] > quiet["x"]

        # No words stand on the plot: the canvas holds the track, its pins and the bars, one button per pin with its pin
        # inside. The recorded detection time is the one diamond, named in the legend above the plot by its short words
        # and its time as the plot writes it; the legend counts the other markers drawn and is text, not a control.
        drawn = drawn_markers(answer)
        assert chart(j).locator(".activity-canvas").evaluate("element => element.textContent.trim()") == ""
        pins = chart(j).locator(".activity-marker-rail > .activity-marker")
        expect(pins).to_have_count(chart(j).locator(".activity-pin").count())
        assert pins.evaluate_all("buttons => buttons.every((button) => button.tagName === 'BUTTON' && button.querySelectorAll('.activity-pin').length === 1)")
        assert chart(j).evaluate(PIN_OVERLAPS) == []
        emphasised = chart(j).locator(".activity-marker.emphasis")
        expect(emphasised).to_have_count(1)
        assert j.text("اكتشاف الحادثة؛ بدء عد المهل التنظيمية") in described(emphasised)
        # No native tooltip anywhere in the chart: it would float a marker's words over the plot.
        expect(chart(j).locator("[title]")).to_have_count(0)
        expect(legend(j)).to_have_count(2)
        expect(legend(j).first.locator("strong")).to_have_text(j.text("الاكتشاف؛ بدء المهل"))
        expect(legend(j).first.locator("bdi")).to_have_text(CLOCK[language]["08:50"])
        expect(legend(j).nth(1)).to_contain_text(j.text("محطات أخرى على المخطط"))
        # Every other marker has a pin of its own at this width, so the detection's entry names none attached to it.
        expect(legend(j).nth(1).locator("strong")).to_have_text(str(len(drawn) - 1))
        expect(legend(j).first).not_to_contain_text(j.text("{0} معها").replace("{0}", "").strip())
        assert legend(j).locator("strong, bdi, span").evaluate_all(CUT_TEXT) == []
        expect(chart(j).locator(".activity-legend").locator("button, a, [tabindex]")).to_have_count(0)
        expect(chart(j).locator(".activity-notes + .activity-legend + .activity-frame")).to_have_count(1)
        assert frame_height(j) == pytest.approx(FRAME["marked"], abs=0.5)
        # The alert, the confirmed isolation (what was done, then to what) and the bookmarks have pins named by their time
        # and short words, and the case's creation, after the logs, is listed as outside the chart's period.
        assert j.text("تنبيه") in described(marker(j, rule))
        # The alert's severity is said in words, never as a colour.
        assert j.page.evaluate("v => autopsyLabel(v)", "high") in described(marker(j, rule))
        isolation = marker(j, j.text("عُزل جهاز"))
        expect(isolation).to_have_count(1)
        assert "FIN-WS-07" in isolation.get_attribute("aria-label")
        assert j.text("نُفّذ احتواء") in described(isolation)
        expect(marker(j, ARABIC_TITLE)).to_have_count(1)
        expect(marker(j, ENGLISH_TITLE)).to_have_count(1)
        entries = chart(j).locator(".activity-marker-list > li")
        expect(entries).to_have_count(len(answer["markers"]))
        expect(chart(j).locator("ol.activity-marker-list")).to_have_attribute("role", "list")
        opened = entries.filter(has_text=j.text("إنشاء القضية"))
        expect(opened).to_contain_text(j.text("خارج فترة المخطط"))
        summary_line = chart(j).locator("details.activity-markers > summary")
        expect(summary_line).to_contain_text(j.text("محطات القضية"))
        expect(summary_line).to_contain_text(j.page.evaluate("n => countText(n, MARKER_FORMS)", len(answer["markers"])))
        # The list's line keeps the card's type scale (the line under the plot's size), not the page's body size.
        size = "element => getComputedStyle(element).fontSize"
        assert summary_line.evaluate(size) == chart(j).locator(".activity-readout").evaluate(size) == "13px"
        # The pins are one tab stop between them, and say beforehand where Enter leads.
        expect(chart(j).locator('.activity-marker[tabindex="0"]')).to_have_count(1)
        expect(chart(j).locator(".activity-marker-rail")).to_have_accessible_description(
            j.text("تنقّل بين المحطات بمفتاحي السهمين، واضغط مفتاح الإدخال لفتح المحطة في قائمة محطات القضية؛ ومفتاح الخروج في القائمة يعيدك إليها")
        )

        # Only the detection keeps a guide: dashed, from the track down to the bar it meets, so it never crosses a bar.
        guide = chart(j).locator(".activity-marker-line")
        expect(guide).to_have_count(1)
        expect(chart(j).locator(".activity-marker-line:not(.emphasis)")).to_have_count(0)
        assert guide.evaluate("line => getComputedStyle(line).borderInlineStartStyle") == "dashed"
        guide_box, met = guide.bounding_box(), chart(j).locator(".activity-bar").nth(50).bounding_box()
        assert abs(guide_box["y"] + guide_box["height"] - met["y"]) <= 1, (guide_box, met)
        crossed = chart(j).evaluate(
            """chart => {
              const line = chart.querySelector(".activity-marker-line").getBoundingClientRect();
              return [...chart.querySelectorAll(".activity-bar")].filter((bar) => {
                const box = bar.getBoundingClientRect();
                return Math.min(line.right, box.right) - Math.max(line.left, box.left) > 0.5 && Math.min(line.bottom, box.bottom) - Math.max(line.top, box.top) > 0.5;
              }).length;
            }"""
        )
        assert crossed == 0

        # Before anything is pointed at, the line under the plot says how to read a bar or a pin. Hover on a pin reads its
        # full sentence there, inside the chart's box (an alert with its severity in words), and washes its column without
        # a selected bar's cap and foot; leaving returns the line to rest. (Without motion, so each colour is read at its
        # end, never half way through a change.)
        j.page.emulate_media(reduced_motion="reduce")
        expect(readout(j)).to_have_text(j.text("مرّر المؤشر على عمود أو محطة أو ركّز عليه لعرض تفاصيله"))
        colours = set(chart(j).evaluate(CHART_COLOURS))
        marker(j, rule).hover()
        expect(readout(j)).to_contain_text(rule)
        expect(readout(j)).to_contain_text(j.text("تنبيه"))
        expect(readout(j)).to_contain_text(j.page.evaluate("v => autopsyLabel(v)", "high"))
        assert inside(chart(j).locator(".activity-readout").bounding_box(), chart(j).bounding_box())
        marked = chart(j).locator(".activity-bucket.marked")
        expect(marked).to_have_count(1)
        assert marked.evaluate(WASH)[:2] == [resolved(j, "color-mix(in srgb, var(--text) 8%, transparent)"), "none"]
        # A column wider than a pin is washed exactly.
        assert marked.evaluate(WASH)[2] == pytest.approx(marked.bounding_box()["width"], abs=0.5)
        expect(chart(j).locator(".activity-bucket.selected")).to_have_count(0)
        expect(marker(j, rule)).to_have_class(re.compile(r"\bselected\b"))
        colours |= set(chart(j).evaluate(CHART_COLOURS))
        j.page.mouse.move(2, 2)
        expect(readout(j)).to_have_text("")
        expect(marked).to_have_count(0)
        # A long title wraps in the line rather than being cut: a Latin one in Arabic, an Arabic one in English.
        for title in (LONG_TITLE, LONG_ARABIC_TITLE):
            marker(j, title[:20]).hover()
            expect(readout(j)).to_contain_text(title)
            assert chart(j).locator(".activity-readout").evaluate("element => element.scrollWidth <= element.clientWidth + 0.5")
            assert chart(j).locator(".activity-readout strong").evaluate_all(CUT_TEXT) == []
            assert inside(chart(j).locator(".activity-readout").bounding_box(), chart(j).bounding_box())
        j.page.mouse.move(2, 2)
        # Focus reads a pin the same way and leaves the status line silent; activating it opens the list at its entry,
        # and Escape there returns to the pin.
        pin = marker(j, ENGLISH_TITLE)
        pin.focus()
        expect(readout(j)).to_contain_text(ENGLISH_TITLE)
        expect(chart(j).locator(".activity-bucket.marked")).to_have_count(1)
        next_frames(j.page)
        assert status(j).text_content() == ""
        colours |= set(chart(j).evaluate(CHART_COLOURS))
        pin.press("Enter")
        expect(chart(j).locator("details.activity-markers")).to_have_attribute("open", "")
        assert active(j).startswith("entry: ") and ENGLISH_TITLE in active(j)
        j.page.keyboard.press("Escape")
        assert active(j) == "marker"
        expect(readout(j)).to_contain_text(ENGLISH_TITLE)
        # A selected bar keeps its cap and foot.
        chart(j).locator(".activity-bucket").nth(50).focus()
        assert "inset" in chart(j).locator(".activity-bucket.selected").evaluate(WASH)[1]
        colours |= set(chart(j).evaluate(CHART_COLOURS))

        # The bars are the platform's navy, one fill for all; every colour of the chart, at rest, under a pin and under a
        # selected bar, is one of the design's tokens or the selection wash; a bar stands at least 3 to 1 from the card, at
        # rest and under the wash.
        fills = chart(j).locator(".activity-bar").evaluate_all("bars => [...new Set(bars.map((bar) => getComputedStyle(bar).fill))]")
        assert fills == [resolved(j, "var(--chart-2)")], fills
        wash = resolved(j, "color-mix(in srgb, var(--text) 8%, transparent)")
        allowed = {resolved(j, f"var({token})") for token in CHART_TOKENS} | {wash, "rgba(0, 0, 0, 0)"}
        assert colours <= allowed, colours - allowed
        bar, ground, text = (channels(resolved(j, f"var({token})"))[0] for token in ("--chart-2", "--panel", "--text"))
        alpha = channels(wash)[1]
        assert contrast(bar, ground) >= 3, contrast(bar, ground)
        assert contrast(over(text, alpha, bar), over(text, alpha, ground)) >= 3, contrast(over(text, alpha, bar), over(text, alpha, ground))

        # A title holding markup is shown as its text.
        expect(marker(j, MARKUP_TITLE)).to_have_count(1)
        expect(chart(j).locator("img, b")).to_have_count(0)
        assert j.page.evaluate("window.activityInjected") is None

        # A pin is named by the plot's time and its short words (what a voice command says) and described by its full
        # text, with the date, without a title; the page passes the accessibility checks in both languages and themes.
        named = marker(j, ENGLISH_TITLE)
        name = named.get_attribute("aria-label")
        assert ENGLISH_TITLE in name and name.startswith(CLOCK[language]["09:19"]) and "2026" not in name, name
        assert ENGLISH_TITLE in described(named) and "2026" in described(named) and j.text("علامة") in described(named)
        expect(named).to_have_accessible_description(described(named))
        assert chart(j).locator(".activity-marker").evaluate_all("pins => pins.filter((pin) => pin.hasAttribute('title')).length") == 0
        assert_accessible(j.page)
        result["outcomes"] = ["chart drawn from the list's filters", "markers as pins, read on demand", theme]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_bar_narrows_the_list_to_exactly_its_logs_and_the_reset_restores_them(app, database, language):
    with review_session(app, language, "activity-chart-narrowing") as (j, manager, result):
        seed_spike_case(app, database, j)
        requests = activity_requests(j)
        open_chart(j)
        total = len(spike_rows())
        expect(list_count(j)).to_contain_text(count_text(j, total, "ITEM_FORMS"))
        # A page turn reloads the list only: the chart answers once per change of filters. Applying the same filters
        # again asks it again (the logs may have changed).
        asked = len(requests)
        assert asked == 1, requests
        j.click("button", "التالي", timeline(j))
        j.click("button", "السابق", timeline(j))
        assert len(requests) == asked, requests
        apply_filters(j)
        j.settle()
        assert len(requests) == asked + 1, requests

        chart(j).locator(".activity-bucket").nth(50).click()
        j.settle()
        start, end = timeline(j).locator("input[name=timeline_start]"), timeline(j).locator("input[name=timeline_end]")
        expect(start).to_have_value("2026-11-02T08:50")
        expect(end).to_have_value("2026-11-02T08:50")
        # The list holds exactly the bar's 22 logs: its period is the bar's own, to the microsecond, and the chart's head
        # says that period to the second while the fields show minutes.
        expect(list_count(j)).to_contain_text(count_text(j, SPIKE[50], "ITEM_FORMS"))
        expect(timeline(j).locator(".autopsy-timeline > li")).to_have_count(SPIKE[50])
        assert window_in_url(j) == ("2026-11-02T08:50:00.000000Z", "2026-11-02T08:50:59.999999Z"), j.page.url
        applied = chart(j).locator(".activity-applied")
        expect(applied).to_contain_text(f"{CLOCK[language]['08:50:00']} – {CLOCK[language]['08:50:59']} UTC")
        assert active(j) == f"head: {j.text('إعادة ضبط الفترة')}"
        # The narrowing is announced once, with the new count; an axis of one minute names it once.
        expect(status(j)).to_contain_text(count_text(j, SPIKE[50]))
        expect(summary(j)).to_contain_text(f"{CLOCK[language]['08:50']} UTC")
        expect(summary(j)).not_to_contain_text(f"{CLOCK[language]['08:50']} – ")
        # The one bar left is its period already: it says so, keeps its width and asks nothing, and focus stays where the
        # person is when they go on with the filters.
        only = chart(j).locator(".activity-bucket")
        expect(only).to_have_count(1)
        expect(only).to_have_attribute("aria-disabled", "true")
        # At most the widest bar the chart draws (48 px); the browser may lay it out a fraction of a pixel wider.
        assert chart(j).locator(".activity-bar").bounding_box()["width"] <= 48.5
        asked = len(requests)
        only.dispatch_event("click")
        only.press("Enter")
        j.settle()
        assert len(requests) == asked, requests
        expect(list_count(j)).to_contain_text(count_text(j, SPIKE[50], "ITEM_FORMS"))
        timeline(j).locator("select[name=timeline_severity]").select_option("high")
        apply_filters(j)
        j.settle()
        assert active(j) == f"filters: {j.text('تطبيق الفلاتر')}", active(j)
        timeline(j).locator("select[name=timeline_severity]").select_option("")
        apply_filters(j)
        j.settle()
        j.page.reload()
        j.settle()
        expect(list_count(j)).to_contain_text(count_text(j, SPIKE[50], "ITEM_FORMS"))
        expect(start).to_have_value("2026-11-02T08:50")
        expect(chart(j).locator(".activity-bar")).to_have_count(1)
        expect(chart(j).locator(".activity-applied")).to_be_visible()
        # A field edited to another minute drops the exact bound, and the line with it.
        end.fill("2026-11-02T09:00")
        apply_filters(j)
        j.settle()
        expect(chart(j).locator(".activity-applied")).to_have_count(0)

        j.click("button", "إعادة ضبط الفترة", chart(j))
        expect(start).to_have_value("")
        expect(end).to_have_value("")
        expect(list_count(j)).to_contain_text(count_text(j, total, "ITEM_FORMS"))
        expect(chart(j).locator(".activity-bar")).to_have_count(80)
        assert window_in_url(j) == (None, None), j.page.url
        assert active(j) == "bar"
        expect(status(j)).to_contain_text(count_text(j, total))
        expect(chart(j).get_by_role("button", name=j.text("إعادة ضبط الفترة"), exact=True)).to_have_count(0)
        result["outcomes"] = ["bar narrows to its exact period", "applied period shown", "inert single bar", "reset restores the full list"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["en", "ar"])
def test_the_bars_and_the_pins_are_one_keyboard_stop_each_that_read_out_and_narrow(app, database, language):
    with review_session(app, language, "activity-chart-keyboard") as (j, manager, result):
        seed_spike_case(app, database, j)
        open_chart(j)
        timeline(j).get_by_role("button", name=j.text("حفظ منظر البحث"), exact=True).focus()
        stops = []
        for _ in range(20):
            j.page.keyboard.press("Tab")
            stops.append(active(j))
            if stops[-1] == "outside" and "bar" in stops:
                break
        assert stops.count("bar") == 1 and stops.count("marker") == 1, stops
        assert "outside" in stops[stops.index("bar") :], stops
        # Leaving the bars returns the selection and the line under the plot to rest.
        expect(chart(j).locator(".activity-bucket.selected")).to_have_count(0)
        expect(readout(j)).to_have_text("")

        chart(j).locator('.activity-bucket[tabindex="0"]').focus()
        expect(readout(j)).to_contain_text(f"{CLOCK[language]['08:00']} UTC")
        expect(readout(j)).to_contain_text(count_text(j, 1))
        j.page.keyboard.press("ArrowRight")
        expect(readout(j)).to_contain_text(f"{CLOCK[language]['08:01']} UTC")
        expect(readout(j)).to_contain_text(count_text(j, 2))
        expect(chart(j).locator('.activity-bucket[tabindex="0"]')).to_have_count(1)
        # What focus already says is not said again by the status line.
        next_frames(j.page)
        assert status(j).text_content() == ""
        j.page.keyboard.press("End")
        expect(readout(j)).to_contain_text(f"{CLOCK[language]['09:19']} UTC")
        j.page.keyboard.press("Home")
        expect(readout(j)).to_contain_text(f"{CLOCK[language]['08:00']} UTC")
        for _ in range(50):
            j.page.keyboard.press("ArrowRight")
        expect(readout(j)).to_contain_text(f"{CLOCK[language]['08:50']} UTC")
        # The selected column is marked outside its bar (a cap and a foot in the text colour), the bar keeps its fill, and
        # the focus ring goes round the column.
        selected = chart(j).locator(".activity-bucket.selected")
        expect(selected).to_have_count(1)
        assert "inset" in selected.evaluate(WASH)[1]
        fills = chart(j).locator(".activity-bar").evaluate_all("bars => new Set(bars.map((bar) => getComputedStyle(bar).fill)).size")
        assert fills == 1
        assert selected.evaluate("element => getComputedStyle(element).outlineStyle") != "none"
        # The pins: one stop, arrows in time order (earlier to the left in both languages), Home and End; a focused pin is
        # read in the line under the plot and its column gets the wash alone, while no bar is selected.
        pins = chart(j).locator(".activity-marker")
        names = pins.evaluate_all("pins => pins.map((pin) => pin.getAttribute('aria-label'))")
        lefts = pins.evaluate_all("pins => pins.map((pin) => pin.querySelector('.activity-pin').getBoundingClientRect().left)")
        assert lefts == sorted(lefts), lefts
        chart(j).locator('.activity-marker[tabindex="0"]').focus()
        assert j.page.evaluate("document.activeElement.getAttribute('aria-label')") == names[0]
        j.page.keyboard.press("ArrowRight")
        assert j.page.evaluate("document.activeElement.getAttribute('aria-label')") == names[1]
        expect(chart(j).locator('.activity-marker[tabindex="0"]')).to_have_count(1)
        j.page.keyboard.press("End")
        assert j.page.evaluate("document.activeElement.getAttribute('aria-label')") == names[-1]
        j.page.keyboard.press("Home")
        assert j.page.evaluate("document.activeElement.getAttribute('aria-label')") == names[0]
        expect(readout(j)).to_contain_text(ARABIC_TITLE)
        expect(chart(j).locator(".activity-bucket.selected")).to_have_count(0)
        washed = chart(j).locator(".activity-bucket.marked")
        expect(washed).to_have_count(1)
        assert washed.evaluate(WASH)[1] == "none"
        # Focus stays on a pin when the canvas changes width.
        j.page.keyboard.press("ArrowRight")
        focused = j.page.evaluate("document.activeElement.getAttribute('aria-label')")
        j.page.set_viewport_size({"width": 1200, "height": 1000})
        next_frames(j.page)
        assert active(j) == "marker" and j.page.evaluate("document.activeElement.getAttribute('aria-label')") == focused
        j.page.set_viewport_size({"width": 1440, "height": 1000})
        next_frames(j.page)

        chart(j).locator(".activity-bucket").nth(50).focus()
        j.page.keyboard.press("Enter")
        j.settle()
        expect(list_count(j)).to_contain_text(count_text(j, SPIKE[50], "ITEM_FORMS"))
        assert active(j) == f"head: {j.text('إعادة ضبط الفترة')}"
        j.page.keyboard.press("Enter")
        j.settle()
        expect(list_count(j)).to_contain_text(count_text(j, len(spike_rows()), "ITEM_FORMS"))
        assert active(j) == "bar"
        result["outcomes"] = ["one tab stop for bars and one for pins", "arrows, Home and End", "Enter narrows, focus on reset, then on the first bar"]


@pytest.mark.e2e
def test_the_frame_keeps_one_height_and_a_short_box_says_why_nothing_is_drawn(app, database):
    with review_session(app, "ar", "activity-chart-states") as (j, manager, result):
        cases = {
            name: new_case(j, f"Activity {name} case", rows)
            for name, rows in (
                ("single", [{"title": "Single gateway login", "timestamp": "2026-11-02T09:10:20Z", "hostname": "GW-01"}]),
                ("unknown", [{"title": "Unstamped gateway record one", "hostname": "GW-01"}, {"title": "Unstamped gateway record two", "hostname": "GW-01"}]),
                (
                    "future",
                    [{"title": "Stamped ahead one", "timestamp": "2099-01-01T00:00:00Z"}, {"title": "Stamped ahead two", "timestamp": "2099-02-01T00:00:00Z"}],
                ),
                ("mixed", [{"title": "Unstamped gateway record"}, {"title": "Stamped ahead", "timestamp": "2099-01-01T00:00:00Z"}]),
                ("spike", [*rows_over(START, timedelta(minutes=1), 400, "Burst"), {"title": "Lone record", "timestamp": "2026-11-02T08:20:00Z"}]),
            )
        }
        # A single log: thirty minute bars around it, one of them drawn, a scale topped at one. The case's creation lies
        # outside the axis, so no marker is drawn: no legend, no track, no guide, and the bars start at the frame's top.
        open_chart(j, cases["single"])
        expect(chart(j).locator(".activity-bucket")).to_have_count(30)
        expect(chart(j).locator(".activity-bar")).to_have_count(1)
        expect(chart(j).locator(".activity-y-axis > span:not(.activity-y-sizer)")).to_have_text(["1", "0"])
        expect(summary(j)).to_contain_text(count_text(j, 1))
        expect(chart(j).locator(".activity-legend")).to_have_count(0)
        expect(chart(j).locator(".activity-marker-rail, .activity-marker, .activity-marker-line")).to_have_count(0)
        assert frame_height(j) == pytest.approx(FRAME["bare"], abs=0.5)
        assert chart(j).locator(".activity-buckets").bounding_box()["height"] == pytest.approx(160, abs=0.5)
        assert chart(j).locator(".activity-buckets").bounding_box()["y"] == pytest.approx(chart(j).locator(".activity-frame").bounding_box()["y"], abs=0.5)
        # The hover wash (drawn by the column's ::before) is the only motion, and reduced motion stops it.
        bucket = chart(j).locator(".activity-bucket").first
        motion = "element => getComputedStyle(element, '::before').transitionDuration"
        assert bucket.evaluate(motion) != "0s"
        j.page.emulate_media(reduced_motion="reduce")
        assert bucket.evaluate(motion) == "0s"
        j.page.emulate_media(reduced_motion="no-preference")
        # A period with no logs: the frame keeps its height and says so on a backing of its own, with the reset at hand;
        # the summary says no logs rather than zero, with no "all logs" after it, and so does an empty column.
        timeline(j).locator("input[name=timeline_start]").fill("2026-11-03T00:00")
        timeline(j).locator("input[name=timeline_end]").fill("2026-11-03T01:00")
        apply_filters(j)
        j.settle()
        state = chart(j).locator(".activity-state")
        expect(state).to_have_text(j.text("لا سجلات في هذه الفترة"))
        assert state.locator("span").evaluate("element => getComputedStyle(element).backgroundColor") not in ("rgba(0, 0, 0, 0)", "transparent")
        expect(chart(j).locator(".activity-bar")).to_have_count(0)
        expect(summary(j)).to_contain_text(j.text("لا سجلات"))
        expect(summary(j)).not_to_contain_text(j.text("كل السجلات"))
        chart(j).locator(".activity-bucket").nth(5).hover()
        expect(readout(j)).to_contain_text(j.text("لا سجلات"))
        expect(chart(j).get_by_role("button", name=j.text("إعادة ضبط الفترة"), exact=True)).to_be_visible()
        assert frame_height(j) == pytest.approx(FRAME["bare"], abs=0.5)
        # Nothing drawable: three causes, three sentences in a short box, and with nothing plotted there is no line under
        # the plot. Where the box's sentence already says why (every log without a verified time, every log in the future)
        # no note says it again; where the causes are mixed the notes give the count of each.
        for name, sentence, notes in (
            ("unknown", "لا يوجد سجل بوقت حدث متحقق منه؛ لا شيء يُرسم", 0),
            ("future", "كل السجلات المطابقة بطابع زمني مستقبلي؛ لا شيء يُرسم", 0),
            ("mixed", "لا سجل مطابق بوقت حدث متحقق منه وغير مستقبلي؛ لا شيء يُرسم", 2),
        ):
            open_chart(j, cases[name])
            expect(chart(j).locator(".activity-state")).to_have_text(j.text(sentence))
            expect(chart(j).locator(".activity-notes > li")).to_have_count(notes)
            expect(summary(j)).to_contain_text(count_text(j, 2))
            expect(chart(j).locator(".activity-bucket")).to_have_count(0)
            expect(readout(j)).to_have_text("")
            expect(chart(j).locator(".activity-readout")).to_be_hidden()
            expect(chart(j).locator(".activity-legend, .activity-marker-rail")).to_have_count(0)
            assert frame_height(j) == pytest.approx(FRAME["short"], abs=0.5)
        expect(chart(j).locator(".activity-notes > li").first).to_have_text(unknown_note(j, 1))
        # One log beside a burst of 400 is still drawn three pixels tall.
        open_chart(j, cases["spike"])
        heights = chart(j).locator(".activity-bar").evaluate_all("bars => bars.map((bar) => bar.getBoundingClientRect().height)")
        assert min(heights) >= 2.9 and max(heights) > 100, heights
        result["outcomes"] = ["single log", "empty period", "unknown, future and both", "reduced motion", "a lone log stays visible"]


@pytest.mark.e2e
def test_a_slow_failed_refused_or_stale_answer_is_said_and_never_drawn_over_a_newer_one(app, database):
    with review_session(app, "en", "activity-chart-requests") as (j, manager, result):
        seed_spike_case(app, database, j)
        total = len(spike_rows())
        high = sum(SPIKE.values())
        low = total - high - 1
        keep_request_interception(j.page)
        held = []

        def hold_high(route):
            if "severity=high" in route.request.url:
                held.append(route)
            else:
                route.continue_()

        j.page.route("**/timeline/activity*", hold_high)
        open_chart(j)
        # A slow answer: the old plot stays at its height, dimmed and still, and after a moment the frame says it is
        # loading; the list beside it is not held up.
        height = frame_height(j)
        severity = timeline(j).locator("select[name=timeline_severity]")
        severity.select_option("high")
        apply_filters(j)
        expect(chart(j)).to_have_class(re.compile(r"\bpending\b"))
        expect(chart(j).locator(".activity-frame")).to_have_attribute("aria-busy", "true")
        expect(chart(j).locator(".activity-state.activity-loading")).to_have_text(j.text("جارٍ التحميل…"))
        assert frame_height(j) == pytest.approx(height, abs=0.5)
        expect(list_count(j)).to_contain_text(count_text(j, high, "ITEM_FORMS"))
        # The figures that describe the old plot (the summary, the notes, the legend) are dimmed with it: the list beside
        # them already shows the new filters' logs.
        opacity = "element => getComputedStyle(element).opacity"
        described_parts = (summary(j), chart(j).locator(".activity-notes"), chart(j).locator(".activity-legend"))
        assert [part.evaluate(opacity) for part in described_parts] == ["0.5", "0.5", "0.5"]
        # A second change answered first: the late answer to the first is dropped.
        severity.select_option("low")
        apply_filters(j)
        expect(summary(j)).to_contain_text(count_text(j, low))
        assert len(held) == 1
        with j.page.expect_response(lambda response: "severity=high" in response.url):
            held[0].continue_()
        next_frames(j.page)
        expect(summary(j)).to_contain_text(count_text(j, low))
        expect(chart(j)).not_to_have_class(re.compile(r"\bpending\b"))
        # (The low-severity logs all have a verified time: no note is left to dim.)
        expect(chart(j).locator(".activity-notes")).to_have_count(0)
        assert [part.evaluate(opacity) for part in (summary(j), chart(j).locator(".activity-legend"))] == ["1", "1"]
        j.page.unroute("**/timeline/activity*", hold_high)
        # The list beside it keeps the newest filters too: its late answer to an older request is dropped, with the link.
        list_requests = re.compile(r"/timeline\?")
        held.clear()

        def hold_high_list(route):
            if "severity=high" in route.request.url:
                held.append(route)
            else:
                route.continue_()

        j.page.route(list_requests, hold_high_list)
        severity.select_option("high")
        apply_filters(j)
        expect(summary(j)).to_contain_text(count_text(j, high))
        severity.select_option("low")
        apply_filters(j)
        expect(list_count(j)).to_contain_text(count_text(j, low, "ITEM_FORMS"))
        assert len(held) == 1
        with j.page.expect_response(lambda response: "severity=high" in response.url):
            held[0].continue_()
        next_frames(j.page)
        expect(list_count(j)).to_contain_text(count_text(j, low, "ITEM_FORMS"))
        assert "timeline_severity=low" in j.page.url, j.page.url
        j.page.unroute(list_requests, hold_high_list)

        # A failed request: said in the frame and announced, with a retry that asks again with the same filters.
        j.page.route("**/timeline/activity*", lambda route: route.abort())
        severity.select_option("")
        apply_filters(j)
        j.settle()
        failure = chart(j).locator(".activity-state")
        expect(failure).to_contain_text(j.text("تعذر تحميل مخطط النشاط"))
        expect(status(j)).to_have_text(j.text("تعذر تحميل مخطط النشاط"))
        j.page.unroute("**/timeline/activity*")
        failure.get_by_role("button", name=j.text("إعادة المحاولة"), exact=True).click()
        j.settle()
        expect(chart(j).locator(".activity-bar")).to_have_count(80)
        # Failing after a bar was pressed, focus goes to the retry rather than to the page.
        j.page.route("**/timeline/activity*", lambda route: route.abort())
        chart(j).locator(".activity-bucket").nth(50).click()
        j.settle()
        assert active(j) == f"state: {j.text('إعادة المحاولة')}", active(j)
        j.page.unroute("**/timeline/activity*")
        # A refusal the route sends is said in the server's words, in the catalogue's English (never the general fallback,
        # which asks to try again), without a retry.
        refusal = {"error": {"code": "BATCH_SCOPE_REQUIRED", "message": "الخط الشامل يحتاج نطاق القضية الكامل؛ استخدم خط السجلات المصرح بها"}}
        j.page.route("**/timeline/activity*", lambda route: route.fulfill(status=403, content_type="application/json", body=json.dumps(refusal)))
        open_chart(j)
        expect(chart(j).locator(".activity-state")).to_have_text("The full timeline needs access to the whole case; use the timeline of authorized logs")
        expect(chart(j).get_by_role("button", name=j.text("إعادة المحاولة"), exact=True)).to_have_count(0)
        j.page.unroute("**/timeline/activity*")
        # An answer the page cannot draw is a failure with a retry, not a half-replaced chart.
        broken = {
            "state": "ready",
            "scope": "logs",
            "total": 1,
            "logs_total": 1,
            "bucket": {"unit": "minute", "seconds": 60},
            "axis": {"start": "2026-11-02T08:00:00.000000Z", "end": "2026-11-02T08:29:59.999999Z"},
            "buckets": None,
            "markers": [],
            "markers_omitted": {},
            "not_drawn": {},
        }
        j.page.route("**/timeline/activity*", lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps(broken)))
        open_chart(j)
        expect(chart(j).locator(".activity-state")).to_contain_text(j.text("تعذر تحميل مخطط النشاط"))
        expect(chart(j).get_by_role("button", name=j.text("إعادة المحاولة"), exact=True)).to_be_visible()
        j.page.unroute("**/timeline/activity*")
        # A bar pressed, then other filters applied before the bar's answer came: only the answer to the bar's own request
        # may move focus, and that answer is dropped as stale, so focus stays in the filters.
        open_chart(j)
        held.clear()

        def hold_first(route):
            if held:
                route.continue_()
            else:
                held.append(route)

        j.page.route("**/timeline/activity*", hold_first)
        chart(j).locator(".activity-bucket").nth(50).click()
        for _ in range(100):
            if held:
                break
            j.page.wait_for_timeout(50)
        assert len(held) == 1
        severity.select_option("high")
        apply_filters(j)
        expect(chart(j).locator(".activity-bar")).to_have_count(1)
        expect(chart(j)).not_to_have_class(re.compile(r"\bpending\b"))
        with j.page.expect_response(lambda response: "/timeline/activity" in response.url):
            held[0].continue_()
        next_frames(j.page)
        assert active(j) == f"filters: {j.text('تطبيق الفلاتر')}", active(j)
        j.page.unroute("**/timeline/activity*", hold_first)
        result["outcomes"] = ["loading said", "stale answer dropped", "failure and retry", "refusal", "drawing error", "focus moved only by its own answer"]


@pytest.mark.e2e
@pytest.mark.parametrize("width", [1440, 375])
def test_close_markers_join_one_pin_and_an_alert_beside_the_detection_is_named_with_it(app, database, width):
    with review_session(app, "en", f"activity-chart-close-{width}") as (j, manager, result):
        case_id = new_case(j, "Activity dense alerts", rows_over(START, timedelta(minutes=79), 160))
        # Sixty alerts (the most the chart keeps of one kind): 59 over 25 minutes and one 20 seconds before the detection.
        alerts = [START + timedelta(minutes=5, seconds=25 * index) for index in range(59)]
        for moment in alerts:
            add_alert(database, case_id, moment)
        beside = START + timedelta(minutes=50, seconds=-20)
        rule = add_alert(database, case_id, beside)
        start_clock(j, case_id, START + timedelta(minutes=50))
        j.page.set_viewport_size({"width": width, "height": 1000})
        open_chart(j, case_id)
        drawn = drawn_markers(call(j, f"/api/cases/{case_id}/timeline/activity?scope=logs&q="))
        # Alerts over 25 minutes of an 80-minute axis: no two pins overlap, and each pin of ordinary markers runs from 4
        # pixels before its first member to 4 after its last (a lone marker's dot included).
        assert chart(j).evaluate(PIN_OVERLAPS) == []
        geometry = chart(j).evaluate(
            """(chart, data) => {
              const canvas = chart.querySelector(".activity-canvas").getBoundingClientRect();
              const x = (seconds) => canvas.left + (seconds / data.span) * canvas.width;
              const alerts = data.alerts.map(x);
              const pins = [...chart.querySelectorAll(".activity-marker:not(.emphasis) .activity-pin")].map((pin) => {
                const box = pin.getBoundingClientRect();
                const members = alerts.filter((at) => at >= box.left - 0.5 && at <= box.right + 0.5);
                return { left: box.left, right: box.right, first: Math.min(...members), last: Math.max(...members), count: members.length };
              });
              const beside = x(data.beside);
              return { pins, besideCovered: pins.some((pin) => beside >= pin.left - 0.5 && beside <= pin.right + 0.5) };
            }""",
            {"span": 80 * 60, "alerts": [(moment - START).total_seconds() for moment in alerts], "beside": (beside - START).total_seconds()},
        )
        assert geometry["pins"], geometry
        for pin in geometry["pins"]:
            assert pin["count"] >= 1 and abs(pin["left"] - (pin["first"] - 4)) <= 1 and abs(pin["right"] - (pin["last"] + 4)) <= 1, pin
        # The alert 20 seconds before the detection has no pin of its own: the detection keeps its diamond and names it,
        # in its accessible name and in the line under the plot. Every marker inside the axis is a pin's member or attached.
        emphasised = chart(j).locator(".activity-marker.emphasis")
        expect(emphasised).to_have_count(1)
        assert not geometry["besideCovered"], geometry
        name = emphasised.get_attribute("aria-label")
        assert name.startswith(f"{CLOCK['en']['08:50']} {j.text('الاكتشاف؛ بدء المهل')}") and name.endswith("; 1 marker"), name
        own = sum(pin["count"] for pin in geometry["pins"])
        assert own + 1 + 1 == len(drawn), (geometry, len(drawn))
        # The legend adds up to what is drawn: the detection's entry says one marker is attached to its diamond, and the
        # other markers' figure counts only the markers with a pin of their own.
        expect(legend(j).first).to_contain_text(j.text("{0} معها").replace("{0}", count_text(j, 1, "MARKER_FORMS")))
        expect(legend(j).nth(1).locator("strong")).to_have_text(str(own))
        assert legend(j).locator("strong, bdi, span").evaluate_all(CUT_TEXT) == []
        # On a phone the detection's entry is wider than the card: it wraps between its parts, each part whole on one
        # line, and no separator is left at the end of a line.
        next_frames(j.page)
        assert legend(j).locator("strong, bdi, span").evaluate_all(TWO_LINES) == []
        assert chart(j).evaluate(WRAPPED_SEPARATORS) == []
        # Its later line starts under its words, not under its key (so it does not read as an entry without a key).
        lines = legend(j).first.evaluate(
            """li => {
              const parts = [...li.children].filter((part) => !part.classList.contains("activity-key")).map((part) => part.getBoundingClientRect());
              const later = parts.filter((part) => part.top >= parts[0].bottom - 1);
              return { key: li.querySelector(".activity-key").getBoundingClientRect().left, words: parts[0].left, later: later.map((part) => part.left) };
            }"""
        )
        if width < 700:
            assert lines["later"] and min(lines["later"]) == pytest.approx(lines["words"], abs=1) and lines["key"] < lines["words"] - 8, lines
        assert chart(j).evaluate(PAST_THE_CARD) == []
        emphasised.hover()
        expect(readout(j)).to_contain_text(j.text("اكتشاف الحادثة؛ بدء عد المهل التنظيمية"))
        expect(readout(j)).to_contain_text(j.text("تنبيه"))
        expect(readout(j)).to_contain_text(rule)
        assert inside(chart(j).locator(".activity-readout").bounding_box(), chart(j).bounding_box())
        # A group is read with its count, its first and last time and its first three members, the rest left to the list.
        group = chart(j).locator(".activity-marker:not(.emphasis)").first
        group.hover()
        rows = readout(j).locator(":scope > *")
        expect(rows.first).to_contain_text(j.page.evaluate("n => countText(n, MARKER_FORMS)", geometry["pins"][0]["count"]))
        expect(rows).to_have_count(5)
        expect(rows.last).to_have_text(j.text("والبقية في قائمة محطات القضية"))
        # A second read of fewer rows, the line at rest, then the group again: the list under the card stays where the
        # first read put it, since the line keeps the tallest height it reached for this answer.
        below = "list => list.getBoundingClientRect().top + window.scrollY"
        logs = timeline(j).locator(".autopsy-timeline")
        place = logs.evaluate(below)
        emphasised.hover()
        expect(readout(j).locator(":scope > *")).to_have_count(2)
        assert logs.evaluate(below) == pytest.approx(place, abs=0.5)
        j.page.mouse.move(2, 2)
        expect(readout(j)).to_have_text("")
        assert logs.evaluate(below) == pytest.approx(place, abs=0.5)
        group.hover()
        expect(rows).to_have_count(5)
        assert logs.evaluate(below) == pytest.approx(place, abs=0.5)
        # Its columns are washed side by side, each part of the band once, at any column width.
        drawn_washes = "columns => columns.map((column) => [column.getBoundingClientRect().left, parseFloat(getComputedStyle(column, '::before').width)])"
        washes = chart(j).locator(".activity-bucket.marked").evaluate_all(drawn_washes)
        assert len(washes) > 1, washes
        assert all(abs(left + width - following) <= 0.5 for (left, width), (following, _) in zip(washes, washes[1:], strict=False)), washes
        result["outcomes"] = ["pins never overlap", "capsules bound by their members", "alert attached to the detection", "group read on demand"]


@pytest.mark.e2e
def test_the_markers_kept_are_the_ones_inside_the_period_and_the_rest_are_counted(app, database):
    with review_session(app, "en", "activity-chart-marker-caps") as (j, manager, result):
        case_id = new_case(j, "Activity many alerts", rows_over(START, timedelta(minutes=79), 80))
        for index in range(70):
            add_alert(database, case_id, START + timedelta(minutes=index, seconds=30))
        open_chart(j, case_id)
        # Seventy alerts inside the axis, sixty kept: the note above the frame says ten more lie inside the period.
        note = chart(j).locator(".activity-notes > li").filter(has_text=j.text("محطات لاحقة داخل فترة المخطط لم تُرسم؛ ضيّق الفترة لرسمها"))
        expect(note).to_contain_text(j.page.evaluate("n => countText(n, ALERT_FORMS)", 10))
        last = chart(j).locator(".activity-marker-list > li").last
        expect(last).to_contain_text(j.text("محطات أخرى غير معروضة"))
        expect(last).to_contain_text(j.page.evaluate("n => countText(n, ALERT_FORMS)", 10))
        assert chart(j).evaluate(PIN_OVERLAPS) == []
        # A bookmark a minute on top: the pins still never overlap, the legend counts every marker drawn, and the frame
        # keeps its height.
        for minute in range(40, 80):
            bookmark(j, case_id, START + timedelta(minutes=minute), f"Mass bookmark {minute}")
        open_chart(j, case_id)
        assert chart(j).evaluate(PIN_OVERLAPS) == []
        drawn = drawn_markers(call(j, f"/api/cases/{case_id}/timeline/activity?scope=logs&q="))
        expect(legend(j)).to_have_text([f"{j.text('محطات على المخطط')} {len(drawn)}"])
        assert frame_height(j) == pytest.approx(FRAME["marked"], abs=0.5)
        # Narrowed to a late stretch, the alerts inside it are the ones kept and drawn.
        open_chart(j, case_id, "timeline_scope=logs&timeline_start=2026-11-02T09:05:00Z&timeline_end=2026-11-02T09:09:59Z")
        entries = chart(j).locator(".activity-marker-list > li").filter(has_text="09:05")
        expect(entries.filter(has_text=j.text("تنبيه"))).to_have_count(1)
        expect(entries.filter(has_text=j.text("خارج فترة المخطط"))).to_have_count(0)
        expect(chart(j).locator(".activity-notes > li").filter(has_text=j.text("محطات لاحقة داخل فترة المخطط لم تُرسم؛ ضيّق الفترة لرسمها"))).to_have_count(0)
        result["outcomes"] = ["inside markers kept first", "left-out markers counted", "pins never overlap"]


# Each rung of the ladder: a span that draws in it, and the ticks expected at 1440 pixels (English).
RUNGS = [
    ("minute", datetime(2026, 10, 31, 23, 20, tzinfo=UTC), timedelta(minutes=90), ["23:30/31 Oct", "23:45", "00:00/1 Nov", "00:15", "00:30", "00:45"]),
    ("five_minutes", datetime(2026, 10, 31, 21, 0, tzinfo=UTC), timedelta(hours=6), ["21:00/31 Oct", "22:00", "23:00", "00:00/1 Nov", "01:00", "02:00"]),
    ("quarter_hour", datetime(2026, 10, 31, 14, 0, tzinfo=UTC), timedelta(hours=20), ["18:00/31 Oct", "00:00/1 Nov", "06:00"]),
    ("hour", datetime(2026, 10, 30, 6, 0, tzinfo=UTC), timedelta(days=2), ["12:00/30 Oct", "00:00/31 Oct", "12:00", "00:00/1 Nov"]),
    (
        "six_hours",
        datetime(2026, 10, 20, 0, 0, tzinfo=UTC),
        timedelta(days=12),
        ["00:00/20 Oct", "00:00/22 Oct", "00:00/24 Oct", "00:00/26 Oct", "00:00/28 Oct", "00:00/30 Oct"],
    ),
    ("day", datetime(2026, 9, 1, 0, 0, tzinfo=UTC), timedelta(days=60), ["14 Sept/2026", "28 Sept", "12 Oct", "26 Oct"]),
    ("week", datetime(2025, 11, 1, 0, 0, tzinfo=UTC), timedelta(days=365), ["27 Oct/2025", "26 Jan/2026", "27 Apr", "27 Jul", "26 Oct"]),
    ("month", datetime(2021, 11, 1, 0, 0, tzinfo=UTC), timedelta(days=5 * 365), ["Jan 2022", "Jan 2023", "Jan 2024", "Jan 2025", "Jan 2026"]),
    ("year", datetime(1996, 6, 1, 0, 0, tzinfo=UTC), timedelta(days=30 * 365), ["2000", "2005", "2010", "2015", "2020", "2025"]),
]


@pytest.mark.e2e
def test_every_rung_of_the_axis_ticks_on_round_times_and_says_its_ranges_once(app, database):
    with review_session(app, "en", "activity-chart-rungs") as (j, manager, result):
        seen = {}
        for unit, begin, span, _expected in RUNGS:
            case_id = new_case(j, f"Activity {unit}", rows_over(begin, span, 48))
            open_chart(j, case_id)
            answer = call(j, f"/api/cases/{case_id}/timeline/activity?scope=logs&q=")
            assert answer["bucket"]["unit"] == unit, (unit, answer["bucket"])
            seen[unit] = ticks(j)
            chart(j).locator(".activity-bucket").nth(3).focus()
            seen[unit + " readout"] = readout(j).inner_text()
            seen[unit + " summary"] = summary(j).inner_text()
        assert {unit: seen[unit] for unit, *_ in RUNGS} == {unit: expected for unit, _, _, expected in RUNGS}
        # Ranges: a time range carries UTC once at its end; a date range carries "(UTC)" once, both ends with their year.
        assert seen["five_minutes readout"].startswith("31 Oct 2026, 21:15 – 21:19 UTC"), seen["five_minutes readout"]
        assert seen["day readout"].startswith("4 Sept 2026 (UTC)"), seen["day readout"]
        assert seen["week readout"].startswith("17 Nov 2025 – 23 Nov 2025 (UTC)"), seen["week readout"]
        assert seen["month readout"].startswith("Feb 2022 (UTC)") and seen["year readout"].startswith("1999 (UTC)"), seen
        assert "1 Sept 2026 – 30 Oct 2026 (UTC)" in seen["day summary"] and seen["day summary"].count("UTC") == 1, seen["day summary"]
        result["outcomes"] = ["round ticks on every rung", "ranges with UTC once"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_far_stamps_leave_a_dense_part_to_narrow_to(app, database, language):
    with review_session(app, language, "activity-chart-dense-part") as (j, manager, result):
        case_id = new_case(
            j, "Activity far stamps", [{"title": "Epoch stamp", "timestamp": "1970-01-01T00:00:00Z"}, *rows_over(START, timedelta(minutes=40), 40)]
        )
        # On a phone, where the note and the applied period wrap, a line breaks between words or after a period's dash,
        # never inside a moment.
        j.page.set_viewport_size({"width": 375, "height": 1000})
        open_chart(j, case_id)
        expect(chart(j).locator("h3")).to_have_text(j.text("السجلات في السنة"))
        # The narrow axis of years keeps a scale: more than one tick, since three fit (1980, 2000, 2020).
        assert ticks(j) == ["1980", "2000", "2020"], ticks(j)
        note = chart(j).locator(".activity-notes > li").first
        expect(note).to_contain_text("40")
        next_frames(j.page)
        assert chart(j).evaluate(BROKEN_MOMENTS) == []
        note.get_by_role("button", name=j.text("حصر الفترة في هذا الجزء"), exact=True).click()
        j.settle()
        expect(chart(j).locator("h3")).to_have_text(j.text("السجلات في الدقيقة"))
        expect(list_count(j)).to_contain_text(count_text(j, 40, "ITEM_FORMS"))
        expect(chart(j).locator(".activity-applied")).to_be_visible()
        assert active(j) == f"head: {j.text('إعادة ضبط الفترة')}"
        next_frames(j.page)
        assert chart(j).evaluate(BROKEN_MOMENTS) == []
        result["outcomes"] = ["dense part offered", "narrowed to it"]


@pytest.mark.e2e
def test_a_saved_view_keeps_the_exact_period_and_a_new_bookmark_is_marked(app, database):
    with review_session(app, "en", "activity-chart-views") as (j, manager, result):
        seed_spike_case(app, database, j)
        open_chart(j)
        requests = activity_requests(j)
        timeline(j).locator("input[name=timeline_q]").fill("outbound ")
        apply_filters(j)
        j.settle()
        # The search is trimmed as the server trims it: in the chart's request and in the link.
        assert parse_qs(urlparse(requests[-1]).query)["q"] == ["outbound"], requests
        assert parse_qs(urlparse(j.page.url).query)["timeline_q"] == ["outbound"], j.page.url
        chart(j).locator(".activity-bucket").nth(50).click()
        j.settle()
        j.click("button", "حفظ منظر البحث", timeline(j))
        dialog = j.page.get_by_role("dialog")
        dialog.locator("input[name=title]").fill("Spike minute")
        j.click("button", "حفظ", dialog)
        expect(dialog).not_to_be_visible()
        views = call(j, f"/api/cases/{j.case_id}/records?kind=timeline_view&limit=25")["items"]
        saved = next(view["payload"] for view in views if view["payload"]["title"] == "Spike minute")
        assert (saved["query"], datetime.fromisoformat(saved["start"]), datetime.fromisoformat(saved["end"])) == (
            "outbound",
            START + timedelta(minutes=50),
            START + timedelta(minutes=51, microseconds=-1),
        ), saved
        # Opened from its link, the view draws the same exact period and says it.
        open_chart(j, query="timeline_scope=logs&timeline_q=outbound&timeline_start=2026-11-02T08:50:00.000000Z&timeline_end=2026-11-02T08:50:59.999999Z")
        expect(chart(j).locator(".activity-applied")).to_contain_text("08:50:00 – 08:50:59 UTC")
        expect(chart(j).locator(".activity-bar")).to_have_count(1)
        # A bookmark added from a row of the list is marked on the chart at once.
        before = chart(j).locator(".activity-marker-list > li").count()
        row = timeline(j).locator(".autopsy-timeline > li").first
        j.click("button", "إضافة علامة", row)
        dialog = j.page.get_by_role("dialog")
        dialog.locator("input[name=title]").fill("Spike bookmark")
        j.click("button", "حفظ", dialog)
        expect(dialog).not_to_be_visible()
        j.settle()
        expect(chart(j).locator(".activity-marker-list > li")).to_have_count(before + 1)
        # On the detection's moment, it is attached to the detection's pin and named in its description.
        texts = [described(pin) for pin in chart(j).locator(".activity-marker").all()]
        assert sum("Spike bookmark" in text for text in texts) == 1, texts
        result["outcomes"] = ["saved view keeps exact bounds and trimmed words", "bookmark marked at once"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["en", "ar"])
def test_a_capped_search_makes_one_claim_and_large_counts_are_written_short(app, database, monkeypatch, language):
    with review_session(app, language, "activity-chart-capped") as (j, manager, result):
        seed_spike_case(app, database, j)
        monkeypatch.setattr(autopsy_ingestion, "SEARCH_COUNT_LIMIT", 5)
        open_chart(j, query="timeline_scope=logs&timeline_q=outbound")
        expect(summary(j)).to_contain_text(j.page.evaluate("() => SOCifyLocale.text('أكثر من {0} سجل').replace('{0}', '5')"))
        expect(chart(j).locator(".activity-state")).to_contain_text(
            j.page.evaluate("() => SOCifyLocale.text('يطابق البحث أكثر من {0} سجل؛ ضيّق البحث أو الفترة أو الخطورة لرسم المخطط').replace('{0}', '5')")
        )
        expect(readout(j)).to_have_text("")
        monkeypatch.undo()
        # Twenty thousand logs in one minute: the scale is written short, so its column stays narrow.
        case_id = new_case(j, "Activity large counts")
        analyst = database.execute("SELECT id FROM users WHERE role = 'analyst' ORDER BY id LIMIT 1").fetchone()[0]
        database.executemany(
            "INSERT INTO security_events(event_id,source,severity,category,title,event_time,ingested_at,normalized_fields,owner_case_id) VALUES (?,?,?,?,?,?,?,?,?)",
            [
                (
                    f"activity-large-{index}",
                    "test-corpus",
                    "low",
                    "network",
                    f"Large observation {index}",
                    stamp(START + timedelta(seconds=index % 60)),
                    "2026-11-03T00:00:00Z",
                    '{"event_time_known": true}',
                    case_id,
                )
                for index in range(20000)
            ],
        )
        database.execute(
            "INSERT INTO case_events(case_id,event_id,attached_by,attached_at) SELECT ?,id,?,? FROM security_events WHERE owner_case_id=?",
            (case_id, analyst, "2026-11-03T00:00:00Z", case_id),
        )
        database.commit()
        open_chart(j, case_id)
        top = chart(j).locator(".activity-y-axis > span:not(.activity-y-sizer)").first
        if language == "en":
            expect(top).to_have_text("20K")
        else:
            # In Arabic the number comes first, at the right of its word ("20 ألف"), although the plot runs left to right.
            parts = top.evaluate(NUMBER_AND_WORD)
            assert parts["number"] and parts["word"], parts
            assert parts["number"][0] >= parts["word"][1] - 0.5, parts
        result["outcomes"] = ["one claim when capped", "short scale numbers"]


@pytest.mark.e2e
def test_a_rule_name_or_a_target_holding_markup_or_direction_controls_is_shown_as_its_text(app, database):
    with review_session(app, "en", "activity-chart-markup") as (j, manager, result):
        rule = '<img src=x onerror="window.activityInjected=1">\u202eProxy rule'
        target = '<b>FIN</b>\u202e-WS-07<img src=x onerror="window.activityInjected=2">'
        case_id = new_case(j, "Activity markup", rows_over(START, timedelta(minutes=79), 80))
        add_alert(database, case_id, START + timedelta(minutes=20), rule)
        add_confirmed_containment(app, database, case_id, START + timedelta(minutes=60), target=target)
        add_confirmed_containment(app, database, case_id, START + timedelta(minutes=70), target="FIN-WS-09")
        # An action under the name of an inherited property (the database admits none today; the page must not rely on
        # it) is named as written, never by what it inherits.
        keep_request_interception(j.page)

        def inherited(route):
            response = route.fetch()
            body = response.json()
            for item in body["markers"]:
                if item.get("target") == "FIN-WS-09":
                    item["action"] = "constructor"
            route.fulfill(response=response, json=body)

        j.page.route("**/timeline/activity*", inherited)
        open_chart(j, case_id)
        expect(chart(j)).not_to_contain_text("[object Object]")
        expect(chart(j).locator(".activity-marker-list > li").filter(has_text="FIN-WS-09")).to_contain_text("constructor")
        # The words are text in the pin's name and description, the line under the plot and the list; nothing is parsed.
        # The direction control is shown in its escaped form, as everywhere user text is shown.
        for value, words in ((rule, "Proxy rule"), (target, "FIN</b>")):
            shown = value.replace("\u202e", "\\u202e")
            pin = marker(j, words)
            expect(pin).to_have_count(1)
            assert shown in described(pin), described(pin)
            pin.hover()
            expect(readout(j)).to_contain_text(shown)
            # Each part of the line is its own isolate, so the words around it keep their order.
            isolated = "parts => parts.length > 1 && parts.every((part) => getComputedStyle(part).unicodeBidi === 'isolate')"
            assert readout(j).locator("bdi, time").evaluate_all(isolated)
            expect(chart(j).locator(".activity-marker-list > li").filter(has_text=shown)).to_have_count(1)
        expect(chart(j).locator("img, b")).to_have_count(0)
        assert j.page.evaluate("window.activityInjected") is None
        result["outcomes"] = ["rule name as text", "target as text", "inherited names not called"]


@pytest.mark.e2e
def test_a_marker_in_a_column_cut_by_the_period_stands_at_its_own_moment(app, database):
    with review_session(app, "en", "activity-chart-cut-column") as (j, manager, result):
        moment = START + timedelta(seconds=45)
        case_id = new_case(j, "Activity cut column", [*rows_over(START, timedelta(minutes=59), 60), {"title": "Cut column log", "timestamp": stamp(moment)}])
        bookmark(j, case_id, moment, "Cut column bookmark")
        # The period starts half way into the first minute: that column is drawn whole, so the bookmark three quarters
        # into the minute stands three quarters into it, not half way through the part the period keeps.
        open_chart(j, case_id, "timeline_scope=logs&timeline_start=2026-11-02T08:00:30Z&timeline_end=2026-11-02T08:59:59Z")
        expect(chart(j).locator(".activity-bucket")).to_have_count(60)
        canvas = chart(j).locator(".activity-canvas").bounding_box()
        pin = chart(j).locator(".activity-pin").first.bounding_box()
        assert abs(pin["x"] + pin["width"] / 2 - canvas["x"] - 0.75 * canvas["width"] / 60) <= 1.5, (pin, canvas)
        result["outcomes"] = ["marker placed by the column's natural length"]


@pytest.mark.e2e
def test_in_a_contrast_theme_the_bars_pins_guide_and_selection_keep_a_system_colour(app, database):
    with review_session(app, "en", "activity-chart-forced-colors") as (j, manager, result):
        seed_spike_case(app, database, j)
        j.page.emulate_media(forced_colors="active")
        open_chart(j)
        ink = resolved(j, "CanvasText")
        assert chart(j).locator(".activity-bar").evaluate_all("bars => [...new Set(bars.map((bar) => getComputedStyle(bar).fill))]") == [ink]
        assert chart(j).locator(".activity-pin").evaluate_all("pins => [...new Set(pins.map((pin) => getComputedStyle(pin).backgroundColor))]") == [ink]
        guide = chart(j).locator(".activity-marker-line")
        border = "element => [getComputedStyle(element).borderInlineStartStyle, getComputedStyle(element).borderInlineStartColor]"
        assert guide.evaluate(border) == ["dashed", ink]
        track_border = "element => [getComputedStyle(element, '::before').borderTopStyle, getComputedStyle(element, '::before').borderTopColor]"
        track = chart(j).locator(".activity-marker-rail").evaluate(track_border)
        assert track == ["solid", resolved(j, "GrayText")], track
        # The axis keeps the system's text colour without the plates drawn behind text, which would cut the tail of a
        # letter above a tick's date line.
        plates = "element => [getComputedStyle(element).forcedColorAdjust, getComputedStyle(element).color]"
        assert chart(j).locator(".activity-x-axis").evaluate(plates) == ["none", resolved(j, "CanvasText")]
        # A pin under the pointer and its column are outlined in the selection colour, and so is a selected bar.
        highlight = resolved(j, "Highlight")
        pin = marker(j, ENGLISH_TITLE)
        pin.hover()
        assert pin.evaluate("element => [getComputedStyle(element).outlineStyle, getComputedStyle(element).outlineColor]") == ["solid", highlight]
        assert chart(j).locator(".activity-bucket.marked").evaluate("element => getComputedStyle(element).outlineColor") == highlight
        bucket = chart(j).locator(".activity-bucket").nth(50)
        bucket.hover()
        assert bucket.evaluate("element => [getComputedStyle(element).outlineStyle, getComputedStyle(element).outlineColor]") == ["solid", highlight]
        result["outcomes"] = ["bars, pins and guide in a system colour", "selection outlined"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_at_every_width_nothing_leaves_the_card_and_the_frame_keeps_one_height(app, database, language):
    with review_session(app, language, "activity-chart-widths") as (j, manager, result):
        seed_spike_case(app, database, j, ((30, ARABIC_TITLE), (40, LONG_ARABIC_TITLE), (65, LONG_TITLE), (79, ENGLISH_TITLE)))
        for width in (1440, 768, 640, 375):
            j.page.set_viewport_size({"width": width, "height": 1000})
            open_chart(j)
            assert j.page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
            assert chart(j).evaluate(PAST_THE_CARD) == [], width
            # The bars' area is 120 pixels on a narrow screen, 160 on a wide one, under the 24-pixel track.
            assert frame_height(j) == pytest.approx(FRAME["marked"] if width > 700 else FRAME["phone marked"], abs=0.5), width
            # The legend's words are whole at every width, the detection's first.
            expect(legend(j).first.locator("strong")).to_have_text(j.text("الاكتشاف؛ بدء المهل"))
            assert legend(j).locator("strong, bdi, span").evaluate_all(CUT_TEXT) == [], width
            assert legend(j).locator("strong, bdi, span").evaluate_all(TWO_LINES) == [], width
            # The line under the plot holds a long title whole, a Latin one and an Arabic one, inside the card.
            for title in (LONG_TITLE, LONG_ARABIC_TITLE):
                marker(j, title[:20]).focus()
                expect(readout(j)).to_contain_text(title)
                assert chart(j).locator(".activity-readout").evaluate("element => element.scrollWidth <= element.clientWidth + 0.5"), (width, title)
                assert chart(j).evaluate(PAST_THE_CARD) == [], (width, title)
                assert inside(chart(j).locator(".activity-readout").bounding_box(), chart(j).bounding_box()), (width, title)
            # The head's line, the line under the plot and the markers list's line wrap on a phone: no separator is left
            # showing at the end of a line, the list's items included once it is open.
            next_frames(j.page)
            assert chart(j).evaluate(WRAPPED_SEPARATORS) == [], width
        chart(j).locator(".activity-markers > summary").click()
        next_frames(j.page)
        assert chart(j).evaluate(WRAPPED_SEPARATORS) == []
        # The frame does not grow with the markers: one marker drawn or sixty-three (sixty alerts, two bookmarks and the
        # detection), at a wide and a narrow width.
        one = new_case(j, "Activity one marker", rows_over(START, timedelta(minutes=79), 80))
        bookmark(j, one, START + timedelta(minutes=10), "Lone marker")
        many = new_case(j, "Activity many markers", rows_over(START, timedelta(minutes=79), 80) * 2)
        for index in range(60):
            add_alert(database, many, START + timedelta(minutes=5, seconds=25 * index))
        for minute in (50, 70):
            bookmark(j, many, START + timedelta(minutes=minute), f"Marker at {minute}")
        start_clock(j, many, START + timedelta(minutes=41))
        for width in (1440, 375):
            j.page.set_viewport_size({"width": width, "height": 1000})
            heights = []
            for case_id, drawn in ((one, 1), (many, 63)):
                open_chart(j, case_id)
                assert len(drawn_markers(call(j, f"/api/cases/{case_id}/timeline/activity?scope=logs&q="))) == drawn, (width, case_id)
                heights.append(frame_height(j))
                assert chart(j).evaluate(PAST_THE_CARD) == [], (width, case_id)
            assert heights[0] == pytest.approx(heights[1], abs=0.5), (width, heights)
        result["outcomes"] = ["nothing past the card at four widths", "legend whole", "readout wraps", "one frame height"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_under_a_finger_a_bar_or_a_pin_is_read_before_anything_moves(app, database, language):
    with review_session(app, language, "activity-chart-touch") as (j, manager, result):
        seed_spike_case(app, database, j)
        browser = j.page.context.browser
        # A touch screen of its own, without the journeys' network observer: its second DevTools session would drop the
        # emulated coarse pointer a phone reports.
        context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 375, "height": 812}, has_touch=True, is_mobile=True)
        context.add_init_script(f"try{{localStorage.setItem('socify-interface-language','{language}')}}catch(e){{}}")
        try:
            page = context.new_page()
            page.set_default_timeout(15000)
            page.goto(j.base + "/login")
            page.locator("input[name=email]").fill("analyst@socify.local")
            page.locator("input[name=password]").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(f"{j.base}/cases/{j.case_id}?tab=investigation&timeline_scope=logs")
            touch_chart = page.locator("section.activity-chart")
            line = touch_chart.locator(".activity-readout-text")
            expect(touch_chart.locator(".activity-bar")).to_have_count(80)
            assert page.evaluate("matchMedia('(pointer: coarse)').matches")

            def text(value):
                return page.evaluate("s => SOCifyLocale.text(s)", value)

            def tool(name):
                return touch_chart.get_by_role("button", name=text(name), exact=True)

            def large(tools):
                for index in range(tools.count()):
                    size = tools.nth(index).bounding_box()
                    assert size["width"] >= 44 and size["height"] >= 44, size

            expect(line).to_have_text(text("المس عمودًا أو محطة لعرض تفاصيله"))
            # The track is 44 pixels tall under a finger, and so is each pin's target.
            assert touch_chart.locator(".activity-frame").bounding_box()["height"] == pytest.approx(FRAME["touch marked"], abs=0.5)
            for pin in touch_chart.locator(".activity-marker").all():
                assert pin.bounding_box()["height"] >= 44, pin.bounding_box()
            touch_chart.evaluate("element => element.scrollIntoView({block: 'center'})")
            url = page.url
            # A bar: a tap reads it and offers its neighbours and its narrowing.
            touch_chart.locator(".activity-bucket").nth(50).tap()
            expect(line).to_contain_text(page.evaluate("n => countText(n, LOG_FORMS)", SPIKE[50]))
            assert page.url == url
            tools = touch_chart.locator(".activity-readout-tools .button")
            expect(tools).to_have_text([text("العمود السابق"), text("العمود التالي"), text("حصر الفترة في هذا العمود")])
            large(tools)
            tool("العمود التالي").tap()
            expect(line).to_contain_text(page.evaluate("n => countText(n, LOG_FORMS)", SPIKE[51]))
            # A pin: a tap reads it here, opens nothing and goes nowhere, and offers the pins before and after it (in time
            # order, each disabled at its end) and its entry in the list.
            pins = touch_chart.locator(".activity-marker")
            names = pins.evaluate_all("pins => pins.map((pin) => pin.getAttribute('aria-label'))")
            assert len(names) >= 3, names
            pins.first.tap()
            expect(line).to_contain_text(ARABIC_TITLE)
            assert page.url == url
            # Its column, narrower than a pin on a phone, is washed as wide as the pin: a band under it, not a thin line.
            washed = touch_chart.locator(".activity-bucket.marked")
            expect(washed).to_have_count(1)
            assert washed.bounding_box()["width"] < 8
            assert washed.evaluate(WASH)[2] == pytest.approx(8, abs=0.5)
            expect(touch_chart.locator("details.activity-markers")).not_to_have_attribute("open", "")
            expect(tools).to_have_text([text("المحطة السابقة"), text("المحطة التالية"), text("عرض في قائمة المحطات")])
            large(tools)
            expect(tool("المحطة السابقة")).to_be_disabled()
            for name in names[1:]:
                tool("المحطة التالية").tap()
                expect(touch_chart.locator(".activity-marker.selected")).to_have_attribute("aria-label", name)
            expect(tool("المحطة التالية")).to_be_disabled()
            tool("المحطة السابقة").tap()
            expect(touch_chart.locator(".activity-marker.selected")).to_have_attribute("aria-label", names[-2])
            expect(line).to_contain_text("FIN-WS-07")
            tool("عرض في قائمة المحطات").tap()
            expect(touch_chart.locator("details.activity-markers")).to_have_attribute("open", "")
            assert page.evaluate("document.activeElement.closest('.activity-marker-list') !== null && document.activeElement.textContent.includes('FIN-WS-07')")
            # Back on a bar, its narrowing is a tap away.
            touch_chart.locator(".activity-bucket").nth(51).tap()
            tool("حصر الفترة في هذا العمود").tap()
            expect(page).to_have_url(re.compile(r"timeline_start=2026-11-02T08(%3A|:)51"))
        finally:
            context.close()
        result["outcomes"] = ["tap selects a bar or a pin", "touch tools", "pins in time order", "list entry", "narrow from the tools"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_member_limited_to_some_batches_is_shown_only_their_logs_and_the_case_creation(app, database, language):
    with review_session(app, language, "activity-chart-batch-limited") as (j, manager, result):
        manager_case(j, manager)
        base = f"/api/cases/{j.case_id}"
        shared = [{"title": f"Assigned gateway record {index}", "timestamp": f"2026-11-02T09:0{index}:00Z", "hostname": "GW-01"} for index in range(2)]
        hidden = [
            {"title": "Sensitive identity record early", "timestamp": "2026-10-01T00:00:00Z"},
            {"title": "Sensitive identity record late", "timestamp": "2026-11-20T00:00:00Z"},
        ]
        call(manager, base + "/imports", "POST", {"filename": "assigned-activity.json", "content": json.dumps(shared)})
        call(manager, base + "/imports", "POST", {"filename": "sensitive-activity.json", "content": json.dumps(hidden)})
        bookmark(manager, j.case_id, datetime(2026, 11, 2, 9, 0, tzinfo=UTC), "Shared gateway marker")
        add_alert(database, j.case_id, datetime(2026, 11, 2, 9, 0, 30, tzinfo=UTC))
        manager.click("link", "السجلات")
        restrict_batch(manager, "sensitive-activity.json")
        # Without every batch the investigation tab is not offered, so the chart is not drawn for this member at all.
        j.page.goto(f"{j.base}/cases/{j.case_id}?tab=investigation&timeline_scope=logs")
        j.settle()
        expect(j.page.locator(".case-tabs").get_by_role("link", name=j.text("التحقيق"), exact=True)).to_have_count(0)
        expect(j.page.locator("section.activity-chart")).to_have_count(0)
        # What the chart would answer them: their batch's logs on their own axis, and the case's creation alone.
        own = call(j, base + "/timeline/activity?scope=logs&q=")
        listed = call(j, base + "/timeline?limit=50&q=")
        assert own["total"] == listed["total"] == 2 and sum(bucket["count"] for bucket in own["buckets"]) == 2
        assert own["axis"]["start"].startswith("2026-11-02T") and own["axis"]["end"].startswith("2026-11-02T"), own["axis"]
        assert [(item["kind"], item["clocks"]) for item in own["markers"]] == [("case_opened", [])]
        nothing = {"inside": 0, "outside": 0}
        assert own["markers_omitted"] == {"alert": nothing, "containment": nothing, "bookmark": nothing}
        everything = call(manager, base + "/timeline/activity?scope=logs&q=")
        assert everything["total"] == 4 and {"alert", "bookmark", "case_opened"} <= {item["kind"] for item in everything["markers"]}
        expect(j.page.locator("main")).not_to_contain_text("Sensitive identity record")
        result["outcomes"] = ["investigation tab withheld", "own batch counted", "case creation marker only"]
