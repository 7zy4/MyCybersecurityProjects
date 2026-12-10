"""On a phone the case lists are one card per case, with every field under its label and nothing outside its card.

Both lists are checked, the cases in scope and the team queue's unowned cases, at 390x844 in Arabic and English:
no sideways overflow of the page or of a list, no list trapped in a scroll box, every cell, badge and button inside its
card and inside the viewport, no badge or button cut, the case title first and the action last, and each other field
labelled. On a desktop the same lists stay ordinary tables.
"""

import contextlib
import json

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until

TITLES = (
    ("Suspicious invoice message INV-042 with a deliberately long title that wraps onto a second line", "critical", True),
    ("Account activity linked to the invoice campaign", "high", True),
    ("Mail gateway review request waiting in the team queue for an owner", "medium", False),
)

CARDS = """() => {
  const problems = [];
  const describe = (element) => `${element.tagName.toLowerCase()}.${[...element.classList].join(".")} "${(element.textContent || "").trim().slice(0, 40)}"`;
  const inside = (inner, outer) => inner.left >= outer.left - 1 && inner.right <= outer.right + 1 && inner.top >= outer.top - 1 && inner.bottom <= outer.bottom + 1;
  const viewport = { left: 0, right: innerWidth, top: -Infinity, bottom: Infinity };
  const lists = [...document.querySelectorAll(".table-wrap.case-table")];
  for (const list of lists) {
    const style = getComputedStyle(list);
    if (style.overflowX !== "visible" || style.overflowY !== "visible") problems.push(`list is a scroll box: ${style.overflowX}/${style.overflowY} (${describe(list)})`);
    if (list.scrollWidth > list.clientWidth + 1) problems.push(`list overflows sideways: ${list.scrollWidth} > ${list.clientWidth} (${describe(list)})`);
    const table = list.querySelector("table");
    if (table.scrollWidth > table.clientWidth + 1) problems.push(`table overflows sideways: ${table.scrollWidth} > ${table.clientWidth}`);
    if (getComputedStyle(list.querySelector("thead")).display !== "none") problems.push("the column headings are still shown");
    if (!inside(list.getBoundingClientRect(), viewport)) problems.push(`list outside the viewport (${describe(list)})`);
    for (const row of list.querySelectorAll("tbody > tr")) {
      if (getComputedStyle(row).display !== "grid") problems.push(`row is not a card: ${getComputedStyle(row).display}`);
      const card = row.getBoundingClientRect();
      const cells = [...row.cells];
      const headings = [...list.querySelectorAll("thead th")].map((heading) => heading.textContent.trim());
      for (const [index, cell] of cells.entries()) {
        const box = cell.getBoundingClientRect();
        if (!inside(box, card)) problems.push(`cell outside its card: ${describe(cell)}`);
        if (!inside(box, viewport)) problems.push(`cell outside the viewport: ${describe(cell)}`);
        if (cell.scrollWidth > cell.clientWidth + 1) problems.push(`cell overflows sideways: ${describe(cell)}`);
        if (cell.dataset.label !== headings[index]) problems.push(`data-label "${cell.dataset.label}" is not its column "${headings[index]}"`);
        // The label is drawn from data-label; a browser reports it either resolved or as the attr() itself.
        const label = getComputedStyle(cell, "::before").content;
        const named = cell.classList.contains("card-lead") || cell.classList.contains("card-action");
        if (named && label !== "none") problems.push(`the title or action carries a field label: ${describe(cell)}`);
        if (!named && label !== "attr(data-label)" && label !== JSON.stringify(cell.dataset.label)) problems.push(`field without its label: ${describe(cell)} shows ${label}`);
        if (!named && getComputedStyle(cell, "::before").display !== "block") problems.push(`field label not above its value: ${describe(cell)}`);
        if (getComputedStyle(cell).textAlign !== "start") problems.push(`field not aligned to the card's start: ${describe(cell)} ${getComputedStyle(cell).textAlign}`);
        for (const element of cell.querySelectorAll(".badge, .button")) {
          const own = element.getBoundingClientRect();
          if (!inside(own, box)) problems.push(`${describe(element)} outside its cell`);
          if (!inside(own, viewport)) problems.push(`${describe(element)} outside the viewport`);
          if (element.scrollWidth > element.clientWidth + 2 || element.scrollHeight > element.clientHeight + 2) problems.push(`${describe(element)} is cut: ${element.scrollWidth}x${element.scrollHeight} in ${element.clientWidth}x${element.clientHeight}`);
        }
      }
      const lead = row.querySelector("td.card-lead");
      const action = row.querySelector("td.card-action");
      if (!lead || !action) { problems.push("card without its title or action"); continue; }
      const tops = cells.map((cell) => cell.getBoundingClientRect().top);
      const bottoms = cells.map((cell) => cell.getBoundingClientRect().bottom);
      if (lead.getBoundingClientRect().top > Math.min(...tops) + 1) problems.push(`the title is not first: ${describe(lead)}`);
      if (action.getBoundingClientRect().bottom < Math.max(...bottoms) - 1) problems.push(`the action is not last: ${describe(action)}`);
      const content = card.width - parseFloat(getComputedStyle(row).paddingInlineStart) - parseFloat(getComputedStyle(row).paddingInlineEnd);
      for (const wide of [lead, action]) {
        if (Math.abs(wide.getBoundingClientRect().width - content) > 1) problems.push(`not across the card: ${describe(wide)} ${wide.getBoundingClientRect().width} of ${content}`);
      }
    }
  }
  if (document.documentElement.scrollWidth > innerWidth) problems.push(`page overflows sideways: ${document.documentElement.scrollWidth} > ${innerWidth}`);
  return { lists: lists.length, rows: lists.map((list) => list.querySelectorAll("tbody > tr").length), problems };
}"""

DESKTOP = """() => [...document.querySelectorAll(".table-wrap.case-table")].map((list) => ({
  head: getComputedStyle(list.querySelector("thead")).display,
  row: getComputedStyle(list.querySelector("tbody > tr")).display,
  before: getComputedStyle(list.querySelector("tbody td:not(.card-lead):not(.card-action)"), "::before").content,
}))"""


def _seed(client, login_as, user_ids, database):
    login_as("analyst")
    for title, severity, owned in TITLES:
        created = client.post(
            "/api/cases", json={"title": title, "title_en": title, "reason": "alert_review", "objective": "Scope the impact from retained evidence"}
        )
        assert created.status_code == 201, created.json
        database.execute(
            "UPDATE incident_cases SET severity = ?, assignee = ? WHERE id = ?", (severity, user_ids["analyst"] if owned else None, created.json["id"])
        )


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_case_lists_are_unclipped_cards_on_a_phone_and_tables_on_a_desktop(app, client, login_as, user_ids, database, language):
    _seed(client, login_as, user_ids, database)
    app.config.update(WTF_CSRF_ENABLED=True, REQUIRE_INVESTIGATION_SELECTION=False)
    server = serve_app(app)
    errors: list[str] = []
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 390, "height": 844})
            context.add_init_script(f"try{{localStorage.setItem('socify-interface-language','{language}')}}catch(e){{}}")
            page = context.new_page()
            page.set_default_timeout(20000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            page.on("pageerror", lambda error: errors.append(str(error)))
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                page.goto(base + "/login")
                page.locator("#email").fill("analyst@socify.local")
                page.locator("#password").fill(DEMO_LOGIN_VALUE)
                page.locator("button[type=submit]").click()
                page.wait_for_url("**/cases")
                page.locator('#workspace[aria-busy="false"]').wait_for()
                page.wait_for_load_state("networkidle")
                queue = len(page.evaluate("() => api('/api/cases/claimable')")["items"])
                scope = len(page.evaluate("() => api('/api/cases?page=1&page_size=25')")["items"])
                assert queue >= 1 and scope >= 2, (queue, scope)
                expect(page.locator(".table-wrap.claimable-case-table tbody > tr")).to_have_count(queue)
                expect(page.locator(".table-wrap.case-table:not(.claimable-case-table) tbody > tr")).to_have_count(scope)

                found = page.evaluate(CARDS)
                assert found["lists"] == 2 and found["rows"] == [queue, scope], json.dumps(found, ensure_ascii=False)
                assert not found["problems"], json.dumps(found["problems"], ensure_ascii=False, indent=2)
                assert_accessible(page)

                page.set_viewport_size({"width": 1440, "height": 900})
                table = {"head": "table-header-group", "row": "table-row", "before": "none"}
                # Wait for the wide layout to apply, then name any list that kept its card shape.
                with contextlib.suppress(TimeoutError):
                    wait_until(lambda: all(shape == table for shape in page.evaluate(DESKTOP)), 10, pause=playwright_pause(page))
                shapes = page.evaluate(DESKTOP)
                assert len(shapes) == 2, shapes
                for shape in shapes:
                    assert shape == table, shape
                assert not errors, errors
            finally:
                context.close()
                browser.close()
    finally:
        server.shutdown()
