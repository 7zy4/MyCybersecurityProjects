"""What a keyboard or screen-reader user, a phone user and a team on a plain-HTTP network meet first in the shell, in
both languages: the page-wide message, list announcements and focus after a redraw, named row actions and the
confirmations before something is deleted, the watchlist's own words, the language files a page loads, the drawer on a
phone, the active case list, touch targets, and a start-up that asks the server in parallel."""

import io
import re
import struct
import zlib

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.conftest import issue_session
from tests.e2e.browser_helpers import STATE_TIMEOUT, account_menu, assert_accessible, keep_request_interception, launch_browser, serve_app, shared_playwright

AXE = "node_modules/axe-core/axe.min.js"
SNAKE_CASE = re.compile(r"\b[a-z]+_[a-z_]+\b")
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


# Every keyboard stop in the workspace, focused in keyboard mode (so :focus-visible draws its ring): the ring (outline,
# or a field's 3px shadow) must lie inside every ancestor that clips, so no part of it is cut off.
RINGS = r"""
() => {
  const problems = [];
  const describe = (element) => `${element.tagName.toLowerCase()}.${[...element.classList].join(".")} "${(element.getAttribute("aria-label") || element.innerText || "").trim().slice(0, 40)}"`;
  const stops = [...document.querySelectorAll("#workspace :is(a[href], button, input, select, textarea, summary, [tabindex='0'])")]
    .filter((element) => !element.disabled && element.getClientRects().length && getComputedStyle(element).visibility !== "hidden");
  for (const element of stops.slice(0, 200)) {
    element.focus();
    if (document.activeElement !== element) continue;
    const style = getComputedStyle(element);
    const outline = style.outlineStyle !== "none" && !/rgba\(0, 0, 0, 0\)|transparent/.test(style.outlineColor) ? (parseFloat(style.outlineWidth) || 0) + (parseFloat(style.outlineOffset) || 0) : 0;
    const shadow = style.boxShadow && style.boxShadow !== "none" && ["INPUT", "SELECT", "TEXTAREA"].includes(element.tagName) ? 3 : 0;
    const reach = Math.max(outline, shadow);
    if (reach <= 0) continue;
    const box = element.getBoundingClientRect();
    for (let node = element.parentElement; node && node !== document.body; node = node.parentElement) {
      const frame = getComputedStyle(node);
      const clipsX = frame.overflowX !== "visible";
      const clipsY = frame.overflowY !== "visible";
      if (!clipsX && !clipsY) continue;
      const edge = node.getBoundingClientRect();
      const margin = [frame.overflowX, frame.overflowY].includes("clip") ? parseFloat(frame.overflowClipMargin) || 0 : 0;
      const inner = { left: edge.left + parseFloat(frame.borderLeftWidth) - margin, right: edge.right - parseFloat(frame.borderRightWidth) + margin, top: edge.top + parseFloat(frame.borderTopWidth) - margin, bottom: edge.bottom - parseFloat(frame.borderBottomWidth) + margin };
      // Only a stop fully in view inside its frame is checked: a scrolled-away one is hidden, not cut.
      const inside = box.left >= inner.left - 0.5 && box.right <= inner.right + 0.5 && box.top >= inner.top - 0.5 && box.bottom <= inner.bottom + 0.5;
      if (!inside) break;
      if ((clipsX && (box.left - reach < inner.left - 0.5 || box.right + reach > inner.right + 0.5)) || (clipsY && (box.top - reach < inner.top - 0.5 || box.bottom + reach > inner.bottom + 0.5))) {
        problems.push(`ring cut: ${describe(element)} by ${describe(node)}`);
        break;
      }
    }
  }
  return problems;
}
"""


def _rings(page):
    """Keyboard mode first (a Tab press), so focus() from script draws the same ring a Tab would."""
    page.locator("#workspace h1").first.focus()
    page.keyboard.press("Tab")
    return page.evaluate(RINGS)


def _png(width=4, height=2):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
    )


def _context(browser, language, **options):
    options.setdefault("viewport", {"width": 1440, "height": 1000})
    context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", **options)
    context.add_init_script(f"try{{localStorage.setItem('socify-interface-language','{language}')}}catch(e){{}}")
    return context


def _login(context, base, email="manager@socify.local"):
    page = context.new_page()
    page.set_default_timeout(STATE_TIMEOUT)
    page.add_init_script(path=AXE)
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(DEMO_LOGIN_VALUE)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")
    _ready(page)
    return page


def _ready(page):
    page.locator('#workspace[aria-busy="false"]').wait_for()


def _focus_in_workspace(page):
    return page.evaluate("() => document.activeElement !== document.body && document.getElementById('workspace').contains(document.activeElement)")


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_messages_lists_confirmations_and_language_files(app, client, login_as, user_ids, database, language):
    login_as("soc_manager")
    cases = []
    for index in range(30):
        made = client.post(
            "/api/cases", json={"title": f"Gateway review {index:02d}", "reason": "alert_review", "objective": "Scope the impact from retained evidence"}
        )
        assert made.status_code == 201, made.json
        cases.append(made.json["id"])
    for body in (
        {"indicator_type": "ip", "value": "203.0.113.10", "severity": "high", "note": "retained_email_address"},
        {"indicator_type": "domain", "value": "evil.example", "severity": "medium", "note": "email_attachment:invoice.eml"},
    ):
        assert client.post("/api/watchlist", json=body).status_code == 201
    logo = client.post("/api/team/branding/logo", data={"file": (io.BytesIO(_png()), "logo.png")}, content_type="multipart/form-data")
    assert logo.status_code == 200, logo.json
    database.execute(
        "INSERT INTO notifications(workspace_id, user_id, kind, case_id, created_at) VALUES (1, ?, 'case_assigned', ?, '2026-11-01T08:00:00Z')",
        (user_ids["soc_manager"], cases[0]),
    )
    other_session = issue_session(app, user_ids["soc_manager"])
    assert other_session
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            # The language files of one page load with an empty cache: the small loader always, the English catalogue only
            # in English; one request for the heading font, the fingerprinted link the page preloads and the stylesheet
            # uses (the wordmark draws with it on the sign-in page too).
            probe_context = _context(browser, language)
            requests = []
            probe_context.on("request", lambda request: requests.append(request.url))
            probe = probe_context.new_page()
            probe.goto(base + "/login")
            probe.wait_for_load_state("networkidle")
            # Checked from Python: wait_for_function polls with eval(), which the page's Content-Security-Policy refuses.
            for _ in range(400):
                if probe.evaluate("document.fonts.status === 'loaded'"):
                    break
                probe.wait_for_timeout(50)
            catalogue = [url for url in requests if "/static/localization.js" in url]
            assert len(catalogue) == (1 if language == "en" else 0), catalogue
            assert any("/static/interface-language.js" in url for url in requests)
            kufam = [url for url in requests if "/static/fonts/Kufam.woff2" in url]
            assert len(kufam) == 1 and "?v=" in kufam[0], kufam
            assert probe.evaluate("SOCifyLocale.text('تسجيل الدخول')") == text("تسجيل الدخول", "Sign in")
            expect(probe.locator("h1#auth-title")).to_have_text(text("تسجيل الدخول", "Sign in"))
            probe_context.close()

            context = _context(browser, language)
            page = _login(context, base)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            assert page.evaluate("SOCifyLocale.text('القضايا')") == text("القضايا", "Cases")

            # The page-wide message: both live regions are in the page before anything is said.
            for selector, live in (("#global-status", "polite"), ("#global-alert", "assertive")):
                region = page.locator(selector)
                expect(region).to_have_attribute("aria-live", live)
                assert region.get_attribute("hidden") is None and region.inner_text() == ""
            expect(page.locator("#global-status")).to_have_attribute("role", "status")
            expect(page.locator("#global-message")).not_to_be_visible()
            # An error says what to do in words; record ids and keys stay in the console, never raw JSON.
            page.evaluate(
                "message => handleError(Object.assign(new Error(message), {code: 'CASE_CLOSURE_INCOMPLETE', details: {record_id: 7, retry_after: 30, missing: ['root_cause_recorded']}}))",
                text("أكمل متطلبات الإغلاق", "Complete the closure requirements"),
            )
            alert = page.locator("#global-alert")
            expect(alert).to_contain_text("30")
            expect(alert).to_have_attribute("role", "alert")
            shown = alert.inner_text()
            assert "{" not in shown and "record_id" not in shown and not SNAKE_CASE.search(shown), shown
            # An error stays (no auto-dismiss) and the workspace keeps room for it at its end.
            page.wait_for_timeout(6500)
            expect(page.locator("#global-message")).to_be_visible()
            expect(alert).not_to_have_text("")
            assert page.evaluate(
                "() => document.documentElement.classList.contains('has-global-message') && parseFloat(getComputedStyle(document.getElementById('workspace')).paddingBottom) >= document.getElementById('global-message').getBoundingClientRect().height"
            )
            close = page.locator(".global-message-close")
            expect(close).to_have_attribute("aria-label", text("إغلاق الرسالة", "Close message"))
            close.click()
            expect(page.locator("#global-message")).not_to_be_visible()
            expect(alert).to_have_text("")
            assert alert.get_attribute("role") is None
            page.evaluate("text => showMessage(text, 'success')", text("حُفظ", "Saved"))
            expect(page.locator("#global-status")).to_have_text(text("حُفظ", "Saved"))
            expect(page.locator("#global-alert")).to_have_text("")

            # The case list: each row's Open link is named with its case; paging keeps focus and announces the count.
            names = page.locator(".case-table tbody td.card-action a").evaluate_all("links => links.map(link => link.getAttribute('aria-label'))")
            assert len(names) == 25 and len(set(names)) == 25 and all(name.startswith(text("فتح", "Open") + ": ") for name in names), names
            for frame in page.locator(".table-wrap").all():
                scrolls = frame.evaluate("el => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1")
                assert (frame.get_attribute("tabindex") == "0") == scrolls, frame.evaluate("el => el.outerHTML.slice(0, 120)")
            following = page.get_by_role("button", name=text("التالي", "Next"), exact=True)
            following.focus()
            page.keyboard.press("Enter")
            expect(page.locator("#result-status")).to_have_text(text("30 قضية، الصفحة 2", "30 cases, page 2"))
            assert _focus_in_workspace(page), page.evaluate("document.activeElement.outerHTML.slice(0, 120)")
            # No keyboard ring is cut by the frame it sits in (a table frame flush with its panel's clipped edge).
            page.get_by_role("button", name=text("السابق", "Previous"), exact=True).click()
            _ready(page)
            assert not _rings(page)

            # The audit log pages in place: focus stays in the page and the count is announced from the same region.
            page.goto(base + "/audit")
            _ready(page)
            page.get_by_role("button", name=text("التالي", "Next"), exact=True).focus()
            page.keyboard.press("Enter")
            expect(page.locator("#result-status")).to_contain_text(text("الصفحة 2", "page 2"))
            assert _focus_in_workspace(page)
            assert page.locator(".pagination [role=status]").count() == 0
            assert not _rings(page)
            # The case tabs scroll sideways on a phone: their rings are drawn inside the strip, never cut by it.
            page.set_viewport_size({"width": 390, "height": 844})
            page.goto(base + f"/cases/{cases[0]}")
            _ready(page)
            assert not _rings(page)
            page.set_viewport_size({"width": 1440, "height": 1000})

            # Page titles carry the name the navigation link and heading show.
            page.goto(base + "/admin")
            _ready(page)
            expect(page).to_have_title(text("الصلاحيات | SOCify", "Permissions | SOCify"))
            page.goto(base + "/my-tasks")
            _ready(page)
            expect(page).to_have_title(text("مهامي | SOCify", "My tasks | SOCify"))

            # The notification list follows its bell in the page: Tab from the bell enters it, focus leaving closes it.
            bell = page.locator(".sidebar .notification-bell")
            bell.click()
            panel = page.locator("#notification-panel")
            expect(panel).to_be_visible()
            assert bell.evaluate("element => element.nextElementSibling && element.nextElementSibling.id") == "notification-panel"
            page.keyboard.press("Escape")
            expect(bell).to_be_focused()
            page.keyboard.press("Enter")
            expect(panel.get_by_role("link").first).to_be_focused()
            page.keyboard.press("Shift+Tab")
            assert page.evaluate(
                "() => document.getElementById('notification-panel')?.contains(document.activeElement) || document.activeElement.classList.contains('notification-bell')"
            )
            page.locator("#primary-nav a").first.focus()
            expect(panel).to_have_count(0)

            # The watchlist in the reader's language: its title, the indicator types and the notes the interface added.
            page.goto(base + "/threat-intel")
            _ready(page)
            watch = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("قائمة المراقبة", "Watchlist"), exact=True))
            expect(watch).to_have_count(1)
            row = watch.locator("tr").filter(has_text="203.0.113.10")
            expect(row).to_contain_text(text("عنوان IP", "IP address"))
            expect(row).to_contain_text(text("عنوان بريد من رسالة محفوظة", "Email address from a retained message"))
            expect(watch.locator("tr").filter(has_text="evil.example")).to_contain_text(text("مرفق رسالة", "Message attachment"))
            expect(watch.locator("tr").filter(has_text="evil.example")).to_contain_text("invoice.eml")
            assert "retained_email_address" not in watch.inner_text()
            assert not watch.locator("td").evaluate_all("cells => cells.some(cell => ['IP', 'DOMAIN'].includes(cell.innerText.trim()))")
            labels = watch.locator("tbody button").evaluate_all("buttons => buttons.map(button => button.getAttribute('aria-label') || button.textContent)")
            assert len(labels) == 4 and len(set(labels)) == 4, labels
            # Deleting asks first, naming the indicator; declining keeps it.
            asked = []
            delete = row.get_by_role("button", name=f"{text('حذف', 'Delete')}: 203.0.113.10", exact=True)
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            delete.click()
            expect(row).to_have_count(1)
            assert asked and "203.0.113.10" in asked[0], asked
            page.once("dialog", lambda dialog: dialog.accept())
            delete.click()
            expect(watch.locator("tr").filter(has_text="203.0.113.10")).to_have_count(0)
            assert_accessible(page)

            # Ending a session is confirmed; the current one is confirmed as signing this browser out.
            page.goto(base + "/profile")
            _ready(page)
            sessions = page.evaluate("() => api('/api/auth/sessions')")["items"]
            current = next(item for item in sessions if item["is_current"])
            other = next(item for item in sessions if not item["is_current"] and not item["revoked_at"])
            revoke = text("إلغاء الجلسة", "Revoke session")
            asked = []
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            page.get_by_role("button", name=f"{revoke}: {current['id']} ({text('الحالية', 'Current')})", exact=True).click()
            assert asked and "/profile" in page.url, asked
            page.once("dialog", lambda dialog: dialog.accept())
            page.get_by_role("button", name=f"{revoke}: {other['id']}", exact=True).click()
            expect(page.get_by_role("button", name=f"{revoke}: {other['id']}", exact=True)).to_have_count(0)
            revoked = {item["id"]: item["revoked_at"] for item in page.evaluate("() => api('/api/auth/sessions')")["items"]}
            assert revoked[other["id"]] and not revoked[current["id"]]

            # Removing the report logo is confirmed; declining keeps it.
            page.goto(base + "/team")
            _ready(page)
            page.once("dialog", lambda dialog: dialog.dismiss())
            page.get_by_role("button", name=text("إزالة الشعار", "Remove logo"), exact=True).click()
            expect(page.locator(".branding-logo")).to_be_visible()

            # A page served over plain HTTP has neither crypto.randomUUID nor crypto.subtle: forms still build, ids stay
            # unique, and a request key keeps the version 4 form.
            plain = _context(browser, language)
            plain.add_init_script("delete Crypto.prototype.randomUUID; Object.defineProperty(Crypto.prototype, 'subtle', { get: () => undefined });")
            insecure = _login(plain, base)
            insecure_errors = []
            insecure.on("pageerror", lambda error: insecure_errors.append(str(error)))
            insecure.goto(base + f"/cases/{cases[0]}")
            _ready(insecure)
            assert insecure.evaluate("typeof crypto.randomUUID") == "undefined"
            ids = insecure.evaluate(
                "() => [...document.querySelectorAll('[id]')].map(element => element.id).filter(id => /^(field-label|choice|hint|reference|why-answer|utc-zone)-/.test(id))"
            )
            assert any(value.startswith("field-label-") for value in ids) and len(ids) == len(set(ids)), ids
            key = insecure.evaluate("async () => (await autopsyWriteIntent('probe', {value: 1})).key")
            assert UUID4.match(key), key
            # Two choices that read the same are told apart in words, never by their stored value.
            options = insecure.evaluate(
                "() => [...autopsyChoice('probe', [{value: 913, label: 'Same name'}, {value: 914, label: 'Same name'}]).control.querySelectorAll('option')].map(option => option.value)"
            )
            assert len(set(options)) == 2 and not any("913" in value or "914" in value for value in options), options
            assert all(text("الخيار", "option") in value for value in options), options
            assert not insecure_errors, insecure_errors
            plain.close()
            assert not errors, errors
            context.close()
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
def test_phone_drawer_active_case_touch_targets_and_parallel_start(app, client, login_as):
    login_as("soc_manager")
    first, second = (
        client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Scope the impact from retained evidence"}).json["id"]
        for title in ("Mail gateway intrusion", "Linked identity misuse")
    )
    linked = client.post(f"/api/cases/{first}/relationships", json={"related_case_id": second, "reason": "Same campaign"})
    assert linked.status_code == 200, linked.json
    app.config.update(WTF_CSRF_ENABLED=True, REQUIRE_INVESTIGATION_SELECTION=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context = _context(browser, "ar")
            page = _login(context, base)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.evaluate("ids => api('/api/investigation-selection', {method: 'POST', body: {case_ids: ids}})", [first, second])

            # Start-up asks for the catalogue, the team and the investigation selection together: the selection request
            # leaves while the catalogue is still unanswered.
            keep_request_interception(page)
            held = []
            page.route("**/api/autopsy/catalog", lambda route: held.append(route))
            with page.expect_request(lambda request: "/api/investigation-selection" in request.url and request.method == "GET", timeout=10000):
                page.goto(base + f"/cases/{first}", wait_until="commit")
            assert len(held) == 1, "the selection was asked for only after the catalogue answered"
            held[0].continue_()
            page.unroute("**/api/autopsy/catalog")
            _ready(page)

            # Choosing another active case only chooses it; the Open button (or Enter) opens it.
            active = page.get_by_role("combobox", name="القضية النشطة", exact=True)
            # A page that leaves reports it to the Navigation API at once, and select_option returns only after the page's
            # own change handlers ran: so the count is read when any of them would have left.
            page.evaluate("() => { window.leftThePage = 0; navigation.addEventListener('navigate', () => { window.leftThePage += 1; }); }")
            active.select_option(str(second))
            expect(active).to_have_value(str(second))
            assert page.evaluate("window.leftThePage") == 0, "choosing a case left the page"
            assert page.url.endswith(f"/cases/{first}"), page.url
            page.get_by_role("button", name="فتح القضية المختارة", exact=True).click()
            page.wait_for_url(f"**/cases/{second}")
            _ready(page)
            active = page.get_by_role("combobox", name="القضية النشطة", exact=True)
            active.select_option(str(first))
            active.press("Enter")
            page.wait_for_url(f"**/cases/{first}")
            _ready(page)

            # On a phone the drawer takes focus on the current page's link, and Tab and Shift+Tab stay in the drawer and
            # its menu button until it closes.
            page.set_viewport_size({"width": 390, "height": 844})
            menu = page.locator("#menu-toggle")
            menu.click()
            page.locator(".sidebar.open").wait_for()
            assert page.evaluate("document.activeElement.getAttribute('aria-current')") == "page"
            stops = page.evaluate(
                "() => document.querySelectorAll('#workspace-navigation a[href], #workspace-navigation button, #workspace-navigation select, #workspace-navigation summary').length"
            )
            for _ in range(stops + 3):
                page.keyboard.press("Tab")
                assert page.evaluate(
                    "() => document.getElementById('workspace-navigation').contains(document.activeElement) || document.activeElement.id === 'menu-toggle'"
                ), page.evaluate("document.activeElement.outerHTML.slice(0, 100)")
            menu.focus()
            page.keyboard.press("Shift+Tab")
            assert page.evaluate("() => document.getElementById('workspace-navigation').contains(document.activeElement)"), page.evaluate(
                "() => [document.activeElement.outerHTML.slice(0, 120), document.querySelector('.sidebar').className, String(matchMedia('(max-width:1099px)').matches), drawerStops().slice(-1).map(e => e.outerHTML.slice(0, 120))]"
            )
            page.keyboard.press("Escape")
            expect(menu).to_be_focused()

            # The sticky top bar never covers what is scrolled to: the target stops below it.
            target = page.locator("#workspace h2").last
            target.evaluate("element => element.scrollIntoView({block: 'start'})")
            header = page.locator(".topbar").bounding_box()
            assert target.bounding_box()["y"] >= header["y"] + header["height"] - 0.5, (target.bounding_box(), header)
            assert not errors, errors
            context.close()

            # Under a finger every control reaches 44px, including those that set a smaller size of their own.
            touch = _context(browser, "ar", viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
            phone = touch.new_page()
            phone.add_init_script(path=AXE)
            phone.goto(base + "/login")
            assert phone.evaluate("matchMedia('(pointer: coarse)').matches")
            for selector in (".auth-tabs a", ".auth-card .button.full", ".language-toggle", "#email"):
                for box in phone.locator(selector).evaluate_all("items => items.map(item => item.getBoundingClientRect().height)"):
                    assert box >= 43.5, (selector, box)
            phone.locator("#email").fill("manager@socify.local")
            phone.locator("#password").fill(DEMO_LOGIN_VALUE)
            phone.locator("button[type=submit]").click()
            phone.wait_for_url("**/cases")
            _ready(phone)
            phone.locator("#menu-toggle").click()
            phone.locator(".sidebar.open").wait_for()
            account_menu(phone)
            for selector in (
                "#menu-toggle",
                ".topbar .notification-bell",
                "#primary-nav a:not([hidden])",
                ".account-menu > summary",
                ".account-popover .button",
                ".account-appearance .language-toggle",
                ".theme-switch button",
            ):
                sizes = phone.locator(selector).evaluate_all(
                    "items => items.filter(item => item.getClientRects().length).map(item => item.getBoundingClientRect().height)"
                )
                assert sizes and min(sizes) >= 43.5, (selector, sizes)
            assert_accessible(phone)
            touch.close()
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_message_timers_region_names_rebuilt_choices_menu_and_bell(app, client, login_as, language):
    login_as("soc_manager")
    made = client.post("/api/cases", json={"title": "Gateway review", "reason": "alert_review", "objective": "Scope the impact from retained evidence"})
    assert made.status_code == 201, made.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context = _context(browser, language)
            page = _login(context, base)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))

            # Sentences shown together each end with a full stop; what is missing reads in the reader's language, from
            # the server's own words (a closure check sends them as text or as { label, tab }).
            page.evaluate(
                "message => handleError(Object.assign(new Error(message), {code: 'CASE_CLOSURE_INCOMPLETE', details: {missing: ['أدلة محفوظة', {label: 'مهام إلزامية', tab: 'summary'}]}}))",
                text("أكمل متطلبات الإغلاق", "Complete the closure requirements"),
            )
            expect(page.locator("#global-alert")).to_have_text(
                text(
                    "أكمل متطلبات الإغلاق. ما زال ناقصًا: أدلة محفوظة، مهام إلزامية.",
                    "Complete the closure requirements. Still missing: Retained evidence, Required tasks.",
                )
            )
            page.locator(".global-message-close").click()

            # The same words twice are announced again; a message cleared meanwhile does not come back.
            # The repeat is put back by a 120 ms page timer; a page timer due later, set after it, runs only once it would have.
            page.evaluate(
                "() => { showMessage('Saved', 'success'); showMessage('Saved', 'success'); clearMessage(); return new Promise((done) => setTimeout(done, 240)); }"
            )
            expect(page.locator("#global-message")).not_to_be_visible()
            expect(page.locator("#global-status")).to_have_text("")

            # A confirmation leaving on its own while its close button has focus gives focus back to where it was.
            heading = page.locator("#workspace h1")
            heading.focus()
            page.evaluate("() => showMessage('Saved', 'success')")
            page.locator(".global-message-close").focus()
            page.wait_for_timeout(6000)
            expect(page.locator("#global-message")).not_to_be_visible()
            expect(heading).to_be_focused()

            # Two tables in one panel are two keyboard regions with two names; a caption names its own table.
            names = page.evaluate(
                """async () => {
                  const wide = (label, caption) => {
                    const frame = table([{ label, value: "a" }, { label: "B", value: "b" }], [{ a: "x", b: "y" }]);
                    frame.firstElementChild.style.minWidth = "4000px";
                    if (caption) frame.querySelector("table").prepend(node("caption", { text: caption }));
                    return frame;
                  };
                  const holder = panel("Probe panel", node("div", {}, [wide("First column"), wide("Second column"), wide("Third column", "Captioned")]), true);
                  workspace.firstElementChild.append(holder);
                  for (let attempt = 0; attempt < 50; attempt += 1) {
                    const frames = [...holder.querySelectorAll("[data-scroll-frame]")];
                    if (frames.every((frame) => frame.getAttribute("role") === "region")) { const result = frames.map((frame) => frame.getAttribute("aria-label")); holder.remove(); return result; }
                    await new Promise((resolve) => setTimeout(resolve, 40));
                  }
                  holder.remove();
                  return null;
                }"""
            )
            table_word = text("جدول", "Table")
            assert names == [f"{table_word}: First column", f"{table_word}: Second column", f"{table_word}: Captioned"], names

            # A value a newer server added reads in words, never as a raw key.
            assert page.evaluate("autopsyLabel('vendor_hold_state')") == "vendor hold state"
            assert page.evaluate("autopsyLabel('critical')") == text("حرجة", "Critical")

            # A rebuilt form keeps the person chosen, by who they are: a namesake who joined meanwhile does not take
            # the place "(option 1)" named before.
            chosen = page.evaluate(
                """() => {
                  const first = autopsyForm({ owner_id: { required: true, choices: [{ value: 913, label: "Sam Lee" }, { value: 914, label: "Sam Lee" }] } }, async () => {});
                  const input = first.querySelector("input[name=owner_id]");
                  input.value = [...first.querySelectorAll("datalist option")][1].value;
                  const before = first.choiceValue("owner_id");
                  const rebuilt = autopsyForm({ owner_id: { required: true, choices: [{ value: 900, label: "Sam Lee" }, { value: 913, label: "Sam Lee" }, { value: 914, label: "Sam Lee" }] } }, async () => {});
                  autopsyCarryDraft(first, rebuilt);
                  const gone = autopsyForm({ owner_id: { required: true, choices: [{ value: 900, label: "Sam Lee" }] } }, async () => {});
                  autopsyCarryDraft(first, gone);
                  return [before, rebuilt.choiceValue("owner_id"), gone.querySelector("input[name=owner_id]").value];
                }"""
            )
            assert chosen == [914, 914, ""], chosen

            # On a phone, ArrowDown on the menu button opens the drawer and moves focus once, to the current page.
            page.goto(base + "/my-tasks")
            _ready(page)
            page.set_viewport_size({"width": 390, "height": 844})
            page.evaluate(
                "() => { window.drawerFocusMoves = 0; document.getElementById('workspace-navigation').addEventListener('focusin', () => { window.drawerFocusMoves += 1; }); }"
            )
            page.locator("#menu-toggle").focus()
            page.keyboard.press("ArrowDown")
            page.locator(".sidebar.open").wait_for()
            assert page.evaluate("document.activeElement.getAttribute('aria-current')") == "page"
            assert page.evaluate("window.drawerFocusMoves") == 1
            # The top bar's bell with the drawer open: a tap that does not focus it (Safari) still opens the list above
            # everything, with the drawer closed.
            page.locator(".topbar .notification-bell").dispatch_event("click")
            notifications = page.locator("#notification-panel")
            expect(notifications).to_be_visible()
            expect(page.locator(".sidebar.open")).to_have_count(0)
            assert notifications.evaluate(
                "panel => { const box = panel.getBoundingClientRect(); const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2); return panel.contains(hit); }"
            )
            page.keyboard.press("Escape")
            assert not errors, errors
            context.close()
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
def test_the_english_catalogue_loading_late_or_failing_never_shows_arabic_and_never_blocks_the_page(app):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            # Late: until the catalogue has run, the marked copy is hidden, never drawn in Arabic; then it reads in English.
            context = _context(browser, "en")
            page = context.new_page()
            keep_request_interception(page)
            held = []
            page.route("**/static/localization.js*", lambda route: held.append(route))
            page.goto(base + "/login", wait_until="commit")
            for _ in range(200):
                if held and page.evaluate("Boolean(document.querySelector('label[for=password]'))"):
                    break
                page.wait_for_timeout(25)
            assert held, "the English page did not ask for its catalogue"
            label = page.locator("label[for=password]")
            assert label.evaluate("element => getComputedStyle(element).visibility") == "hidden"
            assert not page.evaluate("document.documentElement.classList.contains('ui-ready')")
            held[0].continue_()
            expect(label).to_have_text("Password")
            assert label.evaluate("element => getComputedStyle(element).visibility") == "visible"
            context.close()

            # Failing: the page is shown, in Arabic, and still signs in.
            context = _context(browser, "en")
            page = context.new_page()
            console = []
            page.on("console", lambda message: console.append(message.text) if message.type == "error" else None)
            keep_request_interception(page)
            page.route("**/static/localization.js*", lambda route: route.abort())
            page.goto(base + "/login")
            label = page.locator("label[for=password]")
            expect(label).to_be_visible()
            assert page.evaluate("document.documentElement.classList.contains('ui-ready')")
            assert label.evaluate("element => getComputedStyle(element).visibility") == "visible"
            assert any("LANGUAGE_CATALOGUE_UNAVAILABLE" in line for line in console), console
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            _ready(page)
            expect(page.locator("#primary-nav a[data-section=cases]")).to_be_visible()
            context.close()
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_row_actions_named_pagers_keep_focus_and_watchlist_matches_read_in_the_readers_words(app, client, login_as, user_ids, database, language):
    import json

    from tests.unit.test_telemetry import zeek

    login_as("soc_manager")
    case = client.post("/api/cases", json={"title": "Gateway review", "reason": "alert_review", "objective": "Scope the impact from retained evidence"}).json[
        "id"
    ]
    for index in range(30):
        assert client.post(f"/api/incidents/{case}/tasks", json={"title": f"Retained review item {index + 1:03d}"}).status_code == 201
    for user, responsibility in (("analyst", "l1"), ("auditor", "reviewer")):
        assert client.post(f"/api/cases/{case}/members", json={"user_id": user_ids[user], "responsibility": responsibility}).status_code == 200
    # Two watched values whose notes were stored as English words, before the note codes, and one with a code.
    for body in (
        {"indicator_type": "ip", "value": "203.0.113.10", "severity": "high", "note": "Case observable"},
        {"indicator_type": "domain", "value": "evil.example", "severity": "medium", "note": "Attachment invoice.eml"},
        {"indicator_type": "email", "value": "lure@evil.example", "severity": "low", "note": "retained_email_address"},
    ):
        assert client.post("/api/watchlist", json=body).status_code == 201
    logs = [
        {"title": "Retained VPN session", "source_ip": "203.0.113.10", "hostname": "gateway.example.test", "timestamp": "2026-11-02T09:00:00Z"},
        {"title": "Retained mail relay", "hostname": "mail.evil.example", "username": "lure@evil.example", "timestamp": "2026-11-02T09:05:00Z"},
    ]
    imported = client.post(f"/api/cases/{case}/imports", json={"filename": "gateway.json", "content": json.dumps(logs)})
    assert imported.status_code == 201, imported.json
    # Thirty connections to thirty addresses: two pages of network pairs.
    sensor = [zeek(index, **{"id.resp_h": f"198.51.100.{index + 1}"}) for index in range(30)]
    imported = client.post(f"/api/cases/{case}/imports", json={"filename": "sensor.json", "content": json.dumps(sensor)})
    assert imported.status_code == 201, imported.json
    from socify.quick_reports import QUICK_REPORT_QUESTIONS

    answers = {question["id"]: question["options"][0]["value"] for question in QUICK_REPORT_QUESTIONS}
    assert client.put(f"/api/cases/{case}/quick-report", json={"answers": answers}).status_code == 200
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context = _context(browser, language)
            page = _login(context, base)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))

            # The case's tasks and team: every Complete and Revoke button is named with its row.
            page.goto(base + f"/cases/{case}")
            _ready(page)
            queue = page.locator(".case-task-results")
            complete = text("إكمال المهمة", "Complete task")
            labels = queue.locator("tbody button").evaluate_all("buttons => buttons.map(button => button.getAttribute('aria-label'))")
            assert len(labels) >= 20 and len(set(labels)) == len(labels) and all(label.startswith(f"{complete}: ") for label in labels), labels
            team = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("فريق القضية", "Case team"), exact=True))
            revoke = text("سحب الوصول", "Revoke access")
            members = {member["user_id"]: member["name"] for member in page.evaluate("id => api(`/api/cases/${id}`)", case)["members"]}
            for user in ("analyst", "auditor"):
                expect(team.get_by_role("button", name=f"{revoke}: {members[user_ids[user]]}", exact=True)).to_have_count(1)
            # The task pager keeps focus inside the list it pages, on its last page too, where Next is gone.
            queue.get_by_role("button", name=text("التالي", "Next"), exact=True).focus()
            page.keyboard.press("Enter")
            expect(queue).to_contain_text(text("الصفحة 2 من 2", "Page 2 of 2"))
            assert queue.evaluate("element => element.contains(document.activeElement)"), page.evaluate("document.activeElement.outerHTML.slice(0, 120)")
            # Completing a task redraws its list: focus stays on that task's row.
            row = queue.locator("tbody tr").first
            row.get_by_role("button").focus()
            page.keyboard.press("Enter")
            expect(row.get_by_role("button")).to_have_count(0)
            assert queue.evaluate("element => element.contains(document.activeElement) && document.activeElement.matches('tr[id]')"), page.evaluate(
                "document.activeElement.outerHTML.slice(0, 120)"
            )

            # The network pager keeps focus inside its results.
            page.goto(base + f"/cases/{case}?tab=analysis&analysis=network")
            page.locator(".network-results table").wait_for()
            results = page.locator(".network-results")
            results.get_by_role("button", name=text("التالي", "Next"), exact=True).focus()
            page.keyboard.press("Enter")
            expect(results.get_by_role("button", name=text("التالي", "Next"), exact=True)).to_have_count(0)
            assert results.evaluate("element => element.contains(document.activeElement)"), page.evaluate("document.activeElement.outerHTML.slice(0, 120)")

            # The team's members: each Manage button is named with the member.
            page.goto(base + "/team")
            _ready(page)
            manage = page.locator("section.panel").first.get_by_role("button", name=re.compile("^" + re.escape(text("إدارة العضو", "Manage member")) + ": "))
            labels = manage.evaluate_all("buttons => buttons.map(button => button.getAttribute('aria-label'))")
            assert labels and len(set(labels)) == len(labels), labels

            # The alert list: each Open link is named with its alert, and a watchlist match reads in words.
            page.goto(base + f"/monitoring?case_id={case}")
            _ready(page)
            opens = page.locator(".monitoring-table tbody tr[data-alert-row] > td:last-child a").evaluate_all(
                "links => links.map(link => link.getAttribute('aria-label'))"
            )
            assert len(opens) >= 3 and len(set(opens)) == len(opens) and all(label.startswith(text("فتح", "Open") + ": ALT-") for label in opens), opens
            table = page.locator(".monitoring-table")
            expect(table).to_contain_text(text("تطابق مع قائمة المراقبة", "Watchlist match"))
            expect(table).not_to_contain_text("[SOCify Watchlist]")
            match = page.locator(".monitoring-table tbody tr[data-alert-row]").filter(has_text="203.0.113.10")
            match.locator("button.alert-name").click()
            reason = page.locator(".dossier-view tr").filter(has=page.get_by_role("rowheader", name=text("سبب الكشف", "Detection reason"), exact=True))
            expect(reason).to_contain_text(text("تطابق مع قائمة المراقبة", "Watchlist match"))
            expect(reason).to_contain_text(text("عنوان IP", "IP address"))
            expect(reason).to_contain_text(text("مؤشر مرصود في القضية", "Indicator observed in the case"))
            expect(reason).not_to_contain_text("Watchlist Match]")

            # The indicators page: notes stored before the codes read in the reader's words.
            page.goto(base + f"/threat-intel?case_id={case}")
            _ready(page)
            watch = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("قائمة المراقبة", "Watchlist"), exact=True))
            expect(watch.locator("tr").filter(has_text="203.0.113.10")).to_contain_text(text("مؤشر مرصود في القضية", "Indicator observed in the case"))
            attachment = watch.locator("tr").filter(has_text="evil.example").filter(has_text="invoice.eml")
            expect(attachment).to_contain_text(text("مرفق رسالة", "Message attachment"))
            assert "Case observable" not in watch.inner_text() and "Attachment invoice" not in watch.inner_text()
            assert_accessible(page)

            # The printed quick report: the watchlist match in the report's words, never the stored English sentence.
            page.goto(base + f"/cases/{case}/quick-report/print")
            alerts = page.locator("table.evidence-table").first
            expect(alerts).to_contain_text(text("تطابق مع قائمة المراقبة", "Watchlist match"))
            expect(alerts).to_contain_text("203.0.113.10")
            expect(alerts).to_contain_text(text("مؤشر مرصود في القضية", "Indicator observed in the case"))
            expect(alerts).not_to_contain_text("[Watchlist Match]")
            # Each count follows its label, so it reads right for any number in both languages.
            counts = page.locator(".meta-item").filter(has_text=text("التنبيهات وتطابقات المراقبة", "Alerts and watchlist matches")).locator(".meta-line")
            expect(counts).to_have_text(re.compile(text(r"^التنبيهات: \d+ \| تطابقات المراقبة: \d+$", r"^Alerts: \d+ \| Watchlist matches: \d+$")))
            assert not errors, errors
            context.close()
            browser.close()
    finally:
        server.shutdown()
