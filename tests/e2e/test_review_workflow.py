"""End-user review journeys: every state change is performed through the interface."""

import json
import re
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import expect

from scripts.local_services import local_worker_services
from tests.e2e.browser_helpers import assert_accessible, launch_browser, row_action, serve_app, shared_playwright
from tests.e2e.document_requests import DocumentRequests
from tests.waiting import playwright_pause, wait_until

ANSWERS = {
    "incident_classification": "benign_activity",
    "initial_vector": "endpoint_process_activity",
    "triage_verdict": "benign_true_positive",
    "impact_scope": "no_compromise_blocked",
    "data_exposure": "none_observed",
    "file_and_email_assessment": "no_files_involved",
    "containment_status": "no_action_needed",
    "recommended_next_step": "close_after_manager_review",
    "urgency_level": "informational_p4",
}
ARTIFACTS = Path("artifacts/review-journeys")
# Case page tabs; «السجلات» is also the sidebar link to log management.
CASE_TABS = {"الملخص", "السجلات", "التحليل", "التحقيق", "الاستجابة", "النشاط"}
# Actions repeated on every row of a list, each named with its row ("Complete task: <title>").
ROW_ACTIONS = {
    "إكمال المهمة",
    "سحب الوصول",
    "إدارة العضو",
    "تفاصيل الإثراء",
    "عرض الأصل",
    "فتح الدفعة",
    "بدء التحليل",
    "إعادة فتح المهمة",
    "تفاصيل ومراجعة",
    "متابعة الفحص",
    "فحص الأرشيف",
    "اعتماد نطاق الجمع",
    "رفض نطاق الجمع",
    "عرض السجل",
    "سحب السجلات الآن",
    "تعديل المصدر",
    "تجديد مفتاح الإرسال",
    "إيقاف استقبال السجلات",
    "استئناف استقبال السجلات",
    "إنهاء المصدر نهائيًا",
    "مراجعة التنبيه",
    "مراجعة واعتماد النسخة",
    "إلغاء المعالجة",
    "إعادة المحاولة",
    "حذف الخطوة",
    "اعتماد ونشر هذا الإصدار",
    "إنشاء إصدار قابل للتعديل من هذا القالب",
    "اتباع هذا الكتيب",
    "تحديث الخطوة",
    "تحديد كمنجز",
    "إلغاء التحديد",
    "تنزيل الأصل",
    "حالة الاستيراد",
    "سجلات هذه النسخة",
    "إدارة الدفعة",
    "تفاصيل السجل",
    "التفاصيل",
    "إضافة علامة",
}
# The page counts its own fetch calls: one is counted the moment the page makes it, in the task that makes it, and
# released when its promise settles. Every request of the interface goes through fetch. Safe to run twice on a document.
FETCH_COUNTER = """
(() => {
  if (window.__socifyFetches || typeof window.fetch !== "function") return;
  const counter = { active: 0, changed: 0 };
  Object.defineProperty(window, "__socifyFetches", { value: counter });
  const original = window.fetch;
  const release = () => { counter.active -= 1; counter.changed = performance.now(); };
  window.fetch = function (...args) {
    counter.active += 1;
    counter.changed = performance.now();
    let answer;
    try { answer = original.apply(globalThis, args); } catch (error) { release(); throw error; }
    Promise.resolve(answer).then(release, release);
    return answer;
  };
})();
"""
# One read of what the page says about itself. Busy marks are those an action sets in the click's own task and clears
# when its whole handler has ended (button() and onSubmit() in static/app.js, the record forms' data-saving), and the
# result regions a list sets while it loads. While a dialog is open only the top one counts: a saving form behind a
# newer dialog is waiting for the person (the password step-up). A suggestion list ([role=listbox]) is left out: it can
# keep its mark after an emptied field, and its load is a fetch, which the counter already sees.
PAGE_ACTIVITY = """
() => {
  const counter = window.__socifyFetches;
  const dialogs = document.querySelectorAll("dialog[open]");
  const scope = dialogs.length ? dialogs[dialogs.length - 1] : document;
  const marks = [...scope.querySelectorAll('form[data-saving], [aria-busy="true"]:not([role=listbox]):not(#workspace)')]
    .map((element) => [element.localName, element.getAttribute("class") || "", (element.getAttribute("aria-label") || element.textContent || "").trim().slice(0, 60)].join(" "));
  const workspace = document.getElementById("workspace");
  return {
    fetches: counter ? counter.active : 0,
    idle: counter ? performance.now() - counter.changed : null,
    marks,
    workspace: workspace ? workspace.getAttribute("aria-busy") : "absent",
  };
}
"""
# What Playwright says when the document it was reading went away under it.
NAVIGATION_ERRORS = ("Execution context was destroyed", "Cannot find context with specified id")


class ReviewJourney:
    def __init__(self, page, base, steps, *, network_session=None):
        self.page, self.base, self.steps = page, base, steps
        self.network = DocumentRequests(page, network_session)
        self.navigation_retirements = self.network.retirements
        # Every later document counts its fetch calls from its first script; the one already loaded counts from now (a
        # document replaced meanwhile has the init script).
        page.add_init_script(FETCH_COUNTER)
        self.in_page(FETCH_COUNTER)

    def in_page(self, script):
        """Evaluate in the current document; None when a navigation replaced the document during the read."""
        try:
            return self.page.evaluate(script)
        except PlaywrightError as error:
            if any(fragment in error.message for fragment in NAVIGATION_ERRORS):
                return None
            raise

    @property
    def pending(self):
        return tuple(self.network.pending.values())

    def text(self, text):
        return self.page.evaluate("s => SOCifyLocale.text(s)", text)

    def system_task_title(self, title):
        return self.text({"Validate primary evidence": "التحقق من الدليل الأساسي", "Document response decision": "توثيق قرار الاستجابة"}.get(title, title))

    def settle(self):
        """Return once the action before it has finished: its requests answered and its handler ended.

        Two witnesses, both required. The browser's request events (DocumentRequests) cover a response body still
        arriving and the gap between two requests of one handler, but they reach this process only while it waits, so
        on a loaded machine the request a click started may not be known yet. The page answers for itself, read after
        the click's own task ran: the fetch calls it has made and not yet seen settle, the time since that count last
        changed (by the page's clock), and the busy marks an action holds until its handler has ended. Not covered: a
        handler that awaits something other than a request before its first fetch and sets no busy mark; the short
        pause below is all that waits for it. Work the page starts after a handler ended (a refresh on a timer) needs
        the journey's own wait.
        """
        self.page.wait_for_load_state("networkidle")
        seen = {}

        def quiet():
            if self.pending or time.monotonic() - self.network.last_request <= 0.3:
                return False
            activity = self.in_page(PAGE_ACTIVITY)
            seen.clear()
            # A document replaced during the read is not quiet: the next check reads the new one.
            seen.update(activity or {"document": "replaced during the read"})
            return bool(
                activity
                and not activity["fetches"]
                and (activity["idle"] is None or activity["idle"] > 300)
                and not activity["marks"]
                and activity["workspace"] in {"false", "absent"}
            )

        pause = playwright_pause(self.page)
        # The action that came before settle() starts its requests asynchronously; let them begin before the first check.
        pause(0.075)
        try:
            wait_until(quiet, 25, interval=0.075, pause=pause)
        except TimeoutError:
            pending = sorted((request.method, urlsplit(request.url).path, request.resource_type) for request in self.pending)
            raise AssertionError(f"The interface did not finish loading: page={seen!r}; pending={pending!r}") from None

    def row_action(self, name):
        """The accessible name of a repeated row action: its visible label alone, or the label and the row it acts on."""
        return re.compile(rf"^{re.escape(self.text(name))}(?:: .+)?$")

    def click(self, role, name, within=None):
        self.steps.append({"action": "activate", "label": name})
        if within is None and role == "link" and name in CASE_TABS and re.search(r"/cases/\d+", self.page.url):
            within = self.page.locator(".case-tabs")
        label = self.row_action(name) if name in ROW_ACTIONS else self.text(name)
        (within or self.page).get_by_role(role, name=label, exact=True).click()
        self.settle()

    def login(self, email):
        self.page.goto(self.base + "/login")
        self.page.locator("input[name=email]").fill(email)
        self.page.locator("input[name=password]").fill(DEMO_LOGIN_VALUE)
        self.page.locator("button[type=submit]").click()
        self.page.wait_for_url("**/cases")
        self.settle()

    def nav(self, name):
        menu = self.page.get_by_role("button", name=self.text("فتح القائمة"), exact=True)
        if menu.count() and menu.is_visible() and menu.get_attribute("aria-expanded") != "true":
            menu.click()
        self.click("link", name, self.page.locator("#primary-nav"))

    def create_case(self):
        self.click("button", "إنشاء قضية")
        dialog = self.page.get_by_role("dialog")
        dialog.locator("input[name=title]").fill("Authorized maintenance investigation")
        dialog.locator("input[name=title_en]").fill("Authorized maintenance investigation")
        self.click("button", "حفظ", dialog)
        self.page.wait_for_url("**/cases/*")
        self.case_id = int(re.search(r"/cases/(\d+)", self.page.url)[1])
        self.case_url = self.page.url

    def assessment(self, note, escalate=True):
        self.click("link", "التقارير والمراجعة")
        for name, value in ANSWERS.items():
            self.page.locator(f'select[name="{name}"]').select_option(value)
        self.page.locator("input[name=executive_note]").fill(note)
        # What escalating does is written on the page under the buttons and read out with the button.
        escalation = self.page.get_by_role("button", name=self.text("حفظ وتصعيد مباشر للمدير"), exact=True)
        explanation = self.text("يحفظ الإجابات ويرسل التقرير السريع إلى مدير الأمن السيبراني ليقرر: اعتماد أو استكمال أو إغلاق")
        expect(escalation).to_have_accessible_description(explanation)
        expect(self.page.get_by_text(explanation, exact=True)).to_be_visible()
        expect(escalation).not_to_have_attribute("title", explanation)
        self.click("button", "حفظ وتصعيد مباشر للمدير" if escalate else "حفظ إجابات التقرير")

    def decision(self, decision, comment):
        self.page.locator("select[name=decision]").select_option(decision)
        self.page.locator("input[name=comment]").fill(comment)
        self.click("button", "اعتماد قرار المدير")

    def transition(self, target):
        self.click("link", "الملخص")
        section = self.page.locator("section.panel").filter(has=self.page.get_by_role("heading", name=self.text("حالة القضية"), exact=True))
        if section.locator("details").get_attribute("open") is None:
            section.locator("summary").click()
        label = self.page.evaluate("value => autopsyLabel(value)", target)
        section.locator("input[name=status]").fill(label)
        section.locator("[name=reason]").fill("Evidence reviewed; documented case lifecycle decision")
        self.click("button", "حفظ", section)

    def record(self, kind, values):
        name = self.page.evaluate("kind => autopsyRecordAction(kind)", kind)
        self.page.get_by_role("button", name=name, exact=True).click()
        dialog = self.page.get_by_role("dialog")
        for key, value in values.items():
            if key == "evidence_id":
                dialog.locator("input[name=evidence_id]").press("ArrowDown")
                dialog.get_by_role("option").filter(has_text=value).first.click()
                continue
            if key in {"phase", "status", "category"}:
                value = self.page.evaluate("value => autopsyLabel(value)", value)
            dialog.locator(f'[name="{key}"]').fill(value)
        self.click("button", "حفظ", dialog)
        expect(dialog).not_to_be_visible()

    def state(self):
        # Read-only verification; never complete a task via API.
        return self.page.evaluate("id => api(`/api/cases/${id}`)", self.case_id)


@contextmanager
def review_session(app, language, name, *, create_case=True, timezone_id=None):
    """Two signed-in browser pages on one app server (an analyst, then a manager on demand). ``timezone_id`` sets the
    browsers' own time zone (for example Asia/Riyadh), so a journey can show that what is typed is read in UTC."""
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    result = {"scenario": name, "language": language, "kind": "simulated interface journey", "status": "failed", "steps": [], "browser_errors": []}
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            pages = []
            for _ in range(2):
                zone = {"timezone_id": timezone_id} if timezone_id else {}
                page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000}, **zone)
                page.set_default_timeout(15000)
                page.add_init_script(path="node_modules/axe-core/axe.min.js")
                page.on("pageerror", lambda error: result["browser_errors"].append(str(error)))
                pages.append(page)
            analyst, manager = [ReviewJourney(page, f"http://127.0.0.1:{server.server_port}", result["steps"]) for page in pages]
            try:
                analyst.login("analyst@socify.local")
                if create_case:
                    analyst.create_case()
                    manager.case_id = analyst.case_id
                yield analyst, manager, result
                assert not result["browser_errors"], result["browser_errors"]
                result["status"] = "completed"
            except Exception as error:
                result["error"] = str(error)
                raise
            finally:
                result["navigation_retirements"] = {"analyst": analyst.navigation_retirements, "manager": manager.navigation_retirements}
                if result["status"] != "completed":
                    result["network_observer"] = {"analyst": analyst.network.diagnostics(), "manager": manager.network.diagnostics()}
                for who, page in zip(("analyst", "manager"), pages, strict=True):
                    if page.url != "about:blank":
                        page.evaluate("window.scrollTo({top: 0, behavior: 'instant'})")
                        page.screenshot(path=str(ARTIFACTS / f"{name}-{language}-{who}.png"), full_page=True)
                        result[who + "_visible_text"] = page.locator("main").inner_text()
                (ARTIFACTS / f"{name}-{language}.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
                browser.close()
    finally:
        server.shutdown()


def open_manager_review(manager):
    manager.login("manager@socify.local")
    manager.nav("التقارير")
    manager.page.locator("a.case-link").filter(has_text="Authorized maintenance investigation").click()
    manager.settle()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_followup_is_visible_and_stale_review_cannot_overwrite_the_analyst(app, language):
    with review_session(app, language, "followup-and-concurrent-review") as (analyst, manager, result):
        analyst.assessment("Scheduled maintenance confirmed by service owner")
        open_manager_review(manager)
        before = manager.state()
        manager.decision("closed", "Reviewed; close when complete")
        expect(manager.page.locator(".closure-requirements")).to_have_attribute("open", "")
        expect(manager.page.get_by_role("alert")).to_contain_text(manager.text("أكمل متطلبات الإغلاق"))
        assert manager.state()["status"] == "escalated" and manager.state()["version"] == before["version"]
        assert manager.page.locator(".closure-requirements a").count() >= 4
        manager.page.screenshot(path=str(ARTIFACTS / f"closure-requirements-{language}.png"), full_page=True)
        feedback = "Verify the maintenance approval and retain the process evidence."
        manager.decision("needs_followup", feedback)
        analyst.page.reload()
        analyst.settle()
        expect(analyst.page.locator("main")).to_contain_text(feedback)
        analyst.page.locator("input[name=executive_note]").fill("Approval CHG-204 verified; process evidence retained.")
        analyst.click("button", "حفظ وتصعيد مباشر للمدير")
        manager.decision("approved", "Stale review must not replace the newer work")
        conflict = manager.page.evaluate("() => SOCifyLocale.error('CASE_VERSION_CONFLICT', 'تغيرت القضية؛ حدّث قبل الاعتماد')")
        expect(manager.page.get_by_role("alert")).to_contain_text(conflict)
        expect(manager.page.locator("input[name=comment]")).to_have_value("Stale review must not replace the newer work")
        manager.page.once("dialog", lambda dialog: dialog.accept())
        manager.page.reload()
        manager.settle()
        expect(manager.page.locator("input[name=executive_note]")).to_have_value("Approval CHG-204 verified; process evidence retained.")
        manager.decision("approved", "The additional evidence answers the review request.")
        analyst.page.reload()
        analyst.settle()
        expect(analyst.page.locator("main")).to_contain_text("The additional evidence answers the review request.")
        for journey in (analyst, manager):
            assert_accessible(journey.page)
            for width in (390, 768, 1440):
                journey.page.set_viewport_size({"width": width, "height": 1000})
                assert journey.page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        result["outcomes"] = [
            "incomplete close safely rejected",
            "manager follow-up visible to analyst",
            "stale approval rejected without losing comment",
            "new evidence independently reviewed",
        ]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_removed_assessment_note_stays_removed_after_escalation(app, language):
    with review_session(app, language, "remove-outdated-assessment") as (analyst, _manager, result):
        old_note = "Initial assumption withdrawn after reviewing the retained evidence."
        analyst.assessment(old_note, escalate=False)
        analyst.page.locator("input[name=executive_note]").fill("")
        analyst.click("button", "حفظ وتصعيد مباشر للمدير")
        analyst.page.reload()
        analyst.settle()
        expect(analyst.page.locator("input[name=executive_note]")).to_have_value("")
        with analyst.page.expect_popup() as popup:
            analyst.page.get_by_role("link", name=analyst.text("فتح التقرير"), exact=True).click()
        popup.value.wait_for_load_state("networkidle")
        expect(popup.value.locator("main")).not_to_contain_text(old_note)
        popup.value.close()
        result["outcomes"] = ["cleared assessment remains empty after reload", "withdrawn statement absent from printable report"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
@pytest.mark.parametrize(
    "required_procedure", [False, pytest.param(True, marks=pytest.mark.skipif(sys.platform == "win32", reason="Requires the isolated native report service"))]
)
def test_complete_review_closes_alert_and_reopening_preserves_report(app, language, required_procedure):
    download_pdf = "تنزيل PDF" if language == "ar" else "Download PDF"
    scenario = "closure-native-required-procedure" if required_procedure else "complete-case-closure"
    with local_worker_services(app.config), review_session(app, language, scenario) as (analyst, manager, result):
        analyst.click("link", "السجلات")
        content = [
            {
                "title": "Scheduled maintenance",
                "hostname": "APP-SRV01",
                "command_line": "powershell.exe -EncodedCommand YQ==",
                "timestamp": "2026-11-02T02:20:00Z",
            }
        ]
        analyst.page.locator("input[name=file]").set_input_files(
            {"name": "maintenance.json", "mimeType": "application/json", "buffer": json.dumps(content).encode()}
        )
        analyst.click("button", "استيراد وفحص فوري")
        analyst.page.get_by_role("link", name=analyst.text("مراجعة التنبيهات"), exact=True).wait_for()
        analyst.assessment("Service owner confirmed approved maintenance; no compromise established.")
        analyst.click("link", "التحقيق")
        analyst.record(
            "root_cause",
            {
                "category": "other",
                "conclusion": "Approved maintenance explains the encoded command; no broader compromise evidenced.",
                "evidence_id": "maintenance.json",
            },
        )
        analyst.click("link", "الاستجابة")
        analyst.record(
            "response",
            {
                "title": "Validate authorized activity",
                "phase": "validation",
                "status": "not_applicable",
                "details": "Containment is not applicable to the verified maintenance operation.",
            },
        )
        if required_procedure:
            from tests.e2e.test_procedure_boundary_journeys import attach, publish, requirements
            from tests.e2e.test_procedure_goal_journeys import procedure, set_status

            manager.login("manager@socify.local")
            manager.case_url = analyst.case_url
            publish(manager, required=True, approval=True)
            attach(manager)
            analyst.click("link", "الاستجابة")
            analyst.click("button", "تحديث الخطوة")
            dialog = analyst.page.get_by_role("dialog")
            set_status(analyst, dialog, "completed", "Retained maintenance evidence confirms the approved activity")
            dialog.locator("input[name=evidence_id]").press("ArrowDown")
            dialog.get_by_role("option").filter(has_text="maintenance.json").first.click()
            analyst.click("button", "حفظ", dialog)
            assert procedure(analyst)["payload"]["steps"][0]["status"] == "awaiting_approval"
            requirements(manager, True)
            manager.click("link", "الاستجابة")
            manager.click("button", "تحديث الخطوة")
            dialog = manager.page.get_by_role("dialog")
            set_status(manager, dialog, "completed", "Independent reviewer confirmed the retained approval")
            manager.click("button", "حفظ", dialog)
            assert procedure(manager)["payload"]["steps"][0]["approved_by"] == manager.page.evaluate("state.user.id")
            requirements(manager, False)
        analyst.transition("awaiting_review")
        analyst.page.get_by_role("button", name=analyst.row_action("إكمال المهمة")).first.wait_for()
        while analyst.page.get_by_role("button", name=analyst.row_action("إكمال المهمة")).count():
            analyst.page.get_by_role("button", name=analyst.row_action("إكمال المهمة")).first.click()
            analyst.settle()
        assert all(task["status"] in {"completed", "reviewed"} for task in analyst.state()["tasks"] if task["required"])
        analyst.click("link", "التقارير والمراجعة")
        analyst.click("button", "إعداد تقرير جديد")
        # The download names the report version it belongs to, since several versions can sit on the tab.
        analyst.page.get_by_role("link", name=re.compile(rf"^{re.escape(download_pdf)}: {re.escape(analyst.text('تقرير'))} \d+$"), exact=True).wait_for(
            timeout=60000
        )
        if required_procedure:
            manager.page.goto(analyst.case_url)
            manager.settle()
            manager.click("link", "التقارير والمراجعة")
        else:
            open_manager_review(manager)
        manager.click("button", "مراجعة واعتماد النسخة")
        manager.click("button", "حفظ", manager.page.get_by_role("dialog"))
        expect(manager.page.locator(".report-status")).to_have_text(manager.text("معتمد") + " | " + manager.text("جاهز للتنزيل"))
        with manager.page.expect_download() as download:
            manager.page.get_by_role("link", name=row_action(download_pdf), exact=True).click()
        report_bytes = Path(download.value.path()).read_bytes()
        assert report_bytes.startswith(b"%PDF-")
        report_url = manager.page.get_by_role("link", name=row_action(download_pdf), exact=True).get_attribute("href")
        manager.decision("closed", "All retained evidence and the complete report were reviewed.")
        closed = manager.state()
        assert closed["status"] == "closed" and closed["closed_at"]
        assert manager.page.locator("select[name=decision]").count() == 0
        analyst.page.reload()
        analyst.settle()
        expect(analyst.page.locator("select[name=triage_verdict]")).to_be_disabled()
        assert not analyst.page.get_by_role("button", name=analyst.text("حفظ إجابات التقرير"), exact=True).count()
        manager.nav("التنبيهات")
        manager.page.get_by_role("link").filter(has_text=manager.text("مغلقة")).click()
        manager.settle()
        manager.page.get_by_label(manager.text("بحث"), exact=True).fill(closed["reference"])
        manager.click("button", "تطبيق")
        expect(manager.page.locator("[data-alert-row]")).to_have_count(1)
        manager.page.locator("[data-alert-toggle]").click()
        manager.settle()
        expect(manager.page.locator(".dossier-view")).to_contain_text("APP-SRV01")
        capture = f"{scenario}-closed-alert-{language}" if required_procedure else f"closed-alert-{language}"
        manager.page.screenshot(path=str(ARTIFACTS / f"{capture}.png"), full_page=True)
        manager.nav("القضايا")
        manager.page.get_by_label(manager.text("بحث"), exact=True).fill(closed["reference"])
        manager.click("button", "بحث")
        # Each case row's Open link is named with its case.
        manager.page.get_by_role("link", name=f"{manager.text('فتح')}: {closed['title']}", exact=True).click()
        manager.settle()
        manager.transition("reopened")
        assert manager.state()["status"] == "reopened" and manager.state()["closed_at"] is None
        manager.click("link", "التقارير والمراجعة")
        with manager.page.expect_download() as download:
            manager.page.locator(f'a[href="{report_url}"]').first.click()
        assert Path(download.value.path()).read_bytes() == report_bytes
        assert_accessible(manager.page)
        result["outcomes"] = [
            "retained import produced an alert",
            "complete native PDF independently approved",
            "closed alert visible",
            "closed case read only",
            "reopened case retains identical prior report",
        ]
