import base64
import json
from pathlib import Path

import pytest
from playwright.sync_api import expect

from socify.security import totp_code
from tests.e2e.browser_helpers import launch_browser, row_action, serve_app, shared_playwright


@pytest.mark.e2e
def test_local_intelligence_sigma_library_case_workflow_capsule_and_mfa_browser(app):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", viewport={"width": 1440, "height": 1000})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.add_init_script(path=str(Path("node_modules/axe-core/axe.min.js").resolve()))
            page.goto(f"http://127.0.0.1:{server.server_port}/login")
            page.locator("input[name=email]").fill("manager@socify.local")
            page.locator("input[name=password]").fill("Demo-Safe-Password-2026!")
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.get_by_role("link", name="مكتبة القواعد", exact=True).click()
            feed = page.locator("section.panel").filter(has=page.get_by_role("heading", name="استيراد إصدار محلي جديد", exact=True))
            # A file that is not JSON is refused in a sentence, not in the browser engine's English parser message.
            feed.locator("input[type=file]").set_input_files({"name": "intel.json", "mimeType": "application/json", "buffer": b"type,value\nip,192.0.2.8\n"})
            for name, value in (
                ("name", "Browser internal snapshot"),
                ("version", "1"),
                ("source", "Browser synthetic evidence"),
                ("license", "Synthetic test only"),
                ("format", "flat"),
            ):
                feed.locator(f"input[name={name}]").fill(value)
            feed.locator("input[name=expires_at]").fill("2030-01-01T12:00")
            feed.get_by_role("button", name="حفظ", exact=True).click()
            expect(feed.get_by_role("alert")).to_have_text("الملف ليس JSON صالحًا")
            feed.locator("input[type=file]").set_input_files(
                {
                    "name": "intel.json",
                    "mimeType": "application/json",
                    "buffer": json.dumps([{"type": "ip", "value": "192.0.2.8", "verdict": "suspicious"}]).encode(),
                }
            )
            feed.get_by_role("button", name="حفظ", exact=True).click()
            page.get_by_role("button", name="تفعيل الإصدار", exact=True).click()
            page.get_by_text("الإصدار المختار", exact=True).wait_for()
            sigma_panel = page.locator("section.panel").filter(has=page.get_by_role("heading", name="اختبار قاعدة ونشرها", exact=True))
            sigma = "title: Browser synthetic rule\nlogsource:\n  category: socify_normalized\ndetection:\n  selected:\n    title|contains: Browser suspicious\n  condition: selected\nlevel: high\n"
            sigma_panel.get_by_label("ملف Sigma", exact=True).set_input_files({"name": "rule.yml", "mimeType": "text/yaml", "buffer": sigma.encode()})
            sigma_panel.locator("input[type=file]").nth(1).set_input_files(
                {
                    "name": "fixtures.json",
                    "mimeType": "application/json",
                    "buffer": json.dumps({"positive": [{"title": "Browser suspicious log"}], "negative": [{"title": "Routine synthetic activity"}]}).encode(),
                }
            )
            sigma_panel.get_by_role("button", name="تحقق من الترجمة والاختبارات دون نشر").click()
            sigma_panel.get_by_text("اجتازت الأمثلة الإيجابية والسلبية.", exact=False).wait_for()
            sigma_panel.locator("input[name=reason]").fill("Reviewed synthetic browser fixtures")
            sigma_panel.get_by_role("button", name="حفظ", exact=True).click()
            published_rules = page.locator("section.panel").filter(has=page.get_by_role("heading", name="قواعد Sigma المنشورة", exact=True))
            published_rules.get_by_role("cell", name="Browser synthetic rule", exact=True).wait_for()
            yara_panel = page.locator("section.panel").filter(has=page.get_by_role("heading", name="حزم YARA المحلية", exact=True))
            yara_panel.get_by_label("ملف قواعد YARA", exact=True).set_input_files(
                {"name": "synthetic.yar", "mimeType": "text/plain", "buffer": b'rule Browser_Test { strings: $a = "SOCIFY_BROWSER_MARKER" condition: $a }'}
            )
            yara_panel.get_by_label("أمثلة YARA الاصطناعية", exact=True).set_input_files(
                {
                    "name": "fixtures.json",
                    "mimeType": "application/json",
                    "buffer": json.dumps(
                        {
                            "positive": [base64.b64encode(b"SOCIFY_BROWSER_MARKER").decode()],
                            "negative": [base64.b64encode(b"Unrelated synthetic bytes").decode()],
                        }
                    ).encode(),
                }
            )
            for name, value in (
                ("name", "Browser YARA pack"),
                ("version", "1"),
                ("origin", "Internal synthetic browser fixture"),
                ("license", "Synthetic test permission"),
            ):
                yara_panel.locator(f"input[name={name}]").fill(value)
            invalid_fields = yara_panel.locator("form").evaluate(
                "form=>[...form.elements].filter(control=>control.willValidate&&!control.validity.valid).map(control=>control.name||control.getAttribute('aria-label'))"
            )
            assert not invalid_fields, invalid_fields
            with page.expect_response(lambda response: response.request.method == "POST" and response.url.endswith("/api/autopsy/yara")) as saved_pack:
                yara_panel.get_by_role("button", name="حفظ", exact=True).click()
            assert saved_pack.value.status == 201
            page.get_by_role("cell", name="Browser YARA pack", exact=True).wait_for()
            violations = page.evaluate("async () => (await axe.run(document)).violations.filter(item => ['serious', 'critical'].includes(item.impact))")
            assert not violations, violations
            case = page.evaluate(
                "async () => await api('/api/cases',{method:'POST',body:{title:'Browser integrated operations',reason:'alert_review',objective:'Verify linked local investigation workflow'}})"
            )
            case_id = case["id"]
            page.goto(f"http://127.0.0.1:{server.server_port}/cases/{case_id}")
            handoff = page.locator("section.panel").filter(has=page.get_by_role("heading", name="تسليم المناوبة", exact=True))
            handoff.locator("summary").click()
            team = page.evaluate("async () => await api('/api/team')")
            manager_name = next(member["name"] for member in team["members"] if member["role"] == "soc_manager")
            analyst_name = next(member["name"] for member in team["members"] if member["role"] == "analyst")
            # A member is offered as "name | role title"; the titles come from the interface's own role catalogue.
            handoff.locator("input[name=from_user]").fill(manager_name + " | " + page.evaluate("autopsyLabel('soc_manager')"))
            handoff.locator("input[name=to_user]").fill(analyst_name + " | " + page.evaluate("autopsyLabel('analyst')"))
            handoff.locator("input[name=reason]").fill("Scheduled shift transfer with retained prior access")
            handoff.get_by_role("button", name="حفظ", exact=True).click()
            page.get_by_role("cell", name="المناوبة السابقة", exact=True).wait_for()
            page.evaluate(
                "id => api(`/api/cases/${id}/imports`,{method:'POST',body:{filename:'browser.json',content:JSON.stringify([{title:'Browser suspicious log',source_ip:'192.0.2.8'}])}})",
                case_id,
            )
            page.goto(f"http://127.0.0.1:{server.server_port}/cases/{case_id}?tab=analysis&analysis=detection")
            page.get_by_role("heading", name="الإثراء والكشف ومراجعة التنبيهات", exact=True).wait_for()
            assert page.get_by_role("cell", name="تطابق مع المصادر | مشتبه", exact=True).count() == 1
            page.get_by_role("button", name=row_action("تفاصيل ومراجعة")).first.click()
            dialog = page.get_by_role("dialog")
            dialog.locator("input[name=verdict]").fill("إيجابي كاذب")
            dialog.locator("input[name=attack_outcome]").fill("فاشل أو محجوب")
            dialog.locator("textarea[name=reason]").fill("Authorized synthetic activity confirmed by retained fixture")
            dialog.get_by_role("button", name="حفظ", exact=True).click()
            expect(dialog).not_to_be_visible()
            page.get_by_role("cell", name="إيجابي كاذب | فاشل أو محجوب", exact=True).wait_for()
            page.locator(".case-tabs").get_by_role("link", name="التحقيق", exact=True).click()
            page.get_by_role("button", name="إضافة سبب جذري", exact=True).click()
            dialog = page.get_by_role("dialog")
            dialog.locator("input[name=category]").fill("غير معروف")
            dialog.locator("textarea[name=conclusion]").fill("Synthetic evidence does not establish initial access")
            dialog.get_by_role("button", name="إضافة سؤال لماذا", exact=True).click()
            dialog.get_by_role("button", name="إضافة سؤال لماذا", exact=True).click()
            whys = dialog.locator("fieldset.why-step")
            whys.nth(0).get_by_label("الإجابة", exact=True).fill("Initial hypothesis awaiting source collection")
            whys.nth(1).get_by_label("الإجابة", exact=True).fill("Branch hypothesis to verify against retained logs")
            whys.nth(1).locator("select[name=why_parent]").select_option(index=1)
            dialog.get_by_role("button", name="حفظ", exact=True).click()
            page.get_by_text("Branch hypothesis to verify", exact=False).wait_for()
            page.locator(".case-tabs").get_by_role("link", name="الاستجابة", exact=True).click()
            workflow = page.locator("section.panel").filter(
                has=page.get_by_role("heading", name="مهلة الاستجابة وجمع الأدلة ومراجعة ما بعد الحادثة", exact=True)
            )
            sla = workflow.locator("form").filter(has=page.locator("input[name=minutes]"))
            sla.locator("input[name=minutes]").fill("120")
            sla.locator("input[name=reason]").fill("Internal response target")
            sla.get_by_role("button", name="حفظ", exact=True).click()
            workflow.get_by_role("button", name="إيقاف مهلة الاستجابة مؤقتًا", exact=True).wait_for()
            page.evaluate(
                "async id => { for (const status of ['investigating','awaiting_review']) { const c=await api(`/api/cases/${id}`); await api(`/api/cases/${id}/transitions`,{method:'POST',body:{version:c.version,status,reason:'Synthetic response workflow ready for review'}}); } }",
                case_id,
            )
            page.reload()
            page.get_by_role("button", name="إنشاء مسودة مراجعة ما بعد الحادثة", exact=True).click()
            page.get_by_role("button", name="مراجعة المسودة", exact=True).first.click()
            dialog = page.get_by_role("dialog")
            dialog.locator("textarea[name=lessons]").fill("Retain complete logs and verify hypotheses independently")
            dialog.locator("input[name=override_reason]").fill("Synthetic manager self-review exception documented")
            dialog.get_by_role("button", name="حفظ", exact=True).click()
            page.get_by_role("heading", name="مراجعة ما بعد الحادثة | تمت المراجعة", exact=True).wait_for()
            page.get_by_role("link", name="التقارير والمراجعة", exact=True).click()
            page.get_by_role("heading", name="حزم القضية والاستعادة والأرشيف", exact=True).wait_for()
            with page.expect_download() as download:
                page.get_by_role("link", name="تصدير حزمة الفريق", exact=True).click()
            capsule = Path(download.value.path()).read_bytes()
            assert capsule.startswith(b"PK")
            page.goto(f"http://127.0.0.1:{server.server_port}/analysis-library")
            page.get_by_label("حزمة قضية محلية", exact=True).set_input_files({"name": "case.zip", "mimeType": "application/zip", "buffer": capsule})
            page.get_by_role("button", name="استعادة كقضية جديدة", exact=True).click()
            page.wait_for_url("**/cases/*?tab=reports")
            assert f"/cases/{case_id}?" not in page.url
            # The archive's policy and its sections read as words; the JSON reads left to right, with its page shown.
            expect(page.get_by_role("cell", name="حزمة الفريق", exact=True)).to_be_visible()
            page.get_by_role("button", name=row_action("فحص الأرشيف")).click()
            viewer = page.get_by_role("dialog")
            viewer.locator("pre").filter(has_text="Browser integrated operations").wait_for()
            expect(viewer.locator("pre")).to_have_attribute("dir", "ltr")
            expect(viewer.locator("select[name=section] option[value=autopsy_records]")).to_have_text("سجلات التحليل")
            expect(viewer.locator("select[name=section] option[value=manifest]")).to_have_text("محتويات الحزمة")
            expect(viewer.get_by_text("الصفحة 1 من 1", exact=True)).to_be_visible()
            expect(viewer.get_by_role("button", name="التالي", exact=True)).to_be_disabled()
            expect(viewer.get_by_role("button", name="السابق", exact=True)).to_be_disabled()
            viewer.get_by_role("button", name="إغلاق", exact=True).click()
            for width in (360, 390, 768, 1440, 1920):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), width
            page.goto(f"http://127.0.0.1:{server.server_port}/profile")
            page.get_by_label("كلمة المرور الحالية لبدء الإعداد", exact=True).fill("Demo-Safe-Password-2026!")
            page.get_by_role("button", name="بدء إعداد MFA", exact=True).click()
            dialog = page.get_by_role("dialog")
            secret = dialog.get_by_label("مفتاح إعداد المصادقة", exact=True).input_value()
            dialog.get_by_label("رمز التطبيق المحلي من ستة أرقام", exact=True).fill(totp_code(secret))
            dialog.get_by_role("button", name="تأكيد وتفعيل المصادقة", exact=True).click()
            page.get_by_label("رموز الاسترداد لمرة واحدة", exact=True).wait_for()
            page.get_by_role("dialog").get_by_role("button", name="إغلاق", exact=True).click()
            page.get_by_text("المصادقة متعددة العوامل مفعّلة", exact=False).wait_for()
            assert errors == []
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
def test_restricted_batch_browser_retains_case_navigation_without_indirect_disclosure(autopsy_case, app, client, login_as):
    base = f"/api/cases/{autopsy_case}"
    login_as("soc_manager")
    visible = client.post(base + "/imports", json={"filename": "visible.json", "content": '[{"title":"Visible assigned source"}]'})
    hidden = client.post(base + "/imports", json={"filename": "hidden.json", "content": '[{"title":"Hidden batch must never reach browser"}]'})
    assert visible.status_code == 201 and hidden.status_code == 201
    assert (
        client.put(
            base + f"/imports/{hidden.json['id']}/access", json={"restricted": True, "members": [], "reason": "Synthetic batch disclosure boundary"}
        ).status_code
        == 200
    )
    app.config["WTF_CSRF_ENABLED"] = True
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", viewport={"width": 390, "height": 900})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(f"http://127.0.0.1:{server.server_port}/login")
            page.locator("input[name=email]").fill("analyst@socify.local")
            page.locator("input[name=password]").fill("Demo-Safe-Password-2026!")
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            response = page.goto(f"http://127.0.0.1:{server.server_port}/cases/{autopsy_case}?tab=analysis")
            assert response.status == 200
            page.get_by_text("نطاق دفعات محدد:", exact=False).wait_for()
            page.get_by_role("cell", name="Visible assigned source", exact=True).wait_for()
            assert page.get_by_text("Hidden batch must never reach browser", exact=False).count() == 0
            assert page.get_by_role("link", name="التقارير والمراجعة", exact=True).count() == 0
            assert page.get_by_role("link", name="التحليل", exact=True).count() == 0
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            assert errors == []
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_restore_that_replaced_control_characters_says_how_many_on_the_new_case(autopsy_case, app, client, login_as, language):
    rows = [{"title": "Colour \u001b[31mcode", "description": "line one\r\nline two\u0007", "source_ip": "192.0.2.41"}]
    assert client.post(f"/api/cases/{autopsy_case}/imports", json={"filename": "events.json", "content": json.dumps(rows)}).status_code == 201
    login_as("soc_manager")
    exported = client.get(f"/api/cases/{autopsy_case}/capsule?profile=team")
    assert exported.status_code == 200, exported.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.locator("input[name=email]").fill("manager@socify.local")
            page.locator("input[name=password]").fill("Demo-Safe-Password-2026!")
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/analysis-library")
            page.get_by_label("حزمة قضية محلية" if language == "ar" else "Local case package", exact=True).set_input_files(
                {"name": "case.zip", "mimeType": "application/zip", "buffer": exported.data}
            )
            page.get_by_role("button", name="استعادة كقضية جديدة" if language == "ar" else "Restore as a new case", exact=True).click()
            page.wait_for_url("**/cases/*?tab=reports")
            # The escape and the bell character were replaced (the line break is kept): said once, on the new case.
            expect(page.locator("#global-status")).to_contain_text(
                "استُبدل محرفا تحكم في نص السجلات عند استعادة الحزمة"
                if language == "ar"
                else "2 control characters in the log text were replaced when the package was restored"
            )
            page.reload()
            expect(
                page.get_by_role("heading", name="حزم القضية والاستعادة والأرشيف" if language == "ar" else "Case packages, recovery and archive", exact=True)
            ).to_be_visible()
            expect(page.locator("#global-status")).not_to_contain_text("استُبدل" if language == "ar" else "control characters")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
