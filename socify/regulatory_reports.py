"""Regulatory report templates: an executive brief, the NCA incident notification and closure report, and the SAMA
formal cyber incident report (control 3.3.15 fields a to k), each in Arabic or English.

They read the same frozen snapshot as the investigation report and only arrange it: the case, its milestones,
assets, indicators, containment, corrective actions, root causes, the compliance record (regulators, impacted
controls, recorded steps and deadlines) and the impact figures the team entered. A field the case does not hold is
printed as not recorded, never inferred. The SHA-256 of the canonical snapshot closes every report so a reader can
check it against SOCify.
"""

from typing import Any

from .case_states import STATE_WORDS
from .report_language import english
from .timeutils import parse_timestamp

TEMPLATES = ("investigation", "executive_brief", "nca_notification", "sama_formal")
LANGUAGES = ("ar", "en")

SEVERITY = {"critical": ("حرجة", "Critical"), "high": ("عالية", "High"), "medium": ("متوسطة", "Medium"), "low": ("منخفضة", "Low")}
STATUS = {
    "pending": ("بانتظار", "Pending"),
    "open": ("مفتوح", "Open"),
    "in_progress": ("قيد التنفيذ", "In progress"),
    "completed": ("مكتمل", "Completed"),
    "validated": ("مكتمل ومتحقق منه", "Completed and validated"),
    "planned": ("مخطط", "Planned"),
    "succeeded": ("نُفذ", "Executed"),
    "failed": ("فشل", "Failed"),
    "outcome_unknown": ("نتيجة غير معروفة", "Outcome unknown"),
    "pending_approval": ("بانتظار الاعتماد", "Awaiting approval"),
    "approved": ("معتمد", "Approved"),
    "executing": ("قيد التنفيذ", "Running"),
    "rejected": ("مرفوض", "Rejected"),
    "cancelled": ("ملغى", "Canceled"),
    "rolling_back": ("قيد التراجع", "Rolling back"),
    "rolled_back": ("تم التراجع", "Rolled back"),
    "rollback_failed": ("فشل التراجع", "Rollback failed"),
    "not_applicable": ("لا ينطبق", "Not applicable"),
}
CONTAINMENT = {
    "isolate_host": ("عزل جهاز", "Isolate device"),
    "disable_user_and_revoke_sessions": ("تعطيل حساب وإلغاء جلساته", "Disable account and revoke sessions"),
    "block_indicator": ("حظر مؤشر", "Block indicator"),
    "quarantine_artifact": ("حجر ملف", "Quarantine file"),
}
GATE_TITLES = {
    "nca_initial_notification": ("إبلاغ الهيئة", "NCA notified"),
    "nca_detailed_report": ("التقرير التفصيلي للهيئة", "Detailed report to the NCA"),
    "nca_closure_report": ("تقرير الإغلاق للهيئة", "Closure report to the NCA"),
    "nca_haseen_reference": ("الرقم المرجعي في منصة حصين", "Haseen portal reference"),
    "nca_ioc_sharing": ("مشاركة مؤشرات الاختراق مع الهيئة", "IoC sharing with the NCA"),
    "sama_it_risk_notified": ("إبلاغ الإشراف على مخاطر التقنية", "SAMA IT Risk Supervision informed"),
    "sama_formal_report": ("التقرير الرسمي للبنك المركزي", "Formal report to SAMA"),
    "sama_closure_report": ("تقرير الإغلاق للبنك المركزي", "Closure report to SAMA"),
    "sama_media_no_objection": ("عدم الممانعة قبل التواصل الإعلامي", "Media no-objection"),
}
CHOICES = {
    "not_shared": ("لم تُشارك", "Not shared"),
    "shared": ("شوركت", "Shared"),
    "not_applicable": ("لا تنطبق", "Not applicable"),
    "not_needed": ("لا يلزم تواصل إعلامي", "No media contact needed"),
    "requested": ("طُلبت", "Requested"),
    "granted": ("مُنحت", "Granted"),
    "refused": ("رُفضت", "Refused"),
}
STEPS = {
    "initial": ("الإشعار الأولي", "Initial notification"),
    "report": ("التقرير التفصيلي", "Detailed report"),
    "closure": ("تقرير الإغلاق", "Closure report"),
}
DEADLINE_STATUS = {
    "running": ("يجري العد", "Running"),
    "due_soon": ("يقترب الموعد", "Due soon"),
    "overdue": ("تجاوز الموعد", "Overdue"),
    "met": ("أُنجز في الموعد", "Done on time"),
    "met_late": ("أُنجز بعد الموعد", "Done late"),
    "not_configured": ("لم تحدد المهلة", "No deadline set"),
    "not_required": ("غير مطلوب لهذه الخطورة", "Not required at this severity"),
    "missed": ("فات الموعد", "Missed"),
    "open": ("مفتوح", "Open"),
}
# A case's state in the words of the case screens, in both languages: the table the investigation report words it from.
CASE_STATUS = {state: (word, english(word)) for state, word in STATE_WORDS.items()}
CLASSIFICATION = {"internal": ("داخلي", "Internal"), "confidential": ("سري", "Confidential"), "restricted": ("مقيد", "Restricted")}
# The attack's outcome as the case context form words it.
OUTCOME = {
    "successful": ("ناجح", "Successful"), "blocked": ("فاشل أو محجوب", "Failed or blocked"), "partial": ("نجاح جزئي", "Partially successful"),
    "unknown": ("غير معروف", "Unknown"),
}  # fmt: skip
ROLE = {
    "suspected_attacker": ("مشتبه بأنه للمهاجم", "Suspected attacker"), "defender": ("دفاعي", "Defender"), "affected": ("متأثر", "Affected"),
    "intermediary": ("وسيط", "Intermediary"), "unknown": ("غير معروف", "Unknown"),
}  # fmt: skip
IMPORTANCE = {**SEVERITY, "unknown": ("غير مسجلة", "Not recorded")}
INDICATOR_CLASS = {"observable": ("قيمة مرصودة", "Observable"), "ioc": ("مؤشر اختراق", "IoC")}
INDICATOR_TYPE = {
    "ip": ("عنوان IP", "IP address"), "domain": ("نطاق", "Domain"), "url": ("رابط", "URL"), "sha256": ("بصمة SHA-256", "SHA-256 hash"),
    "sha1": ("بصمة SHA-1", "SHA-1 hash"), "md5": ("بصمة MD5", "MD5 hash"), "email": ("بريد إلكتروني", "Email address"), "cve": ("ثغرة CVE", "CVE"),
    "hostname": ("اسم جهاز", "Host name"), "file_path": ("مسار ملف", "File path"), "cidr": ("نطاق شبكة", "Network range"), "file_name": ("اسم ملف", "File name"), "user": ("حساب", "Account"),
    "registry": ("مفتاح سجل", "Registry key"), "process": ("عملية", "Process"), "other": ("أخرى", "Other"),
}  # fmt: skip
REGULATORS = {"nca": "NCA", "sama": "SAMA"}
# Asset types, phases and root-cause categories with the interface's own Arabic labels.
ASSET_TYPE = {
    "web_server": ("خادم ويب", "Web server"), "application_server": ("خادم تطبيق", "Application server"), "database": ("قاعدة بيانات", "Database"),
    "workstation": ("جهاز مستخدم", "Workstation"), "router": ("راوتر", "Router"), "switch": ("محول شبكة", "Switch"), "firewall": ("جدار ناري", "Firewall"),
    "security_appliance": ("جهاز أمني", "Security appliance"), "container": ("حاوية", "Container"), "cloud_asset": ("أصل سحابي", "Cloud asset"),
    "identity_provider": ("مزود الهوية", "Identity provider"), "email_gateway": ("بوابة البريد", "Email gateway"), "mobile_device": ("جهاز محمول", "Mobile device"),
    "storage": ("نظام تخزين", "Storage"), "virtual_machine": ("آلة افتراضية", "Virtual machine"), "industrial_device": ("جهاز صناعي", "Industrial device"),
    "user_account": ("حساب مستخدم", "User account"), "other": ("أخرى", "Other"), "unknown": ("غير معروف", "Unknown"),
}  # fmt: skip
PHASE = {
    "acknowledgement": ("إقرار الاستلام", "Acknowledgement"), "detection": ("الرصد", "Detection"),
    "triage": ("الفرز", "Triage"), "analysis": ("التحليل", "Analysis"), "containment": ("الاحتواء", "Containment"), "eradication": ("الإزالة", "Eradication"),
    "recovery": ("التعافي", "Recovery"), "validation": ("التحقق من الفاعلية", "Validation"), "review": ("المراجعة", "Review"),
}  # fmt: skip
CAUSE = {
    "compromised_credentials": ("اعتماد مخترق", "Compromised credentials"), "misconfiguration": ("ضعف إعداد", "Misconfiguration"),
    "exploited_vulnerability": ("استغلال ثغرة", "Exploited vulnerability"), "phishing": ("تصيد أو هندسة اجتماعية", "Phishing or social engineering"),
    "excessive_privileges": ("صلاحيات زائدة", "Excessive privileges"), "monitoring_gap": ("فجوة مراقبة", "Monitoring gap"), "supply_chain": ("سلسلة توريد", "Supply chain"),
    "unpatched_software": ("برمجيات غير محدثة", "Unpatched software"), "weak_authentication": ("مصادقة ضعيفة", "Weak authentication"),
    "insecure_remote_access": ("وصول بعيد غير آمن", "Insecure remote access"), "insufficient_segmentation": ("تقسيم شبكي غير كاف", "Insufficient segmentation"),
    "data_exposure": ("انكشاف بيانات", "Data exposure"), "process_gap": ("فجوة في الإجراءات", "Process gap"), "unknown": ("غير معروف", "Unknown"), "other": ("أخرى", "Other"),
}  # fmt: skip

TITLES = {
    "executive_brief": ("موجز تنفيذي للحادثة", "Executive incident brief"),
    "nca_notification": ("تقرير إبلاغ الهيئة الوطنية للأمن السيبراني وإغلاق الحادثة", "NCA incident notification and closure report"),
    "sama_formal": ("التقرير الرسمي لحادثة الأمن السيبراني إلى البنك المركزي السعودي", "SAMA formal cyber incident report"),
}


def title(template: str, language: str) -> str:
    return TITLES[template][0 if language == "ar" else 1]


def _choose(language: str):
    def pick(pair: tuple[str, str]) -> str:
        return pair[0] if language == "ar" else pair[1]

    return pick


def when(value: Any) -> Any:
    """A recorded time as YYYY-MM-DD HH:MM UTC; the snapshot keeps the exact value."""
    if not isinstance(value, str) or len(value) < 16:
        return value
    try:
        return parse_timestamp(value).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return value


def _identity(kind: str, item: dict[str, Any]) -> tuple[str, str] | None:
    """What makes two records the same asset or indicator (socify.autopsy_api.duplicate_record): type and trimmed,
    case-insensitive name; type and value."""
    if kind == "asset":
        return str(item.get("type")), str(item.get("name") or "").strip().casefold()
    if kind == "indicator":
        return str(item.get("type")), str(item.get("value") or "")
    return None


def _records(payload: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    """The case's records of one kind. An asset or indicator recorded twice (cases from before duplicates were refused)
    is listed and counted once, so a report never inflates the assets affected."""
    items, seen = [], set()
    for record in payload.get("records", {}).get(kind, []):
        item = record.get("payload", {})
        key = _identity(kind, item)
        if key is not None:
            if key in seen:
                continue
            seen.add(key)
        items.append(item)
    return items


# A document is a list of sections; a section holds blocks the renderers draw as bordered tables:
#   {"kind": "facts", "rows": [(label, value), ...]}                    two columns, label and value
#   {"kind": "table", "columns": [(header, share), ...], "rows": [[cell, ...], ...], "ltr": {column, ...}}
#   {"kind": "text", "text": str}
# ``share`` is the column's share of the page width (the columns of one table add up to 100), so a 64-character hash
# or a URL gets the wide column it needs. ``ltr`` lists columns that hold left-to-right values (addresses, hashes,
# references) even in an Arabic report.


def _facts(rows: list[tuple[str, Any]]) -> dict[str, Any]:
    return {"kind": "facts", "rows": rows}


def _table(columns: list[tuple[str, int]], rows: list[list[Any]], ltr: set[int] | None = None) -> dict[str, Any]:
    return {"kind": "table", "columns": columns, "rows": rows, "ltr": ltr or set()}


def _text(text: Any) -> dict[str, Any]:
    return {"kind": "text", "text": text}


def detection_time(case: dict[str, Any], compliance: dict[str, Any], milestones: dict[str, Any]) -> Any:
    """When the incident was detected, as the case holds it: the clock start a person recorded, then the evidenced
    detection milestone, else None (printed as not recorded). The case creation time the deadlines fall back to is
    never printed as the detection time. A snapshot stored before the basis was kept has a clock start always filled,
    with the creation time when nobody set one: there a value equal to the creation time is read as not recorded."""
    clock = compliance.get("clock_started_at")
    if "clock_basis" in compliance:
        recorded = clock if compliance["clock_basis"] == "recorded" else None
    else:
        recorded = clock if clock != case.get("created_at") else None
    return recorded or milestones.get("detection")


def document(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The sections of a regulatory template, every label and enumerated value already in the report's language."""
    language = payload.get("language", "ar")
    pick = _choose(language)
    missing = pick(("غير مسجل", "Not recorded"))
    none_recorded = pick(("لا توجد عناصر مسجلة", "Nothing recorded"))
    case = payload["case"]
    milestones = (payload.get("metrics") or {}).get("milestones") or {}
    compliance = payload.get("compliance") or {}
    figures = compliance.get("figures") or {}
    gates = compliance.get("gates") or {}
    context = payload.get("context") or {}
    detected = detection_time(case, compliance, milestones)

    def value(item: Any) -> Any:
        return missing if item in (None, "", []) else item

    def enum(table: dict[str, tuple[str, str]], item: Any) -> str:
        if item in table:
            return pick(table[item])
        return missing if item in (None, "") else str(item)

    def name() -> str:
        return (case.get("title_en") or case["title"]) if language == "en" else case["title"]

    def section(heading: tuple[str, str] | str, *blocks: dict[str, Any]) -> dict[str, Any]:
        return {"title": heading if isinstance(heading, str) else pick(heading), "blocks": list(blocks)}

    def table_or_empty(columns, rows, ltr=None) -> dict[str, Any]:
        return _table(columns, rows, ltr) if rows else _text(none_recorded)

    def percent(item: Any) -> str | None:
        return f"{item['confidence']}%" if item.get("confidence") is not None else None

    def assets() -> dict[str, Any]:
        rows = [
            [
                value(item.get("name")),
                enum(ASSET_TYPE, item.get("type")),
                enum(ROLE, item.get("role")),
                enum(IMPORTANCE, item.get("importance") or "unknown"),
                value(item.get("owner")),
            ]
            for item in _records(payload, "asset")
        ]
        columns = [
            (pick(("الأصل", "Asset")), 26),
            (pick(("النوع", "Type")), 18),
            (pick(("الدور", "Role")), 18),
            (pick(("الأهمية", "Importance")), 14),
            (pick(("المالك", "Owner")), 24),
        ]
        return table_or_empty(columns, rows, {0})

    def indicators() -> dict[str, Any]:
        rows = [
            [
                value(item.get("value")),
                enum(INDICATOR_TYPE, item.get("type")),
                enum(INDICATOR_CLASS, item.get("classification")),
                percent(item) or missing,
                value(item.get("source")),
            ]
            for item in _records(payload, "indicator")
        ]
        columns = [
            (pick(("القيمة", "Value")), 40),
            (pick(("النوع", "Type")), 14),
            (pick(("التصنيف", "Classification")), 14),
            (pick(("الثقة", "Confidence")), 14),
            (pick(("المصدر", "Source")), 18),
        ]
        return table_or_empty(columns, rows, {0})

    def containment() -> list[dict[str, Any]]:
        actions = [
            [
                enum(CONTAINMENT, item.get("action")),
                value(item.get("target_value")),
                enum(STATUS, item.get("state")),
                value(when(item.get("rolled_back_at") or item.get("executed_at"))),
                pick(("محاكاة", "Simulation")) if item.get("dry_run") else pick(("تنفيذ فعلي", "Live")),
            ]
            for item in payload.get("containment") or []
        ]
        responses = [
            [value(item.get("title")), enum(PHASE, item.get("phase")), enum(STATUS, item.get("status")), value(when(item.get("performed_at")))]
            for item in _records(payload, "response")
        ]
        blocks = []
        if actions:
            columns = [
                (pick(("الإجراء", "Action")), 20),
                (pick(("الهدف", "Target")), 26),
                (pick(("الحالة", "State")), 15),
                (pick(("الوقت", "Time")), 25),
                (pick(("الوضع", "Mode")), 14),
            ]
            blocks.append(_table(columns, actions, {1, 3}))
        if responses:
            columns = [
                (pick(("إجراء الاستجابة", "Response action")), 43),
                (pick(("المرحلة", "Phase")), 16),
                (pick(("الحالة", "Status")), 16),
                (pick(("الوقت", "Time")), 25),
            ]
            blocks.append(_table(columns, responses, {3}))
        return blocks or [_text(none_recorded)]

    def corrective(states: set[str] | None = None) -> dict[str, Any]:
        rows = [
            [value(item.get("title")), enum(STATUS, item.get("status")), value(when(item.get("due_at")))]
            for item in _records(payload, "corrective")
            if states is None or item.get("status") in states
        ]
        return table_or_empty([(pick(("الإجراء", "Action")), 55), (pick(("الحالة", "Status")), 20), (pick(("الموعد", "Due")), 25)], rows, {2})

    def causes() -> dict[str, Any]:
        rows = [[enum(CAUSE, item.get("category")), value(item.get("conclusion")), percent(item) or missing] for item in _records(payload, "root_cause")]
        return table_or_empty([(pick(("الفئة", "Category")), 26), (pick(("الاستنتاج", "Conclusion")), 60), (pick(("الثقة", "Confidence")), 14)], rows)

    def controls(authority: str | None) -> dict[str, Any]:
        rows = []
        for item in compliance.get("controls") or []:
            if authority is not None and item.get("authority") != authority:
                continue
            if item.get("in_catalog") is False:
                # Kept on the case after a later edition of its catalogue dropped it (socify.compliance.case_view).
                rows.append([f"{item['code']} {item['id']}", pick(("لم يعد في الكتالوج", "No longer in the catalog"))])
                continue
            text = item.get("text") or item.get("name") or {}
            rows.append([f"{item['code']} {item['id']}", text.get(language) or text.get("ar") or missing])
        return table_or_empty([(pick(("الضابط", "Control")), 24), (pick(("المتطلب", "Requirement")), 76)], rows, {0})

    def deadlines(regulator: str | None = None) -> list[dict[str, Any]]:
        rows = [
            [
                enum(STEPS, item.get("step")),
                REGULATORS.get(item.get("regulator"), str(item.get("regulator"))),
                enum(DEADLINE_STATUS, item.get("status")),
                value(when(item.get("due_at"))),
                value(when(item.get("done_at"))) if item.get("done_at") else "—",
            ]
            for item in compliance.get("deadlines") or []
            if regulator is None or item.get("regulator") == regulator
        ]
        columns = [
            (pick(("الخطوة", "Step")), 19),
            (pick(("الجهة", "Regulator")), 15),
            (pick(("الحالة", "Status")), 16),
            (pick(("الموعد", "Due")), 25),
            (pick(("أُنجز", "Done")), 25),
        ]
        blocks = [table_or_empty(columns, rows, {1, 3, 4})]
        # Deadlines counted from an assumed start say so where they are printed: a regulator reading the table must not
        # take the case creation time for the recorded detection.
        if rows and compliance.get("clock_basis") == "case_created":
            blocks.append(
                _text(
                    pick(
                        (
                            "تُحسب المهل من وقت إنشاء القضية لأنه لم يُسجل وقت بدء العد.",
                            "Deadlines are counted from the case creation time because no clock start was recorded.",
                        )
                    )
                )
            )
        return blocks

    def gate_rows(keys: tuple[str, ...]) -> dict[str, Any]:
        rows = []
        for key in keys:
            entry = gates.get(key)
            if not entry:
                rows.append([pick(GATE_TITLES[key]), pick(("لم يُسجل", "Not recorded")), "—"])
                continue
            shown = pick(CHOICES[entry["value"]]) if entry.get("value") in CHOICES else entry.get("value") or pick(("تم", "Done"))
            rows.append([pick(GATE_TITLES[key]), shown, value(when(entry.get("occurred_at")))])
        return _table([(pick(("الخطوة", "Step")), 45), (pick(("المسجل", "Recorded")), 30), (pick(("الوقت", "Time")), 25)], rows, {2})

    def timeline() -> dict[str, Any]:
        rows = [
            [pick(("أقدم نشاط مثبت", "Earliest evidenced activity")), value(when(milestones.get("first_evidenced_activity")))],
            [pick(("الاكتشاف", "Detection")), value(when(detected))],
            [pick(("الاحتواء", "Containment")), value(when(milestones.get("containment")))],
            [pick(("التعافي", "Recovery")), value(when(milestones.get("recovery")))],
            [pick(("الإغلاق", "Closure")), value(when(case.get("closed_at")))],
        ]
        return _table([(pick(("المرحلة", "Milestone")), 50), (pick(("الوقت", "Time")), 50)], rows, {1})

    summary = _facts(
        [
            (pick(("الحادثة", "Incident")), name()),
            (pick(("المرجع", "Reference")), case["reference"]),
            (pick(("الخطورة", "Severity")), enum(SEVERITY, case.get("severity"))),
            (pick(("الحالة", "Status")), enum(CASE_STATUS, case.get("status"))),
            (pick(("وقت الاكتشاف", "Detected")), value(when(detected))),
        ]
    )
    template = payload.get("template")
    if template == "executive_brief":
        assessment = payload.get("investigation_assessment") or {}
        impact = _facts(
            [
                (pick(("وصف الأثر", "Impact")), value(figures.get("impact"))),
                (pick(("العملاء المتأثرون", "Customers impacted")), value(figures.get("customers_impacted"))),
                (pick(("التكلفة التقديرية", "Estimated cost")), _money(figures.get("estimated_cost"), figures.get("currency"), missing)),
                (pick(("الأصول المتأثرة", "Assets affected")), len(_records(payload, "asset"))),
            ]
        )
        return [
            section(("ملخص الحادثة", "Incident summary"), summary),
            section(("ما حدث", "What happened"), _text(value(assessment.get("executive_note") or context.get("objective")))),
            section(("السبب الجذري", "Root cause"), causes()),
            section(("الأثر", "Impact"), impact),
            section(("ما نُفذ", "Actions taken"), *containment()),
            section(("الموقف التنظيمي", "Regulatory status"), *deadlines()),
            section(("الخطوات التالية", "Next steps"), corrective({"open", "in_progress", "planned"})),
        ]
    if template == "nca_notification":
        classification = _facts(
            [
                *summary["rows"],
                (pick(("تصنيف المعلومات", "Information classification")), enum(CLASSIFICATION, context.get("classification"))),
                (pick(("نتيجة الهجوم", "Attack outcome")), enum(OUTCOME, context.get("attack_outcome"))),
            ]
        )
        return [
            section(("التصنيف", "Classification"), classification),
            section(("الخط الزمني", "Timeline"), timeline()),
            section(("الأصول المتأثرة", "Affected assets"), assets()),
            section(("حزمة مؤشرات الاختراق", "IoC package"), indicators()),
            section(("الاحتواء والتعافي", "Containment and recovery"), *containment()),
            section(("ضوابط الهيئة المتأثرة", "Impacted NCA controls"), controls("NCA")),
            section(("الإجراءات التصحيحية", "Corrective actions"), corrective()),
            section(
                ("سجل الإبلاغ", "Reporting record"),
                gate_rows(("nca_initial_notification", "nca_haseen_reference", "nca_ioc_sharing", "nca_detailed_report", "nca_closure_report")),
            ),
            section(("المهل", "Deadlines"), *deadlines("nca")),
        ]
    if template == "sama_formal":
        fields = {field: pick(names) for field, names in SAMA_FIELDS.items()}
        level = {"critical": ("عالية", "High"), "high": ("عالية", "High"), "medium": ("متوسطة", "Medium")}.get(case.get("severity"))
        footholds = [[value(item.get("title")), value(when(item.get("first_observed_at")))] for item in _records(payload, "foothold")]
        technical = [
            _facts([(pick(("الهدف والنطاق", "Objective and scope")), value(context.get("objective")))]),
            table_or_empty([(pick(("نقطة الدخول", "Foothold")), 70), (pick(("أول نشاط مثبت", "First observed")), 30)], footholds, {1}),
            *containment(),
        ]
        return [
            section(fields["a"], _text(name())),
            section(fields["b"], _text(pick(level) if level else pick(("دون حد الإبلاغ (منخفضة)", "Below the reporting threshold (low)")))),
            section(fields["c"], _text(value(when(milestones.get("first_evidenced_activity"))))),
            section(fields["d"], _text(value(when(detected)))),
            section(fields["e"], assets()),
            section(fields["f"], *technical),
            section(fields["g"], causes()),
            section(
                fields["h"],
                _text(pick(("المنفذة", "Performed"))),
                corrective({"completed", "validated"}),
                _text(pick(("المخطط لها", "Planned"))),
                corrective({"open", "in_progress", "planned"}),
            ),
            section(
                fields["i"],
                _facts(
                    [
                        (pick(("الوصف", "Description")), value(figures.get("impact"))),
                        (pick(("العملاء المتأثرون", "Customers impacted")), value(figures.get("customers_impacted"))),
                    ]
                ),
            ),
            section(fields["j"], _text(_money(figures.get("estimated_cost"), figures.get("currency"), missing))),
            section(fields["k"], _text(_money(figures.get("corrective_cost"), figures.get("currency"), missing))),
            section(
                ("الإبلاغ وعدم الممانعة", "Notification and media clearance"),
                gate_rows(("sama_it_risk_notified", "sama_media_no_objection", "sama_formal_report")),
            ),
            section(("المهل", "Deadlines"), *deadlines("sama")),
        ]
    raise ValueError("unknown report template")


def _money(amount: Any, currency: Any, missing: str) -> str:
    if amount is None:
        return missing
    return f"{amount:,.2f} {currency or ''}".strip()


SAMA_FIELDS = {
    "a": ("(أ) عنوان الحادثة", "(a) Title of the incident"),
    "b": ("(ب) تصنيف الحادثة", "(b) Classification of the incident"),
    "c": ("(ج) تاريخ ووقت وقوع الحادثة", "(c) Date and time the incident occurred"),
    "d": ("(د) تاريخ ووقت اكتشاف الحادثة", "(d) Date and time the incident was detected"),
    "e": ("(هـ) الأصول المعلوماتية المتأثرة", "(e) Information assets involved"),
    "f": ("(و) التفاصيل الفنية", "(f) Technical details"),
    "g": ("(ز) تحليل السبب الجذري", "(g) Root-cause analysis"),
    "h": ("(ح) الإجراءات التصحيحية المنفذة والمخطط لها", "(h) Corrective activities performed and planned"),
    "i": ("(ط) وصف الأثر وعدد العملاء المتأثرين", "(i) Impact, including customers impacted"),
    "j": ("(ي) إجمالي التكلفة التقديرية للحادثة", "(j) Total estimated cost of the incident"),
    "k": ("(ك) التكلفة التقديرية للإجراءات التصحيحية", "(k) Estimated cost of corrective actions"),
}
