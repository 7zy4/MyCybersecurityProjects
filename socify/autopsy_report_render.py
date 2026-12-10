import base64
import contextlib
import hashlib
import html
import io
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

from .autopsy_domain import canonical
from .case_states import STATE_WORDS

# Imported here, not on first use: the isolated renderer loads this module before it blocks file access.
from .regulatory_reports import document as regulatory_document
from .regulatory_reports import title as template_title
from .report_brand import design_tokens, png_logo, print_font_files, report_fonts, report_style
from .report_docx import (
    add_report_run,
    append_rows,
    cell_xml,
    configure_style,
    embed_report_fonts,
    is_arabic,
    paragraph_xml,
    row_xml,
    run_xml,
    set_direction,
)
from .report_language import GENERATED
from .report_language import english as report_english
from .roles import BY_SLUG, ROLES
from .task_titles import TITLES, task_title
from .validation import BIDI_CONTROLS

FORMATS = {
    "json": "application/json",
    "html": "text/html",
    "md": "text/markdown",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
}
LABELS = {
    "payload": "تفاصيل التحقيق",
    "notes": "ملاحظات التحقيق",
    "body": "الملاحظة أو القرار",
    "five_whys": "أسئلة السبب الجذري",
    "prepared_by": "أعدّه العضو",
    "manager_decision": "قرار المدير",
    "manager_comment": "تعليق المدير",
    "acknowledged_by": "اعتمده العضو",
    "acknowledged_at": "وقت الاعتماد",
    "logon_events": "تسجيل الدخول",
    "outcome": "النتيجة",
    "windows_event_id": "معرف حدث Windows",
    "account_domain": "نطاق الحساب",
    "logon_type": "نوع الدخول",
    "logon_type_code": "رمز نوع الدخول",
    "authentication_package": "آلية المصادقة",
    "logon_id": "معرف جلسة الدخول",
    "source_workstation": "جهاز المصدر",
    "logon_status": "رمز الحالة",
    "logon_substatus": "رمز الحالة الفرعي",
    "network_alerts": "تنبيهات الشبكة",
    "ids_rule": "معرف قاعدة الرصد",
    "ids_priority": "أولوية الرصد",
    "ids_classification": "تصنيف التنبيه",
    "ids_signature": "وصف التنبيه",
    "packet_number": "رقم الحزمة",
    "source_timestamp": "توقيت المصدر",
    "source_type": "نوع المصدر",
    "source_port": "منفذ المصدر",
    "source_ip": "عنوان المصدر",
    "destination_ip": "عنوان الوجهة",
    "source_ports": "منافذ المصدر",
    "event_ids": "معرفات السجلات المرتبطة",
    "hostname": "الجهاز",
    "username": "الحساب",
    "content_inspection": "فحص المحتوى والترميزات",
    "network_analysis": "تحليل الشبكة",
    "endpoint_results": "نتائج الأجهزة",
    "runtime_events": "أمن الأنظمة والحاويات",
    "runtime_rule": "قاعدة الرصد",
    "runtime_priority": "أولوية الرصد",
    "runtime_source": "مصدر الحدث",
    "sensor_hostname": "حساس الجمع",
    "container_id": "معرف الحاوية",
    "container_name": "الحاوية",
    "container_image": "صورة الحاوية",
    "container_image_tag": "وسم الصورة",
    "kubernetes_namespace": "نطاق الحاويات",
    "kubernetes_pod": "مجموعة الحاويات",
    "kubernetes_node": "عقدة التشغيل",
    "process_name": "العملية",
    "parent_process": "العملية الأم",
    "process_id": "معرف العملية",
    "parent_process_id": "معرف العملية الأم",
    "process_path": "مسار العملية",
    "command_line": "سطر الأوامر",
    "file_path": "مسار الملف",
    "connection_count": "عدد الاتصالات",
    "periodic_count": "الاتصالات الدورية",
    "pair_count": "أزواج الاتصال",
    "median_interval_seconds": "وسيط الفاصل بالثواني",
    "interval_mad_seconds": "الانحراف المطلق الوسيط بالثواني",
    "regularity_percent": "انتظام الفواصل %",
    "periodic": "اتصال دوري",
    "bytes_sent": "البايتات المرسلة",
    "bytes_received": "البايتات المستقبلة",
    "timed_connections": "الاتصالات ذات الوقت المعروف",
    "items": "النتائج",
    "event_count": "عدد السجلات",
    "destination_port": "منفذ الوجهة",
    "protocol": "البروتوكول",
    "first_seen": "أول اتصال",
    "last_seen": "آخر اتصال",
    "events_truncated": "روابط الأدلة مقتصرة على أول 50 سجلًا",
    "names": "النطاقات",
    "byte_measurements": "الاتصالات ذات قياس حجم",
    "longest_connection_seconds": "أطول اتصال بالثواني",
    "action": "الإجراء",
    "query": "الاستعلام",
    "columns": "الحقول",
    "event_id": "معرف السجل",
    "raw_hash": "بصمة السجل",
    "engine": "محرك الفحص",
    "findings": "النتائج",
    "decoded": "النصوص المفكوكة",
    "kind": "النوع",
    "field": "الحقل",
    "offset": "إزاحة الأحرف",
    "length": "عدد الأحرف",
    "layer": "الطبقة",
    "layers": "الطبقات",
    "depth": "رقم الطبقة",
    "encoding": "الترميز",
    "text": "النص",
    "value": "القيمة",
    "truncated": "تجاوز حد الفحص",
    "depth_limit_reached": "بلوغ حد الطبقات",
    "decoded_threat_count": "مطابقات أنماط التهديد بعد فك الترميز",
    "entry_type": "نوع عنصر الخط الزمني",
    "time_basis": "أساس التوقيت",
    "actor_id": "أجراه العضو",
    "key": "مرجع العنصر",
    "decision": "القرار الموثق",
    "task_id": "المهمة المرتبطة",
    "scope": "نطاق الفحص وحدود الاستنتاج",
    "counts_by_assessment": "تقييم أصول النطاق",
    "asset_records": "عدد الأصول الموثقة",
    "confirmed": "متأثر مؤكد",
    "suspected": "مشتبه",
    "checked_clear": "فُحص ضمن نطاق موثق",
    "unexamined": "لم يُفحص",
    "undetermined": "غير محسوم",
    "excluded_observations": "الملاحظات المستبعدة من تحديد أقدم نشاط",
    "earliest_retained_observation": "أقدم ملاحظة محفوظة مدعومة بدليل",
    "counts": "موجز الأدلة المتاحة",
    "normalized_logs": "السجلات المطبَّعة",
    "historical_normalized_logs": "السجلات المرتبطة تاريخيًا",
    "status_at_preparation": "حالة القضية عند إعداد النسخة",
    "created_at": "وقت الإنشاء",
    "closed_at": "وقت الإغلاق",
    "updated_at": "آخر تعديل",
    "priority": "الأولوية",
    "severity": "درجة الخطورة",
    "version": "الإصدار",
    "name": "الاسم",
    "role": "الدور",
    "responsibility": "المسؤولية",
    "user_id": "معرف العضو",
    "created_by": "المؤلف",
    "updated_by": "آخر محرر",
    "created_by_name": "المؤلف",
    "updated_by_name": "آخر محرر",
    "first_response_delay_seconds": "المدة حتى أول استجابة بالثواني",
    "closure_delay_seconds": "المدة من الرصد حتى الإغلاق بالثواني",
    "first_response": "وقت أول استجابة مثبتة",
    "milestones": "مراحل الاستجابة",
    "added_by": "أضافه العضو",
    "added_at": "وقت حفظ الدليل",
    "id": "المعرف",
    "basis": "أساس حساب القياسات وحدودها",
    "first_evidenced_activity": "أقدم نشاط مثبت بالدليل",
    "detection": "وقت الرصد المثبت",
    "acknowledgement": "وقت إقرار الاستلام",
    "containment": "وقت الاحتواء المثبت",
    "recovery": "وقت التعافي المثبت",
    "detection_delay_seconds": "المدة حتى الرصد بالثواني",
    "acknowledgement_delay_seconds": "المدة حتى الإقرار بالثواني",
    "containment_delay_seconds": "المدة حتى الاحتواء بالثواني",
    "recovery_delay_seconds": "المدة حتى التعافي بالثواني",
    "missing_or_inconsistent_times": "الأوقات الناقصة أو غير المتسقة",
    "issues": "ملاحظات القياس",
    "evidence_type": "نوع الدليل",
    "source": "المصدر",
    "confidence": "الثقة",
    "details": "تفاصيل التحقيق",
    "legal_hold": "الحجز القانوني",
    "retention_until": "الاحتفاظ حتى",
    "format": "الصيغة",
    "original_filename": "اسم الأصل",
    "parser_version": "إصدار المحلل",
    "accepted": "السجلات المقبولة",
    "rejected": "السجلات المرفوضة",
    "head_sha256": "بصمة رأس سلسلة الحيازة",
    "entries": "عدد حركات الحيازة",
    "summary": "الملخص التنفيذي",
    "case": "بيانات القضية ونطاق التحقيق",
    "context": "الهدف وقرار التنبيه ونتيجة الهجوم",
    "metrics": "قياسات مراحل الاستجابة",
    "members": "المسؤوليات",
    "asset": "الأصول ونطاق الأثر",
    "indicator": "المؤشرات المرصودة والمثبتة",
    "timeline": "الخط الزمني والتعليقات",
    "hypothesis": "الفرضيات والأدلة",
    "foothold": "أقدم نقطة اختراق مثبتة وحدود الاستنتاج",
    "root_cause": "الأسباب الجذرية وتحليل لماذا الخمس",
    "playbook": "كتيبات الاستجابة ونتائج الخطوات",
    "response": "الاستجابة والاحتواء والتحقق",
    "escalation": "سجل التصعيد والاستلام والاستجابة",
    "war_room": "قرارات غرفة التحقيق المشتركة",
    "corrective": "التوصيات والإجراءات التصحيحية",
    "reputation": "نتائج السمعة المستوردة يدويًا",
    "analysis": "التحليل المحلي",
    "alerts": "التنبيهات",
    "tasks": "المهام",
    "evidence": "فهرس الأدلة وبصماتها",
    "imports": "الأصول المستوردة وإصدارات المعالجة",
    "custody": "سلامة سلسلة الحيازة",
    "history": "تاريخ حالات القضية",
    "limitations": "حدود التقرير والتحليل",
    "title": "العنوان",
    "title_en": "العنوان بالإنجليزية",
    "reason": "السبب",
    "objective": "الهدف",
    "status": "الحالة",
    "quick_report_status": "الحالة",
    "classification": "تصنيف السرية",
    "attack_outcome": "نتيجة الهجوم",
    "alert_verdict": "قرار التنبيه",
    "sha256": "بصمة SHA-256",
    "source_version": "إصدار القضية",
    "generated_at": "وقت إعداد النسخة",
    "evidence_id": "مرجع الدليل",
    "performed_at": "وقت التنفيذ",
    "performed_by": "من نفذ الإجراء",
    "conclusion": "الاستنتاج",
    "limitations_text": "حدود الاستنتاج",
    "event_time": "وقت الحدث",
    "question": "السؤال",
    "answer": "الإجابة",
    "reference": "مرجع القضية",
    "revision": "إصدار التقرير",
    "profile": "سياسة مشاركة التقرير",
    "integrity_valid": "سلامة السلسلة عند إعداد التقرير",
    "case_status": "الحالة",
    "asset_id": "الأصل",
    "first_observed_at": "وقت أول ملاحظة",
    "detected_at": "وقت الرصد",
    "review": "مراجعة المحلل للتنبيه",
    "verdict": "الحكم",
    "assessment": "التقييم",
    "importance": "الأهمية",
    "type": "النوع",
    "category": "الفئة",
    "statement": "نص الفرضية",
    "escalate": "متى يُصعَّد",
    "execution_mode": "وضع التنفيذ",
    "steps": "خطوات الكتيب",
    "approval_required": "يتطلب اعتماد المدير",
    "approved_at": "وقت الاعتماد",
    "approved_by": "اعتمده العضو",
    "completed_at": "وقت الإكمال",
    "completed_by": "أكمله العضو",
    "description": "الوصف",
    "description_en": "الوصف بالإنجليزية",
    "phase": "المرحلة",
    "required": "إلزامية",
    "template_id": "معرف القالب",
    "template_name": "القالب",
    "template_name_en": "اسم القالب بالإنجليزية",
    "template_version": "إصدار القالب",
    "from_level": "من مستوى",
    "to_level": "إلى مستوى",
    "from_user": "المحيل",
    "to_user": "المحال إليه",
    "raised_at": "وقت التصعيد",
    "visibility": "الظهور",
    "due_at": "موعد الاستحقاق",
    "owner_id": "مسؤول الإجراء",
    "root_cause_id": "السبب الجذري المرتبط",
    "observed_time_known": "وقت الحدث معروف",
    "future_time": "وقت في المستقبل",
    "enrichment": "الإثراء المحلي",
    "checked_at": "وقت الفحص",
    "configuration_sha256": "بصمة الإعداد",
    "matches": "المطابقات",
    "matches_truncated": "المطابقات مقتصرة",
    "network": "الشبكة",
    "refresh_after": "التحديث بعد",
    "active_occurrences": "مرات الظهور في السجلات النشطة",
    "sla": "مهلة الاستجابة",
    "configured": "محددة",
    "notification": "التنبيه بالمهلة",
    "collections": "طلبات جمع الأدلة",
    "collector_id": "المكلف بالجمع",
    "recipe_id": "وصفة الجمع",
    "recipe_snapshot": "نسخة الوصفة",
    # A collection names its sources as the case screen does: the recipe's are the ones asked for, and a documented
    # collection lists those it gathered (collected_artifacts, see section_content) and those still missing.
    "artifacts": "المصادر المطلوبة",
    "collected_artifacts": "المصادر المجمعة فعليًا",
    "missing_artifacts": "المصادر التي لم تُجمع",
    "approval_reason": "سبب القرار",
    "tool": "أداة الجمع وإصدارها",
    "collected_at": "وقت الجمع",
    "documented_by": "وثّقه العضو",
    "documented_at": "وقت التوثيق",
    "tags": "الوسوم",
    "guidance": "الإرشاد",
    "purpose": "الغرض",
    "recipe_version": "إصدار الوصفة",
    "requested_at": "وقت الطلب",
    "requested_by": "طلبه العضو",
    "state": "الحالة",
    "postmortems": "مراجعات ما بعد الحادثة",
    "technique_id": "التقنية",
    "attack_version": "إصدار ATT&CK",
    "author_id": "كاتب الملاحظة",
    "assignee": "المحلل المسؤول",
    "filename": "اسم الملف المحفوظ",
    "skipped": "السجلات المتجاوزة",
    "total": "إجمالي السجلات",
    "active_version": "الإصدار النشط",
    "previous_value": "القيمة السابقة",
    "new_value": "القيمة الجديدة",
    "escalated_by": "صعّده العضو",
    "dry_run": "نمط التنفيذ",
    "policy": "سياسة المهلة",
    "calendar": "تقويم الاستجابة",
    "mode": "نمط التقويم",
    "timezone": "المنطقة الزمنية",
    "weekdays": "أيام العمل",
    "start_hour": "ساعة بداية العمل",
    "end_hour": "ساعة نهاية العمل",
    "holidays": "أيام العطل",
    "configured_at": "وقت تحديد المهلة",
    "configured_by": "حدد المهلة العضو",
    "minutes": "الدقائق المسموحة",
    "policy_version": "إصدار السياسة",
    "severity_at_configuration": "الخطورة عند تحديد المهلة",
    "elapsed_work_seconds": "الوقت المحتسب بالثواني",
    "paused_work_seconds": "وقت التوقف بالثواني",
    "remaining_work_seconds": "الوقت المتبقي بالثواني",
    "projected_due_at": "الموعد المتوقع",
    "matching_events": "الأحداث المطابقة",
    "watchlist_entry": "مدخل قائمة المراقبة",
}
ENUM_LABELS = {
    "interactive": "دخول تفاعلي",
    "network_logon": "دخول عبر الشبكة",
    "batch_logon": "دخول مهمة مجدولة",
    "service_logon": "دخول خدمة",
    "unlock_logon": "فتح القفل",
    "network_cleartext": "مصادقة شبكة بكلمة مرور غير مجزأة",
    "new_credentials": "بيانات اعتماد جديدة",
    "remote_interactive": "دخول تفاعلي عن بُعد",
    "cached_interactive": "دخول تفاعلي ببيانات مخزنة",
    "cached_remote_interactive": "دخول بعيد ببيانات مخزنة",
    "cached_unlock": "فتح القفل ببيانات مخزنة",
    "would_drop": "كان سيُحظر (would_drop)",
    "drop": "أُسقطت الحزمة (drop)",
    "credential_assignment": "بيانات اعتماد مكشوفة",
    "bearer_token": "رمز وصول مكشوف",
    "private_key": "مفتاح خاص مكشوف",
    "payment_card": "رقم بطاقة",
    "iban": "IBAN",
    "log": "سجل مصدر",
    "record": "سجل تحقيق أو إجراء",
    "note": "ملاحظة تحقيق",
    "documentation_time": "وقت التوثيق؛ ليس وقت وقوع الهجوم",
    "reported_action_time": "وقت إجراء مسجل بواسطة المنفذ",
    "investigator_observation_time": "وقت ملاحظة أدخله المحقق",
    "hypothesis_time": "توقيت فرضية غير مؤكدة",
    "escalation_time": "وقت إحالة داخل الفريق؛ ليس وقت وقوع الهجوم",
    "source": "وقت مسجل في المصدر",
    "source_year_and_zone_declared": "وقت المصدر مع سنة ومنطقة زمنية معلنتين",
    "source_year_assumed_not_verified": "سنة المصدر مفترضة وغير متحققة",
    "ingestion_fallback_not_observed_time": "وقت استيراد بديل؛ لا يثبت وقت الحدث",
    # A case's states (socify.case_states.STATE_WORDS), but "open" alone: an open corrective action is open, while an
    # open case is in initial triage (FIELD_ENUM_LABELS words the case's own status fields).
    **STATE_WORDS,
    "open": "مفتوحة",
    "successful": "ناجح",
    "success": "ناجح",
    "failed": "فشل",
    "blocked": "فاشل أو محجوب",
    "partial": "نجاح جزئي",
    "unknown": "غير معروف",
    "undetermined": "غير محسوم",
    "malicious": "خبيث مؤكد",
    "benign": "نشاط حميد",
    "false_positive": "إيجابي كاذب",
    "internal": "داخلي",
    "confidential": "سري",
    "restricted": "مقيد",
    "critical": "حرجة",
    "high": "عالية",
    "medium": "متوسطة",
    "low": "منخفضة",
    "owner": "مسؤول القضية",
    "previous_shift": "المناوبة السابقة",
    "monitoring": "المراقبة",
    # Workflow, approval, verdict, scope and asset values the report prints, in the interface's own words.
    "draft": "مسودة",
    "acknowledged": "تم الاستلام",
    "approved": "معتمد",
    "needs_followup": "يتطلب متابعة",
    "metadata_only_v1": "منقح: بيانات إحصائية وحالة فقط",
    "full": "كامل للاستخدام الداخلي المصرح",
    "high_risk": "مؤشرات خطورة مرتفعة",
    "low_signal_static_only": "لا مؤشرات بارزة في الفحص الساكن",
    "suspicious": "يحتاج إلى مراجعة",
    "user_account": "حساب مستخدم",
    "web_server": "خادم ويب",
    "confirmed": "متأثر مؤكد",
    "suspected": "مشتبه",
    "checked_clear": "فُحص ضمن نطاق موثق",
    "unexamined": "لم يُفحص",
    "planned": "مخطط",
    "in_progress": "جارٍ",
    "succeeded": "نجح",
    "not_applicable": "غير منطبق",
    "pending": "لم تبدأ",
    "rolled_back": "تم التراجع",
    "requested": "طُلبت",
    "completed": "مكتمل",
    "reviewed": "تمت المراجعة",
    "rejected": "مرفوض",
    # Roles read as their SCyWF job titles (socify.roles); escalation levels, case responsibilities and playbook step
    # roles name the role that holds them.
    **{role.slug: role.title_ar for role in ROLES},
    "l1": BY_SLUG["l1_analyst"].title_ar,
    "l2": BY_SLUG["l2_responder"].title_ar,
    "investigation": BY_SLUG["investigator"].title_ar,
    "management": BY_SLUG["soc_manager"].title_ar,
    "manager": BY_SLUG["soc_manager"].title_ar,
}


# The English report: the same labels and worded values, in English (socify.report_language); roles read as their
# SCyWF English titles.
LABELS_EN = {key: report_english(value) for key, value in LABELS.items()}
ENUM_LABELS_EN = {
    **{key: report_english(value) for key, value in ENUM_LABELS.items()},
    **{role.slug: role.title_en for role in ROLES},
    "l1": BY_SLUG["l1_analyst"].title_en,
    "l2": BY_SLUG["l2_responder"].title_en,
    "investigation": BY_SLUG["investigator"].title_en,
    "management": BY_SLUG["soc_manager"].title_en,
    "manager": BY_SLUG["soc_manager"].title_en,
}


def vocabulary(language: str = "ar") -> tuple[dict[str, str], dict[str, str]]:
    """The field labels and worded values for a report language."""
    return (LABELS_EN, ENUM_LABELS_EN) if language == "en" else (LABELS, ENUM_LABELS)


# The sources a collection recipe asks for (socify.autopsy_workflow.RECIPES), named as the case screen names them
# (autopsyArtifactLabels in static/autopsy_operations.js), so the documenting dialog, the missing-sources table and the
# report read the same. An identifier with no name (a recipe added later) is printed as stored.
ARTIFACT_LABELS = {
    "security_evtx": "سجل الأمان (EVTX)",
    "sysmon_evtx": "سجل Sysmon (EVTX)",
    "collection_manifest": "بيان الجمع",
    "auth_logs": "سجلات المصادقة",
    "system_logs": "سجلات النظام",
    "access_logs": "سجلات الوصول إلى خادم الويب",
    "application_logs": "سجلات التطبيق",
    "security_control_logs": "سجلات الضوابط الأمنية",
    "pcap_or_pcapng": "تسجيل حزم الشبكة (PCAP أو PCAPNG)",
    "sensor_metadata": "البيانات الوصفية للمستشعر",
}
ARTIFACT_FIELDS = frozenset({"artifacts", "collected_artifacts", "missing_artifacts"})
# A collection request's state, in the words of its card on the case screen (autopsyWorkflowState).
COLLECTION_STATES = {
    "pending_approval": "بانتظار الاعتماد",
    "approved": "معتمد",
    "rejected": "مرفوض",
    "documented": "وُثق الجمع",
    "documented_with_gaps": "وُثق الجمع جزئيًا",
}


def list_cell(key, cell, language: str = "ar") -> str:
    """One item of a list of plain values: a collection's source by its name, anything else as recorded."""
    if key in ARTIFACT_FIELDS and isinstance(cell, str) and cell in ARTIFACT_LABELS:
        return say(ARTIFACT_LABELS[cell], language)
    return display(cell, language)


def say(text: str, language: str = "ar") -> str:
    """Text the report writes itself, in the report's language (Arabic is the source)."""
    return report_english(text) if language == "en" else text


def display(value, language: str = "ar") -> str:
    text = str(value) if value is not None else say("غير مسجل", language)
    return BIDI_CONTROLS.sub(lambda match: f"\\u{ord(match[0]):04x}", text)


INTERNAL_FIELDS = {"schema", "revision", "version", "source_version", "parser_version", "system_key", "display_title"}
# Machine detail the JSON format keeps for whoever verifies the copy and the reader's formats leave out: an import's
# parser options, and a log's provenance and normalised fields.
READER_LEFT_OUT = frozenset({"autopsy_options", "provenance", "normalized_fields"})
# Fields that hold a member's account. The snapshot carries each beside the member's name (<field>_name, resolved when
# it is built); the reader's formats print the name, never the bare number, and «عضو رقم N» for an account that could
# not be named (a revision prepared before names were recorded, or an account since removed).
MEMBER_FIELDS = frozenset(
    {
        "assignee",
        "actor_id",
        "added_by",
        "created_by",
        "updated_by",
        "author_id",
        "completed_by",
        "approved_by",
        "reviewed_by",
        "owner_id",
        "performed_by",
        "to_user",
        "collector_id",
        "prepared_by",
        "acknowledged_by",
        "escalated_by",
        "from_user",
        "requested_by",
        "configured_by",
        "documented_by",
    }
)
UNNAMED_MEMBER = "عضو رقم {0}"
# A flag prints as a word: yes or no, and two flags with the words the screens use for them (the custody chain is
# «متسقة» as the case screen states it; a containment action is a simulation or a live run, as the regulatory report
# and the containment panel say). A Python bool is a flag wherever it sits; these fields are flags stored as 0 or 1.
FLAG_FIELDS = frozenset({"legal_hold", "required", "approval_required", "observed_time_known", "future_time", "integrity_valid", "dry_run"})
FLAG_WORDS = {"integrity_valid": ("متسقة", "غير متسقة"), "dry_run": ("محاكاة", "تنفيذ فعلي")}
YES_NO = ("نعم", "لا")
# Stored values the report words, by field. Where the same value means something else in another field the field
# chooses the word: an open case is in initial triage, as the case screens say, while an open corrective action is open.
WORDED_FIELDS = frozenset(
    {
        "status",
        "case_status",
        "status_at_preparation",
        "severity",
        "priority",
        "classification",
        "attack_outcome",
        "alert_verdict",
        "role",
        "responsibility",
        "from_level",
        "to_level",
        "time_basis",
        "entry_type",
        "kind",
        "action",
        "logon_type",
        "outcome",
        "quick_report_status",
        "manager_decision",
    }
)
# The quick report's own states and the manager's decision on it, worded as the case screen words them
# (autopsy_reports.js): an escalated quick report is one submitted for review, and a decision "closed" is the case's state.
QUICK_REPORT_STATUS_LABELS = {"draft": "مسودة", "escalated": "أُحيل للمراجعة", "acknowledged": "تمت المراجعة"}
MANAGER_DECISION_LABELS = {"approved": "معتمد", "needs_followup": "يتطلب متابعة", "closed": "مغلقة"}
FIELD_ENUM_LABELS = {
    "case_status": dict(STATE_WORDS),
    "status_at_preparation": dict(STATE_WORDS),
    "quick_report_status": QUICK_REPORT_STATUS_LABELS,
    "manager_decision": MANAGER_DECISION_LABELS,
}


def flag_word(key: str, value, language: str = "ar") -> str:
    yes, no = FLAG_WORDS.get(key, YES_NO)
    return say(yes if value else no, language)


def member_word(record: dict, key: str, language: str = "ar") -> str:
    """The member a field names: the name the snapshot recorded beside the account, else «عضو رقم N»."""
    name, account = record.get(f"{key}_name"), record.get(key)
    if name:
        return display(name, language)
    return display(None, language) if account is None else say(UNNAMED_MEMBER, language).format(account)


def scalar_text(record: dict, key: str, item, language: str = "ar") -> str:
    """One field's value as the reader's formats print it."""
    if item is None and key.endswith("_seconds"):
        return say("غير قابل للحساب", language)
    if key in MEMBER_FIELDS and (item is None or type(item) is int):
        return member_word(record, key, language)
    if isinstance(item, bool) or (key in FLAG_FIELDS and type(item) is int and item in (0, 1)):
        return flag_word(key, item, language)
    if key in WORDED_FIELDS and isinstance(item, str):
        if item in FIELD_ENUM_LABELS.get(key, {}):
            return say(FIELD_ENUM_LABELS[key][item], language)
        return vocabulary(language)[1].get(item, item)
    return display(item, language)


def printed_fields(record: dict):
    """The fields of a record the reader's formats print, in order: internal and machine fields left out, and a
    member's recorded name printed on its account's line rather than on its own."""
    for key, item in record.items():
        if key in INTERNAL_FIELDS or key in READER_LEFT_OUT:
            continue
        if key.endswith("_name") and key.removesuffix("_name") in MEMBER_FIELDS and key.removesuffix("_name") in record:
            continue
        yield key, item


def lines(value, depth=0, language="ar"):
    labels = vocabulary(language)[0]
    joiner = say("، ", language)
    if isinstance(value, dict):
        for key, item in printed_fields(value):
            if isinstance(item, list) and all(not isinstance(cell, (dict, list)) for cell in item):
                yield depth, f"{labels.get(key, key)}: " + (joiner.join(list_cell(key, cell, language) for cell in item) if item else "—")
            elif isinstance(item, (dict, list)):
                yield depth, say("عناصر الخط الزمني", language) if key == "entries" and isinstance(item, list) else labels.get(key, key)
                yield from lines(item, depth + 1, language)
            else:
                yield depth, f"{labels.get(key, key)}: {scalar_text(value, key, item, language)}"
    elif isinstance(value, list):
        if not value:
            yield depth, say("لا توجد عناصر مسجلة", language)
        if all(not isinstance(item, (dict, list)) for item in value):
            if value:
                yield depth, joiner.join(display(item, language) for item in value)
        else:
            for item in value:
                if isinstance(item, dict):
                    yield depth, record_heading(item, language)
                    heading_key = record_heading_key(item)
                    item = {key: cell for key, cell in item.items() if key != heading_key}
                yield from lines(item, depth + 1, language)
    else:
        yield depth, display(value, language)


def network_report_content(value):
    """Retain engine and grouping identities in the snapshot, not the reader's tables."""
    return {
        key: [{field: cell for field, cell in item.items() if field != "key"} for item in entry] if key == "items" else entry
        for key, entry in value.items()
        if key != "engine"
    }


def record_heading_key(item):
    for key in ("event_id", "reference", "title", "name", "question", "original_filename", "id"):
        if item.get(key) not in (None, ""):
            return key
    return None


def record_heading(item, language="ar"):
    key = record_heading_key(item)
    if key:
        return f"{vocabulary(language)[0].get(key, key)}: {display(item[key], language)}"
    if item.get("source_ip") and item.get("destination_ip"):
        return f"{item['source_ip']} → {item['destination_ip']}"
    return say("تفاصيل العنصر", language)


def report_table(value, *, localize=False):
    """Render structured evidence as labelled cells, never ordinal-only rows."""
    rows = []

    def row(label, cell, translate_value=False):
        label_copy = " data-ui-copy" if localize and label in LABELS.values() else ""
        value_copy = " data-ui-copy" if localize and translate_value else ""
        rows.append(
            f'<tr><th scope="row"{label_copy}>{html.escape(display(label))}</th><td><bdi dir="auto"{value_copy}>{html.escape(display(cell))}</bdi></td></tr>'
        )

    def group(label, record=None):
        content = html.escape(display(label))
        if localize:
            if record:
                key = record_heading_key(record)
                if key:
                    caption = html.escape(LABELS.get(key, key))
                    system_copy = " data-ui-copy" if key == "title" and TITLES.get(record.get("system_key"), (None, None))[1] == record[key] else ""
                    content = f'<span data-ui-copy>{caption}</span>: <bdi dir="auto"{system_copy}>{html.escape(display(record[key]))}</bdi>'
            elif label in LABELS.values() or label == "تفاصيل العنصر":
                content = f"<span data-ui-copy>{content}</span>"
        rows.append(f'<tr class="report-group"><th colspan="2">{content}</th></tr>')

    def walk(item, label="التفاصيل"):
        if isinstance(item, dict):
            for key, cell in printed_fields(item):
                caption = LABELS.get(key) or str(key)
                if isinstance(cell, dict):
                    group(caption)
                    walk(cell, caption)
                elif isinstance(cell, list):
                    walk(cell, caption)
                else:
                    text = scalar_text(item, key, cell)
                    row(caption, text, cell is None or (text != display(cell) and text in WORDED_TEXTS))
        elif isinstance(item, list):
            if all(not isinstance(cell, (dict, list)) for cell in item):
                row(label, "، ".join(display(cell) for cell in item) if item else "—")
            else:
                for cell in item:
                    group(record_heading(cell) if isinstance(cell, dict) else label, cell if isinstance(cell, dict) else None)
                    if isinstance(cell, dict):
                        heading_key = record_heading_key(cell)
                        cell = {key: value for key, value in cell.items() if key != heading_key}
                    walk(cell, label)
        else:
            row(label, item)

    walk(value)
    copy = " data-ui-copy" if localize else ""
    return f'<table class="qa-table report-facts"><thead><tr><th{copy}>الحقل</th><th{copy}>القيمة</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table>"


def section_content(section, value, language="ar"):
    """Translate generated decisions and diagnostics, never retained evidence text. In an English report the sentences
    the snapshot itself carries (the metrics basis, the limitations, a legacy or redacted case) are given in English."""
    if language == "en":
        value = _english_content(section, value)
    if section == "context":
        reasons = {
            "alert_review": "مراجعة تنبيه",
            "suspicious_activity": "نشاط مشتبه به",
            "threat_hunt": "صيد تهديد",
            "user_report": "بلاغ مستخدم",
            "forensic_review": "فحص أدلة رقمية",
            "other": "أخرى",
        }
        return {key: say(reasons.get(cell, cell), language) if key == "reason" and isinstance(cell, str) else cell for key, cell in value.items()}
    if section == "metrics" and isinstance(value.get("issues"), list):
        labels = vocabulary(language)[0]
        phases = {key: labels[key] for key in ("first_evidenced_activity", "detection", "acknowledgement", "containment", "recovery", "first_response")}
        phases["closure"] = labels["closed_at"]
        explanations = {
            "future timestamp": "طابع زمني مستقبلي؛ استُبعد من القياس",
            "missing or invalid timestamp": "الوقت مفقود أو غير صالح؛ لم تُحسب المدة",
            "negative interval excluded": "نهاية الفترة تسبق بدايتها؛ لم تُحسب المدة",
        }
        issues = []
        for issue in value["issues"]:
            phase, separator, explanation = issue.partition(": ") if isinstance(issue, str) else (None, None, None)
            issues.append(
                f"{phases[phase]}: {say(explanations[explanation], language)}" if separator and phase in phases and explanation in explanations else issue
            )
        return {**value, "issues": issues}
    if section == "workflow" and isinstance(value.get("collections"), list):
        return {**value, "collections": [_collection(record, language) for record in value["collections"]]}
    return value


def _collection(record, language: str = "ar"):
    """A collection request as the reader's formats print it: its state in the case screen's words, and the sources it
    gathered under their own label, apart from the recipe's (both are stored as "artifacts")."""
    payload = record.get("payload") if isinstance(record, dict) else None
    if not isinstance(payload, dict):
        return record
    shown = {}
    for key, item in payload.items():
        if key == "state" and isinstance(item, str) and item in COLLECTION_STATES:
            item = say(COLLECTION_STATES[item], language)
        shown["collected_artifacts" if key == "artifacts" else key] = item
    return {**record, "payload": shown}


# A redacted copy replaces the case title with this sentence; any other title is the case's own and stays as written.
REDACTED_TITLE = "قضية منقحة للعرض الإحصائي"


def _english_content(section, value):
    """The sentences SOCify wrote into the snapshot (socify.report_language.GENERATED), wherever they sit in a section,
    in English; every other value is the team's own text or evidence and stays exactly as recorded."""
    if isinstance(value, str):
        return report_english(value) if value in GENERATED else value
    if isinstance(value, list):
        return [_english_content(section, item) for item in value]
    if isinstance(value, dict):
        return {key: _english_content(section, item) for key, item in value.items()}
    return value


def sections(payload):
    """The investigation report's sections as (title, value) pairs. Regulatory templates are laid out by
    regulatory_reports.document alone, which every format reads."""
    language = "en" if payload.get("language") == "en" else "ar"
    labels = vocabulary(language)[0]
    assessment = payload.get("investigation_assessment")
    if assessment:
        yield (
            say("قرارات التحقيق", language),
            # The quick report's own status, worded as its screen words it (an escalated quick report is submitted for review).
            {"quick_report_status": assessment["status"], "updated_at": assessment["updated_at"], "prepared_by": assessment["prepared_by"]},
        )
        for question in assessment["resolved_questions"]:
            yield say(question["question"], language), say(question["answer_label"], language)
        if assessment.get("executive_note"):
            yield say("خلاصة المحقق", language), assessment["executive_note"]
        if assessment.get("manager_decision"):
            yield (
                say("مراجعة المدير", language),
                {key: assessment[key] for key in ("manager_decision", "manager_comment", "acknowledged_by", "acknowledged_at")},
            )
    for key in ("summary", "case", "context", "metrics", "scope", "members", "alerts"):
        if payload.get(key):
            content = section_content(key, payload[key], language)
            if key == "case":
                # The case's own status, worded as the case screens word it (an alert's or a task's status is not).
                content = {("case_status" if field == "status" else field): cell for field, cell in content.items()}
            yield labels[key], content
    for kind in (
        "asset",
        "indicator",
        "timeline",
        "hypothesis",
        "foothold",
        "root_cause",
        "playbook",
        "response",
        "escalation",
        "war_room",
        "reputation",
        "analysis",
        "corrective",
    ):
        records = payload.get("records", {}).get(kind, [])
        if records:
            yield (
                labels[kind],
                section_content(
                    kind,
                    [
                        {
                            **record.get("payload", {}),
                            **{key: value for key, value in record.items() if key not in {"payload", "kind", "created_by", "updated_by"}},
                        }
                        for record in records
                    ],
                    language,
                ),
            )
    for title, key in (
        ("فحص المحتوى والترميزات", "content_inspection"),
        ("تحليل الشبكة", "network_analysis"),
        ("نتائج الأجهزة", "endpoint_results"),
        ("أمن الأنظمة والحاويات", "runtime_events"),
        ("تنبيهات الشبكة", "network_alerts"),
        ("تسجيل الدخول", "logon_events"),
        ("الخط الزمني المشترك للأدلة والتحقيق والإجراءات", "chronology"),
        ("الإثراء المحلي ومصادر السمعة وإصداراتها", "observables"),
        ("مهلة الاستجابة وجمع الأدلة ومراجعة ما بعد الحادثة", "workflow"),
        ("توثيق MITRE ATT&CK وإصداره وأدلته", "techniques"),
        ("خط زمني للسجلات المختارة كأدلة وتوقيت مصادرها", "evidenced_timeline"),
        ("الملاحظات المشتركة الموروثة", "shared_notes"),
        ("نتائج الإغلاق الموروثة محفوظة بتاريخها", "legacy_closure"),
    ):
        if payload.get(key):
            yield say(title, language), section_content(key, network_report_content(payload[key]) if key == "network_analysis" else payload[key], language)
    for key in ("tasks", "evidence", "imports", "custody", "history", "limitations"):
        if payload.get(key):
            content = section_content(key, payload[key], language)
            if key == "tasks":
                content = [{**task, "title": task_title(task["title"], task.get("system_key"), language)} for task in content]
            yield labels[key], content


SEPARATOR_PREFIX = re.compile(r"[-\u2013\u2014|:;,]+ +")
SEPARATOR_SUFFIX = re.compile(r" +[-\u2013\u2014|:;,]+$")


def directional_fragments(text):
    """Isolate printable Latin runs without inserting controls into retained text."""
    start = 0
    while start < len(text):
        latin = " " <= text[start] <= "~"
        end = start + 1
        while end < len(text) and (" " <= text[end] <= "~") == latin:
            end += 1
        fragment = text[start:end]
        if latin and any(character.isalnum() for character in fragment):
            leading = len(fragment) - len(fragment.lstrip(" "))
            if start and fragment[leading:].startswith(": "):
                leading += 2
            # A separator between Arabic and Latin text (" - ", " | ", ": ") stays outside the isolated Latin run, so it
            # keeps its place between the two instead of travelling with the Latin text to the far side.
            separator = SEPARATOR_PREFIX.match(fragment, leading)
            if start and separator:
                leading = separator.end()
            trailing = len(fragment) - len(fragment.rstrip(" "))
            suffix = SEPARATOR_SUFFIX.search(fragment[: len(fragment) - trailing])
            if end < len(text) and suffix and suffix.start() > leading:
                trailing = len(fragment) - suffix.start()
            if leading:
                yield fragment[:leading], False
            yield fragment[leading : len(fragment) - trailing], True
            if trailing:
                yield fragment[-trailing:], False
        else:
            yield fragment, False
        start = end


def cover_meta(reference: str, revision: str) -> str:
    """The cover's reference and revision as one meta line of separately isolated parts, as the interface's metaLine
    builds it: the Latin reference never reorders the revision beside it, and the separator stays outside both."""
    return (
        f'<p class="report-meta"><bdi dir="ltr">{html.escape(reference)}</bdi>'
        f'<span class="report-meta-separator"> | </span><bdi>{html.escape(revision)}</bdi></p>'
    )


def directional_html(text):
    return "".join(f'<bdi dir="ltr">{html.escape(fragment)}</bdi>' if latin else html.escape(fragment) for fragment, latin in directional_fragments(text))


def report_blocks(value, language="ar"):
    """Keep only bounded, short records together; long evidence stays splittable."""
    records = value if isinstance(value, list) and value and all(isinstance(item, dict) for item in value) else None
    for record in records or [None]:
        content_lines = list(lines([record] if record is not None else value, language=language))
        compact = record is not None and len(content_lines) <= 6 and sum(len(text) for _, text in content_lines) <= 900
        yield record, content_lines, compact


def integrity_reference(record, text, language="ar"):
    label, separator, value = text.partition(": ")
    if (
        record is not None
        and separator
        and label == vocabulary(language)[0]["sha256"]
        and len(value) == 64
        and all(c in "0123456789abcdefABCDEF" for c in value)
    ):
        return record_heading(record, language)
    return None


# Bidi classes of a value that is right to left with no left-to-right character in it (Arabic letters and digits,
# marks, spaces and punctuation): in a right-to-left line such a value reads the same with or without an isolate.
RIGHT_TO_LEFT_ONLY = frozenset({"R", "AL", "AN", "NSM", "WS", "ON", "CS", "ET", "ES", "BN", "S"})
# The same for a left-to-right document: Latin letters, European digits, marks, spaces and punctuation, nothing that is
# right to left (no Arabic letter or Arabic-Indic digit).
LEFT_TO_RIGHT_ONLY = frozenset({"L", "EN", "NSM", "WS", "ON", "CS", "ET", "ES", "BN", "S"})


def same_direction(text, rtl):
    """True when ``text`` reads the same with or without an isolate in a document of this direction."""
    allowed = RIGHT_TO_LEFT_ONLY if rtl else LEFT_TO_RIGHT_ONLY
    return bool(text) and all(unicodedata.bidirectional(character) in allowed for character in text)


def value_html(text, rtl=False):
    """A line's value in one isolate. A value that is a single Latin run (an identifier, time, hash or URL) is one LTR
    isolate: wrapping it in an auto isolate as well rendered the same but doubled the inline boxes the PDF lays out. In
    a right-to-left document a purely right-to-left value needs no isolate at all."""
    if rtl and same_direction(text, True):
        return html.escape(text)
    fragments = list(directional_fragments(text))
    if len(fragments) == 1 and fragments[0][1]:
        return f'<bdi dir="ltr">{html.escape(text)}</bdi>'
    return '<bdi dir="auto">' + "".join(f'<bdi dir="ltr">{html.escape(part)}</bdi>' if latin else html.escape(part) for part, latin in fragments) + "</bdi>"


def line_html(text, rtl=False):
    # A whole line with nothing right to left in it, in a left-to-right report (an English label and a Latin value),
    # cannot change direction anywhere: no isolate, which spares the PDF the layout work. Once an Arabic label precedes
    # the value, the value keeps its isolate: European digits after Arabic letters would otherwise be re-typed as
    # Arabic numbers and move the colon.
    if not rtl and same_direction(text, False):
        return html.escape(text)
    label, separator, value = text.partition(": ")
    if separator:
        return f"{directional_html(label)}: {value_html(value, rtl)}"
    return value_html(text, rtl)


# The SOCify mark beside the wordmark on an unbranded cover, drawn with its own colours (the cover is always graphite)
# so the isolated renderer needs no stylesheet for it; a team's own branding replaces both.
REPORT_MARK = (
    '<svg class="report-mark" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">'
    '<rect x="2" y="2" width="20" height="20" rx="5" fill="none" stroke="#EDEDED" stroke-width="1.75"/>'
    '<path d="M12 6.5v11M6.5 12h11" stroke="#EDEDED" stroke-width="2" stroke-linecap="round"/>'
    '<circle cx="12" cy="12" r="2.1" fill="#4F6FD1"/></svg>'
)
WORDMARK = f'<p class="report-wordmark" translate="no">{REPORT_MARK}<bdi lang="en" dir="ltr">SOCify</bdi></p>'
LOGO_URL = re.compile(r"data:image/png;base64,[A-Za-z0-9+/]+={0,2}")
ACCENT = re.compile(r"#[0-9a-fA-F]{6}")


def brand_cover(payload, cover):
    """The team's name, logo, accent, header and footer on an HTML report; the cover unchanged when it set none."""
    brand = payload.get("brand")
    if not isinstance(brand, dict):
        return cover, ""
    name = html.escape(display(brand.get("display_name") or "SOCify"))
    logo = brand.get("logo")
    image = f'<img class="report-logo" src="{logo}" alt="{name}">' if isinstance(logo, str) and LOGO_URL.fullmatch(logo) else ""
    cover = cover.replace(
        WORDMARK,
        f'<div class="report-brand">{image}<p class="report-wordmark" translate="no"><bdi dir="auto">{name}</bdi></p></div>',
        1,
    )
    accent = brand.get("accent")
    if isinstance(accent, str) and ACCENT.fullmatch(accent):
        cover = cover.replace('<header class="report-cover"', f'<header class="report-cover" style="border-inline-start:6pt solid {accent}"', 1)
    if brand.get("header"):
        cover = cover.replace("</header>", f'<p class="report-brand-header" dir="auto">{html.escape(display(brand["header"]))}</p></header>', 1)
    footer = f'<footer class="report-brand-footer" dir="auto">{html.escape(display(brand["footer"]))}</footer>' if brand.get("footer") else ""
    return cover, footer


# The executive summary table (summary_table_html) and the cover's meta line (cover_meta).
SUMMARY_STYLE = (
    ".report-summary{width:100%;table-layout:fixed;border-collapse:collapse;border:0.75pt solid var(--line);margin:4pt 0 12pt;font-size:11pt;break-inside:avoid}"
    ".report-summary th,.report-summary td{border:0.75pt solid var(--line);padding:6pt 9pt;vertical-align:top;text-align:start;overflow-wrap:anywhere;line-height:1.55}"
    ".report-summary th[scope=row]{background:var(--panel-2);color:var(--paper-text);font-weight:600}"
    ".report-summary th.depth-1,.report-summary th.depth-2,.report-summary th.depth-3{padding-inline-start:18pt}"
    ".report-summary-group th{background:var(--panel-2);color:var(--paper-text);font-weight:700}"
    ".report-summary td{font-variant-numeric:tabular-nums}.report-summary tr{break-inside:avoid}"
    ".report-meta .report-meta-separator{opacity:.7}"
)
REGULATORY_STYLE = (
    ".report-section{break-before:auto}.report-section h2{margin-block-start:12pt;font-size:13pt}.report-cover{padding:14pt 18pt;margin-block-end:10pt}"
    ".report-cover h1{font-size:17pt;margin-block-end:6pt}.report-cover p{margin-block-end:4pt}.report-wordmark{font-size:15pt}"
    ".report-logo{display:block;max-height:36pt;max-width:180pt;width:auto;margin-block-end:6pt}.report-brand-header{font-size:10pt}"
    ".report-type{font-size:11pt;margin:0 0 4pt}.report-text{margin:4pt 0 8pt;white-space:pre-wrap}.report-note{margin-block-end:4pt}"
    ".report-time{white-space:nowrap}"
    ".report-table{width:100%;table-layout:fixed;border-collapse:collapse;border:0.75pt solid var(--line);font-size:9.5pt;margin:6pt 0 10pt}"
    ".report-table th,.report-table td{border:0.75pt solid var(--line);padding:5pt 7pt;vertical-align:top;overflow-wrap:anywhere;line-height:1.5}"
    ".report-table thead th{background:var(--panel-2);color:var(--paper-text);font-weight:700}"
    ".report-table tbody th[scope=row]{background:var(--panel-2);color:var(--paper-text);font-weight:600}"
    ".report-table tr{break-inside:avoid}.report-table td bdi[dir=ltr]{direction:ltr;unicode-bidi:isolate;font-variant-numeric:tabular-nums}"
    ".report-verification{margin-block-start:18pt;padding:10pt 12pt;border:1pt solid var(--line);border-inline-start:4pt solid #1E3A8A;border-radius:4pt;break-inside:avoid}"
    ".report-verification h2{margin:0 0 4pt;padding:0;border:0;font-size:11pt}.report-verification p{margin:0 0 6pt;font-size:9.5pt;color:var(--paper-muted)}"
    ".report-verification code{display:block;direction:ltr;unicode-bidi:isolate;text-align:left;word-break:break-all;font-size:9.5pt;padding:6pt 8pt;"
    "border:0.75pt solid var(--line-soft);border-radius:3pt;background:var(--panel-2);color:var(--paper-text)}"
)


RECORDED_TIME = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC")
LATIN_ALPHANUMERIC = re.compile(r"[A-Za-z0-9]")
ARABIC_LETTER = re.compile(r"[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufefc]")


def ltr_value(text: str) -> bool:
    """Whether a value in a left-to-right column (address, hash, reference, time) really is left to right: Latin letters
    or digits and no Arabic. A localized fallback such as «غير مسجل» keeps its own right-to-left direction."""
    return bool(LATIN_ALPHANUMERIC.search(text)) and not ARABIC_LETTER.search(text)


def regulatory_cell(cell, ltr=False) -> str:
    text = display(cell)
    if RECORDED_TIME.fullmatch(text):
        # A recorded time stays on one line: "2026-11-27 17:17 UTC" never breaks before its zone.
        return f'<bdi dir="ltr" class="report-time">{html.escape(text)}</bdi>'
    if ltr and ltr_value(text):
        return f'<bdi dir="ltr">{html.escape(text)}</bdi>'
    return f'<bdi dir="auto">{directional_html(text)}</bdi>'


def regulatory_block_html(block) -> str:
    """One block of a regulatory document as a bordered table (or a paragraph)."""
    if block["kind"] == "text":
        return f'<p class="report-text">{regulatory_cell(block["text"])}</p>'
    if block["kind"] == "facts":
        rows = "".join(f'<tr><th scope="row">{directional_html(display(label))}</th><td>{regulatory_cell(cell)}</td></tr>' for label, cell in block["rows"])
        return (
            f'<table class="report-table report-facts-table"><colgroup><col style="width:32%"><col style="width:68%"></colgroup><tbody>{rows}</tbody></table>'
        )
    columns = "".join(f'<col style="width:{share}%">' for _, share in block["columns"])
    head = "".join(f'<th scope="col">{directional_html(display(header))}</th>' for header, _ in block["columns"])
    body = "".join(
        "<tr>" + "".join(f"<td>{regulatory_cell(cell, index in block['ltr'])}</td>" for index, cell in enumerate(row)) + "</tr>" for row in block["rows"]
    )
    return f'<table class="report-table"><colgroup>{columns}</colgroup><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


# The words every format of a report shares: one title for the investigation report, one notice that the copy is
# fixed, and one sentence beside the digest wherever it is printed.
REPORT_TITLE = "تقرير التحقيق"
FIXED_COPY_NOTICE = "نسخة ثابتة من بيانات القضية عند إعدادها. اعتماد هذه النسخة محفوظ منفصلًا في سجل المنصة."
DIGEST_NOTE = "البصمة أدناه تخص JSON المعياري، لا بايتات هذا الملف."


def verification_text(language):
    """The verification block's heading and the sentence beside the digest."""
    return say("التحقق", language), say(DIGEST_NOTE, language)


def revision_text(payload, language) -> str:
    # Written out here: the interface's catalogue reads «الإصدار {0}» as a version, and a report has revisions.
    return f"Revision {payload['revision']}" if language == "en" else f"الإصدار {payload['revision']}"


LABEL_TEXTS = frozenset(LABELS.values()) | frozenset(LABELS_EN.values())
# Every word the report puts in place of a stored value, which the interface's catalogue translates on the printable page.
WORDED_TEXTS = (
    frozenset(ENUM_LABELS.values())
    | {word for words in (*FLAG_WORDS.values(), YES_NO) for word in words}
    | {word for words in FIELD_ENUM_LABELS.values() for word in words.values()}
)


def prepare(payload) -> dict:
    """What every format of one report shares, computed once: the canonical snapshot, its digest and the document model
    (the investigation's sections as blocks of lines, or the regulatory template's sections). The payload is read,
    never changed."""
    snapshot = canonical(payload)
    template = payload.get("template") or "investigation"
    model = {
        "canonical": snapshot,
        "digest": hashlib.sha256(snapshot.encode()).hexdigest(),
        "template": template,
        "language": payload.get("language") or "ar",
    }
    if template == "investigation":
        model["sections"] = [(title, list(report_blocks(value, model["language"]))) for title, value in sections(payload)]
    else:
        model["document"] = list(regulatory_document(payload))
    return model


def regulatory_html(payload, print_fonts=False) -> str:
    """A regulatory template: a compact cover, then each section as bordered tables, then the verification box. No
    contents list and no forced page breaks, so the executive brief fits on one or two pages."""
    return _regulatory_html(payload, prepare(payload), print_fonts)


def _regulatory_html(payload, model, print_fonts) -> str:
    case = payload["case"]
    template, language = model["template"], model["language"]
    english = language == "en"
    digest = model["digest"]
    content = []
    for index, part in enumerate(model["document"], 1):
        blocks = "".join(regulatory_block_html(block) for block in part["blocks"])
        content.append(f'<section id="report-section-{index}" class="report-section"><h2>{directional_html(part["title"])}</h2>{blocks}</section>')
    name = (case.get("title_en") or case["title"]) if english else case["title"]
    title_class = ' class="report-title-long"' if len(name) > 100 else ""
    revision = revision_text(payload, language)
    note = say(FIXED_COPY_NOTICE, language)
    cover = (
        f'<header class="report-cover">{WORDMARK}<p class="report-type">{html.escape(template_title(template, language))}</p>'
        f'<h1{title_class}><bdi dir="auto">{directional_html(display(name))}</bdi></h1>{cover_meta(case["reference"], revision)}</header>'
        f'<p class="report-note">{html.escape(note)}</p>'
    )
    cover, footer = brand_cover(payload, cover)
    heading, explanation = verification_text(language)
    verification = (
        f'<section class="report-verification"><h2>{directional_html(heading)}</h2><p>{html.escape(explanation)}</p><code>SHA-256: {digest}</code></section>'
    )
    style = report_style(print_fonts) + REGULATORY_STYLE
    direction = "ltr" if english else "rtl"
    return (
        f'<!doctype html><html lang="{language}" dir="{direction}"><head><meta charset="utf-8"><title>{html.escape(case["reference"])}</title>'
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:\"><style>{style}</style></head>"
        f"<body>{cover}{''.join(content)}{verification}{footer}</body></html>"
    )


def render_html(payload, print_fonts=False) -> str:
    """The report page. ``print_fonts`` draws it from the TrueType files for the PDF instead of the inline WOFF2 faces."""
    return _render_html(payload, prepare(payload), print_fonts)


def _render_html(payload, model, print_fonts) -> str:
    if model["template"] != "investigation":
        return _regulatory_html(payload, model, print_fonts)
    case = payload["case"]
    rtl = model["language"] != "en"
    content = []
    outline = []
    summary_title = vocabulary(model["language"])[0]["summary"]
    for index, (title, blocks) in enumerate(model["sections"], 1):
        outline.append(f'<li><a href="#report-section-{index}">{directional_html(title)}</a></li>')
        if title == summary_title:
            content.append(
                f'<section id="report-section-{index}" class="report-section"><h2>{directional_html(title)}</h2>{summary_table_html(blocks, rtl)}</section>'
            )
            continue
        rows = []
        for record, content_lines, compact in blocks:
            block = []
            for line_index, (depth, text) in enumerate(content_lines):
                heading = " report-group-heading" if line_index + 1 < len(content_lines) and content_lines[line_index + 1][0] > depth else ""
                row = f'<p class="report-line depth-{min(depth, 3)}{heading}">{line_html(text, rtl)}</p>'
                reference = integrity_reference(record, text, model["language"]) if not compact else None
                if reference:
                    row = f'<div class="report-integrity"><p class="report-integrity-reference">{line_html(reference, rtl)}</p>{row}</div>'
                block.append(row)
            record_class = "report-entry report-entry-compact" if compact else "report-entry"
            rows.append(f'<div class="{record_class}">{"".join(block)}</div>')
        content.append(f'<section id="report-section-{index}" class="report-section"><h2>{directional_html(title)}</h2>{"".join(rows)}</section>')
    digest = model["digest"]
    language = model["language"]
    english = language == "en"
    # The case title in the report's language, the creator's other name under it (user text, isolated in its own
    # direction). A redacted copy's title is SOCify's sentence, worded in the report's language.
    primary, secondary = (
        (case.get("title_en") or case["title"], case["title"] if case.get("title_en") else None) if english else (case["title"], case.get("title_en"))
    )
    if primary == REDACTED_TITLE:
        primary, secondary = say(REDACTED_TITLE, language), None
    title_class = ' class="report-title-long"' if len(primary) > 100 else ""
    other = ("ar", "rtl") if english else ("en", "ltr")
    second_title = (
        f'<p class="report-title-en"><bdi lang="{other[0]}" dir="{other[1]}">{html.escape(display(secondary, language))}</bdi></p>' if secondary else ""
    )
    subtitle = say(REPORT_TITLE, language)
    revision = revision_text(payload, language)
    note = f"{say(FIXED_COPY_NOTICE, language)} {say(DIGEST_NOTE, language)}"
    cover = f'<header class="report-cover">{WORDMARK}<p>{subtitle}</p><h1{title_class}><bdi dir="auto">{directional_html(display(primary, language))}</bdi></h1>{second_title}{cover_meta(case["reference"], revision)}</header><p class="report-note">{html.escape(note)}</p><p class="report-digest"><bdi dir="ltr">SHA-256: {digest}</bdi></p>'
    contents = ("Report sections", "Contents") if language == "en" else ("أقسام التقرير", "محتويات التقرير")
    navigation = f'<nav class="report-outline" aria-label="{contents[0]}"><h2>{directional_html(contents[1])}</h2><ul>' + "".join(outline) + "</ul></nav>"
    cover, footer = brand_cover(payload, cover)
    style = (
        report_style(print_fonts)
        + ".report-cover{break-inside:avoid}.report-cover h1.report-title-long{font-size:20pt;line-height:1.5}.report-section{break-before:auto}.report-section:first-of-type{break-before:page}.report-line{white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 10pt;font-size:14pt}.report-group-heading{break-after:avoid;font-weight:700}.depth-1{padding-inline-start:10pt}.depth-2,.depth-3{padding-inline-start:18pt}"
        + '.report-section + .report-section h2{margin-top:18pt}.report-entry-compact,.report-integrity{break-inside:avoid}.report-integrity-reference{font-size:12pt;font-weight:700;margin-bottom:4pt}.report-entry bdi[dir="ltr"],.report-section h2 bdi[dir="ltr"]{unicode-bidi:isolate;direction:ltr}'
        + SUMMARY_STYLE
    )
    direction = "ltr" if language == "en" else "rtl"
    return f'<!doctype html><html lang="{language}" dir="{direction}"><head><meta charset="utf-8"><title>{html.escape(case["reference"])}</title><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; font-src data:; img-src data:"><style>{style}</style></head><body>{cover}{navigation}{"".join(content)}{footer}</body></html>'


# WeasyPrint does not resolve dir="auto": such an isolate took its parent's direction, so an English sentence in an
# Arabic report (or an Arabic one in an English report) ended with its full stop on the wrong side, and an Arabic title
# with a Latin reference read in the wrong order. The PDF therefore gets each auto isolate's direction from its first
# strong character, skipping nested isolates and falling back to left-to-right, as a browser does for the HTML copy.
AUTO_ISOLATE = re.compile(r'<bdi(?: dir="auto")?((?: (?!dir=)[\w-]+(?:="[^"]*")?)*)>((?:[^<]|<bdi dir="(?:ltr|rtl)"[^>]*>[^<]*</bdi>)*)</bdi>')
NESTED_ISOLATE = re.compile(r"<bdi[^>]*>[^<]*</bdi>")


def first_strong_direction(markup: str) -> str:
    for character in html.unescape(NESTED_ISOLATE.sub("", markup)):
        kind = unicodedata.bidirectional(character)
        if kind == "L":
            return "ltr"
        if kind in ("R", "AL"):
            return "rtl"
    return "ltr"


def printable_isolates(markup: str) -> str:
    """The PDF's markup with every auto isolate given the direction a browser would resolve for it."""
    return AUTO_ISOLATE.sub(lambda match: f'<bdi dir="{first_strong_direction(match[2])}"{match[1]}>{match[2]}</bdi>', markup)


WOFF2_URL = "data:font/woff2;base64,"


@lru_cache(maxsize=1)
def bundled_woff2_faces() -> dict[str, bytes]:
    """The bundled WOFF2 faces by their SHA-256, read once per process (the fetcher used to re-read and re-encode
    every face on every request, seconds of the renderer's CPU budget)."""
    root = Path(__file__).resolve().parent.parent / "static" / "fonts"
    faces = {}
    for filename in sorted({font["file"] for font in report_fonts()}):
        content = (root / filename).read_bytes()
        faces[hashlib.sha256(content).hexdigest()] = content
    return faces


def bundled_report_asset_fetcher(url, timeout=10, ssl_context=None):
    from weasyprint.urls import URLFetcherResponse, URLFetchingError

    # The PDF's TrueType faces: only these exact files, by their file URL.
    print_font = print_font_files().get(url)
    if print_font is not None:
        return URLFetcherResponse(url, body=print_font.read_bytes(), headers={"Content-Type": "font/ttf"})
    # A bundled WOFF2 face inlined as a data URL: served only when its bytes are exactly one of the bundled files.
    if url.startswith(WOFF2_URL):
        try:
            content = base64.b64decode(url[len(WOFF2_URL) :], validate=True)
        except ValueError:
            content = b""
        face = bundled_woff2_faces().get(hashlib.sha256(content).hexdigest())
        if face is not None and face == content:
            return URLFetcherResponse(url, body=face, headers={"Content-Type": "font/woff2"})
    # The team logo travels in the snapshot as a data URL; it is checked again here before WeasyPrint reads it.
    if url.startswith("data:image/png;base64,") and len(url) <= 300 * 1024:
        try:
            content = png_logo(base64.b64decode(url.split(",", 1)[1], validate=True))
        except ValueError:
            content = b""
        if content:
            return URLFetcherResponse(url, body=content, headers={"Content-Type": "image/png"})
    raise URLFetchingError("Only bundled SOCify report fonts and the team logo are permitted")


def run_fragments(text):
    """A line's Word runs: each Latin fragment its own left-to-right run, and the text between them one run. Arabic
    words and the spaces or punctuation between them stay one right-to-left run, instead of a run per word with the
    spaces marked left to right."""
    pending = ""
    for fragment, latin in directional_fragments(text):
        if not latin:
            pending += fragment
            continue
        if pending:
            yield pending
            pending = ""
        yield fragment
    if pending:
        yield pending


def docx_text_xml(text, bold=False, size=None) -> str:
    """Runs for one line of report text, as add_text writes them."""
    return "".join(run_xml(fragment, bold, size) for fragment in run_fragments(text))


def regulatory_docx_tables(document, model, add_text, rtl):
    """A regulatory template's sections as bordered Word tables with a shaded header row and fitted column widths."""
    from docx.enum.table import WD_TABLE_DIRECTION
    from docx.shared import Pt

    width = 507  # A4 width less the margins, in points

    def cell(text, share, bold=False, ltr=False, shade=False, size=10):
        shown = display(text)
        # A left-to-right column sets its paragraph left to right only for a value that is; «غير مسجل» stays Arabic.
        paragraph = paragraph_xml(docx_text_xml(shown, bold, size), rtl and not (ltr and ltr_value(shown)), after=2)
        return cell_xml(width * share / 100, paragraph, shade=shade)

    def table_for(shares):
        table = document.add_table(rows=0, cols=len(shares))
        table.style = "Table Grid"
        table.table_direction = WD_TABLE_DIRECTION.RTL if rtl else WD_TABLE_DIRECTION.LTR
        table.autofit = False
        for column, share in zip(table.columns, shares, strict=True):
            column.width = Pt(width * share / 100)
        return table

    for part in model["document"]:
        heading = document.add_paragraph(style="Heading 2")
        set_direction(heading, rtl)
        heading.paragraph_format.keep_with_next = True
        add_text(heading, part["title"], True)
        for block in part["blocks"]:
            if block["kind"] == "text":
                paragraph = document.add_paragraph()
                set_direction(paragraph, rtl)
                add_text(paragraph, display(block["text"]))
                continue
            if block["kind"] == "facts":
                table = table_for([32, 68])
                append_rows(table, [row_xml(cell(label, 32, bold=True, shade=True) + cell(value, 68)) for label, value in block["rows"]])
            else:
                shares = [share for _, share in block["columns"]]
                table = table_for(shares)
                rows = [row_xml("".join(cell(title, share, bold=True, shade=True) for title, share in block["columns"]), header=True)]
                rows.extend(
                    row_xml("".join(cell(value, shares[index], ltr=index in block["ltr"]) for index, value in enumerate(values))) for values in block["rows"]
                )
                append_rows(table, rows)
            document.add_paragraph().paragraph_format.space_after = Pt(2)
    append_docx_verification(document, model, rtl)


def append_docx_verification(document, model, rtl):
    """The verification box every Word report ends with: the heading, the sentence beside the digest, and the digest."""
    from docx.enum.table import WD_TABLE_DIRECTION
    from docx.shared import Pt

    width = 507  # A4 width less the margins, in points
    table = document.add_table(rows=0, cols=1)
    table.style = "Table Grid"
    table.table_direction = WD_TABLE_DIRECTION.RTL if rtl else WD_TABLE_DIRECTION.LTR
    table.autofit = False
    table.columns[0].width = Pt(width)
    heading_text, explanation = verification_text(model["language"])
    verification = (
        paragraph_xml(docx_text_xml(heading_text, True, 10), rtl, after=2)
        + paragraph_xml(docx_text_xml(explanation, size=10), rtl, after=2)
        + paragraph_xml(run_xml("SHA-256: " + model["digest"], size=9), False)
    )
    append_rows(table, [row_xml(cell_xml(width, verification, shade=True))])


def summary_table_html(blocks, rtl) -> str:
    """The executive summary as a bordered two-column table: each figure's label beside its value, a
    group heading across both columns, the whole table kept on one page. The same rows as the DOCX table."""
    rows = []
    for _record, content_lines, _compact in blocks:
        for index, (depth, text) in enumerate(content_lines):
            heading = index + 1 < len(content_lines) and content_lines[index + 1][0] > depth
            label, separator, value = text.partition(": ")
            if heading or not separator or label not in LABEL_TEXTS:
                rows.append(f'<tr class="report-summary-group"><th colspan="2" scope="colgroup">{line_html(text, rtl)}</th></tr>')
                continue
            rows.append(f'<tr><th scope="row" class="depth-{min(depth, 3)}">{line_html(label, rtl)}</th><td>{line_html(value, rtl)}</td></tr>')
    return '<table class="report-summary"><colgroup><col style="width:42%"><col style="width:58%"></colgroup><tbody>' + "".join(rows) + "</tbody></table>"


def investigation_docx_rows(blocks, rtl) -> list[str]:
    """One section's lines as two-column rows (label, value); a group heading or a line without a known label spans both
    columns. Short records keep together, and the row carrying a long record's digest repeats the record's identity."""
    rows = []
    for record, content_lines, compact in blocks:
        for line_index, (depth, text) in enumerate(content_lines):
            is_heading = line_index + 1 < len(content_lines) and content_lines[line_index + 1][0] > depth
            keep_next = is_heading or (compact and line_index + 1 < len(content_lines))
            label, separator, value = text.partition(": ")
            digest_identity = integrity_reference(record, text, "ar" if rtl else "en")
            if is_heading or not separator or label not in LABEL_TEXTS:
                paragraph = paragraph_xml(docx_text_xml(text, is_heading), rtl, keep_next, before=8)
                rows.append(row_xml(cell_xml(507, paragraph, span=2), cant_split=bool(digest_identity)))
                continue
            cells = []
            for index, (content, width) in enumerate(((label, 145), (value, 362))):
                runs = docx_text_xml(content, index == 0)
                if index == 0 and digest_identity and not compact:
                    runs += "<w:r><w:br/></w:r>" + docx_text_xml(digest_identity)
                cells.append(cell_xml(width, paragraph_xml(runs, is_arabic(content) if rtl else False, keep_next, after=6)))
            rows.append(row_xml("".join(cells), cant_split=bool(digest_identity)))
    return rows


def render_docx(payload) -> bytes:
    return _render_docx(payload, prepare(payload))


def _render_docx(payload, model) -> bytes:
    from docx import Document
    from docx.enum.table import WD_TABLE_DIRECTION
    from docx.oxml.ns import qn
    from docx.shared import Pt

    def add_text(paragraph, text, bold=False):
        for fragment in run_fragments(text):
            add_report_run(paragraph, fragment, bold)

    document = Document()
    section = document.sections[0]
    section.page_width, section.page_height = Pt(595), Pt(842)
    section.top_margin, section.bottom_margin = Pt(42), Pt(40)
    section.left_margin, section.right_margin = Pt(44), Pt(44)
    tokens = design_tokens()
    ink = tokens["colors"]["paper-text"][0].lstrip("#")
    body, heading = tokens["typography"]["body"]["family"], tokens["typography"]["heading"]["family"]
    for name, size in [("Normal", 14), ("Title", 24), ("Heading 1", 20), ("Heading 2", 18)]:
        family = body if name == "Normal" else heading
        configure_style(document.styles[name], family, family, size, ink, name != "Normal")
    embed_report_fonts(document)
    brand = payload.get("brand") if isinstance(payload.get("brand"), dict) else {}
    template, language = model["template"], model["language"]
    rtl = language != "en"

    def line(text, style=None, bold=False, paragraph=None):
        """A cover or brand line: the report's direction, and runs that carry the complex-script font and flag, so an
        Arabic team name, header or footer is laid out right to left and drawn in the Arabic face in Word."""
        paragraph = paragraph if paragraph is not None else document.add_paragraph(style=style)
        set_direction(paragraph, rtl)
        add_text(paragraph, text, bold)
        return paragraph

    logo = brand.get("logo")
    if isinstance(logo, str) and LOGO_URL.fullmatch(logo):
        # Checked again where it is drawn, as for the PDF: a logo that fails is left out, never a failed document.
        with contextlib.suppress(ValueError, OSError):
            document.add_picture(io.BytesIO(png_logo(base64.b64decode(logo.split(",", 1)[1], validate=True))), width=Pt(120))
    wordmark = line(display(brand.get("display_name") or "SOCify"), bold=True)
    for run in wordmark.runs:
        run.font.name = heading
        run._r.get_or_add_rPr().get_or_add_rFonts().set(qn("w:cs"), heading)
        run.font.size = run.font.cs_size = Pt(26)
    cover_title = say(REPORT_TITLE, language) if template == "investigation" else template_title(template, language)
    line(cover_title, style="Title")
    case_name = (payload["case"].get("title_en") or payload["case"]["title"]) if not rtl else payload["case"]["title"]
    if case_name == REDACTED_TITLE:
        case_name = say(REDACTED_TITLE, language)
    line(display(case_name), style="Heading 1", bold=True)
    # The creator's other name for the case, under the one in the report's language.
    other_name = payload["case"]["title"] if not rtl else payload["case"].get("title_en")
    if template == "investigation" and payload["case"].get("title_en") and other_name and other_name != case_name:
        line(display(other_name))
    line(display(payload["case"]["reference"]))
    if template == "investigation":
        line(revision_text(payload, language))
    if brand.get("header"):
        line(display(brand["header"]))
    if brand.get("footer"):
        footer = section.footer.paragraphs[0]
        footer.clear()
        line(display(brand["footer"]), paragraph=footer)
    notice = document.add_paragraph()
    set_direction(notice, rtl)
    add_text(notice, say(FIXED_COPY_NOTICE, language))
    if template != "investigation":
        regulatory_docx_tables(document, model, add_text, rtl)
    else:
        for section_index, (title_text, blocks) in enumerate(model["sections"]):
            heading = document.add_paragraph(style="Heading 1")
            set_direction(heading, rtl)
            add_text(heading, title_text, True)
            if section_index == 0:
                heading.paragraph_format.page_break_before = True
            table = document.add_table(rows=0, cols=2)
            if title_text == vocabulary(model["language"])[0]["summary"]:
                # The executive summary is a bordered table in every format.
                table.style = "Table Grid"
            table.table_direction = WD_TABLE_DIRECTION.RTL if rtl else WD_TABLE_DIRECTION.LTR
            table.autofit = False
            table.columns[0].width, table.columns[1].width = Pt(145), Pt(362)
            append_rows(table, investigation_docx_rows(blocks, rtl))
        append_docx_verification(document, model, rtl)
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


# Characters Markdown reads as markup anywhere in a line (a backslash, a code span, emphasis, strike-through, a link's
# brackets), and the starts of a line that open a heading, a list, a setext underline or an ordered list item.
MARKDOWN_INLINE = re.compile(r"([\\`*_~\[\]])")
MARKDOWN_LINE_MARK = re.compile(r"^([ \t]*)([#+=-])", re.M)
MARKDOWN_ORDERED = re.compile(r"^([ \t]*\d+)([.)])", re.M)


def markdown_text(value) -> str:
    """Text for a Markdown line, shown as written: HTML-escaped (no tag, entity or autolink is read as markup), every
    character Markdown reads inline backslash-escaped, and a line that would open a heading, list, quote or underline
    escaped at its start, so a title such as ``[pay here](https://…)`` stays text instead of becoming a link."""
    text = MARKDOWN_INLINE.sub(r"\\\1", html.escape(display(value)))
    return MARKDOWN_ORDERED.sub(r"\1\\\2", MARKDOWN_LINE_MARK.sub(r"\1\\\2", text))


def markdown_cell(value) -> str:
    """A table cell for Markdown: escaped like the rest of the copy, with pipes and line breaks kept inside the cell."""
    return markdown_text(value).replace("|", "\\|").replace("\r", " ").replace("\n", "<br>")


def markdown_fence(lines) -> str:
    """A code fence longer than any run of backticks in the lines it holds, so the text inside is kept exactly and no
    line of it can close the block early."""
    longest = max((len(run) for line in lines for run in re.findall(r"`+", line)), default=0)
    return "`" * max(3, longest + 1)


def render_markdown(payload) -> str:
    return _render_markdown(payload, prepare(payload))


def _render_markdown(payload, model) -> str:
    template, language = model["template"], model["language"]
    english = language == "en"
    case = payload["case"]
    name = (case.get("title_en") or case["title"]) if english else case["title"]
    # An investigation report also keeps the creator's other name for the case, under the one in its language.
    other = (case["title"] if english else case.get("title_en")) if template == "investigation" and case.get("title_en") else None
    if name == REDACTED_TITLE:
        name, other = say(REDACTED_TITLE, language), None
    kind = template_title(template, language) if template != "investigation" else say(REPORT_TITLE, language)
    markdown = [
        "# SOCify",
        "",
        html.escape(kind),
        "",
        markdown_text(name),
        *([markdown_text(other), ""] if other else []),
        "",
        f"{markdown_text(case['reference'])} | {markdown_text(revision_text(payload, language))}",
        "",
        say(FIXED_COPY_NOTICE, language),
        "",
    ]
    if template == "investigation":
        for title, blocks in model["sections"]:
            # The blocks' lines are exactly lines(value): one record per block, in order, kept as written.
            content = [text for _, content_lines, _ in blocks for _, text in content_lines]
            fence = markdown_fence(content)
            markdown.extend([f"## {title}", "", f"{fence}text", *content, fence, ""])
    else:
        # Regulatory templates: each block as a Markdown table.
        for part in model["document"]:
            markdown.extend([f"## {markdown_cell(part['title'])}", ""])
            for block in part["blocks"]:
                if block["kind"] == "text":
                    markdown.extend([markdown_cell(block["text"]), ""])
                    continue
                if block["kind"] == "facts":
                    headers, rows = ["", ""], [[label, cell] for label, cell in block["rows"]]
                else:
                    headers, rows = [header for header, _ in block["columns"]], block["rows"]
                markdown.append("| " + " | ".join(markdown_cell(header) for header in headers) + " |")
                markdown.append("|" + "|".join("---" for _ in headers) + "|")
                markdown.extend("| " + " | ".join(markdown_cell(cell) for cell in row) + " |" for row in rows)
                markdown.append("")
    # Every report ends with the digest of the snapshot it was drawn from.
    heading, explanation = verification_text(language)
    markdown.extend([f"## {heading}", "", explanation, "", f"`SHA-256: {model['digest']}`", ""])
    return "\n".join(markdown)


def _pdf_bytes(printable: str) -> bytes:
    from weasyprint import HTML

    return HTML(string=printable_isolates(printable), url_fetcher=bundled_report_asset_fetcher).write_pdf()


def render_pdf(payload) -> bytes:
    # The PDF reads the TrueType faces directly instead of decompressing the HTML copy's WOFF2 fonts.
    return _pdf_bytes(_render_html(payload, prepare(payload), True))


def render_files(payload):
    """Every format of one report from a single canonicalisation and document model: the snapshot is serialised and its
    sections built once, not once per format."""
    model = prepare(payload)
    return {
        "json": model["canonical"].encode(),
        "html": _render_html(payload, model, False).encode(),
        "md": _render_markdown(payload, model).encode(),
        "docx": _render_docx(payload, model),
        # The PDF reads the TrueType faces directly instead of decompressing the HTML copy's WOFF2 fonts.
        "pdf": _pdf_bytes(_render_html(payload, model, True)),
    }
