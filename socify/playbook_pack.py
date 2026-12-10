"""The SOCify playbook pack: eight response playbooks in Arabic and English, and the rules that recommend them.

The text is SOCify's own. The structure follows the incident response life cycle in NIST SP 800-61 Rev. 3 (triage,
containment, eradication, recovery, post-incident review); techniques are MITRE ATT&CK IDs and the containment links
are the four governed actions of ``socify.containment``. Each step carries an evidence checklist, and each playbook
says when to escalate.

The pack is installed as ordinary team templates (``autopsy_templates``), so teams edit it with the same versioning:
new teams get it published at creation, an existing team's manager adds it from the playbook library, and a later pack
version arrives as a draft of the same template for the manager to review. Recommendations read the published
templates' match rules against a case (title, type, tags, ATT&CK techniques, linked and incoming alerts) or one
incoming alert; they suggest and explain, they never attach a playbook by themselves.
"""

import json
import re
import sqlite3
import unicodedata
from typing import Any

from .timeutils import iso_now
from .validation import TECHNIQUE_ID

# A change to any playbook (its steps, its words or the techniques it matches) is a new pack version, so a team that
# installed the earlier one is offered the update.
PACK_VERSION = "2026.12"
TECHNIQUE = TECHNIQUE_ID
ARABIC = re.compile(r"[\u0600-\u06ff]")


def _step(
    phase: str,
    role: str,
    title: tuple[str, str],
    description: tuple[str, str],
    evidence: tuple[tuple[str, str], ...] = (),
    containment: str | None = None,
    required: bool = True,
    approval: bool = False,
) -> dict[str, Any]:
    return {
        "title": title[0],
        "title_en": title[1],
        "description": description[0],
        "description_en": description[1],
        "phase": phase,
        "role": role,
        "required": required,
        "approval_required": approval,
        "evidence": [{"ar": ar, "en": en} for ar, en in evidence],
        "containment": containment,
    }


def _review(subject: tuple[str, str]) -> dict[str, Any]:
    return _step(
        "review",
        "manager",
        ("مراجعة ما بعد الحادث", "Post-incident review"),
        (
            f"راجع ما حدث في {subject[0]} وما نجح وما تأخر، وحدد الإجراءات التصحيحية بمسؤول وموعد، وقرر إن كان الحادث يحتاج إبلاغ جهة تنظيمية.",
            f"Review what happened in {subject[1]}, what worked and what was late; set corrective actions with an owner and a date, and decide whether a regulator must be notified.",
        ),
        (
            ("الخط الزمني النهائي للحادث", "Final incident timeline"),
            ("قرار الإبلاغ التنظيمي وسببه", "Regulatory notification decision and its reason"),
            ("الإجراءات التصحيحية بمسؤوليها ومواعيدها", "Corrective actions with owners and dates"),
        ),
        approval=True,
    )


PLAYBOOKS: list[dict[str, Any]] = [
    {
        "key": "ransomware",
        "name": ("الفدية والتشفير الجماعي", "Ransomware and mass encryption"),
        "summary": (
            "تشفير ملفات على جهاز أو أكثر، وكثيرًا ما يسبقه نسخ البيانات. سرعة العزل تحدد حجم الضرر.",
            "Files encrypted on one or more systems, often after data was copied out. How fast hosts are isolated decides the damage.",
        ),
        "match": {
            "techniques": ["T1486", "T1490", "T1489", "T1485"],
            "keywords": ["ransom", "encrypted files", "shadow copy", "vssadmin", "فدية", "تشفير الملفات", "ملفات مشفرة"],
        },
        "escalate": [
            ("ظهور التشفير أو رسالة الفدية على أكثر من جهاز", "Encryption or the ransom note appears on more than one system"),
            ("إصابة خادم يشغّل خدمة حرجة أو يحفظ النسخ الاحتياطية", "A server running a critical service or holding backups is affected"),
            ("دليل على نسخ البيانات قبل التشفير", "Evidence that data was copied out before encryption"),
            ("تواصل من المهاجم أو طلب فدية", "The attacker makes contact or demands payment"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("تأكيد التشفير وتسجيل أول ظهور", "Confirm encryption and record the first sighting"),
                (
                    "حدد الجهاز وامتداد الملفات المشفرة واسم رسالة الفدية ووقت أول تنبيه. أبق الجهاز يعمل لحفظ الذاكرة.",
                    "Identify the host, the encrypted file extension, the ransom note name and the time of the first alert. Keep the host powered on to preserve memory.",
                ),
                (
                    ("نسخة من رسالة الفدية ببصمتها", "A copy of the ransom note with its hash"),
                    ("الامتداد وأسماء عينة من الملفات المشفرة", "The extension and sample encrypted file names"),
                    ("وقت أول تنبيه ومصدره", "Time and source of the first alert"),
                ),
            ),
            _step(
                "containment",
                "l2",
                ("عزل الأجهزة المصابة", "Isolate the affected hosts"),
                (
                    "اعزل كل جهاز ظهر عليه التشفير عن الشبكة دون إطفائه.",
                    "Isolate every host that shows encryption from the network without powering it off.",
                ),
                (("قائمة الأجهزة المعزولة ووقت عزل كل منها", "List of isolated hosts with the time of each isolation"),),
                containment="isolate_host",
                approval=True,
            ),
            _step(
                "containment",
                "l2",
                ("تعطيل الحسابات المستخدمة في الانتشار", "Disable the accounts used to spread"),
                (
                    "عطّل الحسابات التي ظهرت في الدخول عن بعد أو التنفيذ على الأجهزة المصابة وألغ جلساتها.",
                    "Disable the accounts seen in remote logons or remote execution on the affected hosts and revoke their sessions.",
                ),
                (("أسماء الحسابات وأحداث الدخول التي تربطها بالأجهزة", "Account names and the logon events that tie them to the hosts"),),
                containment="disable_user_and_revoke_sessions",
                approval=True,
            ),
            _step(
                "containment",
                "l2",
                ("حماية النسخ الاحتياطية", "Protect the backups"),
                (
                    "تحقق أن النسخ غير متصلة أو غير قابلة للتعديل ولا تصل إليها الحسابات المخترقة، وسجل وقت آخر نسخة سليمة.",
                    "Check that backups are offline or immutable and unreachable from compromised accounts; record the time of the last clean backup.",
                ),
                (("حالة النسخ ووقت آخر نسخة سليمة", "Backup status and the time of the last clean backup"),),
            ),
            _step(
                "analysis",
                "investigator",
                ("تحديد نقطة البداية والانتشار", "Find the starting point and the spread"),
                (
                    "تتبع أول دخول للمهاجم وتحركه: دخول الشبكة وسطح المكتب البعيد، وأدوات التنفيذ عن بعد، والخدمات الجديدة، وتجميع البيانات قبل التشفير.",
                    "Trace the attacker's first access and movement: network and remote desktop logons, remote execution tools, new services, and data staging before encryption.",
                ),
                (
                    ("خط زمني للوصول الأول", "Timeline of the initial access"),
                    ("قائمة كل الأجهزة التي وصلها المهاجم", "Every host the attacker reached"),
                    ("مؤشرات نسخ البيانات للخارج إن وجدت", "Indicators of data copied out, if any"),
                ),
            ),
            _step(
                "eradication",
                "l2",
                ("إزالة الثبات وحظر بنية المهاجم", "Remove persistence and block the attacker's infrastructure"),
                (
                    "احذف أدوات المهاجم ومهامه وخدماته، واحظر عناوين التحكم والبصمات المعروفة.",
                    "Remove the attacker's tools, tasks and services, and block the known control addresses and hashes.",
                ),
                (("ما أزيل ببصماته، والمؤشرات المحظورة", "What was removed with hashes, and the blocked indicators"),),
                containment="block_indicator",
            ),
            _step(
                "recovery",
                "l2",
                ("الاستعادة من نسخة سليمة", "Restore from a clean backup"),
                (
                    "أعد البناء أو الاستعادة من آخر نسخة سليمة، ثم افحص قبل إعادة الجهاز إلى الشبكة.",
                    "Rebuild or restore from the last clean backup, then scan before returning the host to the network.",
                ),
                (("سجل الاستعادة ونتيجة الفحص بعدها", "Restore record and the scan result after it"),),
                approval=True,
            ),
            _review(("حادث الفدية", "the ransomware incident")),
        ],
    },
    {
        "key": "phishing_bec",
        "name": ("التصيد الاحتيالي واختراق البريد التجاري", "Phishing and business email compromise"),
        "summary": (
            "رسالة تنتحل جهة موثوقة لسرقة بيانات الدخول أو تشغيل مرفق أو تغيير تفاصيل دفع.",
            "A message impersonating a trusted party to steal credentials, run an attachment or change payment details.",
        ),
        "match": {
            "techniques": ["T1566", "T1534", "T1114.003", "T1684.001"],
            "keywords": ["phish", "spoof", "bec", "invoice", "wire transfer", "forwarding rule", "تصيد", "احتيال", "فاتورة", "تحويل بنكي"],
        },
        "escalate": [
            ("أدخل مستخدم بيانات دخوله أو فتح المرفق", "A user entered credentials or opened the attachment"),
            ("نُفذ طلب دفع أو تغيير حساب بنكي", "A payment or a bank account change was carried out"),
            ("الرسالة من بريد مسؤول تنفيذي أو إليه", "An executive's mailbox sent or received the message"),
            ("وصلت الرسالة إلى عدد كبير من الموظفين", "The message reached many employees"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("حفظ الرسالة الأصلية وترويساتها", "Preserve the original message and its headers"),
                (
                    "احفظ الرسالة بصيغة EML قبل أي حذف، وسجل نتائج SPF وDKIM وDMARC ومسار الاستلام.",
                    "Save the message as EML before anything is deleted, and record the SPF, DKIM and DMARC results and the delivery path.",
                ),
                (
                    ("ملف EML ببصمته", "The EML file with its hash"),
                    ("ترويسات Received وReturn-Path وAuthentication-Results", "Received, Return-Path and Authentication-Results headers"),
                ),
            ),
            _step(
                "analysis",
                "l1",
                ("استخراج المؤشرات وفحصها", "Extract and check the indicators"),
                (
                    "استخرج نطاق المرسل والروابط وبصمات المرفقات، وافحصها في الاستخبارات المحلية والإثراء المفعّل.",
                    "Extract the sender domain, links and attachment hashes, and check them against local intelligence and enabled enrichment.",
                ),
                (("قائمة المؤشرات ونتائج فحصها", "The indicator list and the check results"),),
            ),
            _step(
                "analysis",
                "l2",
                ("تحديد من استلم ونقر ورد", "Find who received, clicked or replied"),
                (
                    "ابحث في سجلات البريد والوكيل عن كل من استلم الرسالة أو فتح الرابط أو رد عليها.",
                    "Search mail and proxy logs for everyone who received the message, opened the link or replied.",
                ),
                (("قائمة المستلمين ودليل النقر أو الرد", "Recipient list and evidence of clicks or replies"),),
            ),
            _step(
                "containment",
                "l2",
                ("حظر نطاق المرسل والروابط", "Block the sender domain and the links"),
                ("احظر النطاق والروابط والبصمات الضارة.", "Block the malicious domain, links and hashes."),
                (("المؤشرات المحظورة ووقت الحظر", "Blocked indicators and when they were blocked"),),
                containment="block_indicator",
            ),
            _step(
                "containment",
                "l2",
                ("إيقاف حسابات من أدخل بيانات دخوله", "Suspend the accounts whose credentials were entered"),
                (
                    "لكل من أدخل كلمة مروره: عطّل الحساب وألغ جلساته حتى تُغيّر كلمة المرور.",
                    "For everyone who entered a password: disable the account and revoke its sessions until the password is changed.",
                ),
                (("الحسابات المتأثرة وسجل دخولها بعد النقر", "Affected accounts and their sign-ins after the click"),),
                containment="disable_user_and_revoke_sessions",
                required=False,
                approval=True,
            ),
            _step(
                "analysis",
                "investigator",
                ("فحص اختراق البريد التجاري", "Check for business email compromise"),
                (
                    "افحص قواعد التحويل والصندوق الوارد، وموافقات التطبيقات، وأي طلب لتغيير تفاصيل الدفع، وأكد مع المالية.",
                    "Check forwarding and inbox rules, app consents and any request to change payment details, and confirm with finance.",
                ),
                (
                    ("قواعد صندوق البريد المصدّرة", "Exported mailbox rules"),
                    ("تأكيد المالية بشأن طلبات الدفع", "Finance's confirmation about payment requests"),
                ),
            ),
            _step(
                "eradication",
                "l2",
                ("حذف الرسالة والقواعد الضارة", "Remove the message and the malicious rules"),
                (
                    "احذف الرسالة من كل الصناديق واحذف قواعد التحويل التي أضافها المهاجم.",
                    "Purge the message from every mailbox and delete the forwarding rules the attacker added.",
                ),
                (("عدد الرسائل المحذوفة والقواعد المزالة", "Number of messages purged and rules removed"),),
            ),
            _step(
                "recovery",
                "l2",
                ("إعادة وصول المستخدمين المتأثرين", "Restore the affected users' access"),
                (
                    "أعد تفعيل الحسابات بعد تغيير كلمات المرور وإعادة تسجيل التحقق بخطوتين، وأكد مع المالية إيقاف أي دفعة مشبوهة.",
                    "Re-enable the accounts after the passwords are changed and multi-factor authentication is re-registered, and confirm with finance that any suspicious payment was stopped.",
                ),
                (("الحسابات المعاد تفعيلها وتأكيد المالية", "Re-enabled accounts and finance's confirmation"),),
                required=False,
            ),
            _review(("حادث التصيد", "the phishing incident")),
        ],
    },
    {
        "key": "account_compromise",
        "name": ("حساب مخترق ورش كلمات المرور", "Compromised account and password spray"),
        "summary": (
            "محاولات دخول على حسابات كثيرة بكلمات شائعة، أو دخول ناجح غير معتاد بحساب صحيح.",
            "Sign-in attempts on many accounts with common passwords, or an unusual successful sign-in with valid credentials.",
        ),
        "match": {
            "techniques": ["T1110", "T1078", "T1621", "T1098"],
            "keywords": [
                "password spray",
                "brute force",
                "failed logon",
                "4625",
                "impossible travel",
                "mfa fatigue",
                "تخمين",
                "رش كلمات المرور",
                "محاولات دخول",
            ],
        },
        "escalate": [
            ("الحساب ذو صلاحيات إدارية", "The account has administrative rights"),
            ("دخول ناجح بعد المحاولات الفاشلة", "A successful sign-in follows the failures"),
            ("تجاوز التحقق بخطوتين أو قبوله بالخطأ", "Multi-factor authentication was bypassed or approved by mistake"),
            ("استهداف حسابات كثيرة من المصدر نفسه", "Many accounts are targeted from the same source"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("تحديد النمط", "Identify the pattern"),
                (
                    "رش كلمات المرور: حسابات كثيرة بمحاولات قليلة لكل منها. التخمين: حساب واحد بمحاولات كثيرة. سجل المصدر والفترة.",
                    "Password spray: many accounts, few attempts each. Brute force: one account, many attempts. Record the source and the time window.",
                ),
                (("عدد المحاولات الفاشلة لكل حساب ومصدر", "Failed attempts per account and source"),),
            ),
            _step(
                "analysis",
                "l1",
                ("البحث عن دخول ناجح من المصادر نفسها", "Look for successful sign-ins from the same sources"),
                (
                    "ابحث عن أي دخول ناجح من العناوين نفسها أو للحسابات نفسها بعد المحاولات.",
                    "Search for any successful sign-in from the same addresses, or to the same accounts, after the attempts.",
                ),
                (("أحداث الدخول الناجح بعد الفشل", "Successful sign-in events after the failures"),),
            ),
            _step(
                "containment",
                "l2",
                ("حظر عناوين المصدر", "Block the source addresses"),
                ("احظر العناوين التي جاءت منها المحاولات.", "Block the addresses the attempts came from."),
                (("العناوين المحظورة", "Blocked addresses"),),
                containment="block_indicator",
            ),
            _step(
                "containment",
                "l2",
                ("تعطيل الحسابات المخترقة وإلغاء جلساتها", "Disable compromised accounts and revoke their sessions"),
                (
                    "لكل حساب دخل إليه المهاجم: عطّله وألغ جلساته قبل أي تحقيق آخر.",
                    "For every account the attacker signed in to: disable it and revoke its sessions before anything else.",
                ),
                (("الحسابات المعطلة ووقت التعطيل", "Disabled accounts and when they were disabled"),),
                containment="disable_user_and_revoke_sessions",
                approval=True,
            ),
            _step(
                "analysis",
                "investigator",
                ("مراجعة ما فعله المهاجم بالحساب", "Review what the attacker did with the account"),
                (
                    "راجع قواعد البريد، وطرق التحقق الجديدة، وتغيير الأدوار، والملفات والبيانات التي وصل إليها.",
                    "Review mailbox rules, new authentication methods, role changes, and the files and data accessed.",
                ),
                (("سجل نشاط الحساب بعد الاختراق", "Account activity after the compromise"),),
            ),
            _step(
                "eradication",
                "l2",
                ("إعادة تعيين كلمات المرور وإزالة ما أضافه المهاجم", "Reset passwords and remove what the attacker added"),
                (
                    "غيّر كلمات المرور واحذف طرق التحقق والصلاحيات التي أضافها المهاجم.",
                    "Change the passwords and remove the authentication methods and grants the attacker added.",
                ),
                (("ما أزيل من كل حساب", "What was removed from each account"),),
            ),
            _step(
                "recovery",
                "l2",
                ("إعادة التفعيل بعد التحقق من المالك", "Re-enable after verifying the owner"),
                (
                    "أعد تفعيل الحساب بعد التحقق من هوية صاحبه، وراقبه مدة محددة.",
                    "Re-enable the account after verifying its owner, and watch it for a set period.",
                ),
                (("طريقة التحقق من المالك ومدة المراقبة", "How the owner was verified and the watch period"),),
            ),
            _review(("اختراق الحساب", "the account compromise")),
        ],
    },
    {
        "key": "token_theft",
        "name": ("سرقة الجلسة أو الرمز وموافقة تطبيق خبيث", "Session or token theft and malicious app consent"),
        "summary": (
            "استخدام جلسة أو رمز وصول مسروق، أو تطبيق حصل على موافقة لقراءة البريد والملفات، فيتجاوز كلمة المرور والتحقق بخطوتين.",
            "Use of a stolen session or access token, or an app granted consent to read mail and files, bypassing the password and multi-factor authentication.",
        ),
        "match": {
            "techniques": ["T1528", "T1550.001", "T1539", "T1550.004", "T1557"],
            "keywords": ["token theft", "session hijack", "stolen cookie", "oauth", "consent", "aitm", "سرقة الجلسة", "رمز الوصول", "موافقة تطبيق"],
        },
        "escalate": [
            ("التطبيق حصل على موافقة إدارية أو على مستوى المؤسسة", "The app received admin or organization-wide consent"),
            ("الصلاحيات تشمل قراءة البريد أو الملفات", "The permissions include reading mail or files"),
            ("المستخدم ذو صلاحيات عالية", "The user has high privileges"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("تحديد حدث الدخول أو الموافقة والتطبيق", "Identify the sign-in or consent event and the app"),
                (
                    "سجل الجلسة أو الرمز والعنوان والمتصفح، واسم التطبيق وناشره والصلاحيات التي طلبها.",
                    "Record the session or token, the address and user agent, and the app's name, publisher and requested permissions.",
                ),
                (
                    ("قيد سجل الدخول بمعرّف الجلسة", "The sign-in log entry with the session identifier"),
                    ("معرّف التطبيق وصلاحياته", "The app identifier and its permissions"),
                ),
            ),
            _step(
                "analysis",
                "l2",
                ("مقارنة الجلسة بنشاط المستخدم المعتاد", "Compare the session with the user's normal activity"),
                (
                    "قارن العنوان والشبكة والجهاز بما يستخدمه المستخدم عادة.",
                    "Compare the address, network and device with what the user normally uses.",
                ),
                (("نتيجة المقارنة ومصدرها", "The comparison and its source"),),
            ),
            _step(
                "containment",
                "l2",
                ("إلغاء جلسات المستخدم ورموزه", "Revoke the user's sessions and tokens"),
                ("ألغ كل الجلسات والرموز الصادرة للمستخدم.", "Revoke every session and token issued to the user."),
                (("وقت الإلغاء ونتيجته", "When the revocation ran and its result"),),
                containment="disable_user_and_revoke_sessions",
                approval=True,
            ),
            _step(
                "containment",
                "manager",
                ("سحب الموافقة وتعطيل التطبيق", "Remove the consent and disable the app"),
                (
                    "اسحب موافقة التطبيق وعطّله في مزود الهوية، وسجل ما أزلت.",
                    "Remove the app's consent and disable it in the identity provider, and record what you removed.",
                ),
                (("سجل سحب الموافقة", "Record of the consent removal"),),
                approval=True,
            ),
            _step(
                "containment",
                "l2",
                ("حظر البنية المستخدمة مع الرمز", "Block the infrastructure used with the token"),
                ("احظر العناوين والنطاقات التي استُخدم منها الرمز.", "Block the addresses and domains the token was used from."),
                (("المؤشرات المحظورة", "Blocked indicators"),),
                containment="block_indicator",
            ),
            _step(
                "analysis",
                "investigator",
                ("مراجعة البيانات التي وصل إليها الرمز", "Review the data the token reached"),
                (
                    "راجع سجل التدقيق للبريد والملفات والواجهات التي استُدعيت بالرمز.",
                    "Review the audit log of mail, files and API calls made with the token.",
                ),
                (("تصدير سجل التدقيق للفترة", "Audit log export for the period"),),
            ),
            _step(
                "eradication",
                "manager",
                ("تقييد موافقة المستخدمين على التطبيقات", "Restrict user consent to apps"),
                (
                    "اجعل الموافقة على التطبيقات الجديدة بيد المسؤول، أو قيّدها بناشرين موثوقين.",
                    "Require administrator approval for new apps, or limit consent to verified publishers.",
                ),
                (("سجل تغيير السياسة", "Policy change record"),),
                required=False,
            ),
            _step(
                "recovery",
                "l2",
                ("إعادة وصول المستخدم بجلسة جديدة", "Restore the user's access with a fresh sign-in"),
                (
                    "أعد التفعيل بعد تغيير كلمة المرور ومراجعة طرق التحقق، وتأكد أن الدخول الجديد من جهاز المستخدم المعتاد.",
                    "Re-enable after the password is changed and the authentication methods are reviewed, and check that the new sign-in comes from the user's usual device.",
                ),
                (("وقت إعادة التفعيل وتفاصيل الدخول الجديد", "Re-enable time and the new sign-in details"),),
            ),
            _review(("سرقة الجلسة", "the session theft")),
        ],
    },
    {
        "key": "malware",
        "name": ("تشغيل برمجية خبيثة وثباتها", "Malware execution and persistence"),
        "summary": (
            "برمجية خبيثة شُغلت على جهاز وأضافت طريقة للبقاء بعد إعادة التشغيل أو اتصلت بخادم تحكم.",
            "Malware ran on a host and added a way to survive a restart or contacted a control server.",
        ),
        "match": {
            "techniques": ["T1204", "T1059", "T1547.001", "T1053.005", "T1543.003", "T1105", "T1546.003"],
            "keywords": ["malware", "trojan", "powershell -enc", "encodedcommand", "scheduled task", "run key", "beacon", "برمجية خبيثة", "حصان طروادة"],
        },
        "escalate": [
            ("الجهاز خادم أو متحكم نطاق", "The host is a server or a domain controller"),
            ("ثبوت الاتصال بخادم تحكم", "Communication with a control server is confirmed"),
            ("أدوات سرقة بيانات الدخول", "Credential theft tools are present"),
            ("انتشار إلى أجهزة أخرى", "It spreads to other hosts"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("جمع التنبيه وشجرة العمليات وبصمة الملف", "Collect the alert, the process tree and the file hash"),
                (
                    "سجل العملية وأمرها الكامل والعملية الأم وبصمة SHA-256 للملف.",
                    "Record the process, its full command line, the parent process and the file's SHA-256.",
                ),
                (
                    ("شجرة العمليات وسطر الأوامر", "Process tree and command line"),
                    ("بصمة SHA-256 للملف", "The file's SHA-256"),
                ),
            ),
            _step(
                "analysis",
                "l1",
                ("فحص البصمة ووجهات الاتصال", "Check the hash and the network destinations"),
                (
                    "افحص البصمة والعناوين التي اتصل بها الجهاز في الاستخبارات المحلية والإثراء المفعّل.",
                    "Check the hash and the addresses the host contacted against local intelligence and enabled enrichment.",
                ),
                (("نتائج الفحص لكل مؤشر", "Check results for each indicator"),),
            ),
            _step(
                "containment",
                "l2",
                ("عزل الجهاز", "Isolate the host"),
                ("اعزل الجهاز عن الشبكة مع إبقائه يعمل.", "Isolate the host from the network and keep it running."),
                (("وقت العزل وحالة الجهاز", "Isolation time and host state"),),
                containment="isolate_host",
                approval=True,
            ),
            _step(
                "containment",
                "l2",
                ("عزل الملف على الأجهزة", "Quarantine the file on the endpoints"),
                (
                    "اعزل الملف ببصمته على هذا الجهاز وعلى أي جهاز آخر يحمله.",
                    "Quarantine the file by hash on this host and any other host that has it.",
                ),
                (("الأجهزة التي عُزل عليها الملف", "Hosts where the file was quarantined"),),
                containment="quarantine_artifact",
            ),
            _step(
                "analysis",
                "investigator",
                ("البحث عن طرق الثبات", "Find the persistence"),
                (
                    "افحص مفاتيح التشغيل والخدمات والمهام المجدولة واشتراكات WMI ومجلد بدء التشغيل.",
                    "Check run keys, services, scheduled tasks, WMI subscriptions and the startup folder.",
                ),
                (("قائمة طرق الثبات الموجودة", "List of persistence found"),),
            ),
            _step(
                "eradication",
                "l2",
                ("إزالة الثبات وحظر خادم التحكم", "Remove persistence and block the control server"),
                ("احذف ما وجدته من ثبات، واحظر عناوين التحكم.", "Remove the persistence found and block the control addresses."),
                (("ما أزيل، والمؤشرات المحظورة", "What was removed, and the blocked indicators"),),
                containment="block_indicator",
            ),
            _step(
                "recovery",
                "l2",
                ("إعادة الجهاز بعد فحص نظيف أو إعادة بناء", "Return the host after a clean scan or a rebuild"),
                (
                    "أعد الجهاز إلى الشبكة بعد فحص نظيف، أو أعد بناءه إن لم يمكن الوثوق به.",
                    "Return the host to the network after a clean scan, or rebuild it if it cannot be trusted.",
                ),
                (("نتيجة الفحص أو سجل إعادة البناء", "Scan result or rebuild record"),),
                approval=True,
            ),
            _review(("حادث البرمجية الخبيثة", "the malware incident")),
        ],
    },
    {
        "key": "data_exfiltration",
        "name": ("تسرب بيانات مشتبه به", "Suspected data exfiltration"),
        "summary": (
            "نقل بيانات إلى وجهة خارجية غير معتادة: خدمة تخزين سحابي أو بروتوكول بديل أو قناة المهاجم.",
            "Data moved to an unusual outside destination: a cloud storage service, an alternative protocol or the attacker's channel.",
        ),
        "match": {
            "techniques": ["T1041", "T1048", "T1567", "T1560", "T1074", "T1030"],
            "keywords": ["exfil", "dlp", "large upload", "rclone", "mega.nz", "data leak", "تسرب", "تسريب", "نقل كبير"],
        },
        "escalate": [
            ("البيانات شخصية أو مالية أو مصنفة", "The data is personal, financial or classified"),
            ("الحجم المنقول كبير أو غير معروف", "The volume moved is large or unknown"),
            ("قد يلزم إبلاغ جهة تنظيمية", "A regulator may need to be notified"),
            ("شبهة تورط موظف من الداخل", "An insider may be involved"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("تسجيل ما نُقل ومن أين وإلى أين", "Record what moved, from where and to where"),
                (
                    "سجل الجهاز والحساب والوجهة والحجم والوقت من سجلات الشبكة أو الوكيل.",
                    "Record the host, account, destination, volume and time from network or proxy logs.",
                ),
                (("سجلات النقل بالحجم والوجهة والوقت", "Transfer logs with volume, destination and time"),),
            ),
            _step(
                "analysis",
                "l2",
                ("تحديد تصنيف البيانات", "Determine the data classification"),
                ("أكد مع مالك البيانات نوعها وتصنيفها.", "Confirm the data type and classification with its owner."),
                (("تأكيد مالك البيانات وتصنيفها", "The data owner's confirmation and classification"),),
            ),
            _step(
                "containment",
                "l2",
                ("حظر الوجهة", "Block the destination"),
                ("احظر العنوان أو النطاق المستقبل.", "Block the receiving address or domain."),
                (("المؤشرات المحظورة", "Blocked indicators"),),
                containment="block_indicator",
            ),
            _step(
                "containment",
                "l2",
                ("إيقاف الحساب المستخدم", "Suspend the account involved"),
                ("عطّل الحساب الذي نقل البيانات وألغ جلساته.", "Disable the account that moved the data and revoke its sessions."),
                (("الحساب ووقت تعطيله", "The account and when it was disabled"),),
                containment="disable_user_and_revoke_sessions",
                approval=True,
            ),
            _step(
                "containment",
                "l2",
                ("عزل الجهاز المصدر عند وجود برمجية خبيثة", "Isolate the source host if malware is involved"),
                ("إن كان النقل من برمجية خبيثة فاعزل الجهاز.", "If malware made the transfer, isolate the host."),
                (("وقت العزل", "Isolation time"),),
                containment="isolate_host",
                required=False,
                approval=True,
            ),
            _step(
                "analysis",
                "investigator",
                ("تحديد النطاق الكامل والخط الزمني", "Establish the full scope and timeline"),
                (
                    "ابحث عن تجميع البيانات وضغطها ووجهات أخرى، وحدد بداية النقل ونهايته.",
                    "Look for staging, archiving and other destinations, and set when the transfer started and ended.",
                ),
                (
                    ("الخط الزمني للنقل", "Transfer timeline"),
                    ("قائمة الملفات أو السجلات المنقولة إن عُرفت", "Files or records moved, if known"),
                ),
            ),
            _step(
                "eradication",
                "l2",
                ("إزالة مسار التسريب", "Remove the exfiltration path"),
                (
                    "احذف أدوات النقل وقواعد التحويل وموافقات التطبيقات أو رموز التخزين السحابي التي استُخدمت.",
                    "Remove the transfer tools, forwarding rules, and the app consents or cloud storage tokens that were used.",
                ),
                (("ما أزيل ومن أين", "What was removed and from where"),),
            ),
            _step(
                "recovery",
                "l2",
                ("إعادة العمل بضوابط أشد", "Return to work with tighter controls"),
                (
                    "أعد الحساب والجهاز إلى العمل بعد المراجعة، وأضف قاعدة منع تسرب أو مراقبة للوجهة نفسها.",
                    "Return the account and host to work after review, and add a data loss prevention or monitoring rule for the same destination.",
                ),
                (("القاعدة المضافة ووقت إعادة العمل", "The rule added and when work resumed"),),
                required=False,
            ),
            _step(
                "review",
                "manager",
                ("قرار الإبلاغ", "Notification decision"),
                (
                    "قرر من يجب إبلاغه: مالك البيانات والإدارة القانونية والجهة التنظيمية حين تنطبق، وسجل القرار ووقته.",
                    "Decide who must be told: the data owner, legal, and the regulator where it applies; record the decision and its time.",
                ),
                (("القرار ومن أُبلغ ومتى", "The decision, who was told and when"),),
                approval=True,
            ),
            _review(("التسرب", "the exfiltration")),
        ],
    },
    {
        "key": "web_exploitation",
        "name": ("استغلال تطبيق ويب أو واجهة API", "Web application or API exploitation"),
        "summary": (
            "محاولات استغلال ثغرة في تطبيق أو واجهة منشورة على الإنترنت: حقن، أو تنفيذ أوامر، أو رفع ملف تحكم.",
            "Attempts to exploit a flaw in an internet-facing application or API: injection, command execution or an uploaded web shell.",
        ),
        "match": {
            "techniques": ["T1190", "T1505.003", "T1595"],
            "keywords": ["sql injection", "sqli", "web shell", "webshell", "waf", "rce", "path traversal", "api abuse", "حقن", "استغلال ثغرة"],
        },
        "escalate": [
            ("نجاح الاستغلال: ملف تحكم أو تنفيذ أوامر أو بيانات مُرجعة", "Exploitation succeeded: a web shell, command execution or returned data"),
            ("انكشاف بيانات العملاء", "Customer data was exposed"),
            ("الثغرة مدرجة في كتالوج الثغرات المستغلة", "The vulnerability is in the known exploited catalog"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("جمع سجلات جدار التطبيقات والخادم", "Collect the WAF and server logs"),
                (
                    "اجمع طلبات المصادر المهاجمة من جدار التطبيقات وخادم الويب وبوابة الواجهات مع الحالة والحجم والوقت.",
                    "Collect the attacking sources' requests from the WAF, web server and API gateway with status, size and time.",
                ),
                (("عينات الطلبات بحالتها وحجمها", "Request samples with status and size"),),
            ),
            _step(
                "analysis",
                "l2",
                ("تحديد نجاح الاستغلال", "Determine whether exploitation succeeded"),
                (
                    "ابحث عن ردود تحمل بيانات، أو نجاح طلب يحمل الحمولة، أو ملفات جديدة في مجلد الموقع.",
                    "Look for responses carrying data, successful requests with the payload, or new files in the web root.",
                ),
                (("الدليل على النجاح أو الفشل", "Evidence of success or failure"),),
            ),
            _step(
                "containment",
                "l2",
                ("حظر المصادر المهاجمة", "Block the attacking sources"),
                ("احظر عناوين المصادر المهاجمة.", "Block the attacking source addresses."),
                (("العناوين المحظورة", "Blocked addresses"),),
                containment="block_indicator",
            ),
            _step(
                "containment",
                "l2",
                ("عزل الخادم عند ثبوت التنفيذ", "Isolate the server when execution is confirmed"),
                ("إن ثبت ملف تحكم أو تنفيذ أوامر فاعزل الخادم.", "If a web shell or command execution is confirmed, isolate the server."),
                (("وقت العزل", "Isolation time"),),
                containment="isolate_host",
                required=False,
                approval=True,
            ),
            _step(
                "analysis",
                "investigator",
                ("تحديد الثغرة وفحصها في الكتالوج", "Identify the vulnerability and check the catalog"),
                (
                    "حدد رقم CVE والإصدار المتأثر، وافحصه في كتالوج الثغرات المستغلة المعروفة.",
                    "Identify the CVE and the affected version, and check it against the known exploited vulnerabilities catalog.",
                ),
                (("رقم CVE والإصدار ونتيجة الفحص", "The CVE, the version and the catalog check"),),
            ),
            _step(
                "eradication",
                "l2",
                ("الترقيع أو الحماية المؤقتة وحذف ملفات التحكم", "Patch or virtually patch and remove web shells"),
                (
                    "رقّع التطبيق أو أضف قاعدة حماية مؤقتة، واحذف أي ملف تحكم.",
                    "Patch the application or add a temporary protection rule, and remove any web shell.",
                ),
                (("سجل الترقيع والملفات المحذوفة", "Patch record and removed files"),),
            ),
            _step(
                "recovery",
                "l2",
                ("الاستعادة والتحقق من السلامة", "Restore and verify integrity"),
                (
                    "استعد الملفات من إصدار سليم وتحقق من سلامتها قبل إعادة الخدمة.",
                    "Restore files from a known good release and verify integrity before returning the service.",
                ),
                (("نتيجة التحقق من السلامة", "Integrity check result"),),
                approval=True,
            ),
            _review(("الاستغلال", "the exploitation")),
        ],
    },
    {
        "key": "lateral_movement",
        "name": ("حركة جانبية مشبوهة وإساءة استخدام أدوات النظام", "Suspicious lateral movement and LOLBAS abuse"),
        "summary": (
            "انتقال بين الأجهزة بأدوات الإدارة أو ملفات النظام الموثوقة لتجنب الكشف.",
            "Movement between hosts using admin tools or trusted system binaries to avoid detection.",
        ),
        "match": {
            "techniques": ["T1021", "T1570", "T1047", "T1218", "T1569.002", "T1003"],
            "keywords": ["lateral movement", "psexec", "wmic", "rundll32", "mshta", "certutil", "regsvr32", "lolbas", "lolbin", "حركة جانبية"],
        },
        "escalate": [
            ("متحكم النطاق أو حسابات إدارية متأثرة", "A domain controller or administrative accounts are involved"),
            ("سرقة بيانات الدخول من الذاكرة", "Credentials were dumped from memory"),
            ("وصول إلى أجهزة كثيرة في وقت قصير", "Many hosts were reached in a short time"),
        ],
        "steps": [
            _step(
                "triage",
                "l1",
                ("تسجيل المصدر والوجهة والحساب والأداة", "Record the source, destination, account and tool"),
                (
                    "سجل الجهاز المصدر والوجهة والحساب والأداة وسطر الأوامر الكامل.",
                    "Record the source host, the destination, the account, the tool and the full command line.",
                ),
                (("أحداث الدخول وسطر الأوامر", "Logon events and the command line"),),
            ),
            _step(
                "analysis",
                "l2",
                ("تمييز العمل الإداري المشروع من الهجوم", "Tell legitimate admin work from an attack"),
                (
                    "تحقق من طلبات التغيير وأجهزة الإدارة المعتمدة والوقت، وأكد مع مالك الأصل.",
                    "Check change requests, the approved admin hosts and the time, and confirm with the asset owner.",
                ),
                (("تأكيد مالك الأصل أو غياب طلب التغيير", "The asset owner's confirmation or the missing change request"),),
            ),
            _step(
                "containment",
                "l2",
                ("عزل الجهازين المصدر والوجهة", "Isolate the source and destination hosts"),
                ("اعزل الأجهزة المشاركة في الحركة.", "Isolate the hosts involved in the movement."),
                (("الأجهزة المعزولة", "Isolated hosts"),),
                containment="isolate_host",
                approval=True,
            ),
            _step(
                "containment",
                "l2",
                ("تعطيل الحساب المستخدم", "Disable the account used"),
                ("عطّل الحساب المستخدم في الحركة وألغ جلساته.", "Disable the account used for the movement and revoke its sessions."),
                (("الحساب ووقت تعطيله", "The account and when it was disabled"),),
                containment="disable_user_and_revoke_sessions",
                approval=True,
            ),
            _step(
                "analysis",
                "investigator",
                ("تتبع كل الأجهزة التي وصلها الحساب", "Map every host the account reached"),
                ("ابحث عن كل دخول للحساب في الفترة نفسها.", "Search for every logon by the account in the same window."),
                (("قائمة الأجهزة والأوقات", "Hosts and times"),),
            ),
            _step(
                "eradication",
                "l2",
                ("إزالة الأدوات وإعادة تعيين بيانات الدخول المكشوفة", "Remove the tools and reset exposed credentials"),
                (
                    "احذف الأدوات المنقولة، وأعد تعيين كلمات مرور الحسابات التي دخلت الأجهزة المتأثرة.",
                    "Remove the transferred tools, and reset the passwords of accounts that logged on to the affected hosts.",
                ),
                (("الأدوات المحذوفة والحسابات المعاد تعيينها", "Removed tools and reset accounts"),),
            ),
            _step(
                "recovery",
                "l2",
                ("الاستعادة وتقييد أدوات الإدارة", "Restore and restrict admin tooling"),
                (
                    "قيّد بروتوكولات الإدارة عن بعد واستخدام ملفات النظام القابلة للإساءة بسياسة تحكم بالتطبيقات.",
                    "Restrict remote administration protocols and abusable system binaries with an application control policy.",
                ),
                (("سجل تغيير السياسة", "Policy change record"),),
                required=False,
            ),
            _review(("الحركة الجانبية", "the lateral movement")),
        ],
    },
]

INSTALLS_SCHEMA = """
CREATE TABLE IF NOT EXISTS playbook_pack_installs (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    pack_version TEXT NOT NULL,
    installed_by INTEGER REFERENCES users(id),
    installed_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, pack_version)
)
"""


def migrate(connection: sqlite3.Connection) -> None:
    columns = {row[1] for row in connection.execute("PRAGMA table_info(autopsy_templates)")}
    for name, definition in (
        ("name_en", "TEXT"),
        ("pack_key", "TEXT"),
        ("pack_version", "TEXT"),
        ("details", "TEXT CHECK (details IS NULL OR json_valid(details))"),
    ):
        if name not in columns:
            connection.execute(f"ALTER TABLE autopsy_templates ADD COLUMN {name} {definition}")
    connection.execute(INSTALLS_SCHEMA)


def details(playbook: dict[str, Any]) -> dict[str, Any]:
    return {
        "summary": {"ar": playbook["summary"][0], "en": playbook["summary"][1]},
        "escalate": [{"ar": ar, "en": en} for ar, en in playbook["escalate"]],
        "match": {"techniques": list(playbook["match"]["techniques"]), "keywords": list(playbook["match"]["keywords"])},
    }


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def install(connection: sqlite3.Connection, workspace: int, actor: int) -> dict[str, int]:
    """Add the pack to a team: new names published, a changed pack template as a new draft version; idempotent."""
    added = updated = 0
    now = iso_now()
    for playbook in PLAYBOOKS:
        name, name_en = playbook["name"]
        steps, extra = _canonical(playbook["steps"]), _canonical(details(playbook))
        latest = connection.execute(
            "SELECT version, steps, details, name_en FROM autopsy_templates WHERE workspace_id = ? AND name = ? ORDER BY version DESC LIMIT 1",
            (workspace, name),
        ).fetchone()
        if latest is None:
            connection.execute(
                "INSERT INTO autopsy_templates(workspace_id, name, name_en, version, state, steps, details, pack_key, pack_version, created_by, created_at) "
                "VALUES (?, ?, ?, 1, 'published', ?, ?, ?, ?, ?, ?)",
                (workspace, name, name_en, steps, extra, playbook["key"], PACK_VERSION, actor, now),
            )
            added += 1
            continue
        if json.loads(latest[1]) == json.loads(steps) and json.loads(latest[2] or "null") == json.loads(extra) and latest[3] == name_en:
            continue
        connection.execute(
            "INSERT INTO autopsy_templates(workspace_id, name, name_en, version, state, steps, details, pack_key, pack_version, created_by, created_at) "
            "VALUES (?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?)",
            (workspace, name, name_en, int(latest[0]) + 1, steps, extra, playbook["key"], PACK_VERSION, actor, now),
        )
        updated += 1
    connection.execute(
        "INSERT INTO playbook_pack_installs(workspace_id, pack_version, installed_by, installed_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(workspace_id, pack_version) DO UPDATE SET installed_by = excluded.installed_by, installed_at = excluded.installed_at",
        (workspace, PACK_VERSION, actor, now),
    )
    return {"added": added, "updated": updated}


def installed(connection: sqlite3.Connection, workspace: int) -> bool:
    return (
        connection.execute("SELECT 1 FROM playbook_pack_installs WHERE workspace_id = ? AND pack_version = ?", (workspace, PACK_VERSION)).fetchone() is not None
    )


# Recommendations --------------------------------------------------------------------------------------------------


LETTER_FORMS = str.maketrans("أإآةى", "اااهي")


def _fold(text: str) -> str:
    """Lower-case, strip Arabic diacritics and tatweel, and unify alef and taa marbuta forms, for keyword matching."""
    text = unicodedata.normalize("NFKC", text).lower()
    text = re.sub(r"[\u064b-\u0652\u0640]", "", text)
    return text.translate(LETTER_FORMS)


def score(rules: dict[str, Any], texts: list[str], techniques: set[str]) -> tuple[int, list[dict[str, str]]]:
    """How well a template's match rules fit: 3 per ATT&CK technique (a sub-technique fits its parent), 1 per keyword (at most 3)."""
    reasons: list[dict[str, str]] = []
    points = 0
    for rule in rules.get("techniques") or []:
        hit = next((found for found in sorted(techniques) if found == rule or found.startswith(rule + ".") or rule.startswith(found + ".")), None)
        if hit:
            points += 3
            reasons.append({"kind": "technique", "value": hit})
    haystack = _fold(" \n ".join(texts))
    keyword_points = 0
    matched: list[str] = []
    for keyword in rules.get("keywords") or []:
        folded = _fold(keyword)
        # A keyword inside one already matched (or the reverse) is the same evidence and does not count twice.
        if not folded or keyword_points >= 3 or any(folded in other or other in folded for other in matched):
            continue
        # Arabic words take attached prefixes (al-, wa-, bi-), so an Arabic keyword matches inside a word; others match at a word start.
        boundary = "" if ARABIC.search(folded) else r"(?<![a-z0-9])"
        if re.search(boundary + re.escape(folded), haystack):
            keyword_points += 1
            matched.append(folded)
            reasons.append({"kind": "keyword", "value": keyword})
    return points + keyword_points, reasons


def recommend(connection: sqlite3.Connection, workspace: int, texts: list[str], techniques: set[str], exclude: set[int] | None = None) -> list[dict[str, Any]]:
    """Published templates whose match rules fit, best first (at most three), with the reasons."""
    techniques = {item for item in techniques if TECHNIQUE.fullmatch(item)}
    rows = connection.execute(
        "SELECT id, name, name_en, version, details FROM autopsy_templates WHERE workspace_id = ? AND state = 'published' AND details IS NOT NULL", (workspace,)
    ).fetchall()
    found = []
    for row in rows:
        if exclude and row[0] in exclude:
            continue
        rules = (json.loads(row[4]) or {}).get("match") or {}
        points, reasons = score(rules, texts, techniques)
        if points:
            found.append({"template_id": row[0], "name": row[1], "name_en": row[2], "version": row[3], "score": points, "reasons": reasons})
    found.sort(key=lambda item: (-item["score"], item["name"]))
    return found[:3]


def _techniques(value: Any) -> set[str]:
    try:
        items = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return set()
    return {str(item) for item in items or [] if isinstance(item, str) and TECHNIQUE.fullmatch(item)}


def case_signals(connection: sqlite3.Connection, case_id: int) -> tuple[list[str], set[str]]:
    """The text and ATT&CK techniques a case offers to the match rules: its own fields, annotations and alerts."""
    case = connection.execute("SELECT title, title_en, description, case_type, tags, mitre_ids FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        return [], set()
    texts = [str(part) for part in (case[0], case[1], case[2], case[3], case[4]) if part]
    techniques = _techniques(case[5])
    techniques |= {row[0] for row in connection.execute("SELECT technique_id FROM case_technique_annotations WHERE case_id = ?", (case_id,))}
    for reason, mitre in connection.execute(
        "SELECT a.reason, a.mitre_technique_ids FROM case_alerts c JOIN alerts a ON a.id = c.alert_id WHERE c.case_id = ? LIMIT 50", (case_id,)
    ):
        texts.append(str(reason or ""))
        techniques |= _techniques(mitre)
    for title, normalized in connection.execute("SELECT title, normalized FROM intake_alerts WHERE case_id = ? LIMIT 50", (case_id,)):
        signals = alert_signals(title, normalized)
        texts.extend(signals[0])
        techniques |= signals[1]
    return texts, techniques


def alert_signals(title: str, normalized: str | dict[str, Any] | None) -> tuple[list[str], set[str]]:
    data = json.loads(normalized) if isinstance(normalized, str) else normalized or {}
    texts = [str(part) for part in (title, data.get("rule_name"), data.get("description")) if part]
    return texts, _techniques(data.get("mitre"))
