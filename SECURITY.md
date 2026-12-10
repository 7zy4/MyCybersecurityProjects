<div dir="rtl">

# سياسة الأمان

## الإصدارات المدعومة

| الإصدار | التحديثات الأمنية |
|---|---|
| 1.0.x | مدعوم |

## الإبلاغ عن ثغرة

- لا تنشر بيانات اعتماد أو أدلة حساسة أو تفاصيل استغلال في Issue عامة.
- أبلغ عبر [الإبلاغ الخاص في GitHub](https://github.com/7zy4/SOCifyProject/security/advisories/new)؛ يصل البلاغ إلى المشرف وحده ولا يظهر للعامة.
- أرفق السلوك المتوقع والفعلي، الأثر، خطوات إعادة إنتاج آمنة، ومعرّف commit أو صورة التشغيل المتأثرة.
- أزل كلمات المرور والرموز والسجلات الحقيقية من المرفقات.

## نطاق الاختبار

- اختبر بيئة تملكها أو لديك تصريح واضح لاختبارها، وببيانات معزولة.
- لا يشمل التصريح أنظمة الأطراف الأخرى أو حساباتها أو بيانات اعتمادها.
- احفظ أدلة المشكلة دون تعطيل خدمة مستخدمين آخرين.

## المعالجة

- يراجع المشرف البلاغ، ويتحقق من الأثر، ويجهز الإصلاح واختبار الانحدار.
- يُنسّق نشر التفاصيل مع المبلّغ بعد توفير المعالجة.
- لا تفترض وجود ضمان زمني للاستجابة أو خلو أي نشر من الثغرات؛ تابع التنبيهات والإصلاحات المتاحة للمستودع.
- إعدادات النشر وحماية البيانات في [دليل الأمان](docs/security-guide.md)، وحدود الثقة في [نموذج التهديد](docs/threat-model.md).

</div>

<div dir="ltr" lang="en">

## Reporting a vulnerability (English)

### Supported versions

| Version | Security updates |
|---|---|
| 1.0.x | Supported |

### How to report

Do not post credentials, sensitive evidence or exploit details in a public issue. Report through [GitHub private vulnerability reporting](https://github.com/7zy4/SOCifyProject/security/advisories/new): the report reaches the maintainer only and is never visible to the public. Include the expected and actual behavior, the impact, safe steps to reproduce, and the affected commit or container image. Remove passwords, tokens and real logs from attachments.

### Testing scope

Test only an environment you own or are explicitly authorized to test, with isolated data. That authorization never covers third-party systems, accounts or credentials. Preserve evidence of the issue without disrupting service for other users.

### Handling

The maintainer reviews the report, confirms the impact, and prepares the fix with a regression test. Publication of the details is coordinated with the reporter once a fix is available. There is no guaranteed response time, and no deployment should be assumed free of vulnerabilities; follow the repository's advisories and fixes. Deployment hardening and data protection are covered in the [security guide](docs/security-guide.md), and trust boundaries in the [threat model](docs/threat-model.md); both are in Arabic.

</div>
