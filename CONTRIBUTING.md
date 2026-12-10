<div dir="rtl">

# المساهمة في SOCify

## قبل أن تبدأ

- لا تفتح Issue عامة لثغرة أمنية؛ اتبع [سياسة الأمان](SECURITY.md).
- في بلاغ الخطأ اذكر الخطوات والسلوك المتوقع والفعلي ورقم الإصدار الذي يعيده `GET /health/live`، دون كلمات مرور أو سجلات حقيقية.
- للتغيير الكبير افتح Issue أولًا لنتفق على النطاق قبل كتابة الكود.

## بيئة التطوير

تحتاج Python 3.12 وDocker مع Compose. من مجلد المشروع:

<div dir="ltr">

```bash
python -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

</div>

على Windows استخدم <code dir="ltr">.venv\Scripts&#92;</code> بدل <code dir="ltr">.venv/bin/</code>. لتشغيل الاختبارات في حاويات كما في CI، بما فيها اختبارات المتصفح وخدمة التحليل المعزولة، استخدم `scripts/run_tests_docker.sh` (أو <code dir="ltr">.ps1</code> على Windows) كما في [الجودة والاختبارات](README.md#الجودة-والاختبارات).

## ما يجب أن يمر قبل طلب الدمج

طلب الدمج يستهدف الفرع `final` (لا يوجد فرع `main`). الفحوص نفسها التي تشغّلها [بوابات الجودة](.github/workflows/enterprise-quality.yml):

<div dir="ltr">

```bash
python -m ruff format --check .
python -m ruff check .
for script in scripts/*.sh; do bash -n "$script"; done
python -m mypy socify scripts tools app.py run.py
python -m tools.generate_interface_tokens --check
python -m tools.audit_brand --tokens-only
python -m tools.generate_openapi && git diff --exit-code docs/api/openapi.yaml
python -m bandit -c pyproject.toml -r socify scripts tools app.py run.py
git ls-files -z | xargs -0 detect-secrets-hook -c 1 --baseline .secrets.baseline --exclude-files '^(data/enterprise-attack-v20.0.json|tests/fixtures/windows/sysmon-sample.evtx.b64)$'
python -m pip_audit --disable-pip -r requirements.txt
python -m pip_audit --disable-pip -r requirements-dev.txt
python -m pip_audit --disable-pip -r requirements-audit.txt
python -m pytest -q --cov=socify --cov-branch --cov-fail-under=90
```

</div>

### اختبارات المتصفح وتدقيق الهوية

- لتغييرات الواجهة: ثبّت Chromium لـPlaywright وجلب axe-core المتحقق من بصمته، ثم شغّل اختبارات المتصفح وتدقيق الهوية الكامل. كثير منها يحتاج خدمة التحليل المعزولة على Linux، فالأسهل تشغيلها في حاويات كما في CI.

<div dir="ltr">

```bash
python -m playwright install chromium
python tools/fetch_axe_core.py
python -m pytest -m e2e tests/e2e
python -m tools.audit_brand
scripts/run_tests_docker.sh e2e
scripts/run_tests_docker.sh geometry
```

</div>

- يحدد `SOCIFY_E2E_WORKERS` عدد العمال المتوازية لاختبارات المتصفح في الوضعين `e2e` و`geometry`، والافتراضي 4. ويطبع `SOCIFY_TESTS_SHOW_ARGS=1` وسائط pytest التي يبنيها الوضع، وسيطًا في كل سطر، دون تشغيل شيء؛ تستعمله اختبارات المشغّل نفسه.

- خلف وكيل يعيد توقيع TLS صدّر `SOCIFY_BUILD_CA` بمسار ملف شهادة الثقة قبل تشغيل المشغّل، فيبني صورتي الاختبار بسر البناء `build_ca` ([شهادة بناء مؤسسية](docs/operations.md#شهادة-بناء-مؤسسية)).

### قبول الحاويات وقياس السعة

- يشغّل CI مع كل تغيير قبول الحاويات على النشر الكامل: رحلة تحليل داخل الحاوية (<code dir="ltr">tests/container/verify_autopsy.py</code>)، ثم إعادة تشغيل كل الخدمات مع استيراد وتقرير في الانتظار (<code dir="ltr">tests/container/verify_recovery.py</code>). يتحقق الثاني من بقاء الجلسة والعمل المنتظر وبصمات الأدلة وسلسلة الحيازة، ومن انتظار التقرير حتى تعود خدمة التحليل، ومن أن خدمات البيانات تعمل دون صلاحيات ودون طريق إلى الخارج. ويكتب في نتيجته أسماء الخدمات التي عادت حاوياتها للعمل فعلًا (`services_restarted`)، لا عددًا ثابتًا. لا يعمل إلا على مشروع Compose باسم `socify-v3-verification`، لأنه يعيد تشغيل الخدمات.
- قياس السعة فحص يدوي على نسخة تجريبية معزولة، لا يشغّله CI. الملف <code dir="ltr">tests/container/compose.performance.yml</code> يضيف وسمًا واحدًا إلى خدمات المدخل والتطبيق وعاملي الاستيراد والفحص وخدمة التحليل، فتقرأ موارد هذه الحاويات وحدها أثناء القياس ثم تحذفها:

<div dir="ltr">

```bash
docker compose -f docker-compose.yml -f tests/container/compose.performance.yml --project-name socify-capacity up --detach --build --wait
docker stats --no-stream $(docker ps --quiet --filter label=io.socify.synthetic-capacity=true)
docker compose -f docker-compose.yml -f tests/container/compose.performance.yml --project-name socify-capacity down --volumes
```

</div>

### تحديث الاعتماديات

- لا يوجد تحديث آلي للاعتماديات. عدّل الإصدار في `requirements.in` أو `requirements-dev.in` أو `requirements-audit.in`، ثم أعد توليد ملف القفل المقابل بالبصمات (`pip-compile --generate-hashes`، والأمر الدقيق في رأس كل ملف <code dir="ltr">.txt</code>)، وأرسل الملفين معًا في التغيير نفسه.
- يجب أن يمر `pip-audit` على ملفات القفل الثلاثة، ولا تُثبَّت حزمة دون <code dir="ltr">--require-hashes</code>.
- حزم نظام الصور يفحصها CI بماسح ثغرات مثبت ببصمته (<code dir="ltr">.github/actions/image-scan</code>) مع كل تغيير وكل أسبوع، ويبلّغ دون أن يوقف التشغيل. حين يذكر الملخص ثغرة لها إصلاح، ارفع وسم صورة الأساس وبصمتها معًا في <code dir="ltr">Dockerfile</code> (بـ<span dir="ltr">`docker buildx imagetools inspect`</span>)، وراجع وسم الماسح وبصمته في الإجراء بالطريقة نفسها.

## قواعد التغيير

- كل إصلاح يأتي باختبار انحدار يفشل قبله ويمر بعده.
- كل رفض من API برمز ثابت ورسالة عربية، وموثق في [مواصفات OpenAPI](docs/api/openapi.yaml) عبر `tools/generate_openapi.py`. ولكل رسالة عربية يرسلها `error_response` مقابل إنجليزي في `static/localization.js`؛ يفحص ذلك `tests/unit/test_server_error_catalog.py`.
- يعلن كل مسار في API بجانب تعريفه الحالات التي يجيب بها والجسم الذي يقرؤه، بأداتين من <code dir="ltr">socify/api_contract.py</code>. يُكتب <code dir="ltr">@answers(...)</code> تحت أسطر المسار (وتحت <code dir="ltr">@case_policy</code> إن وُجد) بكل حالة يقررها كود المسار نفسه. ويُكتب <code dir="ltr">@request_body(...)</code> مباشرة فوق `def`، تحت كل سطر آخر، في كل مسار يقرأ جسم طلب: مخطط قيمة كل حقل والحقول المطلوبة منها، وإن قرأ المسار قيمة واحدة باسمين، حالي وأقدم، فأحدهما مطلوب بـ`required_any`. من الإعلانين يكتب `tools/generate_openapi.py` المواصفات المنشورة، ويرفض الإعلان الثاني نفسه كل حقل لا يذكره بالرد `422 UNKNOWN_FIELDS` مع أسماء الحقول في `details.fields`، فلا تختلف المواصفات عن السلوك. المسار الذي لا يقرأ جسمًا لا يعلن جسمًا، ويفشل `tests/unit/test_openapi.py` حين يقرأ مسار جسمًا دون إعلان أو يجيب بحالة لم يعلنها.
- ويُكتب <code dir="ltr">@query(...)</code> تحت <code dir="ltr">@answers(...)</code> في كل مسار يقرأ معاملات استعلام، بنفسه أو بدالة يستدعيها: مخطط قيمة كل معامل، فينشرها المولّد في المواصفات. هذا الإعلان لا يرفض شيئًا: المسار الذي يرفض معاملًا لا يأخذه يفعل ذلك في كوده، وبقية المسارات تخدم الطلب الذي يحمل معاملًا آخر (رابط محفوظ أو عميل أقدم). والاسم القديم الذي يبقى لعملاء سابقين يُذكر في <span dir="ltr">`deprecated=`</span> (مثل `limit` في <code dir="ltr">/api/audit</code>)، ووصفه يقول ما يحل محله. يقرأ اختبار في `tests/unit/test_openapi.py` كود كل مسار، ويفشل حين يقرأ معاملًا لا يذكره إعلانه أو يعلن معاملًا لا يقرؤه.
- كل نص في الواجهة بالعربية والإنجليزية (`static/localization.js`)، والرموز اللاتينية داخل النص العربي معزولة بـ<span dir="ltr">`<bdi dir="ltr">`</span>.
- الصلاحيات تُفحص على الخادم، وكل تغيير في البيانات يُسجل في سجل التدقيق داخل المعاملة نفسها.
- لا مفاتيح ولا بيانات حقيقية في الاختبارات والعينات؛ القيمة التجريبية التي تشبه سرًا تُعلَّم بـ`pragma: allowlist secret` لفحص detect-secrets.
- التغيير الذي يراه المستخدم أو المشغّل يُسجل في [سجل التغييرات](CHANGELOG.md) تحت <span dir="ltr">`[Unreleased]`</span>، ويُحدَّث الدليل المعني في <code dir="ltr">docs/</code>.
- رسالة commit جملة إنجليزية بصيغة الأمر تصف أثر التغيير.

## الترخيص

المساهمة في المشروع تُرخّص بـ[MIT](LICENSE) مثل بقيته.

</div>
