"use strict";

Object.assign(autopsyLabels, { bookmark: SOCifyLocale.text("علامات السجلات المهمة"), timeline_view: SOCifyLocale.text("مناظر الخط الزمني"), query: SOCifyLocale.text("كلمات البحث"), color: SOCifyLocale.text("لون العلامة"), blue: SOCifyLocale.text("أزرق"), orange: SOCifyLocale.text("برتقالي"), gold: SOCifyLocale.text("ذهبي"), start: SOCifyLocale.text("بداية الفترة"), end: SOCifyLocale.text("نهاية الفترة"), suggested: SOCifyLocale.text("مقترح"), verified: SOCifyLocale.text("مثبت بدليل"), rejected: SOCifyLocale.text("مرفوض بدليل") });
Object.assign(autopsyLabels, { documentation_time: SOCifyLocale.text("وقت التوثيق؛ ليس وقت وقوع الهجوم"), reported_action_time: SOCifyLocale.text("وقت إجراء مسجل بواسطة المنفذ"), investigator_observation_time: SOCifyLocale.text("وقت ملاحظة أدخله المحقق"), hypothesis_time: SOCifyLocale.text("توقيت فرضية غير مؤكدة"), escalation_time: SOCifyLocale.text("وقت إحالة داخل الفريق؛ ليس وقت وقوع الهجوم"), legacy_note: SOCifyLocale.text("ملاحظة محفوظة") });

// Counts of the timeline's entries and of the relationship graph, each noun in its form for the number.
const ITEM_FORMS = { one: "عنصر واحد", two: "عنصران", few: "{0} عناصر", many: "{0} عنصرًا", other: "{0} عنصر" };
const ENTITY_FORMS = { one: "كيان واحد", two: "كيانان", few: "{0} كيانات", many: "{0} كيانًا", other: "{0} كيان" };
const RELATION_FORMS = { one: "علاقة واحدة", two: "علاقتان", few: "{0} علاقات", other: "{0} علاقة" };

function autopsyTimeBasisLabel(value) {
  const labels = {
    source: "وقت مسجل في المصدر",
    source_year_and_zone_declared: "وقت المصدر مع سنة ومنطقة زمنية معلنتين",
    source_year_assumed_not_verified: "سنة المصدر مفترضة وغير متحققة",
    ingestion_fallback_not_observed_time: "وقت استيراد بديل؛ لا يثبت وقت الحدث",
    unknown_source_time: "توقيت مصدر غير معروف",
    legacy_timestamp_not_verified: "توقيت محفوظ غير متحقق"
  };
  return Object.hasOwn(labels, value) ? SOCifyLocale.text(labels[value]) : autopsyLabel(value);
}

function autopsyGraphLabel(value) {
  const labels = { Event: "السجل", Host: "الجهاز", Incident: "القضية", User: "المستخدم", IP: "عنوان IP", Process: "عملية النظام", FileHash: "بصمة الملف", Technique: "التقنية", Alert: "التنبيه", observed: "مرصود", mapped: "مرتبط بتقنية", derived: "مشتق" };
  return Object.hasOwn(labels, value) ? SOCifyLocale.text(labels[value]) : value;
}

// The activity chart above the unified timeline: the logs the list's filters select, counted per stretch of time, with the
// case's own moments (markers) on the same axis and what could not be drawn said beside it. In Arabic a marker is «محطة»;
// «علامة» stays the bookmark an analyst puts on a log.
const MARKER_FORMS = { one: "محطة واحدة", two: "محطتان", few: "{0} محطات", other: "{0} محطة" };
const BOOKMARK_FORMS = { one: "علامة واحدة", two: "علامتان", few: "{0} علامات", other: "{0} علامة" };
const CONTAINMENT_FORMS = { one: "إجراء احتواء واحد", two: "إجراءا احتواء", few: "{0} إجراءات احتواء", other: "{0} إجراء احتواء" };
// The markers of each kind the server left out, counted with the kind's own noun.
const OMITTED_COUNTS = { alert: ALERT_FORMS, containment: CONTAINMENT_FORMS, bookmark: BOOKMARK_FORMS };
// What is counted and not drawn, the count first as the sentence's subject.
const UNKNOWN_TIME_FORMS = { one: "سجل واحد بلا وقت حدث متحقق منه؛ لا يُرسم ولا يوضع بوقت الاستيراد", two: "سجلان بلا وقت حدث متحقق منه؛ لا يُرسمان ولا يوضعان بوقت الاستيراد", few: "{0} سجلات بلا وقت حدث متحقق منه؛ لا تُرسم ولا توضع بوقت الاستيراد", many: "{0} سجلًا بلا وقت حدث متحقق منه؛ لا تُرسم ولا توضع بوقت الاستيراد", other: "{0} سجل بلا وقت حدث متحقق منه؛ لا تُرسم ولا توضع بوقت الاستيراد" };
const FUTURE_TIME_FORMS = { one: "سجل واحد بطابع زمني مستقبلي؛ لا يُرسم ولا يمد المحور", two: "سجلان بطابع زمني مستقبلي؛ لا يُرسمان ولا يمدان المحور", few: "{0} سجلات بطابع زمني مستقبلي؛ لا تُرسم ولا تمد المحور", many: "{0} سجلًا بطابع زمني مستقبلي؛ لا تُرسم ولا تمد المحور", other: "{0} سجل بطابع زمني مستقبلي؛ لا تُرسم ولا تمد المحور" };
const BEFORE_AXIS_FORMS = { one: "سجل واحد أقدم من بداية المحور؛ لا يُرسم", two: "سجلان أقدم من بداية المحور؛ لا يُرسمان", few: "{0} سجلات أقدم من بداية المحور؛ لا تُرسم", many: "{0} سجلًا أقدم من بداية المحور؛ لا تُرسم", other: "{0} سجل أقدم من بداية المحور؛ لا تُرسم" };
const OTHER_ENTRY_FORMS = { one: "عنصر واحد من ملاحظات التحقيق والإجراءات في القائمة؛ لا يُرسم", two: "عنصران من ملاحظات التحقيق والإجراءات في القائمة؛ لا يُرسمان", few: "{0} عناصر من ملاحظات التحقيق والإجراءات في القائمة؛ لا تُرسم", many: "{0} عنصرًا من ملاحظات التحقيق والإجراءات في القائمة؛ لا تُرسم", other: "{0} عنصر من ملاحظات التحقيق والإجراءات في القائمة؛ لا تُرسم" };
const ACTIVITY_TITLES = { minute: "السجلات في الدقيقة", five_minutes: "السجلات كل 5 دقائق", quarter_hour: "السجلات كل 15 دقيقة", hour: "السجلات في الساعة", six_hours: "السجلات كل 6 ساعات", day: "السجلات في اليوم", week: "السجلات في الأسبوع", month: "السجلات في الشهر", year: "السجلات في السنة" };
// Bucket units shorter than a day, whose bars and ticks read as times of day.
const ACTIVITY_SUB_DAY = new Set(["minute", "five_minutes", "quarter_hour", "hour", "six_hours"]);
// Ticks fall every stride-th bar, the strides of each unit dividing the next larger one, so every tick is a round time
// (the hour, the day, a Monday, a quarter, a decade). A stride of whole weeks counts from a Monday.
const ACTIVITY_STRIDES = { minute: [1, 2, 5, 10, 15, 30, 60, 120], five_minutes: [1, 2, 3, 6, 12, 24, 48], quarter_hour: [1, 2, 4, 8, 12, 24, 48, 96], hour: [1, 2, 3, 4, 6, 12, 24, 48], six_hours: [1, 2, 4, 8, 12, 28], day: [1, 2, 7, 14, 28], week: [1, 2, 4, 13, 26], month: [1, 3, 6, 12, 24, 60], year: [1, 2, 5, 10, 20, 50] };
// Seconds from 1 January 1970, a Thursday, to the first Monday: weeks start there.
const ACTIVITY_WEEK_ANCHOR = 345600;
// Pixels: the room between two ticks; a pin's dot (8 across, a capsule running 4 past a group's first and last member);
// how close an ordinary marker may come to an emphasised one (a diamond about 11 across) before it is attached to it;
// how close a marker may come to its group's last member before it joins the group, so two pins are never closer than
// 2 apart; the track's height and how far it runs past each end of the axis; the width a pin's target is widened to
// where its neighbours leave room (44 under a finger); and the shortest and widest bar.
const ACTIVITY_CLEAR = 8, ACTIVITY_PIN = 8, ACTIVITY_ATTACH = 11, ACTIVITY_GROUP = 10, ACTIVITY_TRACK = 14, ACTIVITY_OVERHANG = 6, ACTIVITY_HIT = 24, ACTIVITY_TOUCH_HIT = 44, ACTIVITY_MIN_BAR = 3, ACTIVITY_MAX_BAR = 48;
// A group's readout names its first members; the rest are in the list. Its accessible description names a few more.
const ACTIVITY_READ_MEMBERS = 3, ACTIVITY_DESCRIBED_MEMBERS = 10;

// What a confirmed containment action did, in the past form, for its short words in the legend and a pin's name: only
// actions the connector confirmed are markers, so the past form is true.
const ACTIVITY_CONTAINMENT_DONE = {
  isolate_host: () => SOCifyLocale.text("عُزل جهاز"),
  disable_user_and_revoke_sessions: () => SOCifyLocale.text("عُطّل حساب وأُلغيت جلساته"),
  block_indicator: () => SOCifyLocale.text("حُظر مؤشر"),
  quarantine_artifact: () => SOCifyLocale.text("حُجر ملف"),
};

// What a marker says: the interface's words for its kind, then the text a person wrote (a rule name, a bookmark title) or
// the containment action and its target, each isolated in its own direction. An alert names its severity in words. The
// legend and a pin's accessible name (brief) use the short forms: the full sentence is in its accessible description,
// the readout and the list.
function activityMarkerParts(marker, { brief = false } = {}) {
  if (marker.kind === "detection") {
    if (marker.basis !== "recorded") return [SOCifyLocale.text("وقت الرصد المثبت")];
    return [brief ? SOCifyLocale.text("الاكتشاف؛ بدء المهل") : SOCifyLocale.text("اكتشاف الحادثة؛ بدء عد المهل التنظيمية")];
  }
  if (marker.kind === "case_opened") {
    // In short the creation carries no clock words: the regulatory start there is an assumption, which a short form
    // would state as fact. Its full sentence, one hover away, says the rest.
    const clocks = brief ? [] : marker.clocks || [];
    if (clocks.includes("sla") && clocks.includes("regulatory")) return [SOCifyLocale.text("إنشاء القضية؛ بدء مهلة الاستجابة، وبدء عد المهل التنظيمية مفترض منه")];
    if (clocks.includes("sla")) return [SOCifyLocale.text("إنشاء القضية؛ بدء مهلة الاستجابة")];
    if (clocks.includes("regulatory")) return [SOCifyLocale.text("إنشاء القضية؛ بدء عد المهل التنظيمية مفترض منه")];
    return [SOCifyLocale.text("إنشاء القضية")];
  }
  if (marker.kind === "alert") {
    const severity = !brief && typeof marker.severity === "string" && Object.hasOwn(autopsyLabels, marker.severity) ? autopsyLabel(marker.severity) : null;
    return [SOCifyLocale.text("تنبيه"), ...(severity ? [severity] : []), userText(marker.title || "", "bdi")];
  }
  if (marker.kind === "containment") {
    const action = marker.action;
    if (brief) return [Object.hasOwn(ACTIVITY_CONTAINMENT_DONE, action) ? ACTIVITY_CONTAINMENT_DONE[action]() : SOCifyLocale.text("نُفّذ احتواء"), ltrText(marker.target || "")];
    return [SOCifyLocale.text("نُفّذ احتواء"), Object.hasOwn(procedureContainment, action) ? procedureContainment[action]() : autopsyLabel(action), ltrText(marker.target || "")];
  }
  return [SOCifyLocale.text("علامة"), userText(marker.title || "", "bdi")];
}

// The same words as one plain string, for a pin's accessible name and description; a person's text keeps its own
// direction.
function activityMarkerPlain(marker, options) {
  return activityMarkerParts(marker, options).map((part) => (typeof part === "string" ? part : isolated(part.textContent))).join(" ");
}

// The scale of the counts: the smallest step of 1, 2 or 5 times a power of ten that reaches the largest count in at most
// four steps; the top of the scale is the last step.
function activityScale(largest) {
  const most = Math.max(1, largest);
  for (let power = 1; ; power *= 10) {
    const step = [1, 2, 5].map((factor) => factor * power).find((candidate) => Math.ceil(most / candidate) <= 4);
    if (step) return { step, top: Math.ceil(most / step) * step };
  }
}

// A sentence of the catalogue with its {0}, {1}... filled by text or by elements (an isolated time, a count).
function activitySentence(template, values) {
  return template.split(/\{(\d)\}/).map((part, index) => {
    if (!(index % 2)) return document.createTextNode(part);
    const value = values[Number(part)];
    return value instanceof Node ? value : document.createTextNode(String(value));
  });
}

// The chart's element and the two calls the panel makes: follow(filters) after every load of the list, which asks the
// server only when the filters changed, and forget() when the next load must ask again (a bookmark was saved, the
// filters were applied again). A bar, the dense part and a touch narrow the list's period to their own exact bounds
// through narrow({start, end}); the reset button calls reset().
function autopsyActivityChart(caseId, { narrow, reset }) {
  const locale = SOCifyLocale.language === "en" ? "en-GB" : "ar-u-ca-gregory-nu-latn";
  const format = (options) => {
    const formatter = new Intl.DateTimeFormat(locale, { timeZone: "UTC", ...options });
    return (value) => formatter.format(new Date(value));
  };
  // The list's notation (formatTime): its date, its time and the words it puts between them, so a date and a time
  // written apart on the chart read as one of the list's rows.
  const listed = new Intl.DateTimeFormat(locale, { timeZone: "UTC", dateStyle: "medium", timeStyle: "short" }).formatToParts(new Date(0));
  const hourAt = listed.findIndex((part) => part.type === "hour");
  const joiner = hourAt > 0 && listed[hourAt - 1].type === "literal" ? listed[hourAt - 1].value : " ";
  const clock = {
    date: format({ dateStyle: "medium" }),
    time: format({ timeStyle: "short" }),
    seconds: format({ timeStyle: "medium" }),
    day: format({ day: "numeric", month: "short" }),
    dayYear: format({ day: "numeric", month: "short", year: "numeric" }),
    month: format({ month: "short", year: "numeric" }),
    year: format({ year: "numeric" }),
  };
  const dated = (value) => `${clock.date(value)}${joiner}${clock.time(value)}`;
  const number = (value) => Number(value || 0).toLocaleString(SOCifyLocale.locale);
  const compactNumber = new Intl.NumberFormat(SOCifyLocale.locale, { notation: "compact", maximumFractionDigits: 1 });
  const logCount = (count) => (count ? countText(count, LOG_FORMS) : SOCifyLocale.text("لا سجلات"));
  const same = (left, right) => Boolean(left && right) && new Date(left).getTime() === new Date(right).getTime();

  const titleId = uniqueId("activity-title"), summaryId = uniqueId("activity-summary"), barsHintId = uniqueId("activity-hint"), pinsHintId = uniqueId("activity-pins-hint");
  const title = node("h3", { id: titleId, text: SOCifyLocale.text("نشاط السجلات") });
  const summary = node("p", { id: summaryId, class: "cell-meta" });
  const head = node("header", { class: "activity-chart-head" }, [title, summary]);
  // What is not drawn and why, in the platform's notice box; the legend names the emphasised markers and counts the rest,
  // as the performance chart's legend names its series.
  const notes = node("ul", { class: "activity-notes notice" });
  const legend = node("ul", { class: "performance-legend activity-legend" });
  const frame = node("div", { class: "activity-frame" });
  // The line under the plot: a bar's or a marker's details while it is pointed at, focused or touched; no words stand on
  // the plot itself. It wraps, so a long sentence is never cut. It is not a live region: what has focus names itself,
  // and the status line announces only what follows a person's action.
  const readoutText = node("span", { class: "activity-readout-text" });
  const tools = node("span", { class: "activity-readout-tools" });
  tools.hidden = true;
  // Leaving the touch buttons for anything but the plot's own bars and pins: what the plot drawn last says to do.
  let leaveTools = null;
  tools.addEventListener("focusout", (event) => leaveTools?.(event));
  const readout = node("p", { class: "activity-readout" }, [readoutText, tools]);
  // The tallest the line has been for the current answer: it keeps that height until a new answer settles, so reading a
  // group of five rows and then a single pin moves the page below the card once at most.
  let readoutHeld = 0;
  const holdReadout = () => {
    const height = readout.getBoundingClientRect().height;
    if (height <= readoutHeld) return;
    readoutHeld = height;
    readout.style.minBlockSize = `${height}px`;
  };
  const status = node("p", { class: "sr-only", role: "status" });
  const barsHint = node("p", { id: barsHintId, class: "sr-only", text: SOCifyLocale.text("تنقّل بين الأعمدة بمفتاحي السهمين، واضغط مفتاح الإدخال لحصر الفترة في العمود المحدد") });
  const pinsHint = node("p", { id: pinsHintId, class: "sr-only", text: SOCifyLocale.text("تنقّل بين المحطات بمفتاحي السهمين، واضغط مفتاح الإدخال لفتح المحطة في قائمة محطات القضية؛ ومفتاح الخروج في القائمة يعيدك إليها") });
  // Each pin's full sentence, its accessible description. No tooltip carries it, so no words float over the plot, and it
  // is hidden, so a screen reader reading the page through does not meet every sentence a second time after the plot.
  const pinWords = node("div", { hidden: "" });
  const element = node("section", { class: "activity-chart", role: "group", "aria-labelledby": titleId, "aria-describedby": summaryId }, [head, frame, readout, status, barsHint, pinsHint, pinWords]);
  // The shared meta line wraps between its items, which can leave a separator at the end of a line, as the chart's head
  // and its markers list do on a phone: a separator whose neighbours sit on two lines is hidden. Measured again when the
  // chart's size changes (a list opened, a narrower window) and after those lines are written.
  const trimSeparators = () => {
    for (const separator of element.querySelectorAll(".meta-separator")) {
      const before = separator.previousElementSibling;
      const after = separator.nextElementSibling;
      // On two lines: the item after starts below the bottom of the item before (items of one line may differ in height).
      separator.classList.toggle("activity-separator-wrapped", Boolean(before?.offsetHeight && after) && after.offsetTop >= before.offsetTop + before.offsetHeight - 1);
    }
  };
  const trimLater = () => requestAnimationFrame(trimSeparators);
  if (typeof ResizeObserver === "function") new ResizeObserver(trimSeparators).observe(element);
  // wanted: the filters last asked for (an answer for others is never drawn); turn: the number of the newest request, so a
  // slower answer to an earlier request of the same filters is dropped too; last: what Retry asks again.
  let wanted = null, turn = 0, last = null;
  // Where focus goes once the answer to the next request is drawn: the reset button after narrowing, the first bar with
  // logs after a reset. Set only by the chart's own controls, so it also marks a request the chart itself made; that
  // request takes it, so a later request (other filters applied before the answer came) never moves focus.
  let pendingFocus = null, retrying = false;
  let busy = false, loadingTimer = 0;
  // The idle hint shows under a plot until the first bar or marker is pointed at, focused or touched in this chart, then
  // never again; with nothing plotted it has nothing to point at.
  let pointedAt = false, plotted = false;
  let layout = () => {};
  const observer = typeof ResizeObserver === "function" ? new ResizeObserver(() => layout()) : null;
  document.fonts?.ready.then(() => requestAnimationFrame(() => layout(true)));

  const announce = (text) => {
    status.textContent = "";
    requestAnimationFrame(() => { status.textContent = text; });
  };
  const message = (text, control = null, kind = "") => node("div", { class: `activity-state${kind ? ` ${kind}` : ""}` }, [node("span", { text }), ...(control ? [control] : [])]);
  // A time or a period as one isolate that a narrow line breaks only after a period's dash, never inside a moment (a
  // clock time is not parted from its morning or evening word, nor UTC left alone on a line).
  const moments = (text) => node("bdi", {}, text.split(" – ").flatMap((part, index, parts) => [...(index ? [" "] : []), node("span", { class: "activity-unbroken", text: index < parts.length - 1 ? `${part} –` : part })]));
  const summaryParts = (data, filtered) => {
    const logs = data.logs_total;
    const capped = data.state === "capped";
    return [
      capped ? SOCifyLocale.template`أكثر من ${number(logs)} سجل` : logCount(logs),
      data.axis ? moments(axisRange(data)) : null,
      // "All logs" never follows a zero.
      filtered ? SOCifyLocale.text("حسب الفلاتر المطبقة") : logs ? SOCifyLocale.text("كل السجلات") : null,
    ];
  };
  const plainSummary = (data, filtered) => summaryParts(data, filtered).filter(Boolean).map((part) => (typeof part === "string" ? part : part.textContent)).join(" | ");
  // The axis's period in the list's notation: for units shorter than a day the date and time at each end (the end's
  // date left out when both fall on one UTC day), then UTC; for longer units the dates, months or years, then (UTC).
  // An axis of one stretch (one minute, one day) names it once rather than as a range from it to itself.
  const axisRange = ({ bucket, axis }) => {
    const { start, end } = axis;
    if (ACTIVITY_SUB_DAY.has(bucket.unit)) {
      if (start.slice(0, 10) !== end.slice(0, 10)) return `${dated(start)} – ${dated(end)} UTC`;
      return clock.time(start) === clock.time(end) ? `${dated(start)} UTC` : `${dated(start)} – ${clock.time(end)} UTC`;
    }
    const part = bucket.unit === "month" ? clock.month : bucket.unit === "year" ? clock.year : clock.date;
    return part(start) === part(end) ? `${part(start)} (UTC)` : `${part(start)} – ${part(end)} (UTC)`;
  };
  // The period actually sent, to the second, while a bound differs from what its field alone would send (a bar, the
  // dense part, a link or a saved view set it to the microsecond while the field shows minutes). The whole range, with
  // UTC once at its end, is one isolate.
  const appliedLine = ({ start, end }) => {
    const moment = (value) => `${clock.date(value)}${joiner}${clock.seconds(value)}`;
    const both = Boolean(start && end);
    const template = both ? SOCifyLocale.text("الفترة المطبقة: {0} – {1}") : start ? SOCifyLocale.text("الفترة المطبقة: من {0}") : SOCifyLocale.text("الفترة المطبقة: حتى {0}");
    const ends = both ? [moment(start), start.slice(0, 10) === end.slice(0, 10) ? clock.seconds(end) : moment(end)] : [moment(start || end)];
    const first = template.indexOf("{0}"), second = template.indexOf("{1}");
    const range = both ? `${ends[0]}${template.slice(first + 3, second)}${ends[1]} UTC` : `${ends[0]} UTC`;
    const after = template.slice((both ? second : first) + 3);
    return node("p", { class: "activity-applied cell-meta" }, [document.createTextNode(template.slice(0, first)), moments(range), document.createTextNode(after)]);
  };
  // The head: the title with "Reset period" at the other end of its row, the summary on a row of its own under them, and
  // the applied period under that when it is said. Built in that order, so reading and tabbing follow what is seen.
  const heading = (data, context) => {
    title.textContent = data?.bucket && Object.hasOwn(ACTIVITY_TITLES, data.bucket.unit) ? SOCifyLocale.text(ACTIVITY_TITLES[data.bucket.unit]) : SOCifyLocale.text("نشاط السجلات");
    summary.replaceChildren(...(data ? [metaLine(summaryParts(data, context.filtered), "")] : []));
    summary.hidden = !data;
    trimLater();
    const applied = context.exact ? appliedLine(context) : null;
    const resetButton = context.period ? button(SOCifyLocale.text("إعادة ضبط الفترة"), () => { pendingFocus = "first"; return reset(); }) : null;
    head.replaceChildren(title, ...(resetButton ? [resetButton] : []), summary, ...(applied ? [applied] : []));
    return resetButton;
  };
  const narrowTo = (period) => {
    pendingFocus = "reset";
    return Promise.resolve(narrow(period)).catch(handleError);
  };
  const idle = () => {
    tools.hidden = true;
    // A screen whose main pointer is a finger cannot hover: there the hint asks for a touch.
    const hint = matchMedia("(pointer: coarse)").matches ? SOCifyLocale.text("المس عمودًا أو محطة لعرض تفاصيله") : SOCifyLocale.text("مرّر المؤشر على عمود أو محطة أو ركّز عليه لعرض تفاصيله");
    readoutText.replaceChildren(...(pointedAt || !plotted ? [] : [node("span", { class: "activity-hint", text: hint })]));
  };

  // The notes directly under the head, in reading order: the dense part, markers left out inside the period, then the
  // logs not drawn and why. When every log is without a verified time, or every one is stamped in the future, the frame's
  // sentence says so and the note would say it again: it is left out.
  const noteItems = (data) => {
    const items = [];
    if (data.dense) {
      const words = activitySentence(SOCifyLocale.text("معظم السجلات المرسومة ({0} من {1}) بين {2} و{3}؛ يمتد المحور ليشمل البقية"), [number(data.dense.count), number(data.drawn), moments(dated(data.dense.start)), moments(`${dated(data.dense.end)} UTC`)]);
      items.push(node("li", {}, [node("span", {}, words), button(SOCifyLocale.text("حصر الفترة في هذا الجزء"), () => narrowTo({ start: data.dense.start, end: data.dense.end }))]));
    }
    const inside = Object.entries(data.markers_omitted || {}).filter(([kind, counts]) => Object.hasOwn(OMITTED_COUNTS, kind) && counts.inside > 0);
    if (inside.length) items.push(node("li", {}, metaLine([SOCifyLocale.text("محطات لاحقة داخل فترة المخطط لم تُرسم؛ ضيّق الفترة لرسمها"), ...inside.map(([kind, counts]) => countText(counts.inside, OMITTED_COUNTS[kind]))], "")));
    const notDrawn = data.not_drawn || {};
    const unknown = data.state === "no_known_time" ? 0 : notDrawn.unknown_time, future = data.state === "only_future" ? 0 : notDrawn.future;
    for (const [count, forms] of [[unknown, UNKNOWN_TIME_FORMS], [future, FUTURE_TIME_FORMS], [notDrawn.before_axis, BEFORE_AXIS_FORMS], [notDrawn.other_entries, OTHER_ENTRY_FORMS]]) {
      if (count > 0) items.push(node("li", { text: countText(count, forms) }));
    }
    return items;
  };

  const settle = () => {
    observer?.disconnect();
    layout = () => {};
    pinOf = () => null;
    listSummary = null;
    markerDetails = null;
    frame.style.removeProperty("min-block-size");
    frame.classList.remove("marked", "short");
    readoutHeld = 0;
    readout.style.removeProperty("min-block-size");
    legend.replaceChildren();
    pinWords.replaceChildren();
    tools.replaceChildren();
    leaveTools = null;
    plotted = false;
    idle();
  };

  const failed = (error, context, fromChart) => {
    // A failure after a plot keeps the frame at the plot's last height, so the list under it does not move; with nothing
    // drawn before, the sentence stands in the short frame of a state without an axis.
    const kept = frame.querySelector(":scope > .activity-plot") ? frame.getBoundingClientRect().height : 0;
    settle();
    heading(null, context);
    // A refusal is said in the server's own words (the list beside the chart says the same) and is not retried; any other
    // failure, a drawing error included, offers Retry with the same filters.
    const refused = error?.status === 403 && error.message;
    const sentence = refused ? error.message : SOCifyLocale.text("تعذر تحميل مخطط النشاط");
    const retry = refused ? null : button(SOCifyLocale.text("إعادة المحاولة"), () => {
      retrying = true;
      return load(last.key, last.parameters, last.context);
    });
    frame.replaceChildren(message(sentence, retry));
    if (kept) frame.style.minBlockSize = `${kept}px`;
    else frame.classList.add("short");
    readout.hidden = true;
    notes.replaceChildren();
    element.replaceChildren(head, frame, readout, status, barsHint, pinsHint, pinWords);
    announce(sentence);
    if (fromChart && retry) retry.focus();
  };

  // focus: where the request that brought this answer asked focus to go (null for a request the chart did not make).
  const render = (data, context, focus) => {
    settle();
    const resetButton = heading(data, context);
    let firstBar = null;
    if (data.state === "capped") frame.replaceChildren(message(SOCifyLocale.template`يطابق البحث أكثر من ${number(data.logs_total)} سجل؛ ضيّق البحث أو الفترة أو الخطورة لرسم المخطط`));
    else if (data.state === "no_known_time") frame.replaceChildren(message(SOCifyLocale.text("لا يوجد سجل بوقت حدث متحقق منه؛ لا شيء يُرسم")));
    else if (data.state === "only_future") frame.replaceChildren(message(SOCifyLocale.text("كل السجلات المطابقة بطابع زمني مستقبلي؛ لا شيء يُرسم")));
    else if (data.state === "no_drawable_time") frame.replaceChildren(message(SOCifyLocale.text("لا سجل مطابق بوقت حدث متحقق منه وغير مستقبلي؛ لا شيء يُرسم")));
    else if (!data.axis) frame.replaceChildren(message(context.period ? SOCifyLocale.text("لا سجلات في هذه الفترة") : SOCifyLocale.text("لا سجلات لعرضها في المخطط")));
    else {
      firstBar = plot(data, context);
      plotted = true;
      idle();
      if (data.state === "empty") frame.append(message(SOCifyLocale.text("لا سجلات في هذه الفترة")));
    }
    // Without an axis the frame is a short box around its sentence, and the line under it, which reads bars and markers,
    // has nothing to read.
    frame.classList.toggle("short", !plotted);
    readout.hidden = !plotted;
    notes.replaceChildren(...noteItems(data));
    element.replaceChildren(head, ...(notes.childElementCount ? [notes] : []), ...(legend.childElementCount ? [legend] : []), frame, readout, status, barsHint, pinsHint, pinWords, ...(data.markers.length ? [markerList(data)] : []));
    layout(true);
    // The summary is announced once per answer that follows a person's action (the first drawing is part of the page).
    if (context.announce) announce(plainSummary(data, context.filtered));
    if (focus === "reset" && resetButton) resetButton.focus();
    else if (focus === "first" && firstBar) firstBar.quietFocus();
  };

  // The list of every marker returned, numbered, each saying why it is not drawn when it is not. Escape on an entry
  // returns to its pin on the plot.
  let listItems = new Map();
  let markerDetails = null;
  let listSummary = null;
  let pinOf = () => null;
  const describeList = (count) => {
    listSummary?.replaceChildren(metaLine([SOCifyLocale.text("محطات القضية"), countText(count, MARKER_FORMS)], ""));
    trimLater();
  };
  const markerList = (data) => {
    listItems = new Map();
    const list = node("ol", { class: "activity-marker-list", role: "list" });
    data.markers.forEach((marker, index) => {
      const position = index + 1;
      const outside = data.axis && marker.at && (marker.at < data.axis.start || marker.at > data.axis.end);
      const reason = !marker.at ? SOCifyLocale.text("سجلها بلا وقت حدث متحقق منه") : !data.axis ? SOCifyLocale.text("لا يُرسم مخطط") : outside ? SOCifyLocale.text("خارج فترة المخطط") : null;
      const item = node("li", { tabindex: "-1" }, metaLine([String(position), marker.at ? timeNode(marker.at) : null, ...activityMarkerParts(marker), reason], ""));
      item.addEventListener("keydown", (event) => {
        if (event.key !== "Escape") return;
        const pin = pinOf(position);
        if (!pin) return;
        event.preventDefault();
        pin.focus();
      });
      listItems.set(position, item);
      list.append(item);
    });
    const left = Object.entries(data.markers_omitted || {}).filter(([kind, counts]) => Object.hasOwn(OMITTED_COUNTS, kind) && counts.inside + counts.outside > 0);
    if (left.length) list.append(node("li", {}, metaLine([SOCifyLocale.text("محطات أخرى غير معروضة"), ...left.map(([kind, counts]) => countText(counts.inside + counts.outside, OMITTED_COUNTS[kind]))], "")));
    listSummary = node("summary");
    describeList(data.markers.length);
    markerDetails = node("details", { class: "performance-data activity-markers" }, [listSummary, list]);
    return markerDetails;
  };

  // The plot: a scale, one bar per bucket with logs, one button per bucket over them, the ticks, and the markers as pins
  // on a track above the bars, with the legend above the plot naming the emphasised ones. No words stand on the plot: a
  // pin's words are in the legend, its name and description, and the line under the plot. Returns the first button of a
  // bucket with logs (or null).
  const plot = (data, context) => {
    const { buckets } = data;
    const unit = data.bucket.unit;
    const count = buckets.length;
    const scale = activityScale(Math.max(0, ...buckets.map((item) => item.count)));
    const chartSVG = window.SOCifyInsights.chartSVG;
    const svg = chartSVG("svg", { class: "activity-bars", preserveAspectRatio: "none", "aria-hidden": "true", focusable: "false" });
    // Large counts are written short (12K, 1.5M) so the scale's column stays narrow. Each label is isolated, as the ticks
    // are: an Arabic short count is a number and a word ("20 ألف"), which the left-to-right plot would otherwise lay out
    // with the word first.
    const scaleText = (value) => node("bdi", { text: scale.top >= 10000 ? compactNumber.format(value) : number(value) });
    const yAxis = node("div", { class: "activity-y-axis", "aria-hidden": "true" }, [node("span", { class: "activity-y-sizer" }, [scaleText(scale.top)])]);
    for (let value = scale.top; value >= 0; value -= scale.step) {
      const label = node("span", {}, [scaleText(value)]);
      label.style.setProperty("--y", `${(value / scale.top) * 97}%`);
      yAxis.append(label);
    }

    // The days the axis spans decide whether a time carries its date.
    const crosses = data.axis.start.slice(0, 10) !== data.axis.end.slice(0, 10);
    const crossesYears = data.axis.start.slice(0, 4) !== data.axis.end.slice(0, 4);
    const subDay = ACTIVITY_SUB_DAY.has(unit);
    const range = (item) => {
      if (unit === "minute") return `${crosses ? `${clock.date(item.start)}${joiner}` : ""}${clock.time(item.start)} UTC`;
      if (subDay) return `${crosses ? `${clock.date(item.start)}${joiner}` : ""}${clock.time(item.start)} – ${clock.time(item.end)} UTC`;
      if (unit === "day") return `${clock.date(item.start)} (UTC)`;
      if (unit === "week") return `${clock.date(item.start)} – ${clock.date(item.end)} (UTC)`;
      return `${(unit === "month" ? clock.month : clock.year)(item.start)} (UTC)`;
    };
    const labelTime = (value) => (crossesYears ? `${clock.dayYear(value)}${joiner}${clock.time(value)}` : crosses ? `${clock.day(value)}${joiner}${clock.time(value)}` : clock.time(value));

    // Markers inside the axis, numbered as in the list, placed in their bucket's column at their share of the bucket's
    // natural length (a first or last bucket cut by the period or by now keeps the width of a whole one).
    const aligned = (value) => {
      const moment = new Date(value);
      const at = (year, month) => { const date = new Date(0); date.setUTCFullYear(year, month, 1); return date.getTime(); };
      if (unit === "month") return [at(moment.getUTCFullYear(), moment.getUTCMonth()), at(moment.getUTCFullYear(), moment.getUTCMonth() + 1)];
      if (unit === "year") return [at(moment.getUTCFullYear(), 0), at(moment.getUTCFullYear() + 1, 0)];
      const length = data.bucket.seconds * 1000, anchor = unit === "week" ? ACTIVITY_WEEK_ANCHOR * 1000 : 0;
      const from = Math.floor((moment.getTime() - anchor) / length) * length + anchor;
      return [from, from + length];
    };
    const drawn = data.markers
      .map((marker, index) => ({ marker, number: index + 1 }))
      .filter(({ marker }) => marker.at && marker.at >= data.axis.start && marker.at <= data.axis.end)
      .map((entry) => {
        const column = Math.max(0, buckets.findIndex((item) => entry.marker.at <= item.end));
        const [from, to] = aligned(entry.marker.at);
        return { ...entry, column, share: (column + Math.min(1, Math.max(0, (new Date(entry.marker.at).getTime() - from) / (to - from)))) / count };
      })
      .sort((a, b) => a.share - b.share || a.number - b.number);

    // Parts read in a row with a space between them (a flex row draws none of its own).
    const spaced = (parts) => parts.flatMap((part, index) => (index ? [" ", part] : [part]));
    // The legend adds up to what is drawn: each emphasised marker, with its short words, its time as the plot writes it and
    // how many markers are attached to its diamond (too close to have a pin of their own), then how many other markers
    // have a pin. Text, not a control. With no marker on the axis there is neither legend nor track. Written again once
    // the pins are laid out (pins: the laid-out pins), since what is attached depends on the width; before that nothing
    // is attached.
    const emphasised = drawn.filter(({ marker }) => marker.emphasis);
    const writeLegend = (pins = null) => {
      const attached = (entry) => pins?.find((cluster) => cluster.emphasis && cluster.members[0] === entry)?.attached.length || 0;
      const own = pins ? pins.reduce((sum, cluster) => sum + (cluster.emphasis ? 0 : cluster.members.length), 0) : drawn.length - emphasised.length;
      legend.replaceChildren(
        ...emphasised.map((entry) => {
          const together = attached(entry);
          const parts = [node("span", { class: "activity-key emphasis", "aria-hidden": "true" }), node("strong", {}, spaced(activityMarkerParts(entry.marker, { brief: true }))), node("bdi", { text: labelTime(entry.marker.at) })];
          if (together) parts.push(node("span", { class: "meta-separator", text: " | " }), node("span", { text: SOCifyLocale.template`${countText(together, MARKER_FORMS)} معها` }));
          return node("li", {}, spaced(parts));
        }),
        ...(own ? [node("li", {}, spaced([node("span", { class: "activity-key", "aria-hidden": "true" }), node("span", { text: emphasised.length ? SOCifyLocale.text("محطات أخرى على المخطط") : SOCifyLocale.text("محطات على المخطط") }), node("strong", { text: number(own) })]))] : []),
      );
      trimLater();
    };
    writeLegend();
    frame.classList.toggle("marked", drawn.length > 0);

    const xAxis = node("div", { class: "activity-x-axis", "aria-hidden": "true" });
    // The pins sit on one track above the bars, a single keyboard stop among them.
    const rail = node("div", { class: "activity-marker-rail", role: "group", "aria-label": SOCifyLocale.text("محطات القضية"), "aria-describedby": pinsHintId });
    const guides = node("div", { class: "activity-marker-lines", "aria-hidden": "true" });
    const columns = node("div", { class: "activity-buckets", role: "group", "aria-label": SOCifyLocale.text("أعمدة عدد السجلات"), "aria-describedby": barsHintId });
    columns.style.setProperty("--bucket-count", String(count));
    // The emphasised marker's dashed guide lies under the bars, so it stops at the bar it meets and never crosses one; the
    // columns' wash lies over both.
    const canvas = node("div", { class: "activity-canvas" }, [...(drawn.length ? [rail] : []), guides, svg, columns]);
    const plotElement = node("div", { class: "activity-plot", dir: "ltr" }, [yAxis, canvas, xAxis]);

    // What the line under the plot reads: one bar (selected) or one pin (chosen), never both at once.
    let clusters = [];
    let roving = null;
    let selected = -1, chosen = null;
    // A bar acts when it holds logs and its period is not the one already applied.
    const applied = (item) => same(item.start, context.start) && same(item.end, context.end);
    const actionable = (index) => buckets[index].count > 0 && !applied(buckets[index]);
    const select = (index) => {
      selected = index;
      controls.forEach((control, key) => control.classList.toggle("selected", key === index));
    };
    // A pin pointed at shows where it falls by the wash over its members' columns, without a selected bar's cap and foot.
    const choose = (cluster) => {
      chosen = cluster;
      for (const other of clusters) other.control.classList.toggle("selected", other === cluster);
      controls.forEach((control, key) => control.classList.toggle("marked", Boolean(cluster) && key >= cluster.columns[0] && key <= cluster.columns[1]));
    };
    // After a touch the line under the plot carries full-size buttons: a bar's neighbours and its narrowing, or a pin's
    // neighbours and its entry in the list. Otherwise they are hidden. A tool about to be disabled while it has focus (the
    // last step reached) first hands focus to one still enabled, so the selection does not end with it.
    const useTools = (set, disabled) => {
      if (!set) { tools.hidden = true; return; }
      if (tools.firstElementChild !== set[0]) tools.replaceChildren(...set);
      tools.hidden = false;
      const kept = set.find((_, index) => !disabled[index]);
      set.forEach((control, index) => {
        if (disabled[index] && document.activeElement === control) kept?.focus();
        control.disabled = disabled[index];
      });
    };
    const show = (index, touch = false) => {
      pointedAt = true;
      choose(null);
      select(index);
      readoutText.replaceChildren(metaLine([moments(range(buckets[index])), node("strong", { text: logCount(buckets[index].count) })], ""));
      useTools(touch && barTools, [index <= 0, index >= count - 1, !actionable(index)]);
      holdReadout();
      trimLater();
    };
    const toRest = () => { select(-1); choose(null); idle(); };
    const touchSelect = (index) => show(Math.max(0, Math.min(count - 1, index)), true);
    const previous = button(SOCifyLocale.text("العمود السابق"), () => touchSelect(selected - 1));
    const next = button(SOCifyLocale.text("العمود التالي"), () => touchSelect(selected + 1));
    const narrowBar = button(SOCifyLocale.text("حصر الفترة في هذا العمود"), () => (selected >= 0 && actionable(selected) ? narrowTo(buckets[selected]) : null));
    const barTools = [previous, next, narrowBar];

    // A pin's words in the line under the plot, in the page's direction: one marker's time in the list's notation and its
    // sentence; a group's count and its first and last time, then its first members on rows of their own, each with its
    // time (the rest are in the list); an emphasised marker's own row, then the markers attached to it by the group's rule.
    const sentence = (marker) => activityMarkerParts(marker).map((part) => node("strong", {}, [part]));
    const member = ({ marker }) => metaLine([timeNode(marker.at), ...sentence(marker)], "");
    const between = (entries) => {
      const first = entries[0].marker.at, last = entries.at(-1).marker.at;
      if (first.slice(0, 10) !== last.slice(0, 10)) return `${dated(first)} – ${dated(last)} UTC`;
      return clock.time(first) === clock.time(last) ? `${dated(first)} UTC` : `${dated(first)} – ${clock.time(last)} UTC`;
    };
    const rest = (entries, shown) => (entries.length > shown ? [SOCifyLocale.text("والبقية في قائمة محطات القضية")] : []);
    const several = (entries) => (entries.length === 1
      ? [member(entries[0])]
      : [metaLine([countText(entries.length, MARKER_FORMS), moments(between(entries))], ""), ...entries.slice(0, ACTIVITY_READ_MEMBERS).map(member), ...rest(entries, ACTIVITY_READ_MEMBERS).map((text) => node("span", { text }))]);
    const readPin = (cluster, touch = false) => {
      pointedAt = true;
      select(-1);
      choose(cluster);
      const [own] = cluster.members;
      const single = cluster.emphasis || cluster.members.length === 1;
      readoutText.replaceChildren(...(single ? [member(own), ...(cluster.attached.length ? several(cluster.attached) : [])] : several(cluster.members)));
      useTools(touch && pinTools, [clusters.indexOf(cluster) <= 0, clusters.indexOf(cluster) >= clusters.length - 1, false]);
      holdReadout();
      trimLater();
    };
    const openInList = (cluster) => {
      if (markerDetails) markerDetails.open = true;
      listItems.get(cluster.members[0].number)?.focus();
    };
    const rove = (cluster) => {
      roving = cluster.members[0].number;
      for (const other of clusters) other.control.setAttribute("tabindex", other === cluster ? "0" : "-1");
    };
    const stepPin = (step) => {
      const target = clusters[Math.max(0, Math.min(clusters.length - 1, clusters.indexOf(chosen) + step))];
      if (!target) return;
      rove(target);
      readPin(target, true);
    };
    const previousPin = button(SOCifyLocale.text("المحطة السابقة"), () => stepPin(-1));
    const nextPin = button(SOCifyLocale.text("المحطة التالية"), () => stepPin(1));
    const listPin = button(SOCifyLocale.text("عرض في قائمة المحطات"), () => (chosen ? openInList(chosen) : null));
    const pinTools = [previousPin, nextPin, listPin];
    // Leaving a bar or a pin with the pointer returns the line to what has focus, or to rest.
    const leave = () => {
      const bar = controls.indexOf(document.activeElement);
      const pin = clusters.find((cluster) => cluster.control === document.activeElement);
      if (bar >= 0) show(bar);
      else if (pin) readPin(pin);
      else toRest();
    };

    // Hover, focus and keys: one tab stop for all bars, arrows move between them (earlier to the left in both languages).
    // A mouse click, Enter and Space narrow at once; a finger or a pen selects first (a column can be two pixels wide under
    // it), and moving sideways while pressed moves the selection.
    let quiet = false, pressed = null, dragged = false, pinPressed = null;
    let current = Math.max(0, buckets.findIndex((item) => item.count > 0));
    const controls = buckets.map((item, index) => {
      const control = node("button", { type: "button", class: "activity-bucket", tabindex: index === current ? "0" : "-1", "aria-label": `${range(item)}: ${logCount(item.count)}`, "aria-disabled": actionable(index) ? null : "true" });
      control.addEventListener("pointerenter", (event) => { if (event.pointerType !== "touch" && !busy) show(index); });
      control.addEventListener("pointerleave", (event) => { if (event.pointerType !== "touch") leave(); });
      control.addEventListener("focus", () => {
        controls[current].setAttribute("tabindex", "-1");
        current = index;
        control.setAttribute("tabindex", "0");
        if (quiet) select(index); else if (!tools.hidden && selected === index) return; else show(index);
      });
      control.addEventListener("click", (event) => {
        const kind = pressed;
        pressed = null;
        if (busy) return;
        if (event.detail > 0 && kind && kind !== "mouse") {
          if (!dragged) touchSelect(index);
          return;
        }
        if (actionable(index)) narrowTo(item);
      });
      control.addEventListener("keydown", (event) => {
        if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
        event.preventDefault();
        const target = event.key === "Home" ? 0 : event.key === "End" ? count - 1 : Math.max(0, Math.min(count - 1, index + (event.key === "ArrowRight" ? 1 : -1)));
        controls[target].focus();
      });
      return control;
    });
    columns.append(...controls);
    columns.addEventListener("pointerdown", (event) => { pressed = event.pointerType; dragged = false; });
    columns.addEventListener("pointermove", (event) => {
      if (!pressed || pressed === "mouse" || !(event.buttons & 1) || busy) return;
      const box = columns.getBoundingClientRect();
      const index = Math.max(0, Math.min(count - 1, Math.floor(((event.clientX - box.left) / box.width) * count)));
      if (index !== selected) { dragged = true; touchSelect(index); }
    });
    // Leaving the bars, the pins and the touch buttons for anything else returns the line under the plot to rest.
    const within = (target) => columns.contains(target) || rail.contains(target) || tools.contains(target);
    const leaveArea = (event) => { if (!within(event.relatedTarget)) toRest(); };
    columns.addEventListener("focusout", leaveArea);
    rail.addEventListener("focusout", leaveArea);
    leaveTools = leaveArea;
    frame.replaceChildren(plotElement);

    // One button per pin, kept while its members last, so a relayout never takes focus from it. Its name is the plot's
    // time and the short words (a group: its count and its first and last time; an emphasised marker: its own, then the
    // count of the markers attached to it); its accessible description is the full text of up to ten members. It has no
    // title: a native tooltip would float those words over the plot, laid out left to right as the plot is.
    const join = SOCifyLocale.language === "en" ? "; " : "؛ ";
    const pins = new Map();
    const short = ({ marker }) => `${labelTime(marker.at)} ${activityMarkerPlain(marker, { brief: true })}`;
    const plotSpan = (entries) => {
      const first = labelTime(entries[0].marker.at), last = labelTime(entries.at(-1).marker.at);
      return first === last ? first : `${first} – ${last}`;
    };
    const pinFor = (cluster) => {
      if (pins.has(cluster.key)) return pins.get(cluster.key);
      const everyone = [...cluster.members, ...cluster.attached];
      const name = cluster.emphasis
        ? [short(cluster.members[0]), ...(cluster.attached.length ? [countText(cluster.attached.length, MARKER_FORMS)] : [])].join(join)
        : cluster.members.length === 1 ? short(cluster.members[0]) : `${countText(cluster.members.length, MARKER_FORMS)} ${plotSpan(cluster.members)}`;
      // Written as plain text: the words a person wrote are already escaped in it, and its isolate marks must stay marks
      // (the text option would escape them).
      const words = node("span", { id: uniqueId("activity-pin-words") });
      words.textContent = [...everyone.slice(0, ACTIVITY_DESCRIBED_MEMBERS).map(({ marker }) => `${formatTime(marker.at)} ${activityMarkerPlain(marker)}`), ...rest(everyone, ACTIVITY_DESCRIBED_MEMBERS)].join(join);
      const control = node("button", { type: "button", class: `activity-marker${cluster.emphasis ? " emphasis" : ""}`, tabindex: "-1", "aria-label": name, "aria-describedby": words.id }, [node("span", { class: "activity-pin" })]);
      control.words = words;
      control.addEventListener("pointerenter", (event) => { if (event.pointerType !== "touch" && !busy) readPin(control.cluster); });
      control.addEventListener("pointerleave", (event) => { if (event.pointerType !== "touch" && document.activeElement !== control) leave(); });
      control.addEventListener("focus", () => {
        rove(control.cluster);
        if (!tools.hidden && chosen === control.cluster) return;
        readPin(control.cluster);
      });
      // A finger or a pen selects the pin and reads it here, with its neighbours and its list entry a full-size button
      // away; a mouse click, Enter and Space open its entry in the list.
      control.addEventListener("click", (event) => {
        const kind = pinPressed;
        pinPressed = null;
        if (busy) return;
        if (event.detail > 0 && kind && kind !== "mouse") readPin(control.cluster, true);
        else openInList(control.cluster);
      });
      pins.set(cluster.key, control);
      return control;
    };
    pinOf = (position) => clusters.find((cluster) => [...cluster.members, ...cluster.attached].some((member) => member.number === position))?.control || clusters.find((cluster) => cluster.members[0].number === roving)?.control || null;
    rail.addEventListener("pointerdown", (event) => { pinPressed = event.pointerType; });
    rail.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      const at = clusters.findIndex((cluster) => cluster.control === document.activeElement);
      if (at < 0) return;
      event.preventDefault();
      const target = event.key === "Home" ? 0 : event.key === "End" ? clusters.length - 1 : Math.max(0, Math.min(clusters.length - 1, at + (event.key === "ArrowRight" ? 1 : -1)));
      clusters[target].control.focus();
    });

    // Laid out on the page, again whenever the canvas changes width and once the fonts arrive: the bars at the canvas's
    // own pixels, the ticks, then the pins and the guide.
    let laidWidth = 0;
    const rounded = (value) => Math.round(value * 100) / 100;
    layout = (force = false) => {
      if (!canvas.isConnected) return;
      const width = canvas.clientWidth;
      if (!width || (width === laidWidth && !force)) return;
      laidWidth = width;
      const height = columns.clientHeight;
      const coarse = matchMedia("(pointer: coarse)").matches;
      const inside = (cluster, number) => [...cluster.members, ...cluster.attached].some((member) => member.number === number);
      const focusedNumber = clusters.find((cluster) => cluster.control === document.activeElement)?.members[0].number ?? null;
      const chosenNumber = chosen ? chosen.members[0].number : null;

      // Bars: each never under three pixels tall, so one log beside a spike stays visible, and never over 48 wide; the
      // top corners rounded as the platform's other bars, the foot square on the baseline.
      const slot = width / count, gap = Math.min(2, slot * 0.2), barWidth = Math.min(slot - gap, ACTIVITY_MAX_BAR), room = height * 0.97;
      svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
      const marks = [];
      const tops = [];
      for (let value = scale.step; value <= scale.top; value += scale.step) marks.push(chartSVG("line", { x1: 0, x2: width, y1: height - (value / scale.top) * room, y2: height - (value / scale.top) * room, class: "performance-grid" }));
      buckets.forEach((item, index) => {
        if (!item.count) return;
        const tall = Math.max(ACTIVITY_MIN_BAR, (item.count / scale.top) * room);
        const left = rounded(index * slot + (slot - barWidth) / 2), right = rounded(left + barWidth), top = rounded(height - tall);
        const radius = rounded(Math.min(2, barWidth / 2, tall / 2));
        tops.push({ left, right, top });
        marks.push(chartSVG("path", { d: `M${left},${height}V${rounded(top + radius)}Q${left},${top} ${rounded(left + radius)},${top}H${rounded(right - radius)}Q${right},${top} ${right},${rounded(top + radius)}V${height}Z`, class: "activity-bar" }));
      });
      marks.push(chartSVG("line", { x1: 0, x2: width, y1: height, y2: height, class: "performance-baseline" }));
      svg.replaceChildren(...marks);

      // Ticks: the first stride of the unit with at most one tick per 90 pixels whose ticks do not touch. A stride that
      // leaves fewer than two ticks gives no scale (a narrow axis of years with 2000 alone): the stride before it is tried
      // first and kept when its ticks do not touch. A time of day carries its date on a second line on the first tick and
      // on every tick of a new UTC day; a day or a week carries its year the same way, so 27 Oct of one year is never read
      // as 26 Oct of the next.
      const numberOf = (value, stride) => {
        const date = new Date(value);
        if (unit === "month") return date.getUTCFullYear() * 12 + date.getUTCMonth();
        if (unit === "year") return date.getUTCFullYear();
        const anchor = unit === "week" || (stride * data.bucket.seconds) % 604800 === 0 ? ACTIVITY_WEEK_ANCHOR : 0;
        return Math.floor((date.getTime() / 1000 - anchor) / data.bucket.seconds);
      };
      const on = (index, stride) => ((numberOf(buckets[index].start, stride) % stride) + stride) % stride === 0;
      const most = Math.max(2, Math.min(6, Math.floor(width / 90)));
      const strides = ACTIVITY_STRIDES[unit] || [1];
      const tickSet = (stride) => {
        const shown = [];
        let lastDay = null, lastYear = null;
        buckets.forEach((item, index) => {
          if (!on(index, stride)) return;
          const newYear = lastYear !== item.start.slice(0, 4);
          const parts = subDay
            ? [clock.time(item.start), ...(lastDay !== item.start.slice(0, 10) ? [clock.day(item.start)] : [])]
            : unit === "month" ? [clock.month(item.start)] : unit === "year" ? [clock.year(item.start)] : [clock.day(item.start), ...(newYear ? [clock.year(item.start)] : [])];
          lastDay = item.start.slice(0, 10);
          lastYear = item.start.slice(0, 4);
          // Each line isolated, so an Arabic time keeps its order inside the left-to-right axis.
          const tick = node("span", { class: "activity-tick" }, parts.map((text) => node("bdi", { text })));
          tick.style.setProperty("--x", `${(index / count) * 100}%`);
          shown.push(tick);
        });
        return shown;
      };
      const tickCount = (stride) => buckets.filter((_, index) => on(index, stride)).length;
      let chosenStride = strides.findIndex((stride) => tickCount(stride) <= most);
      if (chosenStride < 0) chosenStride = strides.length - 1;
      if (chosenStride > 0 && tickCount(strides[chosenStride]) < 2) chosenStride -= 1;
      for (; chosenStride < strides.length; chosenStride += 1) {
        xAxis.replaceChildren(...tickSet(strides[chosenStride]));
        const axisBox = xAxis.getBoundingClientRect();
        let previousBox = null, touching = false;
        for (const tick of xAxis.children) {
          let box = tick.getBoundingClientRect();
          if (box.left < axisBox.left) tick.classList.add("start");
          else if (box.right > axisBox.right) tick.classList.add("end");
          box = tick.getBoundingClientRect();
          if (previousBox && box.left < previousBox.right + ACTIVITY_CLEAR) touching = true;
          previousBox = box;
        }
        if (!touching) break;
      }

      // Pins. Emphasised markers first, each alone as a diamond; an ordinary marker closer than 11 pixels to one has no
      // pin of its own and is attached to it. The rest, left to right, join the group before them while closer than 10
      // pixels to its last member, drawn as a capsule from 4 pixels before its first member to 4 after its last (a lone
      // marker is a dot): two pins are never closer than 2 pixels, and a group never reaches across an emphasised marker,
      // which keeps 11 pixels clear on each side.
      const x = (entry) => entry.share * width;
      const half = ACTIVITY_PIN / 2, diamond = (ACTIVITY_PIN * Math.SQRT2) / 2;
      const found = emphasised.map((entry) => ({ members: [entry], attached: [], emphasis: true, x: x(entry), from: x(entry) - diamond, to: x(entry) + diamond }));
      const anchors = [...found];
      let open = null;
      for (const entry of drawn) {
        if (entry.marker.emphasis) continue;
        const at = x(entry);
        const near = anchors.filter((pin) => Math.abs(pin.x - at) < ACTIVITY_ATTACH).sort((a, b) => Math.abs(a.x - at) - Math.abs(b.x - at))[0];
        if (near) near.attached.push(entry);
        else if (open && at - open.last < ACTIVITY_GROUP) { open.members.push(entry); open.last = at; open.to = at + half; }
        else { open = { members: [entry], attached: [], emphasis: false, x: at, last: at, from: at - half, to: at + half }; found.push(open); }
      }
      for (const cluster of found) {
        const everyone = [...cluster.members, ...cluster.attached];
        cluster.key = everyone.map((member) => member.number).join(",");
        cluster.columns = [Math.min(...everyone.map((member) => member.column)), Math.max(...everyone.map((member) => member.column))];
        cluster.control = pinFor(cluster);
        cluster.control.cluster = cluster;
      }
      clusters = found.sort((a, b) => a.from - b.from);
      for (const key of [...pins.keys()]) if (!clusters.some((cluster) => cluster.key === key)) pins.delete(key);
      // Each pin's target: its own width, widened to 24 pixels (44 under a finger) where the room to its neighbours allows,
      // never past the middle of that room, nor past the track's ends.
      const reach = coarse ? ACTIVITY_TOUCH_HIT : ACTIVITY_HIT;
      clusters.forEach((cluster, index) => {
        const before = clusters[index - 1], after = clusters[index + 1];
        const middle = (cluster.from + cluster.to) / 2, wide = Math.max(reach, cluster.to - cluster.from) / 2;
        const left = Math.max(middle - wide, before ? (before.to + cluster.from) / 2 : -ACTIVITY_OVERHANG);
        const right = Math.min(middle + wide, after ? (cluster.to + after.from) / 2 : width + ACTIVITY_OVERHANG);
        const control = cluster.control;
        control.style.setProperty("--left", `${rounded(left)}px`);
        control.style.setProperty("--hit", `${rounded(right - left)}px`);
        // A diamond is an 8-pixel square turned about its centre.
        control.style.setProperty("--pin", `${rounded((cluster.emphasis ? cluster.x - half : cluster.from) - left)}px`);
        control.style.setProperty("--size", `${rounded(cluster.emphasis ? ACTIVITY_PIN : cluster.to - cluster.from)}px`);
      });
      // Rebuilt only when the pins changed: a pin that stays keeps its place in the page, and its focus. Time order is
      // reading order.
      const children = clusters.map((cluster) => cluster.control);
      if (children.length !== rail.children.length || children.some((child, index) => rail.children[index] !== child)) {
        rail.replaceChildren(...children);
        pinWords.replaceChildren(...clusters.map((cluster) => cluster.control.words));
      }
      writeLegend(clusters);

      // The emphasised marker's guide, dashed as the deadline line elsewhere: from the bottom of the track down to the
      // first bar it meets (or to the baseline), so it never runs through a bar or beside one.
      const track = rail.isConnected ? rail.clientHeight : 0;
      const start = track / 2 + ACTIVITY_TRACK / 2;
      const meets = (at) => Math.min(height, ...tops.filter((bar) => bar.left - 1 < at + 0.75 && bar.right + 1 > at - 0.75).map((bar) => bar.top));
      guides.replaceChildren(...clusters.filter((cluster) => cluster.emphasis).map((cluster) => {
        const guide = node("div", { class: "activity-marker-line emphasis" });
        guide.style.setProperty("--x", `${rounded(cluster.x)}px`);
        guide.style.setProperty("--top", `${rounded(start)}px`);
        guide.style.setProperty("--height", `${rounded(Math.max(0, track + meets(cluster.x) - start))}px`);
        return guide;
      }));

      // The pin read before the relayout stays read; one tab stop for the pins: the one focused before, or the first.
      if (chosenNumber !== null) {
        const again = clusters.find((cluster) => inside(cluster, chosenNumber));
        if (again) readPin(again, !tools.hidden); else toRest();
      }
      const keep = clusters.find((cluster) => inside(cluster, focusedNumber ?? roving)) || clusters[0];
      if (keep) rove(keep);
      if (focusedNumber !== null && keep && document.activeElement !== keep.control) keep.control.focus({ preventScroll: true });
    };
    observer?.observe(canvas);
    const first = controls.find((_, index) => buckets[index].count > 0) || null;
    if (first) first.quietFocus = () => { quiet = true; first.focus(); quiet = false; };
    return first;
  };

  // While a request is out the old plot stays, dimmed and still, at its height; a slow answer is said in the frame.
  const pending = (on) => {
    busy = on;
    clearTimeout(loadingTimer);
    frame.querySelector(":scope > .activity-state.activity-loading")?.remove();
    element.classList.toggle("pending", on);
    if (!on) {
      frame.removeAttribute("aria-busy");
      return;
    }
    frame.setAttribute("aria-busy", "true");
    if (frame.childElementCount) frame.style.minBlockSize = `${frame.getBoundingClientRect().height}px`;
    loadingTimer = setTimeout(() => frame.append(message(SOCifyLocale.text("جارٍ التحميل…"), null, "activity-loading")), 400);
  };
  const load = async (key, parameters, context) => {
    const mine = ++turn;
    wanted = key;
    last = { key, parameters, context };
    // This request takes the focus move asked for it: an answer dropped as stale takes it along.
    const focus = pendingFocus;
    pendingFocus = null;
    const fromChart = focus !== null || retrying;
    retrying = false;
    pending(true);
    let data;
    try {
      data = await api(`/api/cases/${caseId}/timeline/activity?${parameters}`);
    } catch (error) {
      // The list below reports a bad filter itself; the chart says it could not be drawn and offers to ask again.
      if (mine !== turn) return;
      wanted = null;
      pending(false);
      failed(error, context, fromChart);
      return;
    }
    if (mine !== turn) return;
    pending(false);
    try {
      render(data, context, focus);
    } catch (error) {
      // An answer the page cannot draw is a fault in the page or the server: logged as the other panels log theirs.
      console.error("ACTIVITY_CHART_DRAW_FAILED", error?.name || "", error?.message || "");
      wanted = null;
      failed(error, context, fromChart);
    }
  };
  let drawnOnce = false;
  const follow = ({ scope, q, severity, start, end, exact }) => {
    const key = JSON.stringify([scope, q, severity, start, end]);
    // Nothing new to ask: a focus move asked for now has no answer of its own to wait for.
    if (key === wanted) {
      pendingFocus = null;
      return;
    }
    const parameters = new URLSearchParams({ scope, q });
    if (severity) parameters.set("severity", severity);
    if (start) parameters.set("start", start);
    if (end) parameters.set("end", end);
    load(key, parameters, { period: Boolean(start || end), filtered: Boolean(q || severity || start || end), start: start || null, end: end || null, exact: Boolean(exact), announce: drawnOnce });
    drawnOnce = true;
  };
  return { element, follow, forget: () => { wanted = null; } };
}

window.SOCifyAutopsy.investigation = async (caseId) => {
  const root = node("div");
  const viewport = node("div");
  const filters = node("form", { class: "filter-row timeline-filters" });
  const query = node("input", { name: "timeline_q", type: "search", maxlength: 200 });
  const startTime = utcDateTime({ name: "timeline_start" });
  const endTime = utcDateTime({ name: "timeline_end" });
  const start = startTime.input;
  const end = endTime.input;
  let visibleEvents = [];
  let refreshEvidence = () => {};
  const localTime = (value) => { if (!value) return ""; const date = new Date(value); if (!Number.isFinite(date.getTime()) || !/(?:Z|[+-]\d{2}:\d{2})$/.test(value)) throw new Error(SOCifyLocale.text("مرشح الوقت غير صالح أو لا يحدد منطقة زمنية؛ راجع رابط القضية")); return utcFieldValue(value); };
  const severity = node("select", { name: "timeline_severity" }, [node("option", { value: "", text: SOCifyLocale.text("كل درجات الخطورة") }), ...["critical", "high", "medium", "low"].map((value) => node("option", { value, text: autopsyLabel(value) }))]);
  const scope = node("select", { name: "timeline_scope" }, [node("option", { value: "all", text: SOCifyLocale.text("السجلات والتحقيق والإجراءات") }), node("option", { value: "logs", text: SOCifyLocale.text("السجلات فقط") })]);
  const saved = new URLSearchParams(window.location.search);
  query.value = saved.get("timeline_q") || "";
  severity.value = saved.get("timeline_severity") || "";
  start.value = localTime(saved.get("timeline_start"));
  end.value = localTime(saved.get("timeline_end"));
  if (saved.has("timeline_scope") && !["all", "logs"].includes(saved.get("timeline_scope"))) throw new Error(SOCifyLocale.text("نطاق الخط الزمني غير معروف؛ راجع رابط القضية"));
  scope.value = saved.get("timeline_scope") || "all";
  // A bar narrows the period to its own bounds, exact to the microsecond, while the fields show minutes: the exact bounds
  // are kept beside the fields (from the link too, so a narrowed view survives a reload) and used for the list, the chart,
  // a saved view and the link while the field still shows the same minute. A field edited to another minute drops its own.
  const exact = { start: start.value ? saved.get("timeline_start") : null, end: end.value ? saved.get("timeline_end") : null };
  const bound = (input, value) => (value && utcFieldValue(value) === input.value ? value : utcFromField(input.value));
  // Whether the bound sent is not what the field alone would send (to the millisecond a time can hold).
  const differs = (sent, input) => Boolean(sent) && new Date(sent).getTime() !== new Date(utcFromField(input.value)).getTime();
  const chart = autopsyActivityChart(caseId, {
    narrow: (period) => { exact.start = period.start; exact.end = period.end; start.value = utcFieldValue(period.start); end.value = utcFieldValue(period.end); return load(1); },
    reset: () => { exact.start = null; exact.end = null; start.value = ""; end.value = ""; return load(1); },
  });
  filters.append(field(SOCifyLocale.text("نطاق الخط الزمني"), scope), field(SOCifyLocale.text("بحث الخط الزمني"), query), field(SOCifyLocale.text("خطورة السجلات"), severity), field(SOCifyLocale.text("بداية الفترة"), startTime.control), field(SOCifyLocale.text("نهاية الفترة"), endTime.control), node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("تطبيق الفلاتر") }));
  // The number of the newest load: an answer to an older one is dropped, so the list, the link and the evidence follow
  // the filters asked for last.
  let latest = 0;
  // The first load draws the panel; every later one follows a person's action (a pager, a saved view, the filters, a
  // saved bookmark) and says what it found, as the case list and the audit log do.
  let loaded = false;
  const load = async (page = 1) => {
    const turn = ++latest;
    // The server trims the search; so does the page, so a trailing space is not a change of filters.
    const q = query.value.trim();
    // A field edited to another minute drops the exact bound it carried, for good.
    if (exact.start && utcFieldValue(exact.start) !== start.value) exact.start = null;
    if (exact.end && utcFieldValue(exact.end) !== end.value) exact.end = null;
    const parameters = new URLSearchParams({ page, limit: 50, q });
    if (severity.value) parameters.set("severity", severity.value);
    const from = bound(start, exact.start), to = bound(end, exact.end);
    if (from) parameters.set("start", from);
    if (to) parameters.set("end", to);
    // The chart asks once per change of filters, never per page, and does not hold up the list.
    chart.follow({ scope: scope.value, q, severity: severity.value, start: from, end: to, exact: differs(from, start) || differs(to, end) });
    const data = await api(`/api/cases/${caseId}/${scope.value === "all" ? "chronology" : "timeline"}?${parameters}`);
    if (turn !== latest) return;
    window.history.replaceState(null, "", autopsyCaseURL(caseId, { timeline_scope: scope.value, timeline_q: q, timeline_severity: severity.value, timeline_start: parameters.get("start"), timeline_end: parameters.get("end"), timeline_page: page > 1 ? page : null }));
    visibleEvents = data.items.filter((item) => !item.entry_type || item.entry_type === "log");
    refreshEvidence();
    const timeline = node("ol", { class: "autopsy-timeline" });
    for (const event of data.items) {
      if (event.entry_type && event.entry_type !== "log") {
        const actor = autopsy.team.members.find((member) => member.id === event.actor_id);
        const item = node("li", {}, [
          node("h3", {}, metaLine([autopsyLabel(event.kind), node("bdi", { "data-user-content": "true", text: event.title })], "")),
          node("p", {}, metaLine([timeNode(event.event_time), autopsyLabel(event.time_basis)], "")),
          node("small", {}, metaLine([
            actor?.name ? node("bdi", { "data-user-content": "true", text: actor.name }) : SOCifyLocale.template`عضو ${event.actor_id}`,
            SOCifyLocale.template`الإصدار ${event.version}`,
            metaPair(SOCifyLocale.text("آخر تعديل"), timeNode(event.updated_at)),
          ], "")),
        ]);
        if (event.body) item.append(userText(event.body, "p"));
        if (event.record) {
          const payload = event.record.payload;
          // The record's own text; a bare source (often a fixed key such as "email_gateway") reads as its label.
          const written = payload.body || payload.details || payload.notes;
          item.append(written ? node("p", { "data-user-content": "true", dir: "auto", text: written }) : node("p", { text: payload.source ? autopsyLabel(payload.source) : "" }));
          if (payload.decision) item.append(node("p", {}, metaPair(SOCifyLocale.text("القرار"), node("span", { text: autopsyLabel(payload.decision) }))));
          if (event.kind === "response") item.append(node("p", {}, metaLine([autopsyLabel(payload.phase), autopsyLabel(payload.status)], "")));
          if (payload.evidence_id) {
            const evidence = (autopsy.current.evidence || []).find((entry) => String(entry.id) === String(payload.evidence_id));
            item.append(node("p", {}, metaPair(SOCifyLocale.text("الدليل المرتبط"), evidence ? metaLine([node("bdi", { dir: "auto", "data-user-content": true, text: evidence.title }), node("bdi", { dir: "ltr", text: String(evidence.id) })], "") : SOCifyLocale.text("الدليل غير متاح"))));
          }
          // One per entry on the timeline: named with the entry it opens.
          item.append(autopsyRowAction(button(SOCifyLocale.text("تفاصيل ملاحظة التحقيق"), () => autopsyModal(SOCifyLocale.text("سجل التحقيق وإصداره وأدلته"), autopsyRecordCard(event.record))), event.title));
        }
        if (event.future_time) item.append(node("p", { class: "notice", text: SOCifyLocale.text("طابع زمني مستقبلي يحتاج مراجعة؛ لا يدخل قياسات الاستجابة المؤكدة.") }));
        timeline.append(item);
        continue;
      }
      const marks = data.bookmarks.filter((item) => item.payload.event_id === event.id);
      // One line of meta under the title; the severity tag sits beside it, and the time basis shows only when it is not the source's own time.
      const meta = [event.observed_time_known ? timeNode(event.event_time) : SOCifyLocale.text("وقت الحدث غير معروف؛ لا يُستبدل بوقت الاستيراد"), event.source ? node("bdi", { dir: "auto", "data-user-content": true, text: event.source }) : null];
      const content = node("li", { class: `severity-${String(event.severity || "low").replace(/[^a-z]/g, "")}${marks.length ? " bookmarked" : ""}` }, [autopsyBadge(event.severity), node("div", { class: "timeline-entry" }, [node("div", { class: "timeline-head" }, [userText(event.title, "h3")]), node("p", { class: "timeline-meta" }, metaLine(meta, "")), event.time_basis && event.time_basis !== "source" ? node("p", { class: "timeline-meta", text: SOCifyLocale.template`أساس التوقيت: ${autopsyTimeBasisLabel(event.time_basis)}` }) : null])]);
      for (const mark of marks) content.querySelector(".timeline-entry").append(node("p", { class: "timeline-note" }, metaLine([mark.payload.title, mark.payload.notes, (mark.payload.tags || []).join(", ")].filter(Boolean).map((part) => node("bdi", { dir: "auto", "data-user-content": true, text: part })), "")));
      // The record's actions get a row of their own so they never sit on top of its time text; both repeat on every entry,
      // so each is named with the entry it acts on.
      const actions = node("div", { class: "action-row timeline-actions" });
      content.append(actions);
      actions.append(autopsyRowAction(button(SOCifyLocale.text("التفاصيل"), async () => { try { const detail = await api(`/api/cases/${caseId}/logs/${event.id}`); autopsyModal(SOCifyLocale.text("الدليل الخام والمطبع"), node("pre", { dir: "ltr", text: JSON.stringify(detail, null, 2) })); } catch (error) { handleError(error); } }), event.title));
      if (autopsy.current.can_update && autopsy.current.status !== "closed") actions.append(autopsyRowAction(button(SOCifyLocale.text("إضافة علامة"), () => {
        let dialog;
        const form = autopsyForm({ title: { required: true, max: 255 }, color: { choices: ["blue", "orange", "gold"] }, tags: { list: true }, notes: { max: 2000 }, visibility: { required: true, choices: ["team", "private"] } }, async (payload) => { await api(`/api/cases/${caseId}/records/bookmark`, { method: "POST", body: { ...payload, event_id: event.id } }); dialog.close(); chart.forget(); await load(page); }, { title: event.title, color: "blue", visibility: "team" });
        dialog = autopsyModal(SOCifyLocale.text("علامة مرتبطة بسجل القضية"), form);
      }), event.title));
      timeline.append(content);
    }
    const counted = `${data.total_relation === "gte" ? SOCifyLocale.text("على الأقل ") : ""}${countText(data.total, ITEM_FORMS)}`;
    const pages = node("div", { class: "action-row" }, node("p", {}, metaLine([counted, SOCifyLocale.template`الصفحة ${page}`], "")));
    if (page > 1) pages.append(button(SOCifyLocale.text("السابق"), () => load(page - 1).catch(handleError)));
    if (data.has_next ?? (page * 50 < data.total)) pages.append(button(SOCifyLocale.text("التالي"), () => load(page + 1).catch(handleError)));
    const views = node("div", { class: "action-row" });
    for (const view of data.views) views.append(button(view.payload.title, () => { scope.value = view.payload.scope || "logs"; query.value = view.payload.query || ""; severity.value = view.payload.severity || ""; start.value = localTime(view.payload.start); end.value = localTime(view.payload.end); exact.start = view.payload.start || null; exact.end = view.payload.end || null; load().catch(handleError); }));
    // The pager, the saved views and a row's actions are inside what is redrawn: the keyboard goes back to the same
    // control in the new page (a pager button that is gone hands over to the panel's heading), never to the page's start.
    const settle = holdFocus(viewport);
    viewport.replaceChildren(views, node("details", {}, [node("summary", { text: SOCifyLocale.text("حدود العرض") }), node("p", { text: SOCifyLocale.text(data.limits) })]), timeline, pages);
    settle();
    if (loaded) announceResults(SOCifyLocale.template`${counted}، الصفحة ${page}`);
    loaded = true;
  };
  // Applying the filters asks the chart again even when they did not change, as it asks the list.
  filters.addEventListener("submit", (event) => { event.preventDefault(); chart.forget(); load().catch(handleError); });
  if (autopsy.current.can_update && autopsy.current.status !== "closed") filters.append(button(SOCifyLocale.text("حفظ منظر البحث"), () => {
    let dialog;
    const form = autopsyForm({ title: { required: true, max: 160 }, visibility: { required: true, choices: ["team", "private"] } }, async (payload) => { await api(`/api/cases/${caseId}/records/timeline_view`, { method: "POST", body: { ...payload, scope: scope.value, query: query.value.trim(), ...(severity.value ? { severity: severity.value } : {}), ...(start.value ? { start: bound(start, exact.start) } : {}), ...(end.value ? { end: bound(end, exact.end) } : {}) } }); dialog.close(); await load(); }, { visibility: "team" });
    dialog = autopsyModal(SOCifyLocale.text("حفظ مرشحات الخط الزمني"), form);
  }));
  root.append(panel(SOCifyLocale.text("الخط الزمني الموحد للسجلات"), node("div", { class: "panel-body" }, [filters, chart.element, viewport]), true));
  await load(Math.max(1, Number(saved.get("timeline_page")) || 1));
  const graph = await api(`/api/cases/${caseId}/graph?limit=30`);
  const graphBody = node("div", { class: "panel-body" }, [node("p", {}, metaLine([countText(graph.event_count, LOG_FORMS), countText(graph.nodes.length, ENTITY_FORMS), countText(graph.edges.length, RELATION_FORMS)], "")), node("p", { class: "cell-meta", text: `${SOCifyLocale.text(graph.limitations)}${graph.truncated ? SOCifyLocale.text(" عرض محدود؛ لا يمثل كل السجلات.") : ""}` })]);
  const graphNodes = graph.nodes.slice(0, 180);
  const canvas = node("div", { class: "graph-canvas", tabindex: "0", "aria-label": SOCifyLocale.text("علاقات الأدلة؛ يوجد جدول بديل أسفل الرسم") });
  // Logs sit in the middle column; the entities they mention sit either side, so links run outwards instead of across the grid.
  const svgNode = (name, attributes = {}) => {
    const element = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, String(value));
    return element;
  };
  const events = graphNodes.filter((item) => item.type === "Event");
  const entities = graphNodes.filter((item) => item.type !== "Event");
  const columns = [entities.filter((_, index) => index % 2 === 0), events, entities.filter((_, index) => index % 2 === 1)];
  const width = 900, row = 52, nodeWidth = 248, nodeHeight = 34, top = 28;
  const height = Math.max(200, top * 2 + Math.max(...columns.map((items) => items.length), 1) * row);
  const svg = svgNode("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": SOCifyLocale.text("علاقات مرصودة ضمن القضية الحالية") });
  const positions = new Map();
  columns.forEach((items, column) => {
    const offset = (height - items.length * row) / 2;
    items.forEach((item, index) => positions.set(item.id, { x: 150 + column * 300, y: offset + index * row + row / 2 }));
  });
  const links = svgNode("g", { class: "graph-links" });
  for (const edge of graph.edges) {
    const from = positions.get(edge.source), to = positions.get(edge.target);
    if (!from || !to) continue;
    const [left, right] = from.x <= to.x ? [from, to] : [to, from];
    const startX = left.x + (left.x === right.x ? 0 : nodeWidth / 2), endX = right.x - (left.x === right.x ? 0 : nodeWidth / 2), bend = (endX - startX) / 2;
    links.append(svgNode("path", { d: `M ${startX} ${left.y} C ${startX + bend} ${left.y}, ${endX - bend} ${right.y}, ${endX} ${right.y}` }));
  }
  svg.append(links);
  for (const item of graphNodes) {
    const position = positions.get(item.id);
    const group = svgNode("g", { class: `graph-node${item.type === "Event" ? " graph-event" : ""}`, transform: `translate(${position.x - nodeWidth / 2} ${position.y - nodeHeight / 2})` });
    group.append(svgNode("rect", { width: nodeWidth, height: nodeHeight, rx: 8 }));
    // The type reads first in the interface language: on the right in Arabic, on the left in English.
    const rtl = document.documentElement.dir === "rtl";
    const kindText = autopsyGraphLabel(item.type);
    const kind = svgNode("text", { class: "graph-kind", x: rtl ? nodeWidth - 12 : 12, y: 21, direction: rtl ? "rtl" : "ltr", "text-anchor": "start" });
    kind.textContent = kindText;
    // The value reads in its own direction (its first strong letter) from the opposite edge, cut to the room the type
    // leaves so the two never overlap.
    const text = displayText(item.label);
    const strong = text.match(/[A-Za-z\u00C0-\u024F\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF]/);
    const valueRtl = Boolean(strong && /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF]/.test(strong[0]));
    const label = svgNode("text", { class: "graph-label", x: rtl ? 12 : nodeWidth - 12, y: 21, direction: valueRtl ? "rtl" : "ltr", "text-anchor": rtl === valueRtl ? "end" : "start" });
    // A first cut by an estimate of the letters' width; fitGraphLabels() measures the drawn text once it is on the page.
    const room = Math.max(6, Math.floor((nodeWidth - 32 - kindText.length * 6.5) / 7.5));
    label.textContent = text.length > room ? `${text.slice(0, room - 1)}…` : text;
    label.dataset.full = text;
    const title = svgNode("title");
    title.textContent = `${autopsyGraphLabel(item.type)}: ${text}`;
    group.append(title, kind, label);
    svg.append(group);
  }
  canvas.append(svg);
  // The value is cut to the room the type leaves, measured in the font the page draws (13px Arabic is wider than any
  // fixed estimate): the longest beginning of the value that fits, with an ellipsis when it was cut. Measured again
  // once the fonts arrive, since a fallback font has other widths.
  const fitGraphLabels = () => {
    if (!svg.isConnected) return;
    for (const group of svg.querySelectorAll(".graph-node")) {
      const kind = group.querySelector(".graph-kind"), label = group.querySelector(".graph-label");
      const full = label.dataset.full || "";
      const kindLength = kind.getComputedTextLength();
      // Not drawn (a hidden tab): the estimate stands until the next measurement.
      if (!kindLength) continue;
      const space = nodeWidth - 24 - 10 - kindLength;
      label.textContent = full;
      if (label.getComputedTextLength() <= space) continue;
      const characters = [...full];
      let low = 0, high = characters.length;
      while (low < high) {
        const middle = Math.ceil((low + high) / 2);
        label.textContent = `${characters.slice(0, middle).join("")}…`;
        if (label.getComputedTextLength() <= space) low = middle; else high = middle - 1;
      }
      label.textContent = `${characters.slice(0, low).join("")}…`;
    }
  };
  if (canvas.isConnected) fitGraphLabels(); else document.addEventListener("socify:workspace-ready", () => requestAnimationFrame(fitGraphLabels), { once: true });
  document.fonts?.ready.then(() => requestAnimationFrame(fitGraphLabels));
  if (graph.nodes.length) graphBody.append(canvas, panel(SOCifyLocale.text("جدول العلاقات ومراجع الأدلة"), table([{ label: SOCifyLocale.text("الكيان"), value: "label" }, { label: SOCifyLocale.text("النوع"), value: (item) => autopsyGraphLabel(item.type) }, { label: SOCifyLocale.text("المرجع"), value: "reference_id" }, { label: SOCifyLocale.text("طبيعة الربط"), value: (item) => autopsyGraphLabel(item.provenance) }], graph.nodes)));
  root.append(panel(SOCifyLocale.text("رسم العلاقات داخل القضية"), graphBody));
  const attackBody = node("div", { class: "panel-body" });
  const search = node("input", { name: "attack_search", type: "search", maxlength: 100, placeholder: SOCifyLocale.text("T1059 أو اسم التقنية") });
  const results = node("div");
  const searchForm = node("form", { class: "filter-row" }, [field(SOCifyLocale.text("بحث كتالوج MITRE المحلي"), search), node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("بحث التقنيات") })]);
  const searchAttack = async () => {
    const catalog = await api(`/api/cases/${caseId}/attack?q=${encodeURIComponent(search.value)}`);
    const select = autopsyChoice("technique_id", catalog.items.filter((item) => !item.revoked && !item.deprecated).map((item) => ({ value: item.technique_id, label: `${item.technique_id} | ${item.name}` })), "", true);
    const evidenceChoice = (current = "") => autopsyChoice("event_id", visibleEvents.map((item) => ({ value: item.id, label: `${item.title} | ${item.id}` })), current, false);
    let evidence = evidenceChoice();
    let evidenceField = field(SOCifyLocale.text("دليل من السجلات المعروضة"), evidence.control);
    refreshEvidence = () => {
      let current = "";
      try { current = evidence.input.autopsyValue() || ""; } catch (_) { /* An unfinished search is not a selected event. */ }
      evidence = evidenceChoice(current);
      const replacement = field(SOCifyLocale.text("دليل من السجلات المعروضة"), evidence.control);
      evidenceField.replaceWith(replacement);
      evidenceField = replacement;
    };
    const annotation = autopsyForm({ assessment: { required: true, choices: ["suggested", "verified", "rejected"] }, reason: { required: true, max: 2000 } }, async (payload) => { const eventId = evidence.input.autopsyValue(); await api(`/api/cases/${caseId}/attack`, { method: "POST", body: { ...payload, technique_id: select.input.autopsyValue(), ...(eventId ? { event_id: eventId } : {}) } }); await searchAttack(); });
    annotation.prepend(field(SOCifyLocale.text("تقنية من نتائج البحث المحلية"), select.control), evidenceField);
    results.replaceChildren();
    if (autopsy.current.can_update && autopsy.current.status !== "closed") results.append(annotation);
    results.append(table([{ label: SOCifyLocale.text("التقنية"), value: "technique_id" }, { label: SOCifyLocale.text("الاسم"), value: "name" }, { label: SOCifyLocale.text("الحكم"), value: (item) => autopsyLabel(item.assessment) }, { label: SOCifyLocale.text("سجل الدليل"), value: "event_id" }, { label: SOCifyLocale.text("السبب"), value: "reason" }, { label: SOCifyLocale.text("إصدار ATT&CK"), value: "attack_version" }], catalog.annotations));
  };
  searchForm.addEventListener("submit", (event) => { event.preventDefault(); searchAttack().catch(handleError); });
  attackBody.append(searchForm, results); await searchAttack();
  root.append(panel(SOCifyLocale.text("توثيق MITRE ATT&CK بالأدلة"), attackBody, true));
  return root;
};
