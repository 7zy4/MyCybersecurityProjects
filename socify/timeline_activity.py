"""The activity chart above a case's unified log timeline: how many of the logs the list's filters select fall in each
stretch of time, what could not be placed on the time axis and why, and the moments the case itself records (detection,
creation, linked alerts, confirmed containment, analyst bookmarks) to read the bars against.

The counts start from the list's own query (socify.autopsy_ingestion.log_query and metadata_scope), so the chart's
total is the list's under every filter, and logs_total is the logs alone (with scope "all" the list adds its records and
notes; under a capped search logs_total is the list's lower bound). A log is drawn only at its own verified event time:
a log without one, or one stamped after the moment the request was read, is counted beside the chart and never placed
by another time."""

import json
import math
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from flask import request

from .autopsy_api import manager
from .autopsy_chronology import other_entries
from .autopsy_ingestion import FTS_PREDICATE, IP_PREDICATE
from .autopsy_pipeline import CASE_ALERT_SQL, visibility_sql
from .autopsy_workflow import factual_metrics
from .chronology_time import sql_epoch, sql_utc_key, utc_key
from .compliance import case_clocks
from .db import get_db
from .event_identity import job_event_sql
from .security import actor_id
from .timeutils import parse_timestamp, utc_now

# The most bars the chart draws, and the fewest a frame of minutes is padded to: a single log sits in a frame of 30.
MAX_BARS = 120
MIN_BARS = 30
# Linked alerts and confirmed containment actions listed at most, each, and bookmarks at most.
MARKER_LIMIT = 60
BOOKMARK_LIMIT = 100
# The bucket sizes, smallest first; a month and a year follow the calendar, the others are fixed lengths in seconds.
UNITS = ("minute", "five_minutes", "quarter_hour", "hour", "six_hours", "day", "week", "month", "year")
SECONDS = {"minute": 60, "five_minutes": 300, "quarter_hour": 900, "hour": 3600, "six_hours": 21600, "day": 86400, "week": 604800}
# Weeks start on Monday: the first Monday after the epoch, 1970-01-05 00:00 UTC, is 345,600 seconds after it.
WEEK_ANCHOR = 345600
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
EARLIEST = datetime.min.replace(tzinfo=UTC)
LATEST = datetime.max.replace(tzinfo=UTC)
MICROSECOND = timedelta(microseconds=1)
# Markers at the same moment are listed in this order of kinds.
KINDS = ("detection", "case_opened", "alert", "containment", "bookmark")
KEY = sql_utc_key("ce.event_time")
# The sortable UTC keys of an alert's and a containment action's time, and of a bookmark's log (none without a verified
# time): markers are chosen and ordered by these, as the logs are.
ALERT_KEY = sql_utc_key("a.detected_at")
CONTAINMENT_KEY = sql_utc_key("a.executed_at")
BOOKMARK_KEY = f"CASE WHEN ce.time_known=1 THEN {KEY} END"
# The share of the drawn logs a part of the axis must hold, and the share of the axis's bars it may span at most, to be
# offered as the dense part of an axis stretched by a few far stamps.
DENSE_SHARE = 0.9
DENSE_SPAN = 10
Bounds = list[tuple[datetime, datetime]]
Axis = tuple[str, str] | None
# A containment action that really ran: a live order (never a simulation) whose connector answered success, which only
# the custody entry containment_succeeded records. executed_at alone is also set for a simulation, a failed order and
# one whose outcome is unknown, and an unknown outcome later rolled back ends in rolled_back like a confirmed one. The
# action must belong to the case's own team too; the unary plus keeps SQLite on the case's index, since the team is a
# check on each of the case's few actions and its index of pending work would read every action of the team.
CONFIRMED_CONTAINMENT = (
    "+a.workspace_id = ? AND a.case_id = ? AND a.dry_run = 0 AND a.executed_at IS NOT NULL AND a.state IN ('succeeded','rolling_back','rolled_back','rollback_failed') "
    "AND EXISTS (SELECT 1 FROM autopsy_custody k WHERE k.case_id = a.case_id AND k.action = 'containment_succeeded' "
    "AND json_extract(k.details,'$.containment_action_id') = a.id)"
)


# Buckets ------------------------------------------------------------------------------------------------------------


def bucket_index(unit: str, moment: datetime) -> int:
    """The number of the bucket of ``unit`` that holds ``moment``, aligned in UTC. Floor division, so a time before 1970
    falls in the bucket that starts at or before it."""
    if unit == "month":
        return moment.year * 12 + moment.month - 1
    if unit == "year":
        return moment.year
    anchor = WEEK_ANCHOR if unit == "week" else 0
    return ((moment - EPOCH) // MICROSECOND - anchor * 1_000_000) // (SECONDS[unit] * 1_000_000)


def bucket_start(unit: str, index: int) -> datetime:
    """Where the bucket numbered ``index`` starts; ValueError or OverflowError past the year 9999."""
    if unit == "month":
        year, month = divmod(index, 12)
        return datetime(year, month + 1, 1, tzinfo=UTC)
    if unit == "year":
        return datetime(index, 1, 1, tzinfo=UTC)
    return EPOCH + timedelta(seconds=(WEEK_ANCHOR if unit == "week" else 0) + index * SECONDS[unit])


def bucket_end(unit: str, index: int) -> datetime:
    """The last microsecond of the bucket numbered ``index``: the next bucket's start minus one microsecond."""
    try:
        return bucket_start(unit, index + 1) - MICROSECOND
    except (ValueError, OverflowError):
        return LATEST


def pick_unit(lo: datetime, hi: datetime) -> tuple[str, int, int, bool]:
    """The smallest unit that shows ``lo`` to ``hi`` in at most MAX_BARS buckets, the first and last bucket numbers, and
    whether the first had to move later: past 120 years the axis keeps the last 120 and older logs are counted as earlier
    than the axis."""
    for unit in UNITS:
        first, last = bucket_index(unit, lo), bucket_index(unit, hi)
        if last - first + 1 <= MAX_BARS:
            return unit, first, last, False
    last = bucket_index("year", hi)
    return "year", last - MAX_BARS + 1, last, True


def pad(unit: str, first: int, last: int, now_index: int, *, start_fixed: bool, end_fixed: bool) -> tuple[int, int]:
    """A frame of minutes shorter than MIN_BARS grows with empty buckets on the sides no period filter fixes: evenly when
    both are free, all on the free side otherwise, and never past the bucket that holds now (what does not fit there moves
    to the earlier side when that side is free). Other units, and a period with both ends set, are drawn as they are."""
    extra = MIN_BARS - (last - first + 1)
    if unit != "minute" or extra <= 0 or (start_fixed and end_fixed):
        return first, last
    before = 0 if start_fixed else extra if end_fixed else extra // 2
    after = extra - before
    room = max(0, now_index - last)
    if after > room:
        if not start_fixed:
            before += after - room
        after = room
    return max(first - before, bucket_index(unit, EARLIEST)), last + after


def bucket_bounds(unit: str, first: int, last: int, *, start: datetime | None, end: datetime | None, now: datetime) -> Bounds:
    """Each bucket's first and last moment, both inclusive: exactly the period the list is asked for when a bar is chosen.
    The first starts no earlier than the start filter; the last ends no later than the end filter or now."""
    bounds = [(bucket_start(unit, index), bucket_end(unit, index)) for index in range(first, last + 1)]
    if start is not None:
        bounds[0] = (max(bounds[0][0], start), bounds[0][1])
    bounds[-1] = (bounds[-1][0], min(moment for moment in (bounds[-1][1], end, now) if moment is not None))
    return bounds


# Statements ---------------------------------------------------------------------------------------------------------
# Each builder returns (sql, args) for the list's own conditions (where, args from log_query and metadata_scope), so a
# test can read the plan of exactly what runs. log_query binds by position: every ? follows the order of the text.
# A statement's own range on the key comes before the list's conditions: where a period filter puts a bound of its own
# on the same key, SQLite ranges the index on the bound it meets first, and the period's start would turn each bucket's
# count (or the count of future logs) into a walk from the start of the period.


def extent_sql(where: str, args: list[Any], now_key: str, *, latest: bool = False, within: tuple[str, str] | None = None) -> tuple[str, list[Any]]:
    """The earliest (or latest) drawable key: known and not after now, and between the two keys of within (both
    inclusive) when it is given."""
    order = f"ce.time_known DESC,{KEY} DESC,ce.event_id DESC" if latest else f"ce.time_known DESC,{KEY},ce.event_id"
    window = f"{KEY} >= ? AND {KEY} <= ? AND " if within else ""
    return (
        f"SELECT {KEY} FROM case_events ce WHERE ce.time_known=1 AND {window}{KEY} <= ? AND {where} ORDER BY {order} LIMIT 1",
        [*(within or ()), now_key, *args],
    )


def future_sql(where: str, args: list[Any], now_key: str) -> tuple[str, list[Any]]:
    return f"SELECT COUNT(*) FROM case_events ce WHERE ce.time_known=1 AND {KEY} > ? AND {where}", [now_key, *args]


def unknown_sql(where: str, args: list[Any], *, above: bool) -> tuple[str, list[Any]]:
    """Logs without a known time, as two range counts on the index (below 1, then above 1) added together."""
    return f"SELECT COUNT(*) FROM case_events ce WHERE {where} AND ce.time_known{'>' if above else '<'}1", list(args)


def bucket_counts_sql(where: str, args: list[Any], edges: list[tuple[int, str, str]]) -> tuple[str, list[Any]]:
    """One count per bucket, each a range on the index between bound edges (i, from, before), the second exclusive."""
    values = ",".join("(?,?,?)" for _ in edges)
    return (
        f"WITH edges(i,lo,hi) AS (VALUES {values}) "
        f"SELECT i,(SELECT COUNT(*) FROM case_events ce WHERE ce.time_known=1 AND {KEY}>=edges.lo AND {KEY}<edges.hi AND {where}) FROM edges",
        [value for edge in edges for value in edge] + list(args),
    )


def before_axis_sql(where: str, args: list[Any], first_key: str) -> tuple[str, list[Any]]:
    return f"SELECT COUNT(*) FROM case_events ce WHERE ce.time_known=1 AND {KEY} < ? AND {where}", [first_key, *args]


def summary_sql(source: str, where: str, args: list[Any], now_key: str) -> tuple[str, list[Any]]:
    """For conditions that read the log row, the unknown and future counts and the drawable ends in one pass."""
    return (
        f"SELECT COUNT(*) FILTER (WHERE ce.time_known<>1),COUNT(*) FILTER (WHERE ce.time_known=1 AND {KEY} > ?),"
        f"MIN(CASE WHEN ce.time_known=1 AND {KEY} <= ? THEN {KEY} END),MAX(CASE WHEN ce.time_known=1 AND {KEY} <= ? THEN {KEY} END) FROM {source} WHERE {where}",
        [now_key, now_key, now_key, *args],
    )


def grouped_counts_sql(source: str, where: str, args: list[Any], unit: str, origin: int, lo_key: str | None, hi_key: str) -> tuple[str, list[Any]]:
    """For conditions that read the log row, the counts per bucket in one pass. A fixed unit numbers each bucket from the
    first bucket's aligned start (origin, in seconds since 1970), which keeps the division's dividend positive so SQLite's
    truncating division is the floor; a month or a year is the start of the key. Without lo_key (a year axis cut to 120
    years) the earlier years come back too, to be counted as earlier than the axis."""
    if unit in {"month", "year"}:
        lower = "" if lo_key is None else f" AND {KEY} >= ?"
        bucket = f"substr({KEY},1,{7 if unit == 'month' else 4})"
        return (
            f"SELECT {bucket} AS bucket,COUNT(*) FROM {source} WHERE ce.time_known=1{lower} AND {KEY} <= ? AND {where} GROUP BY bucket",
            [*([] if lo_key is None else [lo_key]), hi_key, *args],
        )
    return (
        f"SELECT ({sql_epoch('ce.event_time')} - ?) / ? AS bucket,COUNT(*) FROM {source} WHERE ce.time_known=1 AND {KEY} >= ? AND {KEY} <= ? AND {where} GROUP BY bucket",
        [origin, SECONDS[unit], lo_key, hi_key, *args],
    )


def range_extent_sql(source: str, where: str, args: list[Any], lo_key: str, hi_key: str) -> tuple[str, list[Any]]:
    """For conditions that read the log row, the earliest and the latest known key between two keys (both inclusive)."""
    return f"SELECT MIN({KEY}),MAX({KEY}) FROM {source} WHERE {where} AND ce.time_known=1 AND {KEY} >= ? AND {KEY} <= ?", [*args, lo_key, hi_key]


def matches_sql(source: str, where: str, args: list[Any]) -> tuple[str, list[Any]]:
    """For a word or IP search, each match's time_known and key in one pass. The list counts a search's matches up to
    SEARCH_COUNT_LIMIT and the chart is not drawn beyond it, so at most that many rows come back, to be bucketed here."""
    return f"SELECT ce.time_known,{KEY} FROM {source} WHERE {where}", list(args)


def _inside(key: str, axis: Axis) -> tuple[str, list[str]]:
    """1 for a marker whose key lies on the axis (both ends inclusive), else 0; without an axis nothing is inside."""
    if axis is None:
        return "0", []
    return f"COALESCE(({key} >= ? AND {key} <= ?),0)", list(axis)


def alert_markers_sql(workspace: int, case_id: int, axis: Axis = None, *, count: bool = False) -> tuple[str, list[Any]]:
    """Alerts linked to the case, those on the axis first, each part in time order; with count, how many are on the axis
    and how many there are."""
    body = f"FROM alerts a JOIN rules r ON r.id = a.rule_id WHERE a.workspace_id = ? AND {CASE_ALERT_SQL}"
    inside, bounds = _inside(ALERT_KEY, axis)
    if count:
        return f"SELECT COUNT(*) FILTER (WHERE {inside}),COUNT(*) {body}", [*bounds, workspace, case_id, case_id]
    return (
        f"SELECT a.id,a.detected_at AS at,a.severity,r.name,{inside} AS inside {body} ORDER BY inside DESC,{ALERT_KEY},a.id LIMIT ?",
        [*bounds, workspace, case_id, case_id, MARKER_LIMIT + 1],
    )


def containment_markers_sql(workspace: int, case_id: int, axis: Axis = None, *, count: bool = False) -> tuple[str, list[Any]]:
    """Containment the custody chain confirms, those on the axis first, each part in time order; with count, how many are
    on the axis and how many there are."""
    body = f"FROM containment_actions a WHERE {CONFIRMED_CONTAINMENT}"
    inside, bounds = _inside(CONTAINMENT_KEY, axis)
    if count:
        return f"SELECT COUNT(*) FILTER (WHERE {inside}),COUNT(*) {body}", [*bounds, workspace, case_id]
    return (
        f"SELECT a.id,a.action,a.target_value,a.executed_at AS at,{inside} AS inside {body} ORDER BY inside DESC,{CONTAINMENT_KEY},a.id LIMIT ?",
        [*bounds, workspace, case_id, MARKER_LIMIT + 1],
    )


def bookmark_markers_sql(case_id: int, job_id: int | None = None, axis: Axis = None, *, count: bool = False) -> tuple[str, list[Any]]:
    """Bookmarks on the case's logs the list shows (its active logs, or one import batch's), hiding another analyst's
    private bookmark from everyone but its author and managers, as socify.autopsy_api.records_for_case does. Those whose
    log's time lies on the axis come first, then the others by their log's time, a log without a verified time last."""
    clauses, args = ["r.case_id = ?", "r.kind = 'bookmark'"], [case_id]
    if job_id is None:
        clauses.append("ce.active_event = 1")
    else:
        clauses.append(job_event_sql("ce"))
        args += [job_id, job_id]
    if not manager():
        clauses.append("(COALESCE(json_extract(r.payload,'$.visibility'),'team') != 'private' OR r.created_by = ?)")
        args.append(actor_id())
    body = "FROM autopsy_records r JOIN case_events ce ON ce.case_id = r.case_id AND ce.event_id = json_extract(r.payload,'$.event_id') WHERE " + " AND ".join(
        clauses
    )
    inside, bounds = _inside(BOOKMARK_KEY, axis)
    if count:
        return f"SELECT COUNT(*) FILTER (WHERE {inside}),COUNT(*) {body}", [*bounds, *args]
    return (
        f"SELECT r.id,r.payload,{BOOKMARK_KEY} AS at,{inside} AS inside {body} ORDER BY inside DESC,ce.time_known=1 DESC,{BOOKMARK_KEY},r.id LIMIT ?",
        [*bounds, *args, BOOKMARK_LIMIT + 1],
    )


def _scalar(sql: str, args: list[Any]) -> Any:
    row = get_db().execute(sql, args).fetchone()
    return row[0] if row else None


def _time(value: Any) -> datetime | None:
    """A stored time read as UTC, or None when it is missing or cannot be read (an older or hand-written row): one such
    value leaves its log or marker undrawn and never stops the chart for the case."""
    if not value:
        return None
    try:
        return parse_timestamp(value)
    except (ValueError, OverflowError):
        return None


def _key(value: Any) -> str | None:
    moment = _time(value)
    return utc_key(moment) if moment else None


# The chart ----------------------------------------------------------------------------------------------------------


def _layout(lo: datetime | None, hi: datetime | None, *, start: datetime | None, end: datetime | None, now: datetime) -> tuple[str, int, Bounds, bool] | None:
    """The unit, the buckets' bounds and whether the year axis was cut, for an axis from lo to hi; None without one."""
    if lo is None or hi is None or lo > hi:
        return None
    unit, first, last, clipped = pick_unit(lo, hi)
    first, last = pad(unit, first, last, bucket_index(unit, now), start_fixed=start is not None, end_fixed=end is not None)
    return unit, first, bucket_bounds(unit, first, last, start=start, end=end, now=now), clipped


Extent = Callable[[str, str], tuple[str | None, str | None]]


def _bars(
    source: str, where: str, args: list[Any], *, start: datetime | None, end: datetime | None, now: datetime
) -> tuple[tuple[str, Bounds] | None, list[int], int, int, int, Extent]:
    """The buckets and their counts, the counts of logs not drawn, and a reader of the earliest and latest drawable key
    between two keys (for the dense part of the axis). A fixed number of statements whatever the case's size, on one of
    three paths:
    - a manager's view of the case's active logs, filtered at most by period: one indexed range count per bucket, read
      from the chronology index alone;
    - a word or IP search: one pass that returns each match's time (the list counts a search up to SEARCH_COUNT_LIMIT and
      the chart is not drawn beyond it), bucketed here, so the search runs once for the chart;
    - any other filter, whose conditions read the log row (a severity, one import batch, whose count the list does not
      cap, or a reader who is not a manager): one grouped pass for the buckets, never a pass per bucket. The ends and
      the logs not drawn come from the chronology index when the filter keeps the case's active logs (the first drawable
      key in its order, and the short ranges of unknown and future times), as on the first path: a pass that works the
      key out of every row costs several times the list's own count. One import batch is not in that index's order, so
      it takes one pass for them."""
    now_key = utc_key(now)
    unknown = future = before = 0
    lo_key = hi_key = None
    keys: list[str] | None = None
    indexed = source == "case_events ce" and "ce.active_event = 1" in where and IP_PREDICATE not in where and FTS_PREDICATE not in where
    plain = indexed and "ce.event_severity = ?" not in where and visibility_sql("ce")[0] == "1 = 1"
    if indexed:
        lo_key = None if start else _scalar(*extent_sql(where, args, now_key))
        hi_key = None if end else _scalar(*extent_sql(where, args, now_key, latest=True))
        future = int(_scalar(*future_sql(where, args, now_key)))
        # A period filter already keeps only known times (log_query), so nothing unknown can match one.
        if not start and not end:
            unknown = int(_scalar(*unknown_sql(where, args, above=False))) + int(_scalar(*unknown_sql(where, args, above=True)))
    elif FTS_PREDICATE in where or IP_PREDICATE in where:
        keys = []
        for known, key in get_db().execute(*matches_sql(source, where, args)):
            if known != 1:
                unknown += 1
            elif key > now_key:
                future += 1
            else:
                keys.append(key)
        keys.sort()
        if keys:
            lo_key, hi_key = keys[0], keys[-1]
    else:
        unknown, future, lo_key, hi_key = get_db().execute(*summary_sql(source, where, args, now_key)).fetchone()

    def extent(low: str, high: str) -> tuple[str | None, str | None]:
        if indexed:
            return _scalar(*extent_sql(where, args, now_key, within=(low, high))), _scalar(*extent_sql(where, args, now_key, latest=True, within=(low, high)))
        if keys is not None:
            held = keys[bisect_left(keys, low) : bisect_right(keys, high)]
            return (held[0], held[-1]) if held else (None, None)
        earliest, latest = get_db().execute(*range_extent_sql(source, where, args, low, high)).fetchone()
        return earliest, latest

    lo = start or _time(lo_key)
    hi = min(end, now) if end else _time(hi_key)
    layout = _layout(lo, hi, start=start, end=end, now=now)
    if layout is None:
        return None, [], int(unknown), int(future), 0, extent
    unit, first, bounds, clipped = layout
    counts = [0] * len(bounds)
    if plain:
        # Each edge's end is the next bucket's start; the last one's is one microsecond after its end (at most now).
        edges = [
            (slot, utc_key(lower), utc_key(bounds[slot + 1][0] if slot + 1 < len(bounds) else upper + MICROSECOND))
            for slot, (lower, upper) in enumerate(bounds)
        ]
        for slot, count in get_db().execute(*bucket_counts_sql(where, args, edges)):
            counts[slot] = count
        if clipped:
            before = int(_scalar(*before_axis_sql(where, args, edges[0][1])))
    elif keys is not None:
        # The same comparison of keys as the indexed path: a bucket holds the keys from its start up to the next one's.
        starts = [utc_key(lower) for lower, _upper in bounds]
        for key in keys:
            slot = bisect_right(starts, key) - 1
            if slot < 0:
                before += 1
            else:
                counts[slot] += 1
    else:
        origin = (bucket_start(unit, first) - EPOCH) // timedelta(seconds=1)
        lo_bound = None if clipped else utc_key(bounds[0][0])
        for bucket, count in get_db().execute(*grouped_counts_sql(source, where, args, unit, origin, lo_bound, utc_key(bounds[-1][1]))):
            try:
                if unit == "month":
                    slot = int(bucket[:4]) * 12 + int(bucket[5:7]) - 1 - first
                elif unit == "year":
                    slot = int(bucket) - first
                else:
                    slot = int(bucket)
            except (TypeError, ValueError):
                # A stored time SQLite cannot read as a date has no bucket: it is not drawn.
                continue
            if slot < 0:
                before += count
            elif slot < len(counts):
                counts[slot] += count
    return (unit, bounds), counts, int(unknown), int(future), before, extent


def _dense(unit: str, bounds: Bounds, counts: list[int], extent: Extent) -> dict[str, Any] | None:
    """The part of the axis that holds most drawn logs, when a few stamps far from the rest stretch the axis to a coarser
    unit: the fewest bars, never cutting inside a run of bars with logs, that hold DENSE_SHARE of the drawn logs and span
    at most a DENSE_SPAN-th of the axis (ties: more logs, then the later part). Offered as a period the list returns
    exactly `count` logs for (the bars on either side of it are empty), and only when that period draws in a finer unit;
    the axis itself always shows every drawn log."""
    drawn = sum(counts)
    need = math.ceil(DENSE_SHARE * drawn)
    widest = max(1, len(counts) // DENSE_SPAN)
    runs: list[list[int]] = []
    for slot, count in enumerate(counts):
        if count and runs and runs[-1][1] == slot - 1:
            runs[-1][1] = slot
        elif count:
            runs.append([slot, slot])
    best: tuple[int, int, int] | None = None
    for index, (first, _end) in enumerate(runs):
        for _start, last in runs[index:]:
            if last - first + 1 > widest:
                break
            held = sum(counts[first : last + 1])
            if held >= need:
                choice = (last - first + 1, -held, -first)
                best = choice if best is None or choice < best else best
                break
    if best is None:
        return None
    span, held, first = best[0], -best[1], -best[2]
    last = first + span - 1
    earliest, latest = (_time(key) for key in extent(utc_key(bounds[first][0]), utc_key(bounds[last][1])))
    if earliest is None or latest is None:
        return None
    finer, low, high, _clipped = pick_unit(earliest, latest)
    if finer == unit:
        return None
    # Clamped to the part's own bars, whose neighbours hold no drawn log, so the period selects exactly its logs.
    return {"start": utc_key(max(bucket_start(finer, low), bounds[first][0])), "end": utc_key(min(bucket_end(finer, high), bounds[last][1])), "count": held}


def _marker(kind: str, at: str | None, *, emphasis: bool = False, **fields: Any) -> dict[str, Any]:
    return {
        "kind": kind,
        "at": at,
        "emphasis": emphasis,
        "title": fields.get("title"),
        "basis": fields.get("basis"),
        "clocks": fields.get("clocks", []),
        "action": fields.get("action"),
        "target": fields.get("target"),
        "severity": fields.get("severity"),
    }


def _kept(
    rows: list[Any], limit: int, count: Callable[[], tuple[int, int]], build: Callable[[Any], dict[str, Any] | None]
) -> tuple[list[tuple[dict[str, Any], int]], dict[str, int]]:
    """The first `limit` rows as markers (with their row id, to order markers of one moment) and how many of the kind are
    left out, on the axis and off it. count() gives (on the axis, all) for the whole kind; it runs only when the limit was
    passed. A marker whose time cannot be read is left out and counted off the axis: it cannot be drawn anywhere."""
    items, shown_inside, shown_outside, unreadable_inside = [], 0, 0, 0
    for row in rows[:limit]:
        marker = build(row)
        if marker is None:
            unreadable_inside += int(row["inside"])
            continue
        items.append((marker, row["id"]))
        if row["inside"]:
            shown_inside += 1
        else:
            shown_outside += 1
    inside, total = count() if len(rows) > limit else (sum(int(row["inside"]) for row in rows), len(rows))
    return items, {"inside": inside - shown_inside - unreadable_inside, "outside": total - inside - shown_outside + unreadable_inside}


def _count(statement: tuple[str, list[Any]]) -> tuple[int, int]:
    inside, total = get_db().execute(*statement).fetchone()
    return int(inside or 0), int(total or 0)


def markers(
    case_id: int, case: Any, now: datetime, *, full_access: bool, axis: Axis = None, job_id: int | None = None
) -> tuple[list[dict[str, Any]], dict[str, dict[str, int]]]:
    """The moments the case holds, as the viewer may see them, never computed from the logs. A viewer without full case
    access gets the creation time alone (it is in the case summary they already read): compliance, the response
    allowance, alerts, containment and bookmarks come from routes that need full access. Each kind past its limit keeps
    the markers on the axis first (in time order), then fills its limit from the others, and says how many it left out
    on the axis and off it."""
    omitted = {kind: {"inside": 0, "outside": 0} for kind in ("alert", "containment", "bookmark")}
    opened = _key(case["created_at"])
    if not full_access:
        return ([_marker("case_opened", opened)] if opened else []), omitted
    found: list[tuple[dict[str, Any], int]] = []
    recorded, regulators = case_clocks(case)
    if recorded:
        detection = _key(recorded)
        if detection:
            found.append((_marker("detection", detection, emphasis=True, basis="recorded"), 0))
    else:
        # The earliest evidenced detection step, read from every response record of the case as its measurements read it.
        responses = [
            json.loads(row[0])
            for row in get_db().execute(
                "SELECT payload FROM autopsy_records WHERE case_id = ? AND kind = 'response' AND json_extract(payload,'$.phase') = 'detection' ORDER BY id",
                (case_id,),
            )
        ]
        evidenced = _key(factual_metrics(case, {"response": responses}, now)["milestones"]["detection"])
        if evidenced:
            found.append((_marker("detection", evidenced, emphasis=True, basis="evidenced"), 0))
    clocks = []
    if get_db().execute("SELECT 1 FROM autopsy_records WHERE case_id = ? AND kind = 'workflow_sla' LIMIT 1", (case_id,)).fetchone():
        clocks.append("sla")
    # With no detection time recorded, the regulatory deadlines run from the creation time, as an assumption.
    if not recorded and regulators:
        clocks.append("regulatory")
    if opened:
        found.append((_marker("case_opened", opened, emphasis=bool(clocks), clocks=clocks), 0))
    workspace = int(case["workspace_id"])

    def alert(row: Any) -> dict[str, Any] | None:
        at = _key(row["at"])
        return _marker("alert", at, title=row["name"], severity=row["severity"]) if at else None

    def action(row: Any) -> dict[str, Any] | None:
        at = _key(row["at"])
        return _marker("containment", at, action=row["action"], target=row["target_value"]) if at else None

    def bookmark(row: Any) -> dict[str, Any] | None:
        # A bookmark sits at its log's own event time; a log without a verified one leaves it off the axis.
        at = _key(row["at"]) if row["at"] is not None else None
        if row["at"] is not None and at is None:
            return None
        return _marker("bookmark", at, title=json.loads(row["payload"]).get("title"))

    for kind, statement, limit, count, build in (
        ("alert", alert_markers_sql(workspace, case_id, axis), MARKER_LIMIT, lambda: _count(alert_markers_sql(workspace, case_id, axis, count=True)), alert),
        (
            "containment",
            containment_markers_sql(workspace, case_id, axis),
            MARKER_LIMIT,
            lambda: _count(containment_markers_sql(workspace, case_id, axis, count=True)),
            action,
        ),
        (
            "bookmark",
            bookmark_markers_sql(case_id, job_id, axis),
            BOOKMARK_LIMIT,
            lambda: _count(bookmark_markers_sql(case_id, job_id, axis, count=True)),
            bookmark,
        ),
    ):
        items, omitted[kind] = _kept(get_db().execute(*statement).fetchall(), limit, count, build)
        found.extend(items)
    found.sort(key=lambda pair: (pair[0]["at"] is None, pair[0]["at"] or "", KINDS.index(pair[0]["kind"]), pair[1]))
    return [marker for marker, _identifier in found], omitted


def activity(case_id: int, case: Any, scope: str, source: str, where: str, args: list[Any], total: int, relation: str, *, full_access: bool) -> dict[str, Any]:
    """The chart's answer for the list's filters, read with the list's own conditions and total. With scope "all" the
    combined timeline's records and notes are added to the total under every filter, as that list adds them, and are not
    drawn: their times are documentation, hypothesis or reported times, not observed event times. logs_total is the logs
    alone."""
    now = utc_now()
    # A capped search is not charted: a distribution of an arbitrary 10,000 of its matches would mislead. Its logs_total
    # is the list's lower bound for the logs.
    capped = relation == "gte"
    logs = total
    others = 0
    if scope == "all":
        others, cut = other_entries(case_id)
        total += others
        relation = "gte" if cut else relation
    start = parse_timestamp(request.args["start"]) if request.args.get("start") else None
    end = parse_timestamp(request.args["end"]) if request.args.get("end") else None
    job_id = int(request.args["job_id"]) if request.args.get("job_id") else None
    answer: dict[str, Any] = {
        "scope": scope,
        "total": total,
        "total_relation": relation,
        "logs_total": logs,
        "state": "capped",
        "bucket": None,
        "axis": None,
        "buckets": [],
        "dense": None,
        "drawn": None,
        "not_drawn": None,
        "generated_at": utc_key(now),
    }
    if not capped:
        layout: tuple[str, Bounds] | None = None
        counts: list[int] = []
        unknown = future = before = 0
        if logs:
            layout, counts, unknown, future, before, extent = _bars(source, where, args, start=start, end=end, now=now)
            # Logs match and none is drawn: say which fact keeps them off the axis.
            if sum(counts):
                state = "ready"
            elif unknown and not future:
                state = "no_known_time"
            elif future and not unknown:
                state = "only_future"
            else:
                state = "no_drawable_time"
        else:
            # No log matches: a period set at both ends keeps its axis, every bucket at zero, so the frame does not jump.
            state = "empty"
            if start is not None and end is not None:
                empty = _layout(start, min(end, now), start=start, end=end, now=now)
                if empty is not None:
                    layout, counts = (empty[0], empty[2]), [0] * len(empty[2])
        answer.update(state=state, drawn=sum(counts), not_drawn={"unknown_time": unknown, "future": future, "before_axis": before, "other_entries": others})
        if layout is not None and state in {"ready", "empty"}:
            unit, bounds = layout
            answer.update(
                bucket={"unit": unit, "seconds": SECONDS.get(unit)},
                axis={"start": utc_key(bounds[0][0]), "end": utc_key(bounds[-1][1])},
                buckets=[{"start": utc_key(lower), "end": utc_key(upper), "count": count} for (lower, upper), count in zip(bounds, counts, strict=True)],
            )
            if state == "ready" and start is None and end is None and unit != "minute":
                answer["dense"] = _dense(unit, bounds, counts, extent)
    axis = (answer["axis"]["start"], answer["axis"]["end"]) if answer["axis"] else None
    answer["markers"], answer["markers_omitted"] = markers(case_id, case, now, full_access=full_access, axis=axis, job_id=job_id)
    return answer
