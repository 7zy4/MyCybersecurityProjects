"""The activity chart's buckets as pure functions: the unit for a span, alignment in UTC, the padding of a short frame of
minutes, the bounds a bar sends back to the list, the cut of a span longer than 120 years, and the closed list of
timestamp expressions the SQL accepts."""

from datetime import UTC, datetime, timedelta

import pytest

from socify.chronology_time import sql_epoch
from socify.timeline_activity import (
    LATEST,
    MAX_BARS,
    MICROSECOND,
    MIN_BARS,
    UNITS,
    _dense,
    _layout,
    bucket_bounds,
    bucket_end,
    bucket_index,
    bucket_start,
    pad,
    pick_unit,
)


def at(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


NOW = at("2026-11-03T09:00:00Z")
# A first bucket for each unit, well inside the calendar, from which 120 and 121 buckets are counted.
ORIGINS = {
    "minute": at("2026-11-02T08:00:00Z"),
    "five_minutes": at("2026-11-02T08:00:00Z"),
    "quarter_hour": at("2026-10-27T00:00:00Z"),
    "hour": at("2026-11-01T00:00:00Z"),
    "six_hours": at("2026-10-01T00:00:00Z"),
    "day": at("2026-01-01T00:00:00Z"),
    "week": at("2024-01-01T00:00:00Z"),
    "month": at("2000-01-01T00:00:00Z"),
    "year": at("1900-01-01T00:00:00Z"),
}


@pytest.mark.parametrize("unit", UNITS)
def test_each_unit_holds_up_to_120_bars_and_the_next_takes_over_at_121(unit):
    origin = ORIGINS[unit]
    first = bucket_index(unit, origin)
    assert bucket_start(unit, first) == origin
    widest = bucket_start(unit, first + MAX_BARS - 1)
    chosen, low, high, clipped = pick_unit(origin, widest)
    assert (chosen, high - low + 1, clipped) == (unit, MAX_BARS, False)
    beyond = bucket_start(unit, first + MAX_BARS)
    following, low, high, clipped = pick_unit(origin, beyond)
    if unit == "year":
        # Nothing follows a year: the axis keeps the last 120 years and cuts the earliest.
        assert (following, high - low + 1, clipped) == ("year", MAX_BARS, True)
    else:
        assert following == UNITS[UNITS.index(unit) + 1] and not clipped
        assert high - low + 1 <= MAX_BARS


@pytest.mark.parametrize(
    ("unit", "moment", "start"),
    [
        ("minute", "2026-11-02T22:10:59.999999Z", "2026-11-02T22:10:00Z"),
        ("five_minutes", "2026-11-02T22:14:59.999999Z", "2026-11-02T22:10:00Z"),
        ("quarter_hour", "2026-11-02T22:14:59Z", "2026-11-02T22:00:00Z"),
        ("quarter_hour", "2026-11-02T22:15:00Z", "2026-11-02T22:15:00Z"),
        ("hour", "2026-11-02T22:59:59Z", "2026-11-02T22:00:00Z"),
        ("six_hours", "2026-11-02T22:10:00Z", "2026-11-02T18:00:00Z"),
        ("six_hours", "2026-11-02T05:59:59Z", "2026-11-02T00:00:00Z"),
        ("day", "2026-11-02T23:59:59.999999Z", "2026-11-02T00:00:00Z"),
        # 2026-11-04 is a Wednesday: its week started on Monday the 2nd.
        ("week", "2026-11-04T12:00:00Z", "2026-11-02T00:00:00Z"),
        ("week", "2026-11-02T00:00:00Z", "2026-11-02T00:00:00Z"),
        ("week", "2026-11-01T23:59:59Z", "2026-10-26T00:00:00Z"),
        ("month", "2026-10-31T23:59:59Z", "2026-10-01T00:00:00Z"),
        ("year", "2025-12-31T23:59:59Z", "2025-01-01T00:00:00Z"),
        # Before 1970 the floor still finds the bucket that starts at or before the moment.
        ("minute", "1969-12-31T23:59:30Z", "1969-12-31T23:59:00Z"),
        ("day", "1969-12-31T12:00:00Z", "1969-12-31T00:00:00Z"),
        ("week", "1969-12-31T12:00:00Z", "1969-12-29T00:00:00Z"),
        ("month", "1969-07-20T20:17:00Z", "1969-07-01T00:00:00Z"),
    ],
)
def test_buckets_align_on_utc_boundaries_weeks_on_monday_and_calendar_months_and_years(unit, moment, start):
    assert bucket_start(unit, bucket_index(unit, at(moment))) == at(start)


def test_each_bucket_ends_on_the_microsecond_before_the_next_and_the_last_year_does_not_overflow():
    index = bucket_index("minute", at("2026-11-02T22:10:00Z"))
    assert bucket_end("minute", index) == at("2026-11-02T22:10:59.999999Z")
    assert bucket_end("month", bucket_index("month", at("2024-02-10T00:00:00Z"))) == at("2024-02-29T23:59:59.999999Z")
    assert bucket_end("year", bucket_index("year", at("9999-06-01T00:00:00Z"))) == LATEST
    assert bucket_end("month", bucket_index("month", at("9999-12-05T00:00:00Z"))) == LATEST


def test_a_single_moment_sits_in_the_middle_of_thirty_minutes():
    moment = at("2026-10-20T10:00:30Z")
    unit, first, last, clipped = pick_unit(moment, moment)
    assert (unit, last - first, clipped) == ("minute", 0, False)
    low, high = pad(unit, first, last, bucket_index(unit, NOW), start_fixed=False, end_fixed=False)
    assert high - low + 1 == MIN_BARS
    assert first - low == (MIN_BARS - 1) // 2 and high - last == MIN_BARS - 1 - (MIN_BARS - 1) // 2
    layout = _layout(moment, moment, start=None, end=None, now=NOW)
    assert layout is not None
    bounds = layout[2]
    assert len(bounds) == MIN_BARS
    assert bounds[14][0] <= moment <= bounds[14][1]


def test_padding_fills_only_the_free_side_never_passes_now_and_leaves_other_units_alone():
    first = last = bucket_index("minute", at("2026-10-20T10:00:00Z"))
    far = bucket_index("minute", NOW)
    assert pad("minute", first, last, far, start_fixed=True, end_fixed=False) == (first, last + MIN_BARS - 1)
    assert pad("minute", first, last, far, start_fixed=False, end_fixed=True) == (first - MIN_BARS + 1, last)
    assert pad("minute", first, last, far, start_fixed=True, end_fixed=True) == (first, last)
    # Three minutes before now: what does not fit after the log moves before it.
    assert pad("minute", first, last, last + 3, start_fixed=False, end_fixed=False) == (first - MIN_BARS + 4, last + 3)
    # With the start fixed there is nowhere to move it: the frame stays short rather than run past now.
    assert pad("minute", first, last, last + 3, start_fixed=True, end_fixed=False) == (first, last + 3)
    hour = bucket_index("hour", at("2026-10-20T10:00:00Z"))
    assert pad("hour", hour, hour, bucket_index("hour", NOW), start_fixed=False, end_fixed=False) == (hour, hour)


def test_the_first_and_last_bucket_are_clamped_to_the_period_and_to_now():
    start, end = at("2026-10-20T10:00:30.5Z"), at("2026-10-20T10:04:20Z")
    first, last = bucket_index("minute", start), bucket_index("minute", end)
    bounds = bucket_bounds("minute", first, last, start=start, end=end, now=NOW)
    assert bounds[0][0] == start and bounds[-1][1] == end
    assert all(bounds[index][1] == bounds[index + 1][0] - MICROSECOND for index in range(len(bounds) - 1))
    assert all(lower <= upper for lower, upper in bounds)
    now = at("2026-10-20T10:03:10Z")
    clamped = bucket_bounds("minute", first, bucket_index("minute", now), start=None, end=None, now=now)
    assert clamped[0][0] == at("2026-10-20T10:00:00Z") and clamped[-1][1] == now
    # A period that ends after now still stops at now.
    later = bucket_bounds("minute", first, bucket_index("minute", now), start=None, end=now + timedelta(hours=1), now=now)
    assert later[-1][1] == now


def test_more_than_120_years_keeps_the_last_120_and_reports_the_cut():
    unit, first, last, clipped = pick_unit(at("1800-01-01T00:00:00Z"), at("2026-11-03T00:00:00Z"))
    assert (unit, first, last, clipped) == ("year", 1907, 2026, True)
    layout = _layout(at("1800-01-01T00:00:00Z"), at("2026-11-03T00:00:00Z"), start=None, end=None, now=NOW)
    assert layout is not None and layout[3] is True and len(layout[2]) == MAX_BARS
    assert layout[2][0][0] == datetime(1907, 1, 1, tzinfo=UTC)


def test_no_axis_without_both_ends_or_when_the_period_is_wholly_after_now():
    assert _layout(None, NOW, start=None, end=None, now=NOW) is None
    assert _layout(NOW + timedelta(days=1), NOW, start=NOW + timedelta(days=1), end=None, now=NOW) is None


def test_the_epoch_expression_accepts_only_the_event_time_column():
    assert "strftime('%s'" in sql_epoch("ce.event_time")
    for expression in ("ce.ingested_at", "event_time", "ce.event_time; DROP TABLE case_events"):
        with pytest.raises(ValueError, match="Unknown chronology timestamp expression"):
            sql_epoch(expression)


def day_axis(slots: dict[int, int], length: int = 100) -> tuple[list[tuple[datetime, datetime]], list[int]]:
    """Day bars from 1 June 2026 and their counts, every slot not named at zero."""
    first = bucket_index("day", at("2026-06-01T00:00:00Z"))
    return bucket_bounds("day", first, first + length - 1, start=None, end=None, now=NOW), [slots.get(slot, 0) for slot in range(length)]


def spanning(low: str, high: str) -> tuple[str, str]:
    """An extent reader whose logs fill the whole stretch asked for."""
    return low, high


def test_the_dense_part_is_the_fewest_whole_runs_of_bars_that_hold_most_logs():
    bounds, counts = day_axis({10: 5, 12: 85, 14: 5, 80: 5})
    dense = _dense("day", bounds, counts, spanning)
    # Two parts of three bars hold 90 of the 100 logs: the later is offered, drawn in hours.
    assert dense == {"start": "2026-06-13T00:00:00.000000Z", "end": "2026-06-15T23:59:59.999999Z", "count": 90}
    bounds, counts = day_axis({10: 10, 12: 85, 14: 5})
    assert _dense("day", bounds, counts, spanning) == {"start": "2026-06-11T00:00:00.000000Z", "end": "2026-06-13T23:59:59.999999Z", "count": 95}


def test_no_dense_part_for_even_groups_a_part_wider_than_a_tenth_or_one_that_draws_in_the_same_unit():
    assert _dense("day", *day_axis({10: 45, 50: 45, 90: 10}), spanning) is None
    # 90 per cent of the logs spread over eleven bars of a hundred.
    assert _dense("day", *day_axis({slot: 10 for slot in range(20, 31)}), spanning) is None
    # The part's own logs span eleven years, more than 120 months: it would draw in years again.
    bounds = bucket_bounds("year", 1907, 2026, start=None, end=None, now=NOW)
    counts = [1] + [0] * 99 + [9] * 11 + [0] * 9
    assert _dense("year", bounds, counts, spanning) is None
    # No log could be read inside the part.
    assert _dense("day", *day_axis({10: 95, 90: 5}), lambda low, high: (None, None)) is None


def test_the_dense_part_is_clamped_to_its_bars_so_its_period_holds_exactly_their_logs():
    first = 1970
    bounds = bucket_bounds("year", first, 2026, start=None, end=None, now=NOW)
    counts = [1] + [0] * 55 + [40]
    # The logs of 2026 span half a year from new year's day, a Thursday: their first week starts on Monday in 2025.
    dense = _dense("year", bounds, counts, lambda low, high: ("2026-01-01T08:00:00.000000Z", "2026-06-30T09:00:00.000000Z"))
    assert dense == {"start": "2026-01-01T00:00:00.000000Z", "end": "2026-07-05T23:59:59.999999Z", "count": 40}
