from datetime import UTC, datetime

from .validation import ValidationError


def utc_now() -> datetime:
    """The current time as an aware UTC datetime."""
    return datetime.now(UTC)


def iso_stamp(moment: datetime) -> str:
    """A server-clock moment in ISO 8601 UTC with a Z suffix and always six fraction digits. Python leaves the fraction
    out when it is zero, and stamps of one width compare correctly as text in SQL; one second written without a
    fraction would sort after every other stamp of that second ("…:00Z" > "…:00.5Z")."""
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def iso_now() -> str:
    """The current UTC time in ISO 8601 with a Z suffix and six fraction digits, the form every stored stamp uses."""
    return iso_stamp(utc_now())


def parse_timestamp(value: object) -> datetime:
    """Read an aware datetime, Unix time or ISO 8601 text with a timezone into UTC; naive or unreadable values raise ValidationError."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            parsed = datetime.fromtimestamp(float(value), UTC)
        except (ValueError, OverflowError, OSError) as exc:
            raise ValidationError("الوقت خارج النطاق المدعوم") from exc
    elif isinstance(value, str):
        normalized = value.strip()
        if not normalized:
            raise ValidationError("الوقت فارغ")
        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValidationError("الوقت يجب أن يكون بصيغة ISO 8601 مع منطقته الزمنية") from exc
    else:
        raise ValidationError("الوقت يجب أن يكون بصيغة ISO 8601 أو وقت Unix")
    if parsed.tzinfo is None:
        raise ValidationError("الوقت يجب أن يتضمن منطقته الزمنية")
    try:
        return parsed.astimezone(UTC)
    except OverflowError as exc:
        # A time at the very edge of the calendar whose zone moves it past year 1 or 9999 (0001-01-01T00:00:00+14:00):
        # refused as every other unreadable time is, so each caller answers it with its own validation refusal.
        raise ValidationError("الوقت خارج النطاق المدعوم") from exc


def iso_timestamp(value: object) -> str:
    """parse_timestamp, written back as ISO 8601 UTC with a Z suffix."""
    return parse_timestamp(value).isoformat().replace("+00:00", "Z")
