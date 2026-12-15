from datetime import datetime, timezone


def utc_timestamp(value):
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None or timestamp.microsecond:
        raise ValueError("Use timestamps with a UTC offset and whole seconds")
    return timestamp.astimezone(timezone.utc)


def timestamp_text(value):
    return value.isoformat().replace("+00:00", "Z")


def interval(start, end):
    start, end = utc_timestamp(start), utc_timestamp(end)
    if start >= end:
        raise ValueError("The start must precede the end")
    return start, end
