"""Small validators for the normalized JSON records used by the examples."""

from datetime import date, datetime, timezone
from fractions import Fraction


def integer(value, label, *, minimum=0, maximum=None):
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"{label} must be an integer in the permitted range")
    return value


def string(value, label):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a nonempty string")
    return value


def identifier(value, label):
    value = string(value, label)
    if value != value.strip():
        raise ValueError(f"{label} must be free of surrounding whitespace")
    return value


def index(records, key):
    result = {}
    for record in records:
        name = identifier(record[key], key)
        if name in result:
            raise ValueError(f"duplicate {key}: {name}")
        result[name] = record
    return result


def utc_timestamp(value):
    parsed = datetime.fromisoformat(string(value, "timestamp").replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def timestamp_label(value):
    return value.isoformat().replace("+00:00", "Z")


def calendar_day(value):
    return date.fromisoformat(string(value, "date"))


def ceiling(value):
    value = Fraction(value)
    return -(-value.numerator // value.denominator)


def elapsed_seconds(start, end):
    return (end - start).total_seconds()
