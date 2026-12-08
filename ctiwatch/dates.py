"""
One place that understands the date strings in our data.

Your collectors produced two formats:
    "2026-10-14 22:00:00+00:00"   (first collector, with a space)
    "2026-11-30T09:00:00+00:00"   (new collector, with a T)
Sorting those as TEXT goes wrong, so we convert them to real dates.
"""
from datetime import datetime, timezone


def parse_date(value):
    """Any supported date string -> timezone-aware UTC datetime, or None."""
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value))
        except (TypeError, ValueError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)          # no timezone given: assume UTC
    return dt.astimezone(timezone.utc)


def to_mongo_dt(value):
    """
    The form we store in MongoDB: a plain (naive) datetime that means UTC.
    MongoDB keeps dates in UTC anyway and hands them back without a timezone,
    so storing and querying in this one form keeps everything consistent.
    """
    dt = parse_date(value)
    return dt.replace(tzinfo=None) if dt else None
