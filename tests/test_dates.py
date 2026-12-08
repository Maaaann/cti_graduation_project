import unittest
from datetime import datetime, timezone

from ctiwatch.dates import parse_date, to_mongo_dt


class DateTests(unittest.TestCase):
    def test_both_collector_formats_give_the_same_moment(self):
        a = parse_date("2026-10-14 22:00:00+00:00")      # first collector (space)
        b = parse_date("2026-10-14T22:00:00+00:00")      # new collector (T)
        self.assertEqual(a, b)
        self.assertEqual(a, datetime(2026, 10, 14, 22, 0, tzinfo=timezone.utc))

    def test_no_timezone_is_assumed_utc(self):
        self.assertEqual(parse_date("2026-10-14 22:00:00"),
                         datetime(2026, 10, 14, 22, 0, tzinfo=timezone.utc))

    def test_other_timezones_are_converted_to_utc(self):
        self.assertEqual(parse_date("2026-10-14T22:00:00+02:00"),
                         datetime(2026, 10, 14, 20, 0, tzinfo=timezone.utc))

    def test_bad_values_give_none(self):
        for bad in (None, "", "not a date", 12345.6):
            self.assertIsNone(parse_date(bad))

    def test_mongo_form_is_naive_utc(self):
        dt = to_mongo_dt("2026-10-14T22:00:00+02:00")
        self.assertIsNone(dt.tzinfo)
        self.assertEqual(dt, datetime(2026, 10, 14, 20, 0))
        self.assertIsNone(to_mongo_dt("nonsense"))


if __name__ == "__main__":
    unittest.main()
