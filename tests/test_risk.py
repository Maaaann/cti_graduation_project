import unittest
from datetime import datetime, timedelta, timezone

from ctiwatch import risk
from ctiwatch.risk import (assess, category_points, evidence_points, file_points,
                           recency_points, score_to_level)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def ioc(t, conf="high", flags=None):
    return {"type": t, "value": "x", "confidence": conf, "flags": flags or []}


def rec(category="data_breach", confidence=1.0, iocs=None, files=None, days_ago=0.5):
    return {"category": category, "confidence": confidence, "iocs": iocs or [],
            "files": files or [], "collected_at": (NOW - timedelta(days=days_ago)).isoformat()}


class CategoryTests(unittest.TestCase):
    def test_points_scale_with_confidence(self):
        full, _ = category_points({"category": "ransomware", "confidence": 1.0})
        half, _ = category_points({"category": "ransomware", "confidence": 0.5})
        self.assertEqual((full, half), (40, 20))

    def test_confident_data_breach_beats_unsure_ransomware(self):
        a, _ = category_points({"category": "data_breach", "confidence": 0.8})
        b, _ = category_points({"category": "ransomware", "confidence": 0.5})
        self.assertGreater(a, b)

    def test_unknown_category_and_missing_confidence_give_zero(self):
        self.assertEqual(category_points({"category": "weird", "confidence": 0.9})[0], 0)
        self.assertEqual(category_points({"category": "ransomware", "confidence": None})[0], 0)


class EvidenceTests(unittest.TestCase):
    def test_email_tiers(self):
        self.assertEqual(evidence_points([ioc("email")] * 1)[0], 3)
        self.assertEqual(evidence_points([ioc("email")] * 5)[0], 6)
        self.assertEqual(evidence_points([ioc("email")] * 20)[0], 10)
        self.assertEqual(evidence_points([])[0], 0)

    def test_cve_hash_onion(self):
        self.assertEqual(evidence_points([ioc("cve")])[0], risk.CVE_POINTS)
        self.assertEqual(evidence_points([ioc("sha256")])[0], risk.HASH_POINTS)
        self.assertEqual(evidence_points([ioc("onion_domain")])[0], risk.ONION_POINTS)

    def test_low_confidence_and_private_ips_are_ignored(self):
        self.assertEqual(evidence_points([ioc("md5", conf="low")])[0], 0)
        self.assertEqual(evidence_points([ioc("domain", conf="low")])[0], 0)
        self.assertEqual(evidence_points([ioc("ipv4", flags=["non_public_ip"])])[0], 0)

    def test_public_ip_counts_once(self):
        self.assertEqual(evidence_points([ioc("ipv4"), ioc("url"), ioc("domain", "medium")])[0],
                         risk.NETWORK_POINTS)

    def test_evidence_is_capped(self):
        pts, why = evidence_points([ioc("cve"), ioc("sha1"), ioc("onion_url"), ioc("ipv4")] + [ioc("email")] * 20)
        self.assertEqual(pts, risk.EVIDENCE_CAP)
        self.assertTrue(any("capped" in w for w in why))


class FileTests(unittest.TestCase):
    def test_no_files(self):
        self.assertEqual(file_points([])[0], 0)
        self.assertEqual(file_points(None)[0], 0)

    def test_archive_keyword_and_size(self):
        f = [{"filename": "facebook_2019_database_dump.zip", "size_kb": 3_000_000}]
        pts, _ = file_points(f)
        self.assertEqual(pts, risk.FILE_TYPE_POINTS + risk.FILE_KEYWORD_POINTS + 6)

    def test_harmless_file_gets_nothing(self):
        self.assertEqual(file_points([{"filename": "slides.pdf", "size_kb": 500}])[0], 0)

    def test_medium_file_size_tier(self):
        self.assertEqual(file_points([{"filename": "x.pdf", "size_kb": 20 * 1024}])[0], 3)

    def test_file_cap(self):
        self.assertLessEqual(file_points([{"filename": "combo_leak.zip", "size_kb": 10**7}])[0], risk.FILE_CAP)


class RecencyTests(unittest.TestCase):
    def test_tiers(self):
        for days, expected in [(0.5, 15), (3, 10), (20, 5), (400, 0)]:
            iso = (NOW - timedelta(days=days)).isoformat()
            self.assertEqual(recency_points(iso, NOW)[0], expected, days)

    def test_old_collector_date_format_and_naive_dates(self):
        self.assertEqual(recency_points("2026-12-01 06:00:00+00:00", NOW)[0], 15)
        self.assertEqual(recency_points("2026-12-01T06:00:00", NOW)[0], 15)

    def test_bad_or_missing_date_gives_zero_with_reason(self):
        for bad in (None, "", "not a date"):
            pts, why = recency_points(bad, NOW)
            self.assertEqual(pts, 0)
            self.assertIn("unknown", why[0])


class LevelTests(unittest.TestCase):
    def test_boundaries(self):
        cases = [(0, "LOW"), (24, "LOW"), (25, "MEDIUM"), (49, "MEDIUM"),
                 (50, "HIGH"), (74, "HIGH"), (75, "CRITICAL"), (100, "CRITICAL")]
        for score, level in cases:
            self.assertEqual(score_to_level(score), level, score)


class AssessTests(unittest.TestCase):
    def test_irrelevant_is_always_low_even_with_evidence(self):
        r = rec("irrelevant", 1.0, iocs=[ioc("cve")] * 5,
                files=[{"filename": "database_dump.zip", "size_kb": 10**7}])
        out = assess(r, NOW)
        self.assertEqual((out["risk_score"], out["risk_level"]), (0, "LOW"))

    def test_worked_example_from_the_plan(self):
        r = rec("data_breach", 0.8,
                files=[{"filename": "facebook_2019_database_dump.zip", "size_kb": 3_000_000}],
                days_ago=0.5)
        out = assess(r, NOW)
        self.assertEqual(out["risk_score"], 28 + 15 + 15)   # category + files(capped) + recent
        self.assertEqual(out["risk_level"], "HIGH")

    def test_every_point_has_a_reason_and_score_is_capped(self):
        r = rec("ransomware", 1.0, iocs=[ioc("cve"), ioc("sha256"), ioc("onion_url"), ioc("ipv4")] + [ioc("email")] * 20,
                files=[{"filename": "combo_leak.zip", "size_kb": 10**7}])
        out = assess(r, NOW)
        self.assertLessEqual(out["risk_score"], 100)
        self.assertEqual(out["risk_level"], "CRITICAL")
        self.assertTrue(all(isinstance(x, str) and x for x in out["risk_reasons"]))

    def test_weak_unsure_old_threat_stays_low_or_medium(self):
        out = assess(rec("exploit_cve", 0.5, days_ago=200), NOW)
        self.assertIn(out["risk_level"], ("LOW", "MEDIUM"))

    def test_assess_does_not_modify_the_record(self):
        r = rec("ransomware", 0.9)
        before = dict(r)
        assess(r, NOW)
        self.assertEqual(r, before)

    def test_empty_record_does_not_crash(self):
        self.assertEqual(assess({}, NOW)["risk_level"], "LOW")


if __name__ == "__main__":
    unittest.main()
