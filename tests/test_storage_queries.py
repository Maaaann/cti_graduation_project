"""Tests for the query methods the API uses (simulated MongoDB via mongomock)."""
import unittest
from datetime import datetime, timedelta, timezone

try:
    import mongomock
except ImportError:
    mongomock = None

from ctiwatch.ioc_extractor import IOCExtractor
from ctiwatch.pipeline import Pipeline
from ctiwatch.storage import MongoStorage, Storage

NOW = datetime.now(timezone.utc)


def iso(days_ago=0.0, space=False):
    text = (NOW - timedelta(days=days_ago)).replace(microsecond=0).isoformat()
    return text.replace("T", " ") if space else text


def threat(fp, category="data_breach", risk="MEDIUM", score=40, days_ago=1.0, channel="chan",
           cves=(), text="some cleaned text", space=False):
    return {
        "fingerprint": fp, "channel": channel, "message_id": hash(fp) % 100000, "source": "telegram",
        "collected_at": iso(days_ago, space), "message_raw": "RAW " + text, "message_clean": text,
        "category": category, "confidence": 0.8, "risk_level": risk, "risk_score": score,
        "risk_reasons": ["because"], "ioc_summary": {}, "rejected_candidates": [{"x": 1}],
        "iocs": [{"type": "cve", "value": c, "confidence": "high", "flags": []} for c in cves],
        "files": [], "processed_at": iso(0),
    }


@unittest.skipIf(mongomock is None, "pip install mongomock to run these tests")
class QueryTests(unittest.TestCase):
    def setUp(self):
        self.s = MongoStorage(client=mongomock.MongoClient(), db_name="q")
        for t in [
            threat("a", "credential_leak", "HIGH", 62, days_ago=0.2, channel="leaks"),
            threat("b", "data_breach", "MEDIUM", 40, days_ago=2, channel="leaks"),
            threat("c", "ransomware", "CRITICAL", 80, days_ago=5, channel="news"),
            threat("d", "exploit_cve", "MEDIUM", 35, days_ago=10, channel="news", cves=["CVE-2024-3094"]),
            threat("e", "irrelevant", "LOW", 0, days_ago=40, channel="news"),
            threat("f", "exploit_cve", "HIGH", 55, days_ago=0.9, channel="leaks", cves=["CVE-2024-3094", "CVE-2023-1111"]),
        ]:
            self.s.save_processed(t)

    # ---- list / filters / sort ----------------------------------------------------
    def ids(self, result):
        return [i["id"] for i in result["items"]]

    def test_default_is_newest_first_and_counts_everything(self):
        r = self.s.list_threats()
        self.assertEqual(r["total"], 6)
        self.assertEqual(self.ids(r), ["a", "f", "b", "c", "d", "e"])

    def test_filters(self):
        self.assertEqual(self.ids(self.s.list_threats(category="exploit_cve")), ["f", "d"])
        self.assertEqual(self.ids(self.s.list_threats(risk_level="high")), ["a", "f"])      # case-insensitive
        self.assertEqual(self.ids(self.s.list_threats(channel="news")), ["c", "d", "e"])
        self.assertEqual(self.ids(self.s.list_threats(category="exploit_cve", risk_level="HIGH")), ["f"])

    def test_source_filter_separates_telegram_and_darkweb(self):
        self.s.save_processed({**threat("dw1", category="ransomware", risk="HIGH", score=70, days_ago=0.1,
                                          text="Acme Shipping Corp leaked data"), "source": "darkweb"})
        self.assertEqual(self.ids(self.s.list_threats(source="darkweb")), ["dw1"])
        self.assertEqual(self.s.list_threats(source="telegram")["total"], 6)
        self.assertEqual(self.ids(self.s.list_threats(q="acme shipping")), ["dw1"])
        self.assertEqual(self.s.list_threats(source="telegram", q="acme")["total"], 0)

    def test_days_filter(self):
        self.assertEqual(self.ids(self.s.list_threats(days=3)), ["a", "f", "b"])
        self.assertEqual(self.s.list_threats(days=365)["total"], 6)

    def test_sort_by_risk_and_sightings(self):
        self.assertEqual(self.ids(self.s.list_threats(sort="risk"))[:3], ["c", "a", "f"])
        self.s.record_sighting("b", {"channel": "other", "message_id": 9, "source": "telegram"})
        self.assertEqual(self.ids(self.s.list_threats(sort="sightings"))[0], "b")

    def test_mixed_date_formats_sort_by_real_time_not_text(self):
        s = MongoStorage(client=mongomock.MongoClient(), db_name="mix")
        s.save_processed(threat("old_format_newer", days_ago=0.1, space=True))     # "… 10:00:00+00:00"
        s.save_processed(threat("new_format_older", days_ago=0.5, space=False))    # "…T09:00:00+00:00"
        self.assertEqual(self.ids(s.list_threats()), ["old_format_newer", "new_format_older"])

    def test_pagination(self):
        r = self.s.list_threats(page=2, page_size=4)
        self.assertEqual((r["total"], r["pages"], r["page"], len(r["items"])), (6, 2, 2, 2))
        self.assertEqual(self.ids(self.s.list_threats(page=1, page_size=4)), ["a", "f", "b", "c"])
        self.assertEqual(self.s.list_threats(page=99)["items"], [])

    def test_page_numbers_are_clamped(self):
        self.assertEqual(self.s.list_threats(page=0)["page"], 1)
        self.assertEqual(self.s.list_threats(page_size=100000)["page_size"], 100)
        self.assertEqual(self.s.list_threats(page_size=0)["page_size"], 1)

    # ---- safety ---------------------------------------------------------------------
    def test_bad_input_raises_value_error(self):
        for kwargs in ({"category": {"$ne": ""}}, {"channel": ["a"]}, {"days": 0},
                       {"sort": "random"}, {"page": "abc"}, {"risk_level": {"$gt": ""}}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                self.s.list_threats(**kwargs)

    def test_unknown_filter_value_just_returns_nothing(self):
        self.assertEqual(self.s.list_threats(category="nope")["total"], 0)

    # ---- what the API may show ----------------------------------------------------------
    def test_list_items_are_summaries_without_internal_fields(self):
        item = self.s.list_threats()["items"][0]
        for hidden in ("_id", "message_keys", "collected_at_dt", "message_raw", "rejected_candidates"):
            self.assertNotIn(hidden, item)
        self.assertEqual(item["id"], "a")
        self.assertIn("risk_reasons", item)

    def test_long_text_is_cut_in_list_view_but_full_in_detail(self):
        self.s.save_processed(threat("long", text="word " * 200))
        summary = next(i for i in self.s.list_threats(page_size=100)["items"] if i["id"] == "long")
        self.assertEqual(len(summary["message_clean"]), 300)
        self.assertEqual(len(self.s.get_threat("long")["message_clean"]), 1000)

    def test_get_threat(self):
        t = self.s.get_threat("a")
        self.assertEqual(t["id"], "a")
        self.assertIn("message_raw", t)
        self.assertIn("rejected_candidates", t)
        self.assertNotIn("message_keys", t)
        self.assertNotIn("_id", t)
        self.assertIsNone(self.s.get_threat("missing"))
        self.assertIsNone(self.s.get_threat(""))
        with self.assertRaises(ValueError):
            self.s.get_threat({"$ne": ""})

    # ---- latest leaks ------------------------------------------------------------------------
    def test_latest_leaks_only_leak_categories_newest_first(self):
        leaks = self.s.latest_leaks()
        self.assertEqual([i["id"] for i in leaks], ["a", "b"])
        self.assertTrue(all(i["category"] in ("credential_leak", "data_breach") for i in leaks))
        self.assertEqual(len(self.s.latest_leaks(limit=1)), 1)

    # ---- CVE -------------------------------------------------------------------------------------
    def test_find_by_cve_normalizes_and_matches(self):
        r = self.s.find_by_cve("cve-2024-3094")
        self.assertEqual(r["cve"], "CVE-2024-3094")
        self.assertEqual(self.ids(r), ["f", "d"])
        self.assertEqual(self.ids(self.s.find_by_cve("CVE-2023-1111")), ["f"])
        self.assertEqual(self.s.find_by_cve("CVE-2020-0001")["total"], 0)

    def test_find_by_cve_rejects_garbage(self):
        for bad in ("hello", "CVE-24-1", "", None, "CVE-2024-3094; drop"):
            with self.assertRaises(ValueError, msg=str(bad)):
                self.s.find_by_cve(bad)
        self.assertEqual(MongoStorage.normalize_cve("CVE\u20112024\u20113094"), "CVE-2024-3094")

    # ---- stats ---------------------------------------------------------------------------------------
    def test_stats(self):
        self.s.save_raw({"source": "telegram", "channel": "x", "message_id": 1, "message_raw": "r"})
        st = self.s.stats()
        self.assertEqual(st["total_threats"], 6)
        self.assertEqual(st["total_raw_messages"], 1)
        self.assertEqual(st["total_sightings"], 6)
        self.assertEqual(st["by_risk_level"], {"LOW": 1, "MEDIUM": 2, "HIGH": 2, "CRITICAL": 1})
        self.assertEqual(st["by_category"]["exploit_cve"], 2)
        self.assertEqual(st["by_source"], {"telegram": 6})
        self.assertIn("by_classifier", st)
        self.assertEqual(st["by_channel"], {"leaks": 3, "news": 3})
        self.assertEqual(st["last_24h"], 2)
        self.assertEqual(len(st["per_day"]), 7)
        self.assertEqual(sum(d["count"] for d in st["per_day"]), 4)      # d (10 days) and e (40 days) are outside the 7-day window

    def test_stats_on_empty_database_has_every_level_at_zero(self):
        st = MongoStorage(client=mongomock.MongoClient(), db_name="empty").stats()
        self.assertEqual(st["total_threats"], 0)
        self.assertEqual(st["by_risk_level"], {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0})
        self.assertEqual(st["total_sightings"], 0)
        self.assertEqual(len(st["per_day"]), 7)

    # ---- the whole chain: pipeline -> MongoDB -> query ---------------------------------------------------
    def test_pipeline_output_can_be_found_by_cve_and_listed(self):
        store = MongoStorage(client=mongomock.MongoClient(), db_name="chain")
        pipe = Pipeline(store, IOCExtractor(reference_year=2026))
        pipe.process({"source": "telegram", "channel": "c", "message_id": 1, "collected_at": iso(0.1),
                      "message_raw": "working PoC for CVE-2024-3094 released today", "files": []})
        found = store.find_by_cve("CVE-2024-3094")
        self.assertEqual(found["total"], 1)
        self.assertEqual(found["items"][0]["category"], "exploit_cve")
        self.assertIn(store.list_threats(risk_level=found["items"][0]["risk_level"])["total"], (1,))


class FileBackendTests(unittest.TestCase):
    def test_query_methods_explain_that_mongodb_is_needed(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            st = Storage(Path(tmp))
            for call in (st.list_threats, st.latest_leaks, st.stats):
                with self.assertRaises(NotImplementedError):
                    call()
            with self.assertRaises(NotImplementedError):
                st.find_by_cve("CVE-2024-3094")


if __name__ == "__main__":
    unittest.main()
