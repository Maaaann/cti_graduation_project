"""Tests for the local search source (simulated MongoDB via mongomock)."""
import unittest

try:
    import mongomock
except ImportError:
    mongomock = None

from ctiwatch.search.local import LocalSource
from ctiwatch.search.models import ResultCard
from ctiwatch.storage import MongoStorage


def ioc(kind, value):
    return {"type": kind, "value": value, "confidence": "high", "flags": []}


def doc(fp, clean, raw=None, iocs=(), category="credential_leak", day=1, files=()):
    summary = {}
    for i in iocs:
        summary[i["type"]] = summary.get(i["type"], 0) + 1
    return {
        "fingerprint": fp, "channel": "leaks", "message_id": abs(hash(fp)) % 100000, "source": "telegram",
        "collected_at": f"2026-12-0{day}T10:00:00+00:00", "message_raw": raw or clean,
        "message_clean": clean, "category": category, "confidence": 0.8, "risk_level": "HIGH",
        "risk_score": 60, "risk_reasons": [], "ioc_summary": summary, "iocs": list(iocs),
        "rejected_candidates": [], "files": list(files), "processed_at": "2026-12-08T00:00:00+00:00",
    }


@unittest.skipIf(mongomock is None, "pip install mongomock to run these tests")
class LocalSearchTests(unittest.TestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="local_search")
        for d in [
            doc("1", "fresh combo with victim gmail com", iocs=[ioc("email", "victim@gmail.com")], day=3),
            doc("2", "other leak", iocs=[ioc("email", "someone@else.com"), ioc("ipv4", "8.8.8.8")], day=2),
            doc("3", "exploit for cve 2024 3094", iocs=[ioc("cve", "CVE-2024-3094")], category="exploit_cve", day=1),
            doc("4", "stealer logs sample", iocs=[ioc("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                                                 ioc("onion_domain", "abc.onion")],
                files=[{"filename": "logs.zip", "size_kb": 10}], day=1),
            doc("5", "contact john doe on telegram", raw="contact john.doe-99 on telegram", day=1),
        ]:
            self.storage.save_processed(d)
        self.source = LocalSource(self.storage)

    def refs(self, search_type, value):
        return sorted(c.ref for c in self.source.search(search_type, value))

    # ---- indicators ------------------------------------------------------------------
    def test_email(self):
        self.assertEqual(self.refs("email", "victim@gmail.com"), ["1"])

    def test_email_no_match(self):
        self.assertEqual(self.refs("email", "nobody@nowhere.com"), [])

    def test_ip_cve_hash_domain(self):
        self.assertEqual(self.refs("ip", "8.8.8.8"), ["2"])
        self.assertEqual(self.refs("cve", "CVE-2024-3094"), ["3"])
        self.assertEqual(self.refs("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), ["4"])
        self.assertEqual(self.refs("domain", "abc.onion"), ["4"])

    def test_indicator_type_is_not_mixed_up(self):
        self.assertEqual(self.refs("domain", "victim@gmail.com"), [])

    # ---- text and username ------------------------------------------------------------
    def test_text_needs_all_words_and_ignores_case_and_punctuation(self):
        self.assertEqual(self.refs("text", "Fresh COMBO"), ["1"])
        self.assertEqual(self.refs("text", "combo stealer"), [])

    def test_username_is_searched_in_the_original_text(self):
        self.assertEqual(self.refs("username", "john.doe-99"), ["5"])

    def test_text_is_never_treated_as_a_regex_or_operator(self):
        self.assertEqual(self.refs("text", ".*"), [])
        self.assertEqual(self.refs("username", "(a+)+$"), [])

    # ---- the cards ----------------------------------------------------------------------
    def test_card_content(self):
        card = self.source.search("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")[0]
        self.assertIsInstance(card, ResultCard)
        self.assertEqual((card.source, card.category, card.risk_level), ("local", "credential_leak", "HIGH"))
        self.assertEqual(card.title, "credential leak in leaks")
        self.assertEqual(card.data_types, ["onion_domain", "sha256", "files"])
        self.assertTrue(card.date.startswith("2026-12-01"))

    def test_results_are_newest_first(self):
        cards = self.source.search("text", "o")        # matches several
        dates = [c.date for c in cards]
        self.assertEqual(dates, sorted(dates, reverse=True))

    def test_limit_of_results(self):
        for i in range(30):
            self.storage.save_processed(doc(f"bulk{i}", "bulkword here"))
        self.assertEqual(len(self.source.search("text", "bulkword")), 20)

    def test_snippet_centers_around_matched_company_word(self):
        long_text = ("padding " * 80) + "targetcompany database leaked here" + (" trailing" * 80)
        self.storage.save_processed(doc("long1", long_text))
        cards = self.source.search("text", "targetcompany")
        self.assertEqual(len(cards), 1)
        self.assertIn("targetcompany database leaked here", cards[0].snippet)

    def test_source_declaration(self):
        self.assertFalse(self.source.external)
        self.assertTrue(self.source.is_configured())
        for t in ("email", "domain", "ip", "cve", "hash", "username", "text"):
            self.assertTrue(self.source.can_search(t))


@unittest.skipIf(mongomock is None, "pip install mongomock to run these tests")
class StorageSearchMethodTests(unittest.TestCase):
    def setUp(self):
        self.s = MongoStorage(client=mongomock.MongoClient(), db_name="storage_search")

    def test_bad_inputs_are_rejected(self):
        for call in (
            lambda: self.s.find_by_indicator("username", "x"),
            lambda: self.s.find_by_indicator("email", ""),
            lambda: self.s.find_by_indicator("email", {"$ne": ""}),
            lambda: self.s.search_text("   "),
            lambda: self.s.search_text({"$ne": ""}),
            lambda: self.s.search_text("abc", field="risk_level"),
        ):
            with self.assertRaises(ValueError):
                call()


if __name__ == "__main__":
    unittest.main()
