import json
import tempfile
import unittest
from pathlib import Path

from ctiwatch.ioc_extractor import IOCExtractor
from ctiwatch.pipeline import Pipeline
from ctiwatch.storage import Storage


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = Storage(Path(self.tmp.name))
        self.pipe = Pipeline(self.storage, IOCExtractor(reference_year=2026))

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def rec(text, files=None, mid=1, channel="chan"):
        return {"source": "telegram", "channel": channel, "message_id": mid,
                "collected_at": "2026-11-20T10:00:00", "message_raw": text,
                "files": files or []}

    def test_full_flow_adds_everything_and_saves(self):
        out = self.pipe.process(self.rec("Fresh combo 50k accounts, contact admin@seller.ru"))
        self.assertEqual(out["category"], "credential_leak")
        self.assertEqual(out["language"], "en")
        self.assertIn("message_clean", out)
        self.assertIn(out["risk_level"], ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.assertTrue(out["risk_reasons"])
        saved = list(self.storage.iter_processed())
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["message_raw"], "Fresh combo 50k accounts, contact admin@seller.ru")

    def test_iocs_come_from_raw_text_not_cleaned_text(self):
        out = self.pipe.process(self.rec("Contact admin@seller.ru or visit https://evil.ru/x for the dump"))
        types = {i["type"] for i in out["iocs"]}
        self.assertIn("email", types)       # cleaning removes emails/URLs, raw text keeps them
        self.assertIn("url", types)
        self.assertNotIn("@", out["message_clean"])

    def test_raw_record_is_not_modified(self):
        r = self.rec("Fresh combo 50k accounts download now")
        before = json.dumps(r, sort_keys=True)
        self.pipe.process(r)
        self.assertEqual(json.dumps(r, sort_keys=True), before)

    def test_duplicate_is_skipped(self):
        self.pipe.process(self.rec("Fresh combo 50k accounts download now", mid=1))
        again = self.pipe.process(self.rec("FRESH COMBO 50k accounts download now!!", mid=2, channel="other"))
        self.assertIsNone(again)
        self.assertEqual(self.pipe.stats["skipped_duplicate"], 1)
        self.assertEqual(len(list(self.storage.iter_processed())), 1)

    def test_duplicates_survive_restart(self):
        self.pipe.process(self.rec("Fresh combo 50k accounts download now"))
        new_pipe = Pipeline(self.storage, IOCExtractor(reference_year=2026))
        self.assertIsNone(new_pipe.process(self.rec("Fresh combo 50k accounts download now", mid=9)))

    def test_short_message_skipped(self):
        self.assertIsNone(self.pipe.process(self.rec("ok thanks")))
        self.assertEqual(self.pipe.stats["skipped_short"], 1)

    def test_file_only_post_is_processed_and_classified(self):
        r = self.rec("", files=[{"filename": "facebook_2019_database_dump.zip", "size_kb": 3000}])
        out = self.pipe.process(r)
        self.assertIsNotNone(out)
        self.assertEqual(out["category"], "data_breach")
        self.assertEqual(out["files"][0]["filename"], "facebook_2019_database_dump.zip")

    def test_cve_message_is_classified_as_exploit(self):
        out = self.pipe.process(self.rec("working PoC released for CVE-2024-3094 today"))
        self.assertEqual(out["category"], "exploit_cve")
        self.assertEqual(out["ioc_summary"].get("cve"), 1)


class StorageTests(unittest.TestCase):
    def test_old_format_key_is_renamed(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Storage(Path(tmp))
            (s.raw_dir / "old.jsonl").write_text(
                json.dumps({"source": "telegram", "channel": "c", "message": "old style text"}) + "\n",
                encoding="utf-8")
            rec = next(s.iter_raw())
            self.assertEqual(rec["message_raw"], "old style text")
            self.assertNotIn("message", rec)

    def test_broken_line_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Storage(Path(tmp))
            (s.raw_dir / "x.jsonl").write_text('{"message_raw": "ok"}\n{broken\n', encoding="utf-8")
            self.assertEqual(len(list(s.iter_raw())), 1)

    def test_state_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Storage(Path(tmp))
            s.save_state({"chan": 42})
            self.assertEqual(s.load_state(), {"chan": 42})


if __name__ == "__main__":
    unittest.main()
