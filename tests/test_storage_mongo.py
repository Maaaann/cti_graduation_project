"""
Tests for MongoStorage using a simulated MongoDB (mongomock).
Optional: pip install mongomock   (skipped automatically if it is missing)
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import mongomock
except ImportError:
    mongomock = None

from ctiwatch import config
from ctiwatch.ioc_extractor import IOCExtractor
from ctiwatch.pipeline import Pipeline
from ctiwatch.storage import MongoStorage, Storage, get_storage


@unittest.skipIf(mongomock is None, "pip install mongomock to run these tests")
class MongoStorageTests(unittest.TestCase):
    def setUp(self):
        self.store = MongoStorage(client=mongomock.MongoClient(), db_name="test")

    @staticmethod
    def raw(mid=1, channel="chan", text="hello there friends"):
        return {"source": "telegram", "channel": channel, "message_id": mid,
                "collected_at": "2026-12-01T10:00:00+00:00", "message_raw": text, "files": []}

    # -- raw ----------------------------------------------------------------
    def test_saving_the_same_raw_message_twice_stores_it_once(self):
        self.store.save_raw(self.raw())
        self.store.save_raw(self.raw())
        self.assertEqual(self.store.raw.count_documents({}), 1)

    def test_raw_without_message_id_is_still_idempotent(self):
        old = {"source": "telegram", "channel": "c", "message": "old style text", "collected_at": "2026-10-14"}
        self.store.save_raw(old)
        self.store.save_raw(dict(old))
        self.assertEqual(self.store.raw.count_documents({}), 1)

    def test_iter_raw_hides_mongo_id_and_renames_old_key(self):
        self.store.save_raw({"source": "telegram", "channel": "c", "message_id": 1, "message": "old style text"})
        rec = next(self.store.iter_raw())
        self.assertNotIn("_id", rec)
        self.assertEqual(rec["message_raw"], "old style text")
        self.assertNotIn("message", rec)

    def test_save_raw_does_not_modify_the_callers_record(self):
        r = self.raw()
        before = dict(r)
        self.store.save_raw(r)
        self.assertEqual(r, before)

    # -- processed + sightings --------------------------------------------------
    def processed(self, fp="abc123", channel="chan", mid=1):
        return {"fingerprint": fp, "channel": channel, "message_id": mid, "category": "data_breach",
                "risk_level": "HIGH", "message_raw": "x", "message_clean": "x",
                "processed_at": "2026-12-01T10:00:00+00:00"}

    def test_processed_record_round_trip_has_counters(self):
        self.store.save_processed(self.processed())
        rec = next(self.store.iter_processed())
        self.assertNotIn("_id", rec)
        self.assertEqual(rec["fingerprint"], "abc123")
        self.assertEqual(rec["sightings"], 1)
        self.assertEqual(rec["channels"], ["chan"])

    def test_same_text_in_a_different_message_counts_a_sighting(self):
        self.store.save_processed(self.processed(mid=1))
        self.store.save_processed(self.processed(mid=2))
        self.assertEqual(self.store.processed.count_documents({}), 1)
        self.assertEqual(next(self.store.iter_processed())["sightings"], 2)

    def test_rereading_the_same_message_does_not_inflate_the_count(self):
        self.store.save_processed(self.processed(mid=1))
        self.store.save_processed(self.processed(mid=1))              # same raw message again
        self.store.record_sighting("abc123", self.processed(mid=1))   # and again
        self.assertEqual(next(self.store.iter_processed())["sightings"], 1)

    def test_record_sighting_adds_new_channel_once_per_message(self):
        self.store.save_processed(self.processed(mid=1))
        other = {"channel": "other", "message_id": 5, "source": "telegram"}
        self.store.record_sighting("abc123", other)
        self.store.record_sighting("abc123", other)                   # same message twice
        rec = next(self.store.iter_processed())
        self.assertEqual(rec["sightings"], 2)
        self.assertEqual(sorted(rec["channels"]), ["chan", "other"])

    def test_load_fingerprints_and_reset(self):
        self.store.save_processed(self.processed("a"))
        self.store.save_processed(self.processed("b"))
        self.assertEqual(self.store.load_fingerprints(), {"a", "b"})
        self.store.reset_processed()
        self.assertEqual(self.store.load_fingerprints(), set())

    def test_state_round_trip_and_update(self):
        self.store.save_state({"chan1": 10, "chan2": 20})
        self.store.save_state({"chan1": 15})
        self.assertEqual(self.store.load_state(), {"chan1": 15, "chan2": 20})

    # -- pipeline on top of MongoDB ------------------------------------------------
    def test_pipeline_counts_repeats_across_channels(self):
        pipe = Pipeline(self.store, IOCExtractor(reference_year=2026))
        text = "Fresh combo 50k gmail accounts download now"
        self.assertIsNotNone(pipe.process(self.raw(1, "chan_a", text)))
        self.assertIsNone(pipe.process(self.raw(7, "chan_b", text)))
        rec = next(self.store.iter_processed())
        self.assertEqual(rec["sightings"], 2)
        self.assertEqual(sorted(rec["channels"]), ["chan_a", "chan_b"])
        self.assertIn(rec["risk_level"], ["LOW", "MEDIUM", "HIGH", "CRITICAL"])

    def test_pipeline_remembers_duplicates_after_restart(self):
        text = "Fresh combo 50k gmail accounts download now"
        Pipeline(self.store, IOCExtractor(reference_year=2026)).process(self.raw(1, "a", text))
        restarted = Pipeline(self.store, IOCExtractor(reference_year=2026))
        self.assertIsNone(restarted.process(self.raw(2, "b", text)))
        self.assertEqual(self.store.processed.count_documents({}), 1)


class FileBackendSightingTests(unittest.TestCase):
    def test_file_backend_accepts_record_sighting(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(Storage(Path(tmp)).record_sighting("fp", {"channel": "c"}))


class FactoryTests(unittest.TestCase):
    def test_default_is_file_backend(self):
        with mock.patch.object(config, "STORAGE_BACKEND", "file"):
            self.assertIsInstance(get_storage(), Storage)

    @unittest.skipIf(mongomock is None, "pip install mongomock")
    def test_mongo_backend_is_selected_by_setting(self):
        with mock.patch.object(config, "STORAGE_BACKEND", "mongo"), \
             mock.patch("pymongo.MongoClient", mongomock.MongoClient):
            self.assertIsInstance(get_storage(), MongoStorage)


@unittest.skipIf(mongomock is None, "pip install mongomock")
class MigrationTests(unittest.TestCase):
    def test_migration_copies_raw_and_state_and_is_repeatable(self):
        spec = importlib.util.spec_from_file_location(
            "migrate", Path(__file__).resolve().parent.parent / "scripts" / "migrate_files_to_mongo.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        with tempfile.TemporaryDirectory() as tmp:
            files = Storage(Path(tmp))
            files.save_raw({"source": "telegram", "channel": "c", "message_id": 1, "message_raw": "one two three four"})
            files.save_raw({"source": "telegram", "channel": "c", "message_id": 2, "message_raw": "five six seven eight"})
            (files.raw_dir / "old.jsonl").write_text(
                '{"source": "telegram", "channel": "c", "message": "very old format", "collected_at": "2026-10-14"}\n',
                encoding="utf-8")
            files.save_state({"c": 2})

            mongo = MongoStorage(client=mongomock.MongoClient(), db_name="t")
            self.assertEqual(module.migrate(files, mongo), (3, 1))
            module.migrate(files, mongo)                      # run it again
            self.assertEqual(mongo.raw.count_documents({}), 3)
            self.assertEqual(mongo.load_state(), {"c": 2})


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(mongomock is None, "pip install mongomock to run these tests")
class RebuildDoesNotInflateTests(unittest.TestCase):
    def test_run_batch_twice_keeps_sightings_the_same(self):
        store = MongoStorage(client=mongomock.MongoClient(), db_name="t")
        text = "Fresh combo 50k gmail accounts download now"
        for mid, chan in [(1, "a"), (2, "b"), (3, "c")]:
            store.save_raw({"source": "telegram", "channel": chan, "message_id": mid,
                            "collected_at": "2026-12-01T10:00:00+00:00", "message_raw": text})

        def run_batch():
            pipe = Pipeline(store, IOCExtractor(reference_year=2026))
            for rec in store.iter_raw():
                pipe.process(rec)

        run_batch()
        first = next(store.iter_processed())["sightings"]
        run_batch()
        run_batch()
        again = next(store.iter_processed())
        self.assertEqual(first, 3)
        self.assertEqual(again["sightings"], 3)
        self.assertEqual(sorted(again["channels"]), ["a", "b", "c"])
