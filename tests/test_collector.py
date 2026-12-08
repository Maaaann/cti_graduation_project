import unittest
from datetime import datetime
from types import SimpleNamespace

from ctiwatch.collectors.telegram import message_to_record


class MessageToRecordTests(unittest.TestCase):
    def msg(self, **kw):
        base = dict(id=5, text="hello world", date=datetime(2026, 11, 20, 10, 0), document=None, file=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_text_message(self):
        r = message_to_record(self.msg(), "chan")
        self.assertEqual(r["channel"], "chan")
        self.assertEqual(r["message_id"], 5)
        self.assertEqual(r["message_raw"], "hello world")
        self.assertEqual(r["files"], [])
        self.assertEqual(r["collected_at"], "2026-11-20T10:00:00")

    def test_file_only_message_is_described_not_downloaded(self):
        f = SimpleNamespace(name="leak.zip", size=2048, mime_type="application/zip")
        r = message_to_record(self.msg(text="", document=object(), file=f), "chan")
        self.assertEqual(r["files"][0], {"filename": "leak.zip", "size_kb": 2.0, "mime_type": "application/zip"})

    def test_empty_message_returns_none(self):
        self.assertIsNone(message_to_record(self.msg(text=""), "chan"))

    def test_unnamed_file_gets_fallback_name(self):
        f = SimpleNamespace(name=None, size=10, mime_type=None)
        r = message_to_record(self.msg(text="", document=object(), file=f), "chan")
        self.assertEqual(r["files"][0]["filename"], "file_5")


if __name__ == "__main__":
    unittest.main()
