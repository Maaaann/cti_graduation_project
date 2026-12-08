import unittest

from ctiwatch.cleaner import clean_text, detect_language, filename_to_words, fingerprint
from ctiwatch.config import normalize_channel


class CleanerTests(unittest.TestCase):
    def test_clean_text(self):
        raw = "🔥🔥 FRESH COMBO 50K gmail accounts!!! Download: https://t.me/xyz 💰"
        self.assertEqual(clean_text(raw), "fresh combo 50k gmail accounts download")

    def test_defanged_url_is_removed_from_clean_text(self):
        self.assertEqual(clean_text("PoC at hxxps://github[.]com/x/y, works"), "poc at works")

    def test_arabic_is_preserved(self):
        self.assertIn("تسريب", clean_text("تسريب بيانات جديد!!!"))

    def test_fingerprint_same_for_same_text(self):
        self.assertEqual(fingerprint("abc"), fingerprint("abc"))
        self.assertNotEqual(fingerprint("abc"), fingerprint("abd"))

    def test_language(self):
        self.assertEqual(detect_language("this is a normal english sentence about leaks"), "en")
        self.assertEqual(detect_language(""), "unknown")

    def test_filename_to_words(self):
        self.assertEqual(filename_to_words("fb_leak-2019.zip"), "fb leak 2019 zip")


class ConfigTests(unittest.TestCase):
    def test_channel_normalization(self):
        for value in ["https://t.me/Foo", "t.me/Foo", "@Foo", "Foo", " Foo "]:
            self.assertEqual(normalize_channel(value), "Foo")
        self.assertEqual(normalize_channel("https://t.me/+AbC123"), "+AbC123")


if __name__ == "__main__":
    unittest.main()
