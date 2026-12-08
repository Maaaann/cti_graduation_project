import unittest

from ctiwatch.search.detect import resolve_query


class AutoDetectTests(unittest.TestCase):
    def check(self, query, expected_type, expected_value):
        r = resolve_query(query)
        self.assertEqual((r["type"], r["value"], r["auto"]), (expected_type, expected_value, True))

    def test_email_is_lowercased(self):
        self.check("User@Example.COM", "email", "user@example.com")

    def test_domain_and_defanged_domain(self):
        self.check("example.com", "domain", "example.com")
        self.check("EXAMPLE[.]com", "domain", "example.com")

    def test_ip_plain_and_defanged(self):
        self.check("8.8.8.8", "ip", "8.8.8.8")
        self.check("8[.]8[.]8[.]8", "ip", "8.8.8.8")

    def test_cve_is_normalized(self):
        self.check("cve-2024-3094", "cve", "CVE-2024-3094")

    def test_hashes(self):
        self.check("d41d8cd98f00b204e9800998ecf8427e", "hash", "d41d8cd98f00b204e9800998ecf8427e")
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"   # sha256 of ""
        self.check(sha256, "hash", sha256)

    def test_url_is_searched_by_host(self):
        self.check("hxxp://evil[.]com/login", "domain", "evil.com")

    def test_words_are_free_text(self):
        self.check("lockbit hospital", "text", "lockbit hospital")

    def test_single_word_without_a_dot_is_text(self):
        self.check("john_doe", "text", "john_doe")

    def test_sentence_containing_an_indicator_is_text(self):
        self.check("leak of a@b.com today", "text", "leak of a@b.com today")


class ForcedTypeTests(unittest.TestCase):
    def test_username(self):
        r = resolve_query("@john_doe", "username")
        self.assertEqual((r["type"], r["value"], r["auto"]), ("username", "john_doe", False))

    def test_bad_username(self):
        with self.assertRaises(ValueError):
            resolve_query("two words", "username")

    def test_forced_text_keeps_indicator_as_text(self):
        self.assertEqual(resolve_query("a@b.com", "text")["type"], "text")

    def test_forced_type_must_fit_input(self):
        with self.assertRaises(ValueError):
            resolve_query("hello", "email")
        with self.assertRaises(ValueError):
            resolve_query("example.com", "ip")

    def test_forced_type_that_fits(self):
        self.assertEqual(resolve_query("A@B.com", "email")["value"], "a@b.com")
        self.assertEqual(resolve_query("cve-2024-1234", "cve")["value"], "CVE-2024-1234")

    def test_type_is_case_insensitive_and_auto_is_default(self):
        self.assertEqual(resolve_query("a@b.com", "EMAIL")["type"], "email")
        self.assertTrue(resolve_query("a@b.com", None)["auto"])


class BadInputTests(unittest.TestCase):
    def test_empty_and_whitespace(self):
        for q in ("", "   ", None, 123, {"$ne": ""}):
            with self.assertRaises(ValueError):
                resolve_query(q)

    def test_too_long(self):
        with self.assertRaises(ValueError):
            resolve_query("a" * 201)

    def test_too_short_text(self):
        with self.assertRaises(ValueError):
            resolve_query("ab")

    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            resolve_query("x@y.com", "phone")


if __name__ == "__main__":
    unittest.main()
