import unittest

from pydantic import ValidationError

from ctiwatch.search.models import MAX_SNIPPET, ResultCard
from ctiwatch.search.sources import Source


class DemoSource(Source):
    name = "demo"
    description = "test source"
    accepts = ("email", "domain")

    def search(self, search_type, value):
        return [ResultCard(source=self.name, title="found")]


class ResultCardTests(unittest.TestCase):
    def test_minimal_card(self):
        c = ResultCard(source="local", title="Hello")
        self.assertEqual((c.category, c.snippet, c.data_types), (None, "", []))

    def test_long_text_is_cut(self):
        c = ResultCard(source="x", title="t" * 500, snippet="s" * 1000)
        self.assertEqual(len(c.snippet), MAX_SNIPPET)
        self.assertEqual(len(c.title), 200)

    def test_empty_title_gets_placeholder(self):
        self.assertEqual(ResultCard(source="x", title="  ").title, "(untitled)")

    def test_card_cannot_carry_secrets(self):
        for field in ("password", "password_hash", "file_content"):
            with self.assertRaises(ValidationError):
                ResultCard(source="x", title="t", **{field: "secret"})

    def test_source_and_title_are_required(self):
        with self.assertRaises(ValidationError):
            ResultCard(title="no source")

    def test_url_accepts_clearnet_http_and_drops_unsafe_or_onion(self):
        self.assertEqual(ResultCard(source="x", title="t", url="https://example.com/a").url, "https://example.com/a")
        self.assertIsNone(ResultCard(source="x", title="t", url="javascript:alert(1)").url)
        self.assertIsNone(ResultCard(source="x", title="t", url="http://abcd.onion/leak").url)


class SourceContractTests(unittest.TestCase):
    def test_cannot_use_the_base_class_directly(self):
        with self.assertRaises(TypeError):
            Source()

    def test_can_search_follows_accepts(self):
        s = DemoSource()
        self.assertTrue(s.can_search("email"))
        self.assertFalse(s.can_search("cve"))

    def test_defaults(self):
        s = DemoSource()
        self.assertTrue(s.is_configured())
        self.assertFalse(s.external)

    def test_info(self):
        info = DemoSource().info()
        self.assertEqual((info.name, info.accepts, info.configured), ("demo", ["email", "domain"], True))

    def test_search_returns_cards(self):
        self.assertIsInstance(DemoSource().search("email", "a@b.com")[0], ResultCard)


if __name__ == "__main__":
    unittest.main()
