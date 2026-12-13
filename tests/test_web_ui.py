"""Tests for the FastAPI-served dashboard UI static files."""
import unittest

try:
    import mongomock
    from fastapi.testclient import TestClient
    from ctiwatch.api.app import create_app
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

from ctiwatch.storage import MongoStorage


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run UI tests")
class WebUiTests(unittest.TestCase):
    def setUp(self):
        store = MongoStorage(client=mongomock.MongoClient(), db_name="ui_test")
        self.client = TestClient(create_app(store=store, api_key="secret-key-999"))

    def test_dashboard_html_and_assets_are_served_without_leaking_key(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/html", r.headers["content-type"])
        self.assertIn("CTI-Watch", r.text)
        self.assertIn("overview-center", r.text)
        self.assertIn("kpi-row", r.text)
        for ws in ("view-ransomware", "view-breaches", "view-iocs", "view-cves"):
            self.assertIn(ws, r.text)
        for removed in ("feed-ransomware", "feed-cves", "feed-iocs", "feed-news", "intake-chart"):
            self.assertNotIn(removed, r.text)
        self.assertNotIn("secret-key-999", r.text)

        css = self.client.get("/static/style.css")
        self.assertEqual(css.status_code, 200)
        self.assertIn("--accent:", css.text)

        js = self.client.get("/static/app.js")
        self.assertEqual(js.status_code, 200)
        self.assertIn("X-API-Key", js.text)
        self.assertNotIn("secret-key-999", js.text)


if __name__ == "__main__":
    unittest.main()
