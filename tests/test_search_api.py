"""API tests for POST /search and GET /sources (simulated MongoDB + FastAPI test client)."""
import unittest

try:
    import mongomock
    from fastapi.testclient import TestClient
    from ctiwatch.api.app import create_app
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

from ctiwatch.search.models import ResultCard
from ctiwatch.search.registry import Registry
from ctiwatch.search.sources import Source
from ctiwatch.storage import MongoStorage
from tests.test_search_local import doc, ioc

KEY = "test-key-123"
H = {"X-API-Key": KEY}


class FakeExternal(Source):
    name = "fake_ext"
    description = "pretend external platform"
    accepts = ("email",)
    external = True

    def search(self, search_type, value):
        return [ResultCard(source=self.name, title="breach found", date="2026-01-01")]


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run API tests")
class SearchApiTests(unittest.TestCase):
    def setUp(self):
        store = MongoStorage(client=mongomock.MongoClient(), db_name="search_api")
        store.save_processed(doc("1", "fresh combo", iocs=[ioc("email", "victim@gmail.com")]))
        self.client = TestClient(create_app(store=store, api_key=KEY))

    def post(self, body, headers=H):
        return self.client.post("/search", json=body, headers=headers)

    def test_both_routes_need_the_key(self):
        self.assertEqual(self.client.post("/search", json={"query": "a@b.com"}).status_code, 401)
        self.assertEqual(self.post({"query": "a@b.com"}, {"X-API-Key": "wrong"}).status_code, 401)
        self.assertEqual(self.client.get("/sources").status_code, 401)

    def test_search_finds_local_data_and_auto_detects_the_type(self):
        r = self.post({"query": "VICTIM@gmail.com"})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual((body["type"], body["auto_detected"], body["total"]), ("email", True, 1))
        self.assertEqual(body["results"][0]["source"], "local")
        self.assertEqual(body["sources"][0], {"name": "local", "status": "ok", "count": 1, "error": None})

    def test_chosen_type_is_used(self):
        body = self.post({"query": "fresh", "type": "text"}).json()
        self.assertEqual((body["type"], body["auto_detected"], body["total"]), ("text", False, 1))

    def test_no_result_is_a_normal_answer(self):
        r = self.post({"query": "nobody@nowhere.com"})
        self.assertEqual((r.status_code, r.json()["total"]), (200, 0))

    def test_bad_input_is_422(self):
        for body in ({"query": ""}, {"query": "x" * 201}, {"query": "hello", "type": "email"},
                     {"query": "a@b.com", "type": "phone"}, {"query": "a@b.com", "sources": ["nope"]},
                     {"query": "a@b.com", "extra": 1}, {}, {"query": {"$ne": ""}}):
            self.assertEqual(self.post(body).status_code, 422, body)

    def test_the_query_cannot_be_sent_in_the_url(self):
        self.assertEqual(self.client.get("/search?query=a@b.com", headers=H).status_code, 405)

    def test_sources_lists_local(self):
        r = self.client.get("/sources", headers=H)
        self.assertEqual(r.status_code, 200)
        local = r.json()[0]
        self.assertEqual((local["name"], local["configured"]), ("local", True))
        self.assertIn("email", local["accepts"])

    def test_external_source_is_opt_in_through_the_registry(self):
        store = MongoStorage(client=mongomock.MongoClient(), db_name="search_api2")
        from ctiwatch.search.local import LocalSource
        reg = Registry()
        reg.register(LocalSource(store))
        reg.register(FakeExternal())
        client = TestClient(create_app(store=store, api_key=KEY, registry=reg))
        default = client.post("/search", json={"query": "a@b.com"}, headers=H).json()
        self.assertEqual([s["name"] for s in default["sources"]], ["local"])
        chosen = client.post("/search", json={"query": "a@b.com", "sources": ["local", "fake_ext"]}, headers=H).json()
        self.assertEqual([s["name"] for s in chosen["sources"]], ["local", "fake_ext"])
        self.assertEqual(chosen["total"], 1)

    def test_file_mode_reports_the_local_source_as_an_error_not_a_crash(self):
        from ctiwatch.storage import Storage
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            client = TestClient(create_app(store=Storage(d), api_key=KEY))
            r = client.post("/search", json={"query": "a@b.com"}, headers=H)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["sources"][0]["status"], "error")


if __name__ == "__main__":
    unittest.main()
