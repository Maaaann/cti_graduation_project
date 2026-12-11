"""Tests for the ThreatFox (abuse.ch) IOC provider (mocked httpx + mongomock)."""
import json
import unittest

import httpx

try:
    import mongomock
    from fastapi.testclient import TestClient
    from ctiwatch.api.app import create_app
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

from ctiwatch.search.local import LocalSource
from ctiwatch.search.models import ResultCard
from ctiwatch.search.registry import Registry
from ctiwatch.search.sources import SourceError
from ctiwatch.search.threatfox import ThreatFoxSource
from ctiwatch.storage import MongoStorage

SAMPLE_IOC = {
    "id": "9001",
    "ioc": "203.0.113.10:8443",
    "threat_type": "botnet_cc",
    "ioc_type": "ip:port",
    "malware_printable": "RedLine Stealer",
    "confidence_level": 75,
    "first_seen": "2026-12-10 10:15:00 UTC",
    "tags": ["stealer", "c2"],
    "comment": "Observed C2 <script>alert(1)</script>",
    "reference": "https://bazaar.abuse.ch/sample/<b>abc</b>",
}

SAMPLE_MALWARE_IOC = {
    "id": "9002",
    "ioc": "evil-beacon.example",
    "threat_type": "botnet_cc",
    "ioc_type": "domain",
    "malware_printable": "Cobalt Strike",
    "confidence_level": 95,
    "first_seen": "2026-12-11 08:00:00 UTC",
    "tags": ["beacon"],
}


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run provider tests")
class ThreatFoxTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="threatfox_test")
        self.requests = []

    def make_source(self, handler, auth_key="secret-tf-key"):
        def wrapped(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return handler(request)

        transport = httpx.MockTransport(wrapped)
        return ThreatFoxSource(
            storage=self.storage,
            auth_key=auth_key,
            api_url="https://threatfox-api.abuse.ch/api/v1/",
            transport=transport,
        )

    # ---- Auth-Key header & configuration -----------------------------------
    async def test_missing_auth_key_blocks_calls_and_sends_exact_header(self):
        unconfigured = self.make_source(lambda req: httpx.Response(200, json={}), auth_key="")
        self.assertFalse(unconfigured.is_configured())
        with self.assertRaises(SourceError):
            await unconfigured.get_recent_iocs()
        self.assertEqual(len(self.requests), 0)

        src = self.make_source(lambda req: httpx.Response(200, json={"query_status": "ok", "data": [SAMPLE_IOC]}))
        self.assertTrue(src.is_configured())
        await src.get_recent_iocs(days=10)        # clamped to 7
        req = self.requests[0]
        self.assertEqual(req.method, "POST")
        self.assertIn(b"Auth-Key", [k for k, _ in req.headers.raw])
        self.assertEqual(req.headers["Auth-Key"], "secret-tf-key")
        self.assertEqual(json.loads(req.content.decode("utf-8")), {"query": "get_iocs", "days": 7})

    # ---- search_ioc, exact schema, cache-aside -----------------------------
    async def test_search_ioc_schema_and_cache_aside(self):
        src = self.make_source(lambda req: httpx.Response(200, json={"query_status": "ok", "data": [SAMPLE_IOC]}))
        docs = await src.search_ioc("203.0.113.10", exact_match=False)
        self.assertEqual(len(docs), 1)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(json.loads(self.requests[0].content.decode("utf-8")), {
            "query": "search_ioc",
            "search_term": "203.0.113.10",
            "exact_match": False,
        })

        doc = docs[0]
        self.assertEqual(doc["source"], "threatfox")
        self.assertEqual(doc["record_type"], "ioc")
        self.assertEqual(doc["external_id"], "9001")
        self.assertEqual(doc["threat_actor"], "RedLine Stealer")
        self.assertEqual(doc["target_name"], "203.0.113.10:8443")
        self.assertEqual(doc["discovered_at"], "2026-12-10T10:15:00+00:00")
        self.assertEqual(doc["raw_payload"], SAMPLE_IOC)
        self.assertEqual(doc["ml_metadata"], {
            "ml_labels": ["ip:port", "botnet_cc", "RedLine Stealer"],
            "confidence": 75,
            "reviewed": False,
            "dataset_ready": True,
        })

        # Repeat search for the IP hits MongoDB cache (0 new HTTP requests)
        cached = await src.search_ioc("203.0.113.10", exact_match=False)
        self.assertEqual(len(cached), 1)
        self.assertEqual(cached[0]["external_id"], "9001")
        self.assertEqual(len(self.requests), 1)

        # force_refresh hits API again without creating duplicates
        await src.search_ioc("203.0.113.10", exact_match=False, force_refresh=True)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.storage.provider_records.count_documents({"source": "threatfox"}), 1)

    # ---- query_status == "no_result" & error statuses ----------------------
    async def test_no_result_is_empty_list_and_bad_status_raises(self):
        src_empty = self.make_source(lambda req: httpx.Response(200, json={"query_status": "no_result", "data": "No result"}))
        self.assertEqual(await src_empty.search_ioc("198.51.100.1"), [])

        src_err = self.make_source(lambda req: httpx.Response(200, json={"query_status": "invalid_auth_key"}))
        with self.assertRaises(SourceError):
            await src_err.search_ioc("198.51.100.1")

    # ---- search_hash & search_malware (cache-aside) ------------------------
    async def test_search_hash_and_malwareinfo_with_cache(self):
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        def handler(req: httpx.Request):
            body = json.loads(req.content.decode("utf-8"))
            if body.get("query") == "search_hash":
                return httpx.Response(200, json={"query_status": "ok", "data": [SAMPLE_IOC]})
            if body.get("query") == "malwareinfo":
                return httpx.Response(200, json={"query_status": "ok", "data": [SAMPLE_MALWARE_IOC]})
            return httpx.Response(200, json={"query_status": "no_result"})

        src = self.make_source(handler)
        by_hash = await src.search_hash(sha256)
        self.assertEqual(len(by_hash), 1)
        self.assertEqual(json.loads(self.requests[0].content.decode("utf-8")), {"query": "search_hash", "hash": sha256})
        # Repeat hash search hits cache (0 new HTTP calls)
        self.assertEqual(len(await src.search_hash(sha256)), 1)
        self.assertEqual(len(self.requests), 1)

        by_malware = await src.search_malware("Cobalt Strike", limit=2000)   # clamped to 1000
        self.assertEqual(len(by_malware), 1)
        self.assertEqual(json.loads(self.requests[1].content.decode("utf-8")), {
            "query": "malwareinfo", "malware": "Cobalt Strike", "limit": 1000,
        })
        # Repeat malware search hits cache
        self.assertEqual(len(await src.search_malware("Cobalt Strike")), 1)
        self.assertEqual(len(self.requests), 2)

    # ---- HTTP 401 / 429 / timeout safety -----------------------------------
    async def test_http_errors_hide_auth_key(self):
        for code, headers in ((401, {}), (429, {"Retry-After": "30"})):
            src = self.make_source(lambda req, c=code, h=headers: httpx.Response(c, headers=h, text="secret-tf-key"))
            with self.assertRaises(SourceError) as ctx:
                await src.get_recent_iocs()
            self.assertNotIn("secret-tf-key", str(ctx.exception))

    # ---- XSS escaping, risk mapping & Registry / API integration -----------
    def test_cards_escape_xss_and_map_risk_levels(self):
        src = self.make_source(lambda req: httpx.Response(200, json={"query_status": "ok", "data": [SAMPLE_IOC, SAMPLE_MALWARE_IOC]}))
        cards = src.search("ip", "203.0.113.10")
        self.assertEqual(len(cards), 2)
        c1, c2 = cards[0], cards[1]
        self.assertIsInstance(c1, ResultCard)
        self.assertEqual((c1.source, c1.risk_level), ("threatfox", "HIGH"))
        self.assertEqual((c2.source, c2.risk_level), ("threatfox", "CRITICAL"))
        self.assertNotIn("<script>", c1.snippet)
        self.assertIn("&lt;script&gt;", c1.snippet)
        self.assertNotIn("<b>", c1.snippet)

        # Raw payload stays untouched in MongoDB
        stored = self.storage.get_provider_record("threatfox", "ioc", "9001")
        self.assertIn("<script>alert(1)</script>", stored["raw_payload"]["comment"])

    def test_registry_and_api_opt_in_integration(self):
        client = TestClient(create_app(store=self.storage, api_key="api-key"))
        names = [s["name"] for s in client.get("/sources", headers={"X-API-Key": "api-key"}).json()]
        self.assertEqual(names[:5], ["local", "ransomware_live", "fireintel", "xposedornot", "threatfox"])

        # Opt-in POST /search with text -> malwareinfo
        reg = Registry()
        reg.register(LocalSource(self.storage))
        reg.register(self.make_source(lambda req: httpx.Response(200, json={"query_status": "ok", "data": [SAMPLE_MALWARE_IOC]})))
        client2 = TestClient(create_app(store=self.storage, api_key="api-key", registry=reg))

        # Default search -> local only
        res_def = client2.post("/search", json={"query": "Cobalt Strike", "type": "text"}, headers={"X-API-Key": "api-key"}).json()
        self.assertEqual([s["name"] for s in res_def["sources"]], ["local"])
        self.assertEqual(len(self.requests), 0)

        # Opt-in -> ThreatFox runs malwareinfo and returns card
        res_opt = client2.post(
            "/search",
            json={"query": "Cobalt Strike", "type": "text", "sources": ["local", "threatfox"]},
            headers={"X-API-Key": "api-key"},
        ).json()
        self.assertEqual([s["name"] for s in res_opt["sources"]], ["local", "threatfox"])
        self.assertEqual(res_opt["total"], 1)
        self.assertEqual(res_opt["results"][0]["source"], "threatfox")
        self.assertEqual(json.loads(self.requests[0].content.decode("utf-8"))["query"], "malwareinfo")


if __name__ == "__main__":
    unittest.main()
