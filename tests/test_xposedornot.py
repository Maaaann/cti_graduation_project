"""Tests for the XposedOrNot API v1 provider (mocked httpx + mongomock)."""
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
from ctiwatch.search.xposedornot import XposedOrNotSource
from ctiwatch.storage import MongoStorage

SAMPLE_ANALYTICS = {
    "BreachesSummary": {"site": "Canva;Adobe"},
    "ExposedBreaches": {
        "breaches_details": [
            {
                "breach": "Canva",
                "domain": "canva.com",
                "industry": "Design",
                "logo": "canva.png",
                "password_risk": "plaintext",
                "references": "https://example.com/<script>alert(1)</script>",
                "searchable": "Yes",
                "verified": "Yes",
                "xposed_data": "Email addresses;Names;Passwords;Usernames",
                "xposed_date": "2019",
                "xposed_records": 137272116,
                "details": "In May 2019, <b>Canva</b> suffered a data breach.",
            }
        ]
    },
    "BreachMetrics": {"risk": [{"risk_label": "High", "risk_score": 85}]},
    "PastesSummary": {"cnt": 0, "domain": "", "tmpstmp": ""},
}

SAMPLE_CATALOG_RESPONSE = {
    "status": "success",
    "exposedBreaches": [
        {
            "breachID": "Canva",
            "domain": "canva.com",
            "industry": "Design",
            "passwordRisk": "easytocrack",
            "referenceURL": "https://canva.com/security",
            "exposedData": ["Email addresses", "Passwords", "Usernames"],
            "breachedDate": "2019-05-24T00:00:00+00:00",
            "exposedRecords": 137272116,
            "exposureDescription": "Canva design platform breach.",
        },
        {
            "breachID": "Adobe",
            "domain": "adobe.com",
            "industry": "Software",
            "passwordRisk": "hardtocrack",
            "exposedData": ["Email addresses", "Usernames"],
            "breachedDate": "2013-10-04T00:00:00+00:00",
            "exposedRecords": 152445165,
            "exposureDescription": "Adobe customer records breach.",
        },
    ],
}


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run provider tests")
class XposedOrNotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="xon_test")
        self.requests = []

    def make_source(self, handler):
        def wrapped(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return handler(request)

        transport = httpx.MockTransport(wrapped)
        return XposedOrNotSource(
            storage=self.storage,
            base_url="https://api.xposedornot.com",
            transport=transport,
        )

    # ---- Public config, URL encoding, direct MongoDB cache-aside -----------
    async def test_email_analytics_url_encoding_schema_and_direct_cache(self):
        email = "Test+Tag@Example.com"
        expected_raw_path = b"/v1/breach-analytics?email=test%2Btag%40example.com"

        def handler(req: httpx.Request):
            if req.url.raw_path == expected_raw_path:
                return httpx.Response(200, json=SAMPLE_ANALYTICS)
            return httpx.Response(404, json={"Error": "Not found"})

        src = self.make_source(handler)
        self.assertTrue(src.is_configured())

        # First call -> cache miss -> hits API and stores directly in MongoDB
        doc = await src.check_email_analytics(email)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0].url.raw_path, expected_raw_path)
        self.assertEqual(doc["source"], "xposedornot")
        self.assertEqual(doc["record_type"], "breach_exposure")
        self.assertEqual(doc["external_id"], "test+tag@example.com")
        self.assertEqual(doc["target_name"], "test+tag@example.com")
        self.assertEqual(doc["threat_actor"], "unknown")
        self.assertEqual(doc["discovered_at"], "2019")
        self.assertEqual(doc["raw_payload"], SAMPLE_ANALYTICS)
        self.assertEqual(doc["ml_metadata"], {"ml_labels": [], "reviewed": False, "dataset_ready": True})

        # Second call -> cache hit -> ZERO HTTP calls
        cached = await src.check_email_analytics("test+tag@example.com")
        self.assertEqual(cached["raw_payload"], SAMPLE_ANALYTICS)
        self.assertEqual(len(self.requests), 1)

        # force_refresh -> calls API again without duplicating stored doc
        await src.check_email_analytics("test+tag@example.com", force_refresh=True)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.storage.provider_records.count_documents({"record_type": "breach_exposure"}), 1)

    async def test_404_and_not_found_json_are_empty_results_and_cached(self):
        src = self.make_source(lambda req: httpx.Response(404, json={"Error": "Not found"}))
        cards = await src.async_search("email", "clean@example.com")
        self.assertEqual(cards, [])
        self.assertEqual(len(self.requests), 1)

        # Repeat search hits MongoDB cache (0 API calls)
        cards_again = await src.async_search("email", "clean@example.com")
        self.assertEqual(cards_again, [])
        self.assertEqual(len(self.requests), 1)

        # 200 OK with {"Error": "Not found"} is also treated as empty
        src2 = self.make_source(lambda req: httpx.Response(200, json={"Error": "Not found"}))
        self.assertEqual(await src2.async_search("email", "clean2@example.com"), [])

    # ---- Fast email fallback -----------------------------------------------
    async def test_check_email_fast_and_404(self):
        def handler(req: httpx.Request):
            if req.url.raw_path == b"/v1/check-email/a%40b.com":
                return httpx.Response(200, json={"breaches": [["Canva", "Tumblr", "Deezer"]], "status": "success"})
            return httpx.Response(404, json={"Error": "Not found"})

        src = self.make_source(handler)
        self.assertEqual(await src.check_email_fast("a@b.com"), ["Canva", "Tumblr", "Deezer"])
        self.assertEqual(await src.check_email_fast("nobody@b.com"), [])

    # ---- Breach catalog sync & domain lookup -------------------------------
    async def test_sync_catalog_makes_domain_lookups_local_with_zero_http_calls(self):
        def handler(req: httpx.Request):
            if req.url.path == "/v1/breaches" and not req.url.query:
                return httpx.Response(200, json=SAMPLE_CATALOG_RESPONSE)
            return httpx.Response(404)

        src = self.make_source(handler)
        synced = await src.sync_breach_catalog()
        self.assertEqual(synced, 2)
        self.assertEqual(len(self.requests), 1)

        # Domain lookup for canva.com must hit local MongoDB catalog with 0 new HTTP requests
        cards = await src.async_search("domain", "canva.com")
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(len(cards), 1)
        self.assertEqual((cards[0].source, cards[0].category, cards[0].risk_level), ("xposedornot", "data_breach", "HIGH"))
        self.assertEqual(cards[0].ref, "Canva")
        self.assertIn("passwords", cards[0].data_types)

    async def test_domain_lookup_calls_api_on_cache_miss_then_caches(self):
        def handler(req: httpx.Request):
            if req.url.raw_path == b"/v1/breaches?domain=adobe.com":
                return httpx.Response(200, json={"exposedBreaches": [SAMPLE_CATALOG_RESPONSE["exposedBreaches"][1]]})
            return httpx.Response(404)

        src = self.make_source(handler)
        docs = await src.search_breaches_by_domain("adobe.com")
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0]["external_id"], "Adobe")
        self.assertEqual(len(self.requests), 1)

        # Second domain lookup hits MongoDB cache (0 new HTTP requests)
        cached_docs = await src.search_breaches_by_domain("adobe.com")
        self.assertEqual(len(cached_docs), 1)
        self.assertEqual(len(self.requests), 1)

    # ---- Rate limits (HTTP 429) --------------------------------------------
    async def test_429_reads_retry_after_header_or_json(self):
        src1 = self.make_source(lambda req: httpx.Response(429, headers={"Retry-After": "120"}))
        with self.assertRaises(SourceError) as ctx1:
            await src1.check_email_analytics("x@y.com")
        self.assertIn("120", str(ctx1.exception))

        src2 = self.make_source(lambda req: httpx.Response(429, json={"retry_after": 60, "reset_time": "2026-12-10T22:00:00Z"}))
        with self.assertRaises(SourceError) as ctx2:
            await src2.check_email_analytics("x2@y.com")
        self.assertIn("60", str(ctx2.exception))

    # ---- XSS escaping & Search Registry / API integration ------------------
    def test_cards_escape_xss_while_raw_payload_stays_untouched(self):
        src = self.make_source(lambda req: httpx.Response(200, json=SAMPLE_ANALYTICS))
        cards = src.search("email", "user@example.com")
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertIsInstance(card, ResultCard)
        self.assertEqual((card.source, card.category, card.risk_level), ("xposedornot", "data_breach", "CRITICAL"))
        self.assertEqual(card.data_types, ["email addresses", "names", "passwords", "usernames"])
        self.assertNotIn("<script>", card.snippet)
        self.assertIn("&lt;script&gt;", card.snippet)
        self.assertNotIn("<b>", card.snippet)

        stored = self.storage.get_provider_record("xposedornot", "breach_exposure", "user@example.com")
        self.assertIn("<b>Canva</b>", stored["raw_payload"]["ExposedBreaches"]["breaches_details"][0]["details"])

    def test_registry_lists_xposedornot_and_isolates_429_without_breaking_local(self):
        client = TestClient(create_app(store=self.storage, api_key="api-key"))
        sources = client.get("/sources", headers={"X-API-Key": "api-key"}).json()
        names = [s["name"] for s in sources]
        self.assertEqual(names[:4], ["local", "ransomware_live", "fireintel", "xposedornot"])
        xon_info = next(s for s in sources if s["name"] == "xposedornot")
        self.assertTrue(xon_info["configured"])
        self.assertEqual(xon_info["accepts"], ["email", "domain"])

        # Opt-in search with mocked 429 -> local still succeeds cleanly
        reg = Registry()
        reg.register(LocalSource(self.storage))
        reg.register(self.make_source(lambda req: httpx.Response(429, headers={"Retry-After": "90"})))
        client2 = TestClient(create_app(store=self.storage, api_key="api-key", registry=reg))

        # Default search -> local only (external is opt-in, 0 XposedOrNot calls)
        res_default = client2.post("/search", json={"query": "a@b.com"}, headers={"X-API-Key": "api-key"}).json()
        self.assertEqual([s["name"] for s in res_default["sources"]], ["local"])
        self.assertEqual(len(self.requests), 0)

        # Opt-in search -> 429 reported cleanly while local stays ok
        res_optin = client2.post(
            "/search",
            json={"query": "a@b.com", "sources": ["local", "xposedornot"]},
            headers={"X-API-Key": "api-key"},
        ).json()
        by_name = {s["name"]: s for s in res_optin["sources"]}
        self.assertEqual(by_name["local"]["status"], "ok")
        self.assertEqual(by_name["xposedornot"]["status"], "error")
        self.assertIn("90", by_name["xposedornot"]["error"])


if __name__ == "__main__":
    unittest.main()
