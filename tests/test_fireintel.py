"""Tests for the FireIntel API v2.0.0 provider (mocked httpx + mongomock)."""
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

from ctiwatch.search.fireintel import FireIntelSource
from ctiwatch.search.local import LocalSource
from ctiwatch.search.models import ResultCard
from ctiwatch.search.registry import Registry
from ctiwatch.search.sources import SourceError
from ctiwatch.storage import MongoStorage

SAMPLE_STEALER_RESULT = {
    "log_id": "550e8400-e29b-41d4-a716-446655440000",
    "email": "te***@example.com",
    "url": "https://example.com/<script>alert(1)</script>",
    "stealer_family": "RedLine",
    "source_db": "stealer_logs",
    "date_added": "2026-11-15T08:30:00Z",
    "password": "s3cr3t-should-be-stripped",
    "other_fields": "<b>host-note</b>",
}

SAMPLE_BREACH_RESULT = {
    "docid": "breach-doc-99",
    "email": "us***@example.com",
    "database": "acme_2025",
    "date_added": "2025-06-01T00:00:00Z",
    "hashed_password": "deadbeef-should-be-stripped",
}

SAMPLE_LOG_DETAIL = {
    "success": True,
    "data": {
        "log_id": "550e8400-e29b-41d4-a716-446655440000",
        "stealer_family": "RedLine",
        "machine_info": {
            "computer_name": "DESKTOP-<img src=x>",
            "country": "eg",
            "log_stealer": "RedLine",
        },
        "credentials": [
            {"url": "https://example.com", "email": "te***@example.com", "password": "plain-secret-password"}
        ],
        "cookies": [{"name": "session_id", "value": "cookie-secret"}],
        "credit_cards": [{"card_number": "4111-1111-1111-1111", "cvv": "999"}],
        "crypto_wallets": [{"address": "0xsecret"}],
    },
}


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run provider tests")
class FireIntelTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="fireintel_test")
        self.requests = []

    def make_source(self, handler, api_key="secret-fireintel-key"):
        def wrapped(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return handler(request)

        transport = httpx.MockTransport(wrapped)
        return FireIntelSource(
            storage=self.storage,
            api_key=api_key,
            base_url="https://api.fireintel.net",
            transport=transport,
        )

    # ---- Health check (0 credits, no auth) & X-API-Key header --------------
    async def test_health_check_needs_no_auth_and_sends_no_key(self):
        src = self.make_source(
            lambda req: httpx.Response(200, json={"status": "ok", "timestamp": "2026-12-10T12:00:00Z", "uptime": 12.3}),
            api_key="",
        )
        self.assertFalse(src.is_configured())
        health = await src.health_check()
        self.assertEqual(health["status"], "ok")
        self.assertEqual(self.requests[0].url.path, "/health")
        self.assertNotIn("x-api-key", {k.lower() for k in self.requests[0].headers})

    async def test_missing_key_blocks_authenticated_search(self):
        src = self.make_source(lambda req: httpx.Response(200, json={}), api_key="")
        with self.assertRaises(SourceError):
            await src.search_records("emaildomain", "example.com")
        self.assertEqual(len(self.requests), 0)

    # ---- POST /search, exact schema, secret scrubbing, permanent cache -----
    async def test_search_upserts_schema_scrubs_secrets_and_caches_permanently(self):
        def handler(req: httpx.Request):
            if req.url.path == "/search":
                return httpx.Response(200, json={
                    "success": True,
                    "data": {
                        "results": [SAMPLE_STEALER_RESULT, SAMPLE_BREACH_RESULT],
                        "total": 2,
                        "page": 1,
                        "pageSize": 20,
                        "cached": False,
                    },
                })
            return httpx.Response(404)

        src = self.make_source(handler)
        docs = await src.search_records("emaildomain", "example.com")
        self.assertEqual(len(docs), 2)
        self.assertEqual(len(self.requests), 1)

        # Verify request method, exact X-API-Key header casing, and body
        req = self.requests[0]
        self.assertEqual(req.method, "POST")
        self.assertIn(b"X-API-Key", [k for k, _ in req.headers.raw])
        body = json.loads(req.content.decode("utf-8"))
        self.assertEqual(body, {
            "type": "emaildomain",
            "query": "example.com",
            "page": 1,
            "pageSize": 20,
            "wildcard": False,
            "regex": False,
            "full_log": False,
        })

        # Stealer log doc schema
        stealer = docs[0]
        self.assertEqual(stealer["source"], "fireintel")
        self.assertEqual(stealer["record_type"], "stealer_log")
        self.assertEqual(stealer["external_id"], "550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(stealer["threat_actor"], "RedLine")
        self.assertEqual(stealer["target_name"], "example.com")
        self.assertTrue(stealer["discovered_at"].startswith("2026-11-15T08:30:00"))
        self.assertEqual(stealer["ml_metadata"], {
            "ml_labels": [],
            "reviewed": False,
            "dataset_ready": False,
            "is_masked_free_tier": True,
        })
        # Secret password must be stripped from raw_payload
        self.assertNotIn("password", stealer["raw_payload"])
        self.assertNotIn("s3cr3t-should-be-stripped", json.dumps(stealer))
        self.assertIn("password", stealer["raw_payload"]["_redacted_fields"])

        # Breach record doc schema
        breach = docs[1]
        self.assertEqual(breach["record_type"], "breach_record")
        self.assertEqual(breach["external_id"], "breach-doc-99")
        self.assertEqual(breach["threat_actor"], "unknown")
        self.assertNotIn("hashed_password", breach["raw_payload"])

        # Repeat search -> cache hit -> ZERO HTTP calls (0 credits spent)
        again = await src.search_records("emaildomain", "EXAMPLE.COM")
        self.assertEqual(len(again), 2)
        self.assertEqual(len(self.requests), 1)

        # Force refresh -> calls API again without duplicating stored records
        await src.search_records("emaildomain", "example.com", force_refresh=True)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.storage.provider_records.count_documents({"record_type": "stealer_log"}), 1)
        self.assertEqual(self.storage.provider_records.count_documents({"record_type": "breach_record"}), 1)

    async def test_email_search_cache_never_stores_raw_email_and_caches_empty_results(self):
        src = self.make_source(lambda req: httpx.Response(200, json={"success": True, "data": {"results": [], "total": 0}}))
        first = await src.search_records("email", "private.person@example.org")
        self.assertEqual(first, [])
        self.assertEqual(len(self.requests), 1)

        # Repeat search with 0 results must STILL hit cache (0 credits)
        second = await src.search_records("email", "private.person@example.org")
        self.assertEqual(second, [])
        self.assertEqual(len(self.requests), 1)

        # Raw searched email must never appear anywhere in MongoDB
        all_docs = list(self.storage.provider_records.find())
        self.assertEqual(len(all_docs), 1)
        self.assertNotIn("private.person@example.org", json.dumps(all_docs, default=str))

    async def test_masked_free_tier_ids_do_not_collide(self):
        masked_a = {"log_id": "550e****", "email": "aa***@example.com", "stealer_family": "RedLine", "@timestamp": "2026-11-01T00:00:00Z"}
        masked_b = {"log_id": "550e****", "email": "bb***@example.com", "stealer_family": "Raccoon", "date_added": "2026-11-02T00:00:00Z"}
        src = self.make_source(lambda req: httpx.Response(200, json={"success": True, "data": {"results": [masked_a, masked_b]}}))
        docs = await src.search_records("emaildomain", "example.com")
        self.assertEqual(len(docs), 2)
        self.assertNotEqual(docs[0]["external_id"], docs[1]["external_id"])
        self.assertTrue(docs[0]["discovered_at"].startswith("2026-11-01T00:00:00"))
        self.assertEqual(self.storage.provider_records.count_documents({"record_type": "stealer_log"}), 2)

    # ---- GET /search/log/{logId} drill-down (cache-aside + scrubbing) ------
    async def test_get_log_fetches_detail_even_after_summary_search_and_caches_it(self):
        def handler(req: httpx.Request):
            if req.url.path == "/search":
                return httpx.Response(200, json={"success": True, "data": {"results": [SAMPLE_STEALER_RESULT]}})
            if req.url.path == "/search/log/550e8400-e29b-41d4-a716-446655440000":
                return httpx.Response(200, json=SAMPLE_LOG_DETAIL)
            return httpx.Response(404)

        src = self.make_source(handler)
        # Lightweight search stores summary first
        await src.search_records("emaildomain", "example.com")
        self.assertEqual(len(self.requests), 1)

        # On-demand drill-down fetches /search/log/{logId} because detail wasn't fetched yet
        detail = await src.get_log("550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(detail["record_type"], "stealer_log")
        self.assertEqual(detail["country_code"], "EG")
        self.assertEqual(detail["raw_payload"]["machine_info"]["computer_name"], "DESKTOP-<img src=x>")

        # Secrets must be scrubbed from detail payload
        serialized = json.dumps(detail)
        for secret in ("plain-secret-password", "cookie-secret", "4111-1111-1111-1111", "0xsecret"):
            self.assertNotIn(secret, serialized)

        # Second get_log -> cache hit -> ZERO HTTP calls
        cached = await src.get_log("550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(cached["external_id"], detail["external_id"])
        self.assertEqual(len(self.requests), 2)

    # ---- Error & tier handling (402, 403, 429, 401, disallowed types) ------
    async def test_402_403_429_401_raise_safe_source_errors(self):
        cases = [
            (402, {}, "402"),
            (403, {}, "403"),
            (429, {"Retry-After": "30"}, "30s"),
            (401, {}, "rejected"),
        ]
        for code, headers, expected_word in cases:
            src = self.make_source(lambda req, c=code, h=headers: httpx.Response(c, headers=h, text="secret-fireintel-key"))
            with self.assertRaises(SourceError) as ctx:
                await src.search_records("emaildomain", "example.com")
            self.assertIn(expected_word, str(ctx.exception).lower())
            self.assertNotIn("secret-fireintel-key", str(ctx.exception))

    async def test_disallowed_search_types_are_rejected(self):
        src = self.make_source(lambda req: httpx.Response(200, json={}))
        for bad_type in ("password", "filecontent", "file", "country", ""):
            with self.assertRaises(ValueError):
                await src.search_records(bad_type, "test")

    # ---- XSS escaping & Search Registry / API integration ------------------
    def test_cards_escape_xss_and_map_domain_to_emaildomain(self):
        src = self.make_source(lambda req: httpx.Response(200, json={"success": True, "data": {"results": [SAMPLE_STEALER_RESULT]}}))
        cards = src.search("domain", "example.com")
        self.assertEqual(len(cards), 1)
        sent = json.loads(self.requests[0].content.decode("utf-8"))
        self.assertEqual(sent["type"], "emaildomain")

        card = cards[0]
        self.assertIsInstance(card, ResultCard)
        self.assertEqual((card.source, card.category, card.risk_level), ("fireintel", "credential_leak", "HIGH"))
        self.assertNotIn("<script>", card.snippet)
        self.assertIn("&lt;script&gt;", card.snippet)
        self.assertNotIn("<b>", card.snippet)
        self.assertIn("password", card.data_types)        # data-type name shown, never value
        self.assertNotIn("s3cr3t", card.snippet)

    def test_api_registry_lists_fireintel_and_isolates_402_without_breaking_local(self):
        # Default app registers local, ransomware_live, fireintel
        client = TestClient(create_app(store=self.storage, api_key="api-key"))
        names = [s["name"] for s in client.get("/sources", headers={"X-API-Key": "api-key"}).json()]
        self.assertEqual(names[:3], ["local", "ransomware_live", "fireintel"])

        # Custom registry with FireIntel returning HTTP 402 -> local still succeeds
        reg = Registry()
        reg.register(LocalSource(self.storage))
        reg.register(self.make_source(lambda req: httpx.Response(402, json={"error": "Insufficient credits"})))
        client2 = TestClient(create_app(store=self.storage, api_key="api-key", registry=reg))

        # Default search -> local only (FireIntel is opt-in, 0 credits spent)
        res_default = client2.post("/search", json={"query": "example.com"}, headers={"X-API-Key": "api-key"}).json()
        self.assertEqual([s["name"] for s in res_default["sources"]], ["local"])
        self.assertEqual(len(self.requests), 0)

        # Opt-in search -> FireIntel 402 reported cleanly while local stays ok
        res_optin = client2.post(
            "/search",
            json={"query": "example.com", "sources": ["local", "fireintel"]},
            headers={"X-API-Key": "api-key"},
        ).json()
        by_name = {s["name"]: s for s in res_optin["sources"]}
        self.assertEqual(by_name["local"]["status"], "ok")
        self.assertEqual(by_name["fireintel"]["status"], "error")
        self.assertIn("402", by_name["fireintel"]["error"])


if __name__ == "__main__":
    unittest.main()
