"""Tests for the Ransomware.live Pro API provider (mocked httpx + mongomock)."""
import unittest

import httpx

try:
    import mongomock
    from fastapi.testclient import TestClient
    from ctiwatch.api.app import create_app
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

from ctiwatch.search.models import ResultCard
from ctiwatch.search.ransomware_live import RansomwareLiveSource, sanitize_for_html
from ctiwatch.search.registry import Registry
from ctiwatch.search.sources import SourceError
from ctiwatch.storage import MongoStorage

SAMPLE_VICTIM = {
    "id": "12345",
    "post_title": "Target Corp <script>alert(1)</script>",
    "group_name": "lockbit3",
    "discovered": "2026-12-09 14:22:10.000000",
    "published": "2026-12-09 14:00:00.000000",
    "description": "Victim <b>details</b> & leak summary",
    "website": "targetcorp.com",
    "country": "us",
    "activity": "Manufacturing",
    "post_url": "http://example.onion",
}

SAMPLE_NEGOTIATION = {
    "group": "lockbit",
    "chat_id": "20231015_abc123",
    "messages": [
        {
            "party": "victim",
            "timestamp": "2023-10-15T12:30:00Z",
            "content": "Hello, what is the demand?",
        },
        {
            "party": "attacker",
            "timestamp": "2023-10-15T12:35:00Z",
            "content": "Pay $500,000 or data goes public <img src=x onerror=alert(1)>",
        },
    ],
    "ransom_info": {
        "initial_demand": "$500,000",
        "negotiated_price": "$150,000",
        "paid": False,
    },
}

SAMPLE_NOTE = {
    "group": "lockbit",
    "note_name": "HOW TO #RECOVER! FILES.txt",
    "content": "~~~ LockBit ~~~ <script>bad()</script> Your files are encrypted.",
}

SAMPLE_IOCS = {
    "group": "lockbit",
    "iocs": {
        "sha256": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
        "ip": ["203.0.113.10"],
    },
}


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run provider tests")
class RansomwareLiveTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="rw_live_test")
        self.requests = []

    def make_source(self, handler, api_key="secret-rw-key"):
        def wrapped(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return handler(request)

        transport = httpx.MockTransport(wrapped)
        return RansomwareLiveSource(
            storage=self.storage,
            api_key=api_key,
            base_url="https://api-pro.ransomware.live",
            transport=transport,
        )

    # ---- Auth & health check -----------------------------------------------
    async def test_configuration_and_exact_case_sensitive_header(self):
        unconfigured = self.make_source(lambda req: httpx.Response(200, json={}), api_key="")
        self.assertFalse(unconfigured.is_configured())
        with self.assertRaises(SourceError):
            await unconfigured.validate_key()

        src = self.make_source(lambda req: httpx.Response(200, json={"status": "valid", "client": "a@b.com"}))
        self.assertTrue(src.is_configured())
        res = await src.validate_key()
        self.assertEqual(res["status"], "valid")
        self.assertEqual(self.requests[0].url.path, "/validate")
        raw_header_names = [k for k, _ in self.requests[0].headers.raw]
        self.assertIn(b"X-API-KEY", raw_header_names)
        self.assertEqual(self.requests[0].headers["X-API-KEY"], "secret-rw-key")

    # ---- Victims & schema & idempotency ------------------------------------
    async def test_victims_upsert_exact_schema_and_preserve_ml_labels(self):
        def handler(req: httpx.Request):
            if req.url.path == "/victims/recent":
                return httpx.Response(200, json=[SAMPLE_VICTIM])
            if req.url.path == "/victims/search":
                return httpx.Response(200, json={"victims": [SAMPLE_VICTIM]})
            if req.url.path == "/victim/12345":
                return httpx.Response(200, json=SAMPLE_VICTIM)
            return httpx.Response(404)

        src = self.make_source(handler)
        docs = await src.get_recent_victims()
        self.assertEqual(len(docs), 1)
        doc = docs[0]

        # Exact schema fields from docs/providers/ransomware_live.md
        self.assertEqual(doc["source"], "ransomware_live")
        self.assertEqual(doc["record_type"], "victim_claim")
        self.assertEqual(doc["external_id"], "12345")
        self.assertEqual(doc["threat_actor"], "lockbit3")
        self.assertEqual(doc["target_name"], SAMPLE_VICTIM["post_title"])
        self.assertEqual(doc["country_code"], "US")
        self.assertTrue(doc["discovered_at"].startswith("2026-12-09T14:22:10"))
        self.assertTrue(doc["fetched_at"])
        self.assertIn("targetcorp", doc["searchable_text"])
        self.assertEqual(doc["raw_payload"], SAMPLE_VICTIM)       # untouched raw JSON
        self.assertEqual(doc["ml_metadata"], {"ml_labels": [], "reviewed": False, "dataset_ready": True})

        # Simulate analyst labeling the stored record
        self.storage.provider_records.update_one(
            {"_id": "ransomware_live:victim_claim:12345"},
            {"$set": {"ml_metadata": {"ml_labels": ["ransomware"], "reviewed": True, "dataset_ready": True}}},
        )

        # Re-polling via search_victims must NOT create a duplicate or wipe ml_metadata
        found = await src.search_victims(keyword="targetcorp", group="lockbit3", sector="Manufacturing", country="us")
        self.assertEqual(len(found), 1)
        self.assertEqual(self.storage.provider_records.count_documents({}), 1)
        self.assertEqual(found[0]["ml_metadata"]["ml_labels"], ["ransomware"])
        self.assertTrue(found[0]["ml_metadata"]["reviewed"])
        self.assertEqual(dict(self.requests[-1].url.params), {
            "q": "targetcorp", "group": "lockbit3", "sector": "Manufacturing", "country": "US",
        })

        # Cache-aside get_victim must return from MongoDB without making an HTTP call
        calls_before = len(self.requests)
        cached = await src.get_victim("12345")
        self.assertEqual(cached["external_id"], "12345")
        self.assertEqual(len(self.requests), calls_before)

    # ---- Negotiations (cache-aside) ----------------------------------------
    async def test_negotiation_cache_aside_and_raw_payload(self):
        def handler(req: httpx.Request):
            if req.url.path == "/negotiations":
                return httpx.Response(200, json=["lockbit", "akira"])
            if req.url.path == "/negotiations/lockbit":
                return httpx.Response(200, json=["20231015_abc123"])
            if req.url.path == "/negotiations/lockbit/20231015_abc123":
                return httpx.Response(200, json=SAMPLE_NEGOTIATION)
            return httpx.Response(404)

        src = self.make_source(handler)
        self.assertEqual(await src.list_negotiations(), ["lockbit", "akira"])
        self.assertEqual(await src.list_negotiations("lockbit"), ["20231015_abc123"])

        # First call -> cache miss -> hits API and stores in MongoDB
        doc = await src.get_negotiation("lockbit", "20231015_abc123")
        self.assertEqual(doc["record_type"], "negotiation_chat")
        self.assertEqual(doc["external_id"], "lockbit/20231015_abc123")
        self.assertEqual(doc["threat_actor"], "lockbit")
        self.assertEqual(doc["raw_payload"], SAMPLE_NEGOTIATION)
        self.assertEqual(doc["ml_metadata"], {"ml_labels": [], "reviewed": False, "dataset_ready": True})
        self.assertEqual(len(self.requests), 3)

        # Second call -> cache hit -> ZERO external HTTP requests
        cached = await src.get_negotiation("lockbit", "20231015_abc123")
        self.assertEqual(cached["raw_payload"], SAMPLE_NEGOTIATION)
        self.assertEqual(len(self.requests), 3)

        # force_refresh -> calls API again without duplicating MongoDB document
        await src.get_negotiation("lockbit", "20231015_abc123", force_refresh=True)
        self.assertEqual(len(self.requests), 4)
        self.assertEqual(self.storage.provider_records.count_documents({"record_type": "negotiation_chat"}), 1)

    # ---- Ransom notes (URL encoding + cache-aside) -------------------------
    async def test_ransomnote_url_encodes_special_chars_and_uses_cache(self):
        note_name = "HOW TO #RECOVER! FILES.txt"
        expected_raw_path = b"/ransomnotes/lockbit/HOW%20TO%20%23RECOVER%21%20FILES.txt"

        def handler(req: httpx.Request):
            if req.url.raw_path == expected_raw_path:
                return httpx.Response(200, json=SAMPLE_NOTE)
            return httpx.Response(404)

        src = self.make_source(handler)
        doc = await src.get_ransomnote("lockbit", note_name)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0].url.raw_path, expected_raw_path)
        self.assertEqual(doc["record_type"], "ransom_note")
        self.assertEqual(doc["external_id"], f"lockbit/{note_name}")
        # Raw payload stays untouched for ML training
        self.assertIn("<script>bad()</script>", doc["raw_payload"]["content"])

        # Second call -> cache hit -> no HTTP request
        cached = await src.get_ransomnote("lockbit", note_name)
        self.assertEqual(cached["raw_payload"], SAMPLE_NOTE)
        self.assertEqual(len(self.requests), 1)

    # ---- Group IOCs & Groups (cache-aside) ---------------------------------
    async def test_group_iocs_cache_aside_and_groups(self):
        def handler(req: httpx.Request):
            if req.url.path == "/iocs":
                return httpx.Response(200, json=[{"group": "lockbit", "count": 2}])
            if req.url.path == "/iocs/lockbit":
                return httpx.Response(200, json=SAMPLE_IOCS)
            if req.url.path == "/groups":
                return httpx.Response(200, json=[{"name": "lockbit"}])
            if req.url.path == "/group/lockbit":
                return httpx.Response(200, json={"name": "lockbit", "locations": []})
            return httpx.Response(404)

        src = self.make_source(handler)
        self.assertEqual(await src.list_iocs(), [{"group": "lockbit", "count": 2}])
        self.assertEqual(await src.list_groups(), [{"name": "lockbit"}])
        self.assertEqual((await src.get_group("lockbit"))["name"], "lockbit")

        doc = await src.get_group_iocs("lockbit")
        self.assertEqual(doc["record_type"], "ioc")
        self.assertEqual(doc["external_id"], "lockbit")
        self.assertEqual(doc["threat_actor"], "lockbit")
        self.assertEqual(doc["raw_payload"], SAMPLE_IOCS)
        self.assertEqual(doc["ml_metadata"], {"ml_labels": [], "reviewed": False, "dataset_ready": True})

        calls_after_first = len(self.requests)
        cached = await src.get_group_iocs("lockbit")
        self.assertEqual(cached["raw_payload"], SAMPLE_IOCS)
        self.assertEqual(len(self.requests), calls_after_first)

    # ---- Rate limiting, errors, validation ---------------------------------
    async def test_http_429_respects_retry_after_and_hides_api_key(self):
        src = self.make_source(lambda req: httpx.Response(429, headers={"Retry-After": "45"}))
        with self.assertRaises(SourceError) as ctx:
            await src.get_recent_victims()
        self.assertIn("45s", str(ctx.exception))
        self.assertNotIn("secret-rw-key", str(ctx.exception))

    async def test_http_401_and_timeout_raise_safe_source_errors(self):
        unauth = self.make_source(lambda req: httpx.Response(401, text="invalid key secret-rw-key"))
        with self.assertRaises(SourceError) as ctx:
            await unauth.validate_key()
        self.assertNotIn("secret-rw-key", str(ctx.exception))

        def timeout_handler(req: httpx.Request):
            raise httpx.ReadTimeout("timed out")

        slow = self.make_source(timeout_handler)
        with self.assertRaises(SourceError) as ctx:
            await slow.get_recent_victims()
        self.assertIn("timed out", str(ctx.exception))

    async def test_transient_connect_timeout_retries_once_and_succeeds(self):
        calls = {"n": 0}

        def flaky_handler(req: httpx.Request):
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectTimeout("first TCP SYN dropped")
            return httpx.Response(200, json=SAMPLE_NOTE)

        src = self.make_source(flaky_handler)
        doc = await src.get_ransomnote("lockbit", "HOW TO #RECOVER! FILES.txt")
        self.assertEqual(calls["n"], 2)
        self.assertEqual(doc["record_type"], "ransom_note")

    async def test_empty_path_segments_and_bad_storage_keys_are_rejected(self):
        src = self.make_source(lambda req: httpx.Response(200, json={}))
        with self.assertRaises(ValueError):
            await src.get_negotiation("   ", "chat1")
        with self.assertRaises(ValueError):
            await src.get_ransomnote("lockbit", "")
        with self.assertRaises(ValueError):
            self.storage.get_provider_record("ransomware_live", "ioc", {"$ne": ""})

    # ---- XSS safety & SearchService / API Registry integration -------------
    def test_cards_escape_html_while_raw_payload_stays_untouched(self):
        src = self.make_source(lambda req: httpx.Response(200, json=[SAMPLE_VICTIM]))
        cards = src.search("domain", "targetcorp.com")
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertIsInstance(card, ResultCard)
        self.assertEqual(card.source, "ransomware_live")
        self.assertEqual(card.category, "ransomware")
        self.assertEqual(card.risk_level, "HIGH")
        self.assertNotIn("<script>", card.title)
        self.assertIn("&lt;script&gt;", card.title)
        self.assertNotIn("<b>", card.snippet)
        self.assertEqual(sanitize_for_html("<a href='x'>"), "&lt;a href=&#x27;x&#x27;&gt;")

        # Raw payload in MongoDB still has the original untouched text
        stored = self.storage.get_provider_record("ransomware_live", "victim_claim", "12345")
        self.assertIn("<script>alert(1)</script>", stored["raw_payload"]["post_title"])

    def test_registry_and_api_opt_in_integration(self):
        # Default app registers local + ransomware_live
        client = TestClient(create_app(store=self.storage, api_key="api-key"))
        sources = client.get("/sources", headers={"X-API-Key": "api-key"}).json()
        names = [s["name"] for s in sources]
        self.assertEqual(names[:2], ["local", "ransomware_live"])

        # Opt-in search via POST /search with mocked RansomwareLiveSource
        from ctiwatch.search.local import LocalSource
        reg = Registry()
        reg.register(LocalSource(self.storage))
        reg.register(self.make_source(lambda req: httpx.Response(200, json=[SAMPLE_VICTIM])))
        client2 = TestClient(create_app(store=self.storage, api_key="api-key", registry=reg))

        # Default search (no sources specified) -> local only (external is opt-in)
        default_res = client2.post("/search", json={"query": "targetcorp.com"}, headers={"X-API-Key": "api-key"}).json()
        self.assertEqual([s["name"] for s in default_res["sources"]], ["local"])
        self.assertEqual(len(self.requests), 0)

        # Explicit opt-in -> queries Ransomware.live and returns ResultCard with safe clearnet URL
        optin_res = client2.post(
            "/search",
            json={"query": "targetcorp.com", "sources": ["local", "ransomware_live"]},
            headers={"X-API-Key": "api-key"},
        ).json()
        self.assertEqual([s["name"] for s in optin_res["sources"]], ["local", "ransomware_live"])
        self.assertEqual(optin_res["total"], 1)
        self.assertEqual(optin_res["results"][0]["source"], "ransomware_live")
        self.assertEqual(optin_res["results"][0]["url"], "https://www.ransomware.live/group/lockbit3")

    def test_ransomware_explorer_routes(self):
        def handler(req: httpx.Request):
            if req.url.path == "/negotiations":
                return httpx.Response(200, json=["lockbit"])
            if req.url.path == "/negotiations/lockbit":
                return httpx.Response(200, json=["20231015_abc123"])
            if req.url.path == "/negotiations/lockbit/20231015_abc123":
                return httpx.Response(200, json=SAMPLE_NEGOTIATION)
            if req.url.path == "/ransomnotes/lockbit":
                return httpx.Response(200, json=["Restore-My-Files.txt"])
            if req.url.path == "/ransomnotes/lockbit/Restore-My-Files.txt":
                return httpx.Response(200, json=SAMPLE_NOTE)
            if req.url.path == "/iocs/lockbit":
                return httpx.Response(200, json=SAMPLE_IOCS)
            return httpx.Response(404)

        from ctiwatch.search.local import LocalSource
        reg = Registry()
        reg.register(LocalSource(self.storage))
        reg.register(self.make_source(handler))
        client = TestClient(create_app(store=self.storage, api_key="api-key", registry=reg))
        h = {"X-API-Key": "api-key"}

        # Requires X-API-Key
        self.assertEqual(client.get("/ransomware/negotiations").status_code, 401)
        self.assertEqual(client.get("/ransomware/negotiations", headers=h).json()["mode"], "groups")
        self.assertEqual(client.get("/ransomware/negotiations?group=lockbit", headers=h).json()["mode"], "chats")
        detail = client.get("/ransomware/negotiations?group=lockbit&chat_id=20231015_abc123", headers=h).json()
        self.assertEqual(detail["mode"], "detail")
        self.assertEqual(detail["data"]["raw_payload"], SAMPLE_NEGOTIATION)

        notes = client.get("/ransomware/ransomnotes?group=lockbit", headers=h).json()
        self.assertEqual(notes["mode"], "notes")
        note_detail = client.get("/ransomware/ransomnotes?group=lockbit&note_name=Restore-My-Files.txt", headers=h).json()
        self.assertEqual(note_detail["mode"], "detail")
        self.assertEqual(note_detail["data"]["record_type"], "ransom_note")

        iocs = client.get("/ransomware/iocs/lockbit", headers=h).json()
        self.assertEqual(iocs["group"], "lockbit")
        self.assertEqual(iocs["data"]["raw_payload"], SAMPLE_IOCS)

    def test_ransomware_recent_order_and_cache_fallback(self):
        fail_now = {"on": False}

        def handler(req: httpx.Request):
            if fail_now["on"]:
                raise httpx.ConnectTimeout("simulated outage")
            if req.url.path == "/victims/recent":
                order = req.url.params.get("order")
                self.assertIn(order, ("discovered", "attacked"))
                return httpx.Response(200, json=[{
                    **SAMPLE_VICTIM,
                    "screenshot": "https://images.ransomware.live/victims/test.png",
                    "permalink": "https://www.ransomware.live/id/12345",
                    "infostealer": {"employees": 5, "users": 12},
                }])
            return httpx.Response(404)

        from ctiwatch.search.local import LocalSource
        reg = Registry()
        reg.register(LocalSource(self.storage))
        reg.register(self.make_source(handler))
        client = TestClient(create_app(store=self.storage, api_key="api-key", registry=reg))
        h = {"X-API-Key": "api-key"}

        # Live fetch with order=attacked
        live = client.get("/ransomware/recent?order=attacked&limit=10", headers=h)
        self.assertEqual(live.status_code, 200)
        body = live.json()
        self.assertEqual(body["order"], "attacked")
        self.assertFalse(body["cached"])
        self.assertEqual(body["count"], 1)
        self.assertEqual(body["items"][0]["raw_payload"]["permalink"], "https://www.ransomware.live/id/12345")

        # Invalid order is rejected with 422
        bad = client.get("/ransomware/recent?order=invalid", headers=h)
        self.assertEqual(bad.status_code, 422)

        # Simulated live API timeout -> falls back cleanly to cached MongoDB victims
        fail_now["on"] = True
        fallback = client.get("/ransomware/recent?order=discovered", headers=h)
        self.assertEqual(fallback.status_code, 200)
        fb_body = fallback.json()
        self.assertTrue(fb_body["cached"])
        self.assertEqual(fb_body["count"], 1)
        self.assertIn("cached", fb_body["notice"].lower())


if __name__ == "__main__":
    unittest.main()
