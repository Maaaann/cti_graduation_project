"""Tests for the CIRCL Vulnerability-Lookup CVE provider (mocked httpx + mongomock)."""
import unittest

import httpx

try:
    import mongomock
    from fastapi.testclient import TestClient
    from ctiwatch.api.app import create_app
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

from ctiwatch.search.circl_cve import CirclCveSource, extract_cve_fields
from ctiwatch.search.local import LocalSource
from ctiwatch.search.models import ResultCard
from ctiwatch.search.registry import Registry
from ctiwatch.search.sources import SourceError
from ctiwatch.storage import MongoStorage

SAMPLE_CVE_5 = {
    "cveMetadata": {
        "cveId": "CVE-2026-76530",
        "datePublished": "2026-10-21T22:52:00.000Z",
    },
    "containers": {
        "cna": {
            "title": "Use of Non-Canonical URL Paths in <script>Splunk SOAR</script>",
            "affected": [{"vendor": "Splunk", "product": "SOAR"}],
            "descriptions": [
                {"lang": "fr", "value": "Description en francais."},
                {"lang": "en-US", "value": "Vulnerabilities in <b>Splunk SOAR</b> allow auth bypass."},
            ],
            "metrics": [
                {"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH"}}
            ],
            "problemTypes": [
                {"descriptions": [{"cweId": "CWE-647", "description": "Non-Canonical URL Paths"}]}
            ],
        }
    },
}

SAMPLE_CVE_ADP_FALLBACK = {
    "cveMetadata": {
        "cveId": "CVE-2024-3094",
        "datePublished": "2024-03-29T17:00:00.000Z",
    },
    "containers": {
        "cna": {
            "descriptions": [{"lang": "en", "value": "Malicious code in XZ Utils."}],
        },
        "adp": [
            {
                "metrics": [{"cvssV3_1": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-506"}]}],
            }
        ],
    },
}


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run provider tests")
class CirclCveTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="circl_cve_test")
        self.requests = []

    def make_source(self, handler):
        def wrapped(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return handler(request)

        transport = httpx.MockTransport(wrapped)
        return CirclCveSource(
            storage=self.storage,
            base_url="https://vulnerability.circl.lu/api",
            transport=transport,
        )

    # ---- Strict 5-field CVE 5.0 extraction & fallbacks ---------------------
    def test_extract_strict_five_fields_and_adp_fallback(self):
        fields = extract_cve_fields(SAMPLE_CVE_5)
        self.assertEqual(set(fields.keys()), {"title", "summary", "severity", "cwe", "published_date"})
        self.assertIn("Splunk SOAR", fields["title"])
        self.assertIn("allow auth bypass", fields["summary"])       # picked en-US over fr
        self.assertEqual(fields["severity"], "8.8 (High)")
        self.assertEqual(fields["cwe"], "CWE-647")
        self.assertEqual(fields["published_date"], "2026-10-21T22:52:00.000Z")

        adp = extract_cve_fields(SAMPLE_CVE_ADP_FALLBACK)
        self.assertEqual(adp["title"], "CVE-2024-3094")            # fallback to cveId
        self.assertEqual(adp["severity"], "10.0 (Critical)")       # extracted from containers.adp
        self.assertEqual(adp["cwe"], "CWE-506")

    # ---- Lookup, normalization, cache-aside, schema ------------------------
    async def test_get_cve_normalizes_caches_and_stores_exact_schema(self):
        def handler(req: httpx.Request):
            if req.url.path == "/api/vulnerability/CVE-2026-76530":
                return httpx.Response(200, json=SAMPLE_CVE_5)
            return httpx.Response(404)

        src = self.make_source(handler)
        self.assertTrue(src.is_configured())

        # Lowercase input is normalized to uppercase
        fields = await src.get_cve("cve-2026-76530")
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(fields["severity"], "8.8 (High)")
        self.assertEqual(fields["cwe"], "CWE-647")

        # Verify MongoDB document schema
        stored = self.storage.get_provider_record("circl_cve", "cve", "CVE-2026-76530")
        self.assertIsNotNone(stored)
        self.assertEqual(stored["source"], "circl_cve")
        self.assertEqual(stored["record_type"], "cve")
        self.assertEqual(stored["external_id"], "CVE-2026-76530")
        self.assertEqual(stored["target_name"], "Splunk SOAR")
        self.assertEqual(stored["discovered_at"], "2026-10-21T22:52:00.000Z")
        self.assertEqual(stored["raw_payload"], SAMPLE_CVE_5)
        self.assertEqual(stored["ml_metadata"], {
            "ml_labels": ["CWE-647", "8.8 (High)"],
            "reviewed": False,
            "dataset_ready": True,
        })

        # Second lookup hits MongoDB cache (0 new HTTP requests)
        cached = await src.get_cve("CVE-2026-76530")
        self.assertEqual(cached, fields)
        self.assertEqual(len(self.requests), 1)

        # force_refresh hits CIRCL without creating duplicates
        await src.get_cve("CVE-2026-76530", force_refresh=True)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.storage.provider_records.count_documents({"source": "circl_cve"}), 1)

    async def test_404_returns_none_and_bad_cve_raises_value_error(self):
        src = self.make_source(lambda req: httpx.Response(404))
        self.assertIsNone(await src.get_cve("CVE-2099-99999"))
        with self.assertRaises(ValueError):
            await src.get_cve("not-a-cve")

    async def test_latest_and_paginated_feeds_and_http_error(self):
        def handler(req: httpx.Request):
            if req.url.path == "/api/vulnerability/last":
                return httpx.Response(200, json=[SAMPLE_CVE_5, SAMPLE_CVE_ADP_FALLBACK])
            if req.url.path == "/api/vulnerability/":
                return httpx.Response(200, json=[SAMPLE_CVE_ADP_FALLBACK])
            return httpx.Response(500)

        src = self.make_source(handler)
        latest = await src.get_latest_cves(limit=5)
        self.assertEqual(len(latest), 2)
        self.assertEqual(self.storage.provider_records.count_documents({"source": "circl_cve"}), 2)

        listed = await src.list_vulnerabilities(page=1, per_page=10)
        self.assertEqual(len(listed), 1)

        err_src = self.make_source(lambda req: httpx.Response(503))
        with self.assertRaises(SourceError):
            await err_src.get_cve("CVE-2025-11111")

    # ---- XSS escaping & Registry / API integration -------------------------
    def test_cards_escape_xss_while_raw_payload_stays_untouched(self):
        src = self.make_source(lambda req: httpx.Response(200, json=SAMPLE_CVE_5))
        cards = src.search("cve", "CVE-2026-76530")
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertIsInstance(card, ResultCard)
        self.assertEqual((card.source, card.category, card.risk_level), ("circl_cve", "exploit_cve", "HIGH"))
        self.assertEqual(card.data_types, ["CWE-647", "8.8 (High)"])
        self.assertNotIn("<script>", card.title)
        self.assertIn("&lt;script&gt;", card.title)
        self.assertNotIn("<b>", card.snippet)
        self.assertEqual(card.ref, "CVE-2026-76530")

        stored = self.storage.get_provider_record("circl_cve", "cve", "CVE-2026-76530")
        self.assertIn("<script>Splunk SOAR</script>", stored["raw_payload"]["containers"]["cna"]["title"])

    def test_registry_and_api_opt_in_integration(self):
        client = TestClient(create_app(store=self.storage, api_key="api-key"))
        sources = client.get("/sources", headers={"X-API-Key": "api-key"}).json()
        names = [s["name"] for s in sources]
        self.assertEqual(names[:6], ["local", "ransomware_live", "fireintel", "xposedornot", "threatfox", "circl_cve"])
        circl_info = next(s for s in sources if s["name"] == "circl_cve")
        self.assertTrue(circl_info["configured"])
        self.assertEqual(circl_info["accepts"], ["cve"])

        reg = Registry()
        reg.register(LocalSource(self.storage))
        reg.register(self.make_source(lambda req: httpx.Response(200, json=SAMPLE_CVE_ADP_FALLBACK)))
        client2 = TestClient(create_app(store=self.storage, api_key="api-key", registry=reg))

        # Default search -> local only
        res_def = client2.post("/search", json={"query": "cve-2024-3094"}, headers={"X-API-Key": "api-key"}).json()
        self.assertEqual([s["name"] for s in res_def["sources"]], ["local"])
        self.assertEqual(len(self.requests), 0)

        # Opt-in search -> CIRCL returns CRITICAL ResultCard
        res_opt = client2.post(
            "/search",
            json={"query": "cve-2024-3094", "sources": ["local", "circl_cve"]},
            headers={"X-API-Key": "api-key"},
        ).json()
        self.assertEqual(res_opt["type"], "cve")
        self.assertEqual(res_opt["value"], "CVE-2024-3094")
        self.assertEqual(res_opt["total"], 1)
        self.assertEqual(res_opt["results"][0]["source"], "circl_cve")
        self.assertEqual(res_opt["results"][0]["risk_level"], "CRITICAL")


if __name__ == "__main__":
    unittest.main()
