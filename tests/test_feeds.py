"""Tests for multi-source RSS cyber news and GET /feeds/recent (mocked httpx + mongomock)."""
import unittest
from datetime import datetime, timezone

import httpx

try:
    import mongomock
    from fastapi.testclient import TestClient
    from ctiwatch.api.app import create_app
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

from ctiwatch.feeds import fetch_cyber_news, get_dashboard_feeds, parse_rss
from ctiwatch.storage import MongoStorage

SAMPLE_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>The Hacker News</title>
    <item>
      <title>Critical &lt;script&gt;alert(1)&lt;/script&gt; Zero-Day Patched</title>
      <link>https://thehackernews.com/2026/12/zero-day.html</link>
      <description>&lt;p&gt;Attackers actively exploiting a &lt;b&gt;remote code execution&lt;/b&gt; bug.&lt;/p&gt;</description>
      <pubDate>Sat, 12 Dec 2026 10:00:00 GMT</pubDate>
    </item>
    <item>
      <title>Evil JS Link Should Be Dropped</title>
      <link>javascript:alert(1)</link>
      <description>Should be ignored</description>
      <pubDate>Sat, 12 Dec 2026 09:00:00 GMT</pubDate>
    </item>
  </channel>
</rss>"""

SAMPLE_ATOM = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>CISA Advisories</title>
  <entry>
    <title>CISA Adds New Vulnerability to KEV</title>
    <link href="https://www.cisa.gov/news-events/alerts/2026/12/12/kev"/>
    <summary>Federal agencies must patch before the deadline.</summary>
    <published>2026-12-12T12:00:00Z</published>
  </entry>
</feed>"""


class RssParserTests(unittest.TestCase):
    def test_parses_rss_strips_html_and_blocks_javascript_links(self):
        items = parse_rss(SAMPLE_RSS, "The Hacker News")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["source_name"], "The Hacker News")
        self.assertEqual(items[0]["link"], "https://thehackernews.com/2026/12/zero-day.html")
        self.assertNotIn("<b>", items[0]["summary"])
        self.assertEqual(items[0]["published"], "2026-12-12T10:00:00+00:00")

    def test_parses_atom_and_handles_invalid_xml(self):
        items = parse_rss(SAMPLE_ATOM, "CISA Advisories")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["source_name"], "CISA Advisories")
        self.assertEqual(parse_rss("<not-valid-xml", "Broken"), [])


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run feed tests")
class CyberNewsAndFeedsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="feeds_test")
        self.calls = 0

    def _mock_transport(self):
        def handler(req: httpx.Request):
            self.calls += 1
            if "thn" in str(req.url):
                return httpx.Response(200, text=SAMPLE_RSS)
            if "cisa" in str(req.url):
                return httpx.Response(200, text=SAMPLE_ATOM)
            return httpx.Response(503)           # simulate one broken feed

        return httpx.MockTransport(handler)

    async def test_multi_feed_fetch_isolates_failures_and_caches_within_ttl(self):
        feeds = [
            ("The Hacker News", "https://example.test/thn"),
            ("CISA Advisories", "https://example.test/cisa"),
            ("Down Feed", "https://example.test/down"),
        ]
        articles = await fetch_cyber_news(
            storage=self.storage,
            ttl_minutes=30,
            feeds=feeds,
            transport=self._mock_transport(),
        )
        self.assertEqual(len(articles), 2)
        self.assertEqual(self.calls, 3)
        # Newest first: CISA (12:00) before THN (10:00)
        self.assertEqual(articles[0]["source"], "CISA Advisories")
        self.assertNotIn("<script>", articles[1]["title"])

        # Second call within 30 minutes -> hits MongoDB cache (0 new HTTP calls)
        cached = await fetch_cyber_news(
            storage=self.storage,
            ttl_minutes=30,
            feeds=feeds,
            transport=self._mock_transport(),
        )
        self.assertEqual(len(cached), 2)
        self.assertEqual(self.calls, 3)

        # force_refresh=True re-fetches without duplicating MongoDB docs
        await fetch_cyber_news(
            storage=self.storage,
            force_refresh=True,
            feeds=feeds,
            transport=self._mock_transport(),
        )
        self.assertEqual(self.calls, 6)
        self.assertEqual(self.storage.provider_records.count_documents({"source": "cyber_news"}), 2)

    def test_dashboard_feeds_and_api_route(self):
        now = datetime.now(timezone.utc).isoformat()
        self.storage.upsert_provider_record({
            "source": "ransomware_live", "record_type": "victim_claim", "external_id": "v1",
            "threat_actor": "lockbit3", "target_name": "Acme Corp", "country_code": "US",
            "discovered_at": now, "fetched_at": now, "raw_payload": {},
        })
        self.storage.upsert_provider_record({
            "source": "circl_cve", "record_type": "cve", "external_id": "CVE-2026-1234",
            "target_name": "Demo", "discovered_at": now, "fetched_at": now,
            "raw_payload": {
                "cveMetadata": {"cveId": "CVE-2026-1234", "datePublished": now},
                "containers": {"cna": {"title": "Demo Bug", "descriptions": [{"lang": "en", "value": "Test"}]}},
            },
        })
        self.storage.upsert_provider_record({
            "source": "threatfox", "record_type": "ioc", "external_id": "99",
            "threat_actor": "RedLine", "target_name": "203.0.113.5:443", "discovered_at": now, "fetched_at": now,
            "raw_payload": {"ioc_type": "ip:port", "threat_type": "botnet_cc", "confidence_level": 90},
        })
        self.storage.upsert_provider_record({
            "source": "cyber_news", "record_type": "news_article", "external_id": "n1",
            "target_name": "BleepingComputer", "discovered_at": now, "fetched_at": now,
            "raw_payload": {"source_name": "BleepingComputer", "title": "Headline", "summary": "Short", "link": "https://bleepingcomputer.com/x"},
        })

        data = get_dashboard_feeds(self.storage, limit=5)
        self.assertEqual(len(data["ransomware_leaks"]), 1)
        self.assertEqual(len(data["latest_cves"]), 1)
        self.assertEqual(len(data["c2_iocs"]), 1)
        self.assertEqual(len(data["news"]), 1)

        # Route requires X-API-Key and returns all 4 feed lists
        client = TestClient(create_app(store=self.storage, api_key="k"))
        self.assertEqual(client.get("/feeds/recent").status_code, 401)
        resp = client.get("/feeds/recent", headers={"X-API-Key": "k"})
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["ransomware_leaks"][0]["actor"], "lockbit3")
        self.assertEqual(body["latest_cves"][0]["cve_id"], "CVE-2026-1234")
        self.assertEqual(body["c2_iocs"][0]["malware"], "RedLine")
        self.assertEqual(body["news"][0]["source"], "BleepingComputer")


if __name__ == "__main__":
    unittest.main()
