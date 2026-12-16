"""Tests for the synchronous DarkWebCollector (mocked httpx + mongomock, no Tor needed)."""
import tempfile
import unittest
from pathlib import Path

import httpx

try:
    import mongomock
except ImportError:
    mongomock = None

from ctiwatch import config
from ctiwatch.collectors.darkweb import (
    DarkWebCollector,
    MAX_PAGE_BYTES,
    check_tor_proxy,
    extract_posts_from_html,
    extract_text_from_html,
    fetch_onion_page,
    is_onion_url,
    page_to_record,
    split_into_chunks,
)
from ctiwatch.pipeline import Pipeline
from ctiwatch.storage import MongoStorage

ONION_A = "http://lockbitleakblogexample1234567890abcdefghijklmnopqrstuvwx.onion/"
ONION_B = "http://darkpasteboardexample1234567890abcdefghijklmnopqrstuvwxy.onion/latest"
ONION_DOWN = "http://offlineexample1234567890abcdefghijklmnopqrstuvwxyz1234.onion/"
PROXY = "socks5h://127.0.0.1:9050"

SAMPLE_HTML = """<!doctype html>
<html>
<head>
  <title>LockBit Leak Notice</title>
  <style>body { color: red; }</style>
  <script>alert('ignore me')</script>
</head>
<body>
  <h1>New ransomware victim</h1>
  <p>Exploit for CVE-2024-3094 and database dump leaked by victim@example.com.</p>
</body>
</html>"""


class DarkWebHelperTests(unittest.TestCase):
    def test_is_onion_url_allows_only_http_onion(self):
        self.assertTrue(is_onion_url(ONION_A))
        self.assertTrue(is_onion_url("https://example123.onion/posts"))
        for bad in ("https://example.com", "http://.onion", "ftp://abc.onion", "javascript:alert(1)", "", None):
            self.assertFalse(is_onion_url(bad), bad)

    def test_check_tor_proxy_requires_socks5h(self):
        self.assertEqual(check_tor_proxy(PROXY), PROXY)
        for bad in ("socks5://127.0.0.1:9050", "http://127.0.0.1:8080", "", None):
            with self.assertRaises(ValueError):
                check_tor_proxy(bad)

    def test_extract_text_from_html_strips_scripts_and_styles(self):
        title, text = extract_text_from_html(SAMPLE_HTML)
        self.assertEqual(title, "LockBit Leak Notice")
        self.assertIn("CVE-2024-3094", text)
        self.assertNotIn("alert", text)
        self.assertNotIn("color: red", text)

    def test_fetch_blocks_binary_downloads_and_redirects_and_caps_size(self):
        zip_t = httpx.MockTransport(lambda req: httpx.Response(200, headers={"content-type": "application/zip"}, content=b"PK"))
        with self.assertRaises(ValueError):
            fetch_onion_page(ONION_A, PROXY, transport=zip_t)

        redir_t = httpx.MockTransport(lambda req: httpx.Response(302, headers={"location": "https://clearnet.example"}))
        with self.assertRaises(RuntimeError):
            fetch_onion_page(ONION_A, PROXY, transport=redir_t)

        huge = b"A" * (MAX_PAGE_BYTES + 10000)
        huge_t = httpx.MockTransport(lambda req: httpx.Response(200, headers={"content-type": "text/plain"}, content=huge))
        _, text = fetch_onion_page(ONION_A, PROXY, transport=huge_t)
        self.assertEqual(len(text), MAX_PAGE_BYTES)

    def test_page_to_record_shape_and_empty_handling(self):
        self.assertIsNone(page_to_record(ONION_A, "", "   "))
        rec = page_to_record(ONION_A, "Title", "Body text")
        self.assertEqual(rec["source"], "darkweb")
        self.assertTrue(rec["channel"].endswith(".onion"))
        self.assertEqual(rec["files"], [])
        self.assertIn("Title", rec["message_raw"])

    def test_extract_posts_splits_victim_cards_and_chunks_long_text(self):
        multi_html = """<html><head><title>Leak Blog</title></head><body>
          <nav>Home About Contact FAQ</nav>
          <ul><li>Intro bullet point that should not steal slots when cards exist on the page.</li></ul>
          <div class="pane pane-leaked">
            <div class="card leaked">
              <div class="meta">Port machinery · China</div>
              <div class="vname">ZPMC (port machinery and terminal engineering)</div>
              <div class="cardfoot">
                <a href="/files/zpmc.com.zip">Download leak (.zip)</a>
                <a href="/files/zpmc.com.torrent">Download leak (.torrent)</a>
              </div>
            </div>
            <div class="card leaked">
              <div class="meta">Shipping · Taiwan</div>
              <div class="vname">T.S. Lines (intra-Asia container shipping)</div>
              <div class="cardfoot">
                <a href="/files/tslines.com.csv">Download sample (.csv)</a>
              </div>
            </div>
          </div>
        </body></html>"""
        title, posts = extract_posts_from_html(multi_html)
        self.assertEqual(title, "Leak Blog")
        self.assertEqual(len(posts), 2)
        self.assertIn("ZPMC", posts[0]["text"])
        self.assertEqual([f["filename"] for f in posts[0]["files"]], ["zpmc.com.zip", "zpmc.com.torrent"])
        self.assertIn("T.S. Lines", posts[1]["text"])
        self.assertEqual([f["filename"] for f in posts[1]["files"]], ["tslines.com.csv"])
        self.assertNotIn("Home About", posts[0]["text"])

        chunks = split_into_chunks("word " * 500, max_chars=200)
        self.assertGreater(len(chunks), 5)
        self.assertTrue(all(len(c) <= 200 for c in chunks))

    def test_load_onion_urls_ignores_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "onion_urls.txt"
            p.write_text("# comment\n\n  http://abc1234.onion/  \n# http://skip.onion/\n", encoding="utf-8")
            self.assertEqual(config.load_onion_urls(p), ["http://abc1234.onion/"])


@unittest.skipIf(mongomock is None, "pip install mongomock to run MongoDB darkweb tests")
class DarkWebCollectorPipelineTests(unittest.TestCase):
    def setUp(self):
        self.storage = MongoStorage(client=mongomock.MongoClient(), db_name="dw_test")
        self.pipeline = Pipeline(self.storage)

    def test_run_once_fetches_in_parallel_isolates_errors_and_feeds_pipeline(self):
        def handler(req: httpx.Request):
            url = str(req.url)
            if url == ONION_A:
                return httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"}, text=SAMPLE_HTML)
            if url == ONION_B:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/plain"},
                    text="Fresh credential leak combo passwords dump 10000 accounts",
                )
            raise httpx.ConnectError("onion unreachable")

        collector = DarkWebCollector(
            self.pipeline,
            self.storage,
            urls=[ONION_A, ONION_B, ONION_DOWN, "https://clearnet.example.com"],
            proxy=PROXY,
            max_workers=2,
            transport=httpx.MockTransport(handler),
        )

        summary = collector.run_once()
        self.assertEqual(summary, {"fetched": 2, "saved": 2, "failed": 1})
        self.assertEqual(self.storage.raw.count_documents({"source": "darkweb"}), 2)
        self.assertEqual(self.storage.processed.count_documents({"source": "darkweb"}), 2)

        # Verify Pipeline extracted CVE + email IOCs, flat ioc_values, and safe signal tags
        by_cve = self.storage.find_by_cve("CVE-2024-3094")
        self.assertEqual(by_cve["total"], 1)
        item = by_cve["items"][0]
        self.assertEqual(item["source"], "darkweb")
        self.assertIn("CVE-2024-3094", item["ioc_values"])
        self.assertIn("exploit_cve", item["signals"])
        self.assertIn("ransomware", item["signals"])

        # Re-running on unchanged pages must NOT create duplicate threats
        collector.run_once()
        self.assertEqual(self.storage.processed.count_documents({"source": "darkweb"}), 2)

    def test_multi_victim_page_saves_separate_threat_per_victim_with_signals_and_file_domains(self):
        multi_html = """<html><head><title>Ransomware Blog</title></head><body>
          <div class="pane pane-leaked">
            <div class="card leaked">
              Alpha Tech Corp proprietary source code and confidential blueprints leaked
              <a href="/dl/alpha-corp.com.zip">Download (.zip)</a>
            </div>
            <div class="card leaked">
              Beta Finance credit card BIN dumps and bank logs leaked
              <a href="/dl/betafinance.org.csv">Download (.csv)</a>
            </div>
          </div>
        </body></html>"""
        hits = []

        def handler(req: httpx.Request):
            hits.append(str(req.url))
            return httpx.Response(200, headers={"content-type": "text/html"}, text=multi_html)

        collector = DarkWebCollector(
            self.pipeline,
            self.storage,
            urls=[ONION_A, ONION_A + "#leaked"],     # same URL with #fragment -> fetched only once
            proxy=PROXY,
            transport=httpx.MockTransport(handler),
        )
        summary = collector.run_once()
        self.assertEqual(len(hits), 1)
        self.assertEqual(summary, {"fetched": 1, "saved": 2, "failed": 0})
        self.assertEqual(self.storage.processed.count_documents({"source": "darkweb"}), 2)

        alpha = self.storage.search_text("alpha")["items"][0]
        beta = self.storage.search_text("beta")["items"][0]
        self.assertIn("intellectual_property", alpha["signals"])
        self.assertIn("financial_bin_cards", beta["signals"])
        self.assertEqual([f["filename"] for f in alpha["files"]], ["alpha-corp.com.zip"])
        self.assertIn("alpha-corp.com", alpha["ioc_values"])
        self.assertIn("betafinance.org", beta["ioc_values"])

    def test_countdown_odometer_digits_are_collapsed(self):
        from ctiwatch.collectors.darkweb import collapse_countdown_noise
        raw = "Company #380 pending exposure 84 83 82 81 80 79 01 00 h 51 50 49 48 47 00 m 30 29 28 27 26 00 s until exposure"
        cleaned = collapse_countdown_noise(raw)
        self.assertEqual(cleaned, "Company #380 pending exposure 84h 51m 30s until exposure")


if __name__ == "__main__":
    unittest.main()
