"""Tests for the API (simulated MongoDB + FastAPI's test client). Needs: pip install fastapi httpx mongomock"""
import unittest
from datetime import datetime, timedelta, timezone

try:
    import mongomock
    from fastapi.testclient import TestClient
    from ctiwatch.api.app import create_app
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

from ctiwatch.storage import MongoStorage

NOW = datetime.now(timezone.utc)
KEY = "test-key-123"
H = {"X-API-Key": KEY}


def threat(fp, category="data_breach", risk="MEDIUM", score=40, days_ago=1.0, channel="chan", cves=()):
    return {
        "fingerprint": fp, "channel": channel, "message_id": abs(hash(fp)) % 100000, "source": "telegram",
        "collected_at": (NOW - timedelta(days=days_ago)).replace(microsecond=0).isoformat(),
        "message_raw": "RAW text", "message_clean": "clean text", "category": category, "confidence": 0.8,
        "risk_level": risk, "risk_score": score, "risk_reasons": ["because"], "ioc_summary": {},
        "rejected_candidates": [{"x": 1}], "files": [], "processed_at": NOW.isoformat(),
        "iocs": [{"type": "cve", "value": c, "confidence": "high", "flags": []} for c in cves],
    }


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock to run API tests")
class ApiTests(unittest.TestCase):
    def setUp(self):
        store = MongoStorage(client=mongomock.MongoClient(), db_name="api")
        for t in [threat("a", "credential_leak", "HIGH", 62, 0.2),
                  threat("b", "data_breach", "MEDIUM", 40, 2),
                  threat("c", "exploit_cve", "MEDIUM", 35, 5, cves=["CVE-2024-3094"])]:
            store.save_processed(t)
        self.client = TestClient(create_app(store=store, api_key=KEY))

    # ---- access ----------------------------------------------------------------------------
    def test_health_is_open(self):
        r = self.client.get("/health")
        self.assertEqual((r.status_code, r.json()), (200, {"status": "ok"}))

    def test_every_data_route_needs_the_key(self):
        for path in ("/threats", "/threats/a", "/leaks/latest", "/cve/CVE-2024-3094", "/stats"):
            self.assertEqual(self.client.get(path).status_code, 401, path)
            self.assertEqual(self.client.get(path, headers={"X-API-Key": "wrong"}).status_code, 401, path)
            self.assertEqual(self.client.get(path, headers=H).status_code, 200, path)

    def test_server_without_a_key_refuses_everything(self):
        store = MongoStorage(client=mongomock.MongoClient(), db_name="nokey")
        client = TestClient(create_app(store=store, api_key=""))
        self.assertEqual(client.get("/threats", headers=H).status_code, 503)

    # ---- /threats ------------------------------------------------------------------------------
    def test_list_and_filters(self):
        r = self.client.get("/threats", headers=H).json()
        self.assertEqual((r["total"], [i["id"] for i in r["items"]]), (3, ["a", "b", "c"]))
        self.assertEqual([i["id"] for i in self.client.get("/threats?risk_level=high", headers=H).json()["items"]], ["a"])
        self.assertEqual(self.client.get("/threats?category=exploit_cve", headers=H).json()["total"], 1)
        self.assertEqual(self.client.get("/threats?days=3", headers=H).json()["total"], 2)
        self.assertEqual(self.client.get("/threats?source=telegram", headers=H).json()["total"], 3)
        self.assertEqual(self.client.get("/threats?source=darkweb", headers=H).json()["total"], 0)
        self.assertEqual(self.client.get("/threats?q=clean", headers=H).json()["total"], 3)
        self.assertEqual(self.client.get("/threats?q=nonexistent", headers=H).json()["total"], 0)
        self.assertEqual([i["id"] for i in self.client.get("/threats?sort=risk", headers=H).json()["items"]][0], "a")

    def test_pagination(self):
        r = self.client.get("/threats?page=2&page_size=2", headers=H).json()
        self.assertEqual((r["total"], r["pages"], len(r["items"])), (3, 2, 1))

    def test_bad_parameters_are_rejected_with_422(self):
        for q in ("sort=random", "source=invalid", "page=0", "page_size=101", "days=0", "days=abc", "page=x"):
            self.assertEqual(self.client.get("/threats?" + q, headers=H).status_code, 422, q)

    def test_list_items_hide_internal_fields(self):
        item = self.client.get("/threats", headers=H).json()["items"][0]
        for hidden in ("_id", "message_keys", "collected_at_dt", "message_raw", "rejected_candidates"):
            self.assertNotIn(hidden, item)

    # ---- detail --------------------------------------------------------------------------------------
    def test_threat_detail_and_404(self):
        r = self.client.get("/threats/a", headers=H)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["id"], "a")
        self.assertIn("message_raw", r.json())
        self.assertEqual(self.client.get("/threats/nope", headers=H).status_code, 404)
        self.assertEqual(self.client.get("/threats/" + "x" * 100, headers=H).status_code, 422)

    def test_live_ai_classify_sandbox_is_read_only_and_explainable(self):
        self.assertEqual(self.client.post("/ai/classify", json={"text": "hello"}).status_code, 401)
        r = self.client.post(
            "/ai/classify",
            json={"text": "CVE-2026-105133 improper authentication vulnerability allows remote attacker"},
            headers=H,
        )
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["category"], "exploit_cve")
        self.assertIn("probabilities", body)
        self.assertIn("top_features", body)
        self.assertTrue(any(i["type"] == "cve" for i in body["iocs"]))
        # Never writes to MongoDB (total threats stays 3)
        self.assertEqual(self.client.get("/threats", headers=H).json()["total"], 3)

    # ---- leaks, cve, stats -------------------------------------------------------------------------------
    def test_latest_leaks(self):
        r = self.client.get("/leaks/latest", headers=H).json()
        self.assertEqual([i["id"] for i in r["items"]], ["a", "b"])
        self.assertEqual(self.client.get("/leaks/latest?limit=1", headers=H).json()["items"][0]["id"], "a")
        self.assertEqual(self.client.get("/leaks/latest?limit=0", headers=H).status_code, 422)

    def test_cve(self):
        r = self.client.get("/cve/cve-2024-3094", headers=H).json()
        self.assertEqual((r["cve"], r["total"], r["items"][0]["id"]), ("CVE-2024-3094", 1, "c"))
        self.assertEqual(self.client.get("/cve/CVE-2020-0001", headers=H).json()["total"], 0)
        bad = self.client.get("/cve/banana", headers=H)
        self.assertEqual(bad.status_code, 422)
        self.assertIn("CVE", bad.json()["detail"])

    def test_stats(self):
        r = self.client.get("/stats", headers=H).json()
        self.assertEqual(r["total_threats"], 3)
        self.assertEqual(r["by_risk_level"]["HIGH"], 1)
        self.assertEqual(len(r["per_day"]), 7)
        self.assertEqual(len(self.client.get("/stats?days=30", headers=H).json()["per_day"]), 30)
        self.assertEqual(self.client.get("/stats?days=91", headers=H).status_code, 422)

    # ---- documentation page ---------------------------------------------------------------------------------
    def test_docs_page_and_key_button_exist(self):
        self.assertEqual(self.client.get("/docs").status_code, 200)
        schema = self.client.get("/openapi.json").json()
        self.assertIn("APIKeyHeader", schema["components"]["securitySchemes"])


@unittest.skipUnless(AVAILABLE, "pip install fastapi httpx mongomock")
class FileBackendTests(unittest.TestCase):
    def test_file_backend_gives_a_clear_503(self):
        import tempfile
        from pathlib import Path
        from ctiwatch.storage import Storage
        with tempfile.TemporaryDirectory() as tmp:
            client = TestClient(create_app(store=Storage(Path(tmp)), api_key=KEY))
            r = client.get("/threats", headers=H)
            self.assertEqual(r.status_code, 503)
            self.assertIn("STORAGE_BACKEND=mongo", r.json()["detail"])


if __name__ == "__main__":
    unittest.main()
