"""
External provider: CIRCL Vulnerability-Lookup (CVE Search).

Plugs into CTIWatch's Search Registry as an opt-in external source ("circl_cve")
for free, unauthenticated CVE 5.0 lookups:
  * Lookup CVE by ID:    GET /vulnerability/{vulnerability_id}
  * Latest CVEs feed:    GET /vulnerability/last
  * Paginated list:      GET /vulnerability/

Extracts strictly five normalized fields (`title`, `summary`, `severity`, `cwe`,
`published_date`) from nested CVE 5.0 JSON while caching the full untouched
`raw_payload` in MongoDB `provider_records` (`source="circl_cve"`, `record_type="cve"`).
"""
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import httpx

from ctiwatch import config
from ctiwatch.cleaner import clean_text
from ctiwatch.search.models import ResultCard
from ctiwatch.search.sources import Source, SourceError, sanitize_for_html
from ctiwatch.storage import MongoStorage

log = logging.getLogger(__name__)

SOURCE_NAME = "circl_cve"
DEFAULT_HTTP_TIMEOUT = 15.0
MAX_SEARCH_RESULTS = 20
CVSS_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
VALID_RISK_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _metric_containers(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return CNA container first, followed by any ADP containers (e.g. CISA-ADP)."""
    containers = payload.get("containers")
    if not isinstance(containers, dict):
        return []
    out: List[Dict[str, Any]] = []
    if isinstance(containers.get("cna"), dict):
        out.append(containers["cna"])
    adp = containers.get("adp")
    if isinstance(adp, list):
        out.extend(item for item in adp if isinstance(item, dict))
    return out


def _extract_summary(cna: Dict[str, Any]) -> str:
    descriptions = cna.get("descriptions")
    if not isinstance(descriptions, list):
        return ""
    fallback = ""
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        val = str(item.get("value") or "").strip()
        if not val:
            continue
        if not fallback:
            fallback = val
        lang = str(item.get("lang") or "").strip().lower()
        if lang == "en" or lang.startswith("en-"):
            return val
    return fallback


def _extract_severity(payload: Dict[str, Any]) -> str:
    for container in _metric_containers(payload):
        metrics = container.get("metrics")
        if not isinstance(metrics, list):
            continue
        for metric in metrics:
            if not isinstance(metric, dict):
                continue
            for key in CVSS_KEYS:
                cvss = metric.get(key)
                if not isinstance(cvss, dict):
                    continue
                score = cvss.get("baseScore")
                rating = str(cvss.get("baseSeverity") or "").strip()
                if score is not None and rating:
                    return f"{score} ({rating.title()})"
                if score is not None:
                    return str(score)
                if rating:
                    return rating.title()
    return "Unknown"


def _extract_cwe(payload: Dict[str, Any]) -> str:
    fallback = ""
    for container in _metric_containers(payload):
        problem_types = container.get("problemTypes")
        if not isinstance(problem_types, list):
            continue
        for pt in problem_types:
            if not isinstance(pt, dict):
                continue
            descs = pt.get("descriptions")
            if not isinstance(descs, list):
                continue
            for desc in descs:
                if not isinstance(desc, dict):
                    continue
                cwe_id = str(desc.get("cweId") or "").strip()
                if not cwe_id:
                    continue
                if cwe_id.upper().startswith("CWE-"):
                    return cwe_id.upper()
                if not fallback:
                    fallback = cwe_id
    return fallback or "Unknown"


def _extract_target_name(payload: Dict[str, Any], cve_id: str) -> str:
    cna = (payload.get("containers") or {}).get("cna") if isinstance(payload.get("containers"), dict) else {}
    affected = cna.get("affected") if isinstance(cna, dict) else None
    if isinstance(affected, list) and affected and isinstance(affected[0], dict):
        vendor = str(affected[0].get("vendor") or "").strip()
        product = str(affected[0].get("product") or "").strip()
        parts = [p for p in (vendor, product) if p and p.lower() not in ("n/a", "unknown")]
        if parts:
            return " ".join(parts)
    return cve_id


def _risk_level_from_severity(severity: str) -> str:
    upper = (severity or "").upper()
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if level in upper:
            return level
    # Fallback by numeric score if baseSeverity text was absent (e.g. CVSS v2)
    try:
        score = float(upper.split()[0])
    except (IndexError, ValueError):
        return "MEDIUM"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def extract_cve_fields(payload: Dict[str, Any], fallback_cve_id: str = "") -> Dict[str, str]:
    """
    Extract strictly the 5 normalized fields from a CIRCL CVE 5.0 JSON object:
    title, summary, severity, cwe, published_date.
    """
    meta = payload.get("cveMetadata") if isinstance(payload.get("cveMetadata"), dict) else {}
    containers = payload.get("containers") if isinstance(payload.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}

    cve_id = str(meta.get("cveId") or payload.get("id") or fallback_cve_id).strip().upper()
    title = str(cna.get("title") or "").strip() or cve_id
    summary = _extract_summary(cna)
    severity = _extract_severity(payload)
    cwe = _extract_cwe(payload)
    published_date = str(meta.get("datePublished") or meta.get("dateUpdated") or "").strip()

    return {
        "title": title,
        "summary": summary,
        "severity": severity,
        "cwe": cwe,
        "published_date": published_date,
    }


class CirclCveSource(Source):
    """CIRCL Vulnerability-Lookup CVE provider with direct MongoDB cache-aside storage."""

    name = SOURCE_NAME
    description = "CIRCL Vulnerability-Lookup: official CVE 5.0 title, summary, CVSS severity, CWE, and publish date"
    accepts = ("cve",)
    external = True

    def __init__(
        self,
        storage=None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.storage = storage
        self.base_url = (base_url or config.CIRCL_CVE_BASE_URL).rstrip("/")
        self.timeout = timeout
        self._transport = transport

    def is_configured(self) -> bool:
        """Public read endpoints require no authentication."""
        return True

    # ------------------------------------------------------------------
    # Async HTTP helper (httpx.AsyncClient with follow_redirects=True)
    # ------------------------------------------------------------------
    async def _get_json(
        self,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        allow_not_found: bool = True,
    ) -> Any:
        headers = {"Accept": "application/json", "User-Agent": "CTIWatch/1.0"}
        client_kwargs: Dict[str, Any] = {
            "base_url": self.base_url,
            "headers": headers,
            "timeout": self.timeout,
            "follow_redirects": True,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.get(path, params=params)
        except httpx.TimeoutException:
            raise SourceError("CIRCL Vulnerability-Lookup request timed out")
        except httpx.HTTPError:
            raise SourceError("could not reach CIRCL Vulnerability-Lookup")

        if response.status_code == 404 and allow_not_found:
            return None
        if response.status_code == 429:
            retry_after = (response.headers.get("Retry-After") or "").strip()
            if retry_after:
                raise SourceError(f"CIRCL rate limit reached; retry after {retry_after}s")
            raise SourceError("CIRCL rate limit reached")
        if response.status_code >= 400:
            raise SourceError(f"CIRCL returned HTTP {response.status_code}")

        try:
            return response.json()
        except ValueError:
            raise SourceError("CIRCL returned invalid JSON")

    # ------------------------------------------------------------------
    # MongoDB cache-aside helpers & schema mapping
    # ------------------------------------------------------------------
    def _cache_get(self, cve_id: str) -> Optional[Dict[str, Any]]:
        if self.storage is None:
            return None
        return self.storage.get_provider_record(SOURCE_NAME, "cve", cve_id)

    def _cache_upsert(self, cve_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        fields = extract_cve_fields(payload, fallback_cve_id=cve_id)
        ml_labels = [lbl for lbl in (fields["cwe"], fields["severity"]) if lbl and lbl != "Unknown"]
        doc = {
            "source": SOURCE_NAME,
            "record_type": "cve",
            "external_id": cve_id,
            "threat_actor": "",
            "target_name": _extract_target_name(payload, cve_id),
            "country_code": "",
            "discovered_at": fields["published_date"],
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(
                f"{cve_id} {fields['title']} {fields['summary']} {fields['cwe']} {fields['severity']}"
            ),
            "raw_payload": payload,
            "ml_metadata": {
                "ml_labels": ml_labels,
                "reviewed": False,
                "dataset_ready": True,
            },
        }
        if self.storage is None:
            return doc
        return self.storage.upsert_provider_record(doc)

    # ------------------------------------------------------------------
    # 1. Lookup Specific CVE by ID (Primary Search, Cache-Aside)
    # ------------------------------------------------------------------
    async def get_cve(self, vulnerability_id: str, *, force_refresh: bool = False) -> Optional[Dict[str, str]]:
        """
        GET /vulnerability/{vulnerability_id} with MongoDB cache-aside.
        Returns strictly {title, summary, severity, cwe, published_date}, or None on 404.
        """
        cve_id = MongoStorage.normalize_cve(vulnerability_id)
        encoded = quote(cve_id, safe="")

        if not force_refresh:
            cached = self._cache_get(cve_id)
            if cached is not None and isinstance(cached.get("raw_payload"), dict):
                return extract_cve_fields(cached["raw_payload"], fallback_cve_id=cve_id)

        payload = await self._get_json(f"/vulnerability/{encoded}", allow_not_found=True)
        if payload is None:
            return None
        if not isinstance(payload, dict):
            raise SourceError("CIRCL returned an unexpected CVE payload")

        self._cache_upsert(cve_id, payload)
        return extract_cve_fields(payload, fallback_cve_id=cve_id)

    # ------------------------------------------------------------------
    # 2. Optional Feeds: Latest & Paginated Vulnerabilities
    # ------------------------------------------------------------------
    async def get_latest_cves(self, limit: int = MAX_SEARCH_RESULTS) -> List[Dict[str, str]]:
        """GET /vulnerability/last -> fetch, cache, and return normalized 5-field CVEs."""
        payload = await self._get_json("/vulnerability/last", allow_not_found=True)
        items = payload if isinstance(payload, list) else []
        results: List[Dict[str, str]] = []
        for item in items[: max(1, int(limit))]:
            if not isinstance(item, dict):
                continue
            meta = item.get("cveMetadata") if isinstance(item.get("cveMetadata"), dict) else {}
            raw_id = str(meta.get("cveId") or item.get("id") or "").strip().upper()
            if raw_id:
                self._cache_upsert(raw_id, item)
            results.append(extract_cve_fields(item, fallback_cve_id=raw_id))
        return results

    async def list_vulnerabilities(self, page: int = 1, per_page: int = MAX_SEARCH_RESULTS) -> List[Dict[str, str]]:
        """GET /vulnerability/ -> paginated CVE list."""
        params = {"page": max(1, int(page)), "per_page": min(max(1, int(per_page)), 100)}
        payload = await self._get_json("/vulnerability/", params=params, allow_not_found=True)
        items = payload if isinstance(payload, list) else (payload.get("data") if isinstance(payload, dict) else [])
        if not isinstance(items, list):
            return []
        return [extract_cve_fields(item) for item in items if isinstance(item, dict)]

    # ------------------------------------------------------------------
    # Unified Search Contract (SearchService bridge)
    # ------------------------------------------------------------------
    async def async_search(self, search_type: str, value: str) -> List[ResultCard]:
        if search_type != "cve":
            return []
        cve_id = MongoStorage.normalize_cve(value)
        fields = await self.get_cve(cve_id)
        if fields is None:
            return []
        return [self._fields_to_card(cve_id, fields)]

    def search(self, search_type: str, value: str) -> List[ResultCard]:
        """Synchronous entry point invoked by SearchService inside a worker thread."""
        return asyncio.run(self.async_search(search_type, value))

    @staticmethod
    def _fields_to_card(cve_id: str, fields: Dict[str, str]) -> ResultCard:
        data_types = [val for val in (fields["cwe"], fields["severity"]) if val and val != "Unknown"]
        return ResultCard(
            source=SOURCE_NAME,
            title=sanitize_for_html(fields["title"]),
            category="exploit_cve",
            risk_level=_risk_level_from_severity(fields["severity"]),
            date=fields["published_date"] or None,
            data_types=data_types or ["cve"],
            snippet=sanitize_for_html(fields["summary"]),
            ref=cve_id,
            url=f"https://vulnerability.circl.lu/vuln/{quote(cve_id, safe='')}",
        )
