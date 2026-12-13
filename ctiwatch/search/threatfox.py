"""
External provider: ThreatFox (abuse.ch).

Plugs into CTIWatch's Search Registry as an opt-in external source ("threatfox")
for malware & botnet IOC lookups and pre-labeled IOC collection:
  * Search IOC:         POST {"query": "search_ioc", "search_term": ..., "exact_match": ...}
  * Search File Hash:   POST {"query": "search_hash", "hash": ...}
  * Poll Recent IOCs:   POST {"query": "get_iocs", "days": 1..7}
  * Search by Malware:  POST {"query": "malwareinfo", "malware": ..., "limit": 1..1000}

Auth: header `Auth-Key: ${THREATFOX_AUTH_KEY}`.
All fetched IOCs are upserted directly into MongoDB `provider_records`
(`source="threatfox"`, `record_type="ioc"`, `external_id=str(item["id"])`).
"""
import asyncio
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from ctiwatch import config
from ctiwatch.cleaner import clean_text
from ctiwatch.dates import parse_date
from ctiwatch.search.models import ResultCard
from ctiwatch.search.sources import Source, SourceError, sanitize_for_html

log = logging.getLogger(__name__)

SOURCE_NAME = "threatfox"
DEFAULT_HTTP_TIMEOUT = 15.0
MAX_SEARCH_RESULTS = 20


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_threatfox_ts(value: Any) -> str:
    """Convert ThreatFox timestamps like '2026-12-10 10:15:00 UTC' to ISO-8601 UTC."""
    if not value:
        return ""
    text = str(value).strip()
    if text.upper().endswith(" UTC"):
        text = text[:-4].strip() + "+00:00"
    dt = parse_date(text)
    return dt.isoformat() if dt else str(value).strip()


def _risk_level_for_ioc(confidence: Any, threat_type: str) -> str:
    try:
        score = int(confidence)
    except (TypeError, ValueError):
        score = 0
    ttype = (threat_type or "").lower()
    if score >= 90 and ttype == "botnet_cc":
        return "CRITICAL"
    if score >= 75:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    return "LOW"


class ThreatFoxSource(Source):
    """ThreatFox (abuse.ch) IOC provider with direct MongoDB cache-aside upserts."""

    name = SOURCE_NAME
    description = "ThreatFox (abuse.ch): malware & botnet IOCs (IPs, domains, hashes, malware families)"
    accepts = ("ip", "domain", "hash", "text")
    external = True

    def __init__(
        self,
        storage=None,
        auth_key: Optional[str] = None,
        api_url: Optional[str] = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.storage = storage
        self._auth_key_override = auth_key
        self.api_url = (api_url or config.THREATFOX_API_URL).strip()
        self.timeout = timeout
        self._transport = transport

    def _auth_key(self) -> str:
        if self._auth_key_override is not None:
            return self._auth_key_override.strip()
        return (config.THREATFOX_AUTH_KEY or "").strip()

    def is_configured(self) -> bool:
        return bool(self._auth_key())

    # ------------------------------------------------------------------
    # Async HTTP helper (POST JSON with Auth-Key header)
    # ------------------------------------------------------------------
    async def _post_query(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        key = self._auth_key()
        if not key:
            raise SourceError("ThreatFox Auth-Key is not configured")

        headers = {"Auth-Key": key, "Accept": "application/json"}
        client_kwargs: Dict[str, Any] = {
            "headers": headers,
            "timeout": self.timeout,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.post(self.api_url, json=payload)
        except httpx.TimeoutException:
            raise SourceError("ThreatFox request timed out")
        except httpx.HTTPError:
            raise SourceError("could not reach ThreatFox")

        if response.status_code in (401, 403):
            raise SourceError("ThreatFox rejected the Auth-Key")
        if response.status_code == 429:
            retry_after = (response.headers.get("Retry-After") or "").strip()
            if retry_after:
                raise SourceError(f"ThreatFox rate limit reached; retry after {retry_after}s")
            raise SourceError("ThreatFox rate limit reached")
        if response.status_code >= 400:
            raise SourceError(f"ThreatFox returned HTTP {response.status_code}")

        try:
            body = response.json()
        except ValueError:
            raise SourceError("ThreatFox returned invalid JSON")

        if not isinstance(body, dict):
            raise SourceError("ThreatFox returned an unexpected response")

        status = str(body.get("query_status") or "").strip().lower()
        if status == "no_result":
            return []
        if status != "ok":
            raise SourceError(f"ThreatFox query failed ({status or 'unknown_status'})")

        data = body.get("data")
        if not isinstance(data, list):
            return []
        return [item for item in data if isinstance(item, dict)]

    # ------------------------------------------------------------------
    # MongoDB schema mapping & upsert helper
    # ------------------------------------------------------------------
    def _cache_upsert(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        if self.storage is None:
            return doc
        return self.storage.upsert_provider_record(doc)

    @staticmethod
    def _build_ioc_doc(item: Dict[str, Any], extra_terms: str = "") -> Dict[str, Any]:
        raw_id = item.get("id")
        if raw_id is not None and str(raw_id).strip():
            external_id = str(raw_id).strip()
        else:
            basis = f"{item.get('ioc')}|{item.get('malware_printable')}|{item.get('first_seen')}"
            external_id = hashlib.md5(basis.encode("utf-8")).hexdigest()

        ioc_val = str(item.get("ioc") or "").strip()
        ioc_type = str(item.get("ioc_type") or "").strip()
        threat_type = str(item.get("threat_type") or "").strip()
        malware = str(item.get("malware_printable") or item.get("malware") or "unknown").strip() or "unknown"
        confidence = item.get("confidence_level")
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        tag_text = " ".join(str(t) for t in tags if t)

        ml_labels = [lbl for lbl in (ioc_type, threat_type, malware) if lbl]
        text_parts = [ioc_val, malware, threat_type, ioc_type, tag_text, str(item.get("comment") or ""), extra_terms]

        return {
            "source": SOURCE_NAME,
            "record_type": "ioc",
            "external_id": external_id,
            "threat_actor": malware,
            "target_name": ioc_val,
            "country_code": "",
            "discovered_at": _parse_threatfox_ts(item.get("first_seen")),
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(" ".join(p for p in text_parts if p)),
            "raw_payload": item,
            "ml_metadata": {
                "ml_labels": ml_labels,
                "confidence": confidence,
                "reviewed": False,
                "dataset_ready": True,
            },
        }

    # ------------------------------------------------------------------
    # 1. Search IOC (search_ioc)
    # ------------------------------------------------------------------
    async def search_ioc(
        self,
        search_term: str,
        *,
        exact_match: bool = False,
        force_refresh: bool = False,
    ) -> List[Dict[str, Any]]:
        """POST {"query": "search_ioc", ...} with MongoDB cache-aside."""
        term = str(search_term or "").strip()
        if not term:
            raise ValueError("search_term must be a non-empty string")

        if not force_refresh and self.storage is not None:
            if exact_match:
                cached = self.storage.find_provider_records(
                    SOURCE_NAME, "ioc", target_name=term, limit=MAX_SEARCH_RESULTS
                )
            else:
                cached = self.storage.search_provider_records(
                    SOURCE_NAME, "ioc", term, field="target_name", limit=MAX_SEARCH_RESULTS
                )
            if cached:
                return cached

        items = await self._post_query({
            "query": "search_ioc",
            "search_term": term,
            "exact_match": bool(exact_match),
        })
        return [self._cache_upsert(self._build_ioc_doc(item)) for item in items]

    # ------------------------------------------------------------------
    # 2. Search by File Hash (search_hash)
    # ------------------------------------------------------------------
    async def search_hash(self, file_hash: str, *, force_refresh: bool = False) -> List[Dict[str, Any]]:
        """POST {"query": "search_hash", "hash": ...} with MongoDB cache-aside."""
        h = str(file_hash or "").strip().lower()
        if not h:
            raise ValueError("file_hash must be a non-empty string")

        if not force_refresh and self.storage is not None:
            cached = self.storage.search_provider_records(
                SOURCE_NAME, "ioc", h, field="searchable_text", limit=MAX_SEARCH_RESULTS
            )
            if cached:
                return cached

        items = await self._post_query({"query": "search_hash", "hash": h})
        # Include the queried hash in searchable_text so subsequent cache lookups match it.
        return [self._cache_upsert(self._build_ioc_doc(item, extra_terms=h)) for item in items]

    # ------------------------------------------------------------------
    # 3. Poll Recent IOCs (get_iocs)
    # ------------------------------------------------------------------
    async def get_recent_iocs(self, days: int = 3) -> List[Dict[str, Any]]:
        """POST {"query": "get_iocs", "days": 1..7} -> sync recent confirmed IOCs into MongoDB."""
        days = min(max(1, int(days)), 7)
        items = await self._post_query({"query": "get_iocs", "days": days})
        return [self._cache_upsert(self._build_ioc_doc(item)) for item in items]

    # ------------------------------------------------------------------
    # 4. Search by Malware Family (malwareinfo)
    # ------------------------------------------------------------------
    async def search_malware(
        self,
        malware: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
    ) -> List[Dict[str, Any]]:
        """POST {"query": "malwareinfo", "malware": ..., "limit": 1..1000} with MongoDB cache-aside."""
        name = str(malware or "").strip()
        if not name:
            raise ValueError("malware must be a non-empty string")
        limit = min(max(1, int(limit)), 1000)

        if not force_refresh and self.storage is not None:
            cached = self.storage.search_provider_records(
                SOURCE_NAME, "ioc", name, field="threat_actor", limit=min(limit, MAX_SEARCH_RESULTS)
            )
            if cached:
                return cached

        items = await self._post_query({"query": "malwareinfo", "malware": name, "limit": limit})
        return [self._cache_upsert(self._build_ioc_doc(item)) for item in items]

    # ------------------------------------------------------------------
    # Unified Search Contract (SearchService bridge)
    # ------------------------------------------------------------------
    async def async_search(self, search_type: str, value: str) -> List[ResultCard]:
        if search_type in ("ip", "domain"):
            docs = await self.search_ioc(value, exact_match=False)
        elif search_type == "hash":
            # ThreatFox search_hash accepts MD5 (32) and SHA-256 (64); fall back to search_ioc for SHA-1.
            if len(value) in (32, 64):
                docs = await self.search_hash(value)
            else:
                docs = await self.search_ioc(value, exact_match=False)
        elif search_type == "text":
            docs = await self.search_malware(value, limit=MAX_SEARCH_RESULTS)
        else:
            return []
        return [self._to_card(doc) for doc in docs[:MAX_SEARCH_RESULTS]]

    def search(self, search_type: str, value: str) -> List[ResultCard]:
        """Synchronous entry point invoked by SearchService inside a worker thread."""
        return asyncio.run(self.async_search(search_type, value))

    @staticmethod
    def _to_card(doc: Dict[str, Any]) -> ResultCard:
        raw = doc.get("raw_payload") if isinstance(doc.get("raw_payload"), dict) else {}
        ioc_val = str(raw.get("ioc") or doc.get("target_name") or "").strip()
        malware = str(raw.get("malware_printable") or doc.get("threat_actor") or "unknown").strip()
        threat_type = str(raw.get("threat_type") or "malware_ioc").strip()
        ioc_type = str(raw.get("ioc_type") or "").strip()
        confidence = raw.get("confidence_level")

        title = sanitize_for_html(f"{malware}: {ioc_val}" if ioc_val else malware)

        bits = [f"Threat: {threat_type}"]
        if ioc_type:
            bits.append(f"Type: {ioc_type}")
        if confidence is not None:
            bits.append(f"Confidence: {confidence}%")
        if raw.get("comment"):
            bits.append(f"Comment: {raw['comment']}")
        if raw.get("reference"):
            bits.append(f"Ref: {raw['reference']}")

        data_types = []
        if ioc_type:
            data_types.append(ioc_type)
        for tag in raw.get("tags") or []:
            t = str(tag).strip()
            if t and t not in data_types:
                data_types.append(t)

        ref_id = doc.get("external_id")
        explore_url = str(raw.get("reference") or "").strip()
        if not explore_url.lower().startswith(("http://", "https://")) and ref_id:
            explore_url = f"https://threatfox.abuse.ch/ioc/{ref_id}/"

        return ResultCard(
            source=SOURCE_NAME,
            title=title,
            category=threat_type,
            risk_level=_risk_level_for_ioc(confidence, threat_type),
            date=doc.get("discovered_at") or doc.get("fetched_at"),
            data_types=data_types or ["ioc"],
            snippet=sanitize_for_html(" | ".join(bits)),
            ref=ref_id,
            url=explore_url or None,
        )
