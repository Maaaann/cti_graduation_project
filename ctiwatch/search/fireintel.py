"""
External provider: FireIntel API (v2.0.0).

Plugs into CTIWatch's Search Registry as an opt-in external source ("fireintel")
for InfoStealer log and breach exposure lookups:
  * Health check:   GET  /health               (0 credits, no auth)
  * Search:         POST /search               (1 credit on cache miss, 0 on cache hit)
  * Log drill-down: GET  /search/log/{logId}   (on-demand, cache-aside)

Safety & credit rules:
  * External & opt-in only: never auto-polled in background loops.
  * Permanent MongoDB cache-aside keyed by SHA-256(type:query), so repeat searches
    cost 0 credits while raw searched emails are never stored in the cache key.
  * Sensitive fields (passwords, hashes, cookies, credit cards, SSNs, wallets) are
    stripped before storing or returning; only safe metadata and data-type names are kept.
  * Restricted/stolen-file endpoints (/files/*, /cookies/*, /ccard) are intentionally omitted.
"""
import asyncio
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

import httpx

from ctiwatch import config
from ctiwatch.cleaner import clean_text
from ctiwatch.dates import parse_date
from ctiwatch.search.models import ResultCard
from ctiwatch.search.sources import Source, SourceError, sanitize_for_html

log = logging.getLogger(__name__)

SOURCE_NAME = "fireintel"
DEFAULT_HTTP_TIMEOUT = 35.0
MAX_SEARCH_RESULTS = 20

# Safe FireIntel search types (excludes password / filecontent / file / country).
ALLOWED_FIREINTEL_TYPES = (
    "email",
    "emaildomain",
    "url",
    "username",
    "ip",
    "stealer_family",
    "sourcedb",
    "logid",
)

# CTIWatch unified search type -> FireIntel POST /search type
_CTIWATCH_TO_FIREINTEL = {
    "email": "email",
    "domain": "emaildomain",
    "username": "username",
    "ip": "ip",
}

# Secret / financial / PII fields that must never be stored or exposed.
_REDACTED_KEYS = frozenset({
    "password",
    "passwords",
    "hashed_password",
    "salt",
    "cookies",
    "credit_card",
    "credit_cards",
    "card_number",
    "cvv",
    "ssn",
    "cpf",
    "bankaccount",
    "wallet_crypto",
    "crypto_wallets",
    "wallet_addresses",
})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso_timestamp(value: Any) -> str:
    if not value:
        return ""
    dt = parse_date(value)
    return dt.isoformat() if dt else str(value).strip()


def _default_ml_metadata() -> Dict[str, Any]:
    return {
        "ml_labels": [],
        "reviewed": False,
        "dataset_ready": False,
        "is_masked_free_tier": True,
    }


def _encode_segment(name: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return quote(value.strip(), safe="")


def _scrub_sensitive(obj: Any) -> Tuple[Any, List[str]]:
    """
    Return (safe_copy, redacted_field_names).
    Removes passwords, hashes, cookies, credit cards, SSNs, and crypto wallets
    recursively so secret values never reach MongoDB or the API.
    """
    found: set = set()

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            clean_dict = {}
            for k, v in node.items():
                key_lower = str(k).lower()
                if key_lower in _REDACTED_KEYS:
                    if v not in (None, "", [], {}):
                        found.add(key_lower)
                    continue
                clean_dict[k] = walk(v)
            return clean_dict
        if isinstance(node, list):
            return [walk(item) for item in node]
        return node

    return walk(obj), sorted(found)


def _extract_target_name(item: Dict[str, Any]) -> str:
    """Derive target_name from email_domain, email address domain, or URL host."""
    email_domain = str(item.get("email_domain") or item.get("emaildomain") or "").strip().lower()
    if email_domain:
        return email_domain

    email = str(item.get("email") or "").strip()
    if "@" in email:
        domain = email.rsplit("@", 1)[-1].strip().lower()
        if domain:
            return domain

    url = str(item.get("url") or "").strip()
    if url:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        if parsed.hostname:
            return parsed.hostname.lower()

    return str(item.get("database") or item.get("source_db") or "").strip()


def _detect_record_type(item: Dict[str, Any]) -> str:
    """Classify a FireIntel item as 'stealer_log' or 'breach_record'."""
    source_db = str(item.get("source_db") or item.get("sourcedb") or "").lower()
    if item.get("stealer_family") or "stealer" in source_db or item.get("machine_info"):
        return "stealer_log"
    if item.get("docid") or item.get("database") or "breach" in source_db:
        return "breach_record"
    return "stealer_log"


def _deterministic_external_id(item: Dict[str, Any], fallback_id: Optional[str] = None) -> str:
    """
    Use log_id / docid when complete and unmasked.
    On Free Tier, IDs may be masked (containing '*'), so fall back to a
    deterministic hash to prevent distinct records from colliding in MongoDB.
    """
    for candidate in (item.get("log_id"), item.get("docid"), fallback_id):
        val = str(candidate or "").strip()
        if val and "*" not in val:
            return val
    basis = "|".join(
        str(item.get(k) or "")
        for k in ("log_id", "docid", "email", "username", "url", "stealer_family", "source_db", "date_added")
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:32]


def _search_cache_key(fireintel_type: str, query: str, page: int, page_size: int) -> str:
    """One-way SHA-256 cache key so searched emails are never stored in plaintext."""
    raw_key = f"{fireintel_type}:{query.strip().lower()}:p{page}:s{page_size}"
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class FireIntelSource(Source):
    """FireIntel API v2.0.0 provider with permanent MongoDB cache-aside credit protection."""

    name = SOURCE_NAME
    description = "FireIntel API: InfoStealer log and breach exposure lookup (opt-in, credit-cached)"
    accepts = ("email", "domain", "username", "ip")
    external = True

    def __init__(
        self,
        storage=None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.storage = storage
        self._api_key_override = api_key
        self.base_url = (base_url or config.FIREINTEL_BASE_URL).rstrip("/")
        self.timeout = timeout
        self._transport = transport

    def _api_key(self) -> str:
        if self._api_key_override is not None:
            return self._api_key_override.strip()
        return (config.FIREINTEL_API_KEY or "").strip()

    def is_configured(self) -> bool:
        return bool(self._api_key())

    # ------------------------------------------------------------------
    # Async HTTP helper (httpx.AsyncClient only, never sync requests)
    # ------------------------------------------------------------------
    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        require_auth: bool = True,
    ) -> Any:
        headers: Dict[str, str] = {"Accept": "application/json"}
        if require_auth:
            key = self._api_key()
            if not key:
                raise SourceError("FireIntel API key is not configured")
            headers["X-API-Key"] = key

        client_kwargs: Dict[str, Any] = {
            "base_url": self.base_url,
            "headers": headers,
            "timeout": self.timeout,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.request(method, path, json=json_body)
        except httpx.TimeoutException:
            raise SourceError("FireIntel request timed out")
        except httpx.HTTPError:
            raise SourceError("could not reach FireIntel")

        if response.status_code == 402:
            raise SourceError("FireIntel credits exhausted (HTTP 402)")
        if response.status_code == 403:
            raise SourceError("FireIntel feature is restricted on the current tier (HTTP 403)")
        if response.status_code == 401:
            raise SourceError("FireIntel rejected the API key")
        if response.status_code == 400:
            raise SourceError("FireIntel rejected the search parameters (HTTP 400)")
        if response.status_code == 404:
            raise SourceError("requested record was not found on FireIntel")
        if response.status_code == 429:
            retry_after = (response.headers.get("Retry-After") or "").strip()
            if retry_after:
                raise SourceError(f"FireIntel rate limit reached; retry after {retry_after}s")
            raise SourceError("FireIntel rate limit reached")
        if response.status_code >= 400:
            raise SourceError(f"FireIntel returned HTTP {response.status_code}")

        try:
            return response.json()
        except ValueError:
            raise SourceError("FireIntel returned invalid JSON")

    # ------------------------------------------------------------------
    # Cache-aside helpers & MongoDB schema mapping
    # ------------------------------------------------------------------
    def _cache_get(self, record_type: str, external_id: str) -> Optional[Dict[str, Any]]:
        if self.storage is None:
            return None
        return self.storage.get_provider_record(SOURCE_NAME, record_type, external_id)

    def _cache_upsert(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        if self.storage is None:
            return doc
        return self.storage.upsert_provider_record(doc)

    @staticmethod
    def _build_record_doc(
        item: Dict[str, Any],
        *,
        record_type: Optional[str] = None,
        fallback_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        safe_payload, redacted_fields = _scrub_sensitive(item)
        if redacted_fields and isinstance(safe_payload, dict):
            safe_payload["_redacted_fields"] = redacted_fields

        rtype = record_type or _detect_record_type(item)
        ext_id = _deterministic_external_id(item, fallback_id=fallback_id)
        actor = str(
            item.get("stealer_family")
            or (item.get("stealer") if isinstance(item.get("stealer"), str) else "")
            or (item.get("machine_info") or {}).get("log_stealer")
            or "unknown"
        ).strip() or "unknown"
        target = _extract_target_name(item)
        country = str(
            item.get("country")
            or (item.get("machine_info") or {}).get("country")
            or ""
        ).strip().upper()
        discovered_at = _iso_timestamp(item.get("date_added") or item.get("@timestamp") or item.get("date"))

        machine = item.get("machine_info") if isinstance(item.get("machine_info"), dict) else {}
        text_parts = [
            actor,
            target,
            str(item.get("source_db") or item.get("database") or ""),
            str(item.get("url") or ""),
            str(item.get("email") or ""),
            str(item.get("username") or ""),
            str(machine.get("computer_name") or ""),
        ]
        return {
            "source": SOURCE_NAME,
            "record_type": rtype,
            "external_id": ext_id,
            "threat_actor": actor,
            "target_name": target,
            "country_code": country,
            "discovered_at": discovered_at,
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(" ".join(p for p in text_parts if p)),
            "raw_payload": safe_payload,
            "ml_metadata": _default_ml_metadata(),
        }

    # ------------------------------------------------------------------
    # 1. Health Check (0 Credits, No Auth)
    # ------------------------------------------------------------------
    async def health_check(self) -> Dict[str, Any]:
        """GET /health -> server status without authentication or credit cost."""
        return await self._request_json("GET", "/health", require_auth=False)

    # ------------------------------------------------------------------
    # 2. Primary Search (POST /search) — 1 Credit on cache miss, 0 on hit
    # ------------------------------------------------------------------
    async def search_records(
        self,
        fireintel_type: str,
        query: str,
        *,
        page: int = 1,
        page_size: int = MAX_SEARCH_RESULTS,
        force_refresh: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        POST /search with permanent MongoDB cache-aside keyed by SHA-256(type:query).
        Repeat searches return cached records immediately and spend 0 credits.
        """
        ftype = (fireintel_type or "").strip().lower()
        if ftype not in ALLOWED_FIREINTEL_TYPES:
            raise ValueError(f"FireIntel search type must be one of: {', '.join(ALLOWED_FIREINTEL_TYPES)}")
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query must be a non-empty string")
        page = max(1, int(page))
        page_size = min(max(1, int(page_size)), 100)

        cache_key = _search_cache_key(ftype, query, page, page_size)
        if not force_refresh:
            cached_index = self._cache_get("search_cache", cache_key)
            if cached_index is not None:
                refs = (cached_index.get("raw_payload") or {}).get("refs") or []
                restored = []
                for ref in refs:
                    rec = self._cache_get(ref["record_type"], ref["external_id"])
                    if rec is not None:
                        restored.append(rec)
                return restored

        body = {
            "type": ftype,
            "query": query.strip(),
            "page": page,
            "pageSize": page_size,
            "wildcard": False,
            "regex": False,
            "full_log": False,
        }
        payload = await self._request_json("POST", "/search", json_body=body, require_auth=True)
        data = payload.get("data") if isinstance(payload, dict) else {}
        raw_results = data.get("results") if isinstance(data, dict) else []
        if not isinstance(raw_results, list):
            raw_results = []

        stored_docs: List[Dict[str, Any]] = []
        refs: List[Dict[str, str]] = []
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            doc = self._cache_upsert(self._build_record_doc(item))
            stored_docs.append(doc)
            refs.append({"record_type": doc["record_type"], "external_id": doc["external_id"]})

        # Store hashed cache index (never stores the raw searched email/query)
        self._cache_upsert({
            "source": SOURCE_NAME,
            "record_type": "search_cache",
            "external_id": cache_key,
            "threat_actor": "",
            "target_name": "",
            "country_code": "",
            "discovered_at": "",
            "fetched_at": _utc_now_iso(),
            "searchable_text": "",
            "raw_payload": {"search_type": ftype, "count": len(refs), "refs": refs},
            "ml_metadata": _default_ml_metadata(),
        })
        return stored_docs

    # ------------------------------------------------------------------
    # 3. Log Drill-Down (GET /search/log/{logId}) — On-Demand, Cache-Aside
    # ------------------------------------------------------------------
    async def get_log(self, log_id: str, *, force_refresh: bool = False) -> Dict[str, Any]:
        """
        GET /search/log/{logId} with MongoDB cache-aside.
        Retrieves machine_info and stealer metadata while scrubbing secrets.
        """
        lid = str(log_id or "").strip()
        encoded_id = _encode_segment("log_id", lid)

        if not force_refresh:
            cached = self._cache_get("stealer_log", lid)
            if cached is not None and (cached.get("raw_payload") or {}).get("_detail_fetched"):
                return cached

        payload = await self._request_json("GET", f"/search/log/{encoded_id}", require_auth=True)
        data = payload.get("data") if isinstance(payload, dict) and isinstance(payload.get("data"), dict) else payload
        if not isinstance(data, dict):
            raise SourceError("FireIntel returned an unexpected log payload")

        doc = self._build_record_doc(data, record_type="stealer_log", fallback_id=lid)
        if isinstance(doc["raw_payload"], dict):
            doc["raw_payload"]["_detail_fetched"] = True
        return self._cache_upsert(doc)

    # ------------------------------------------------------------------
    # Unified Search Contract (SearchService bridge)
    # ------------------------------------------------------------------
    async def async_search(self, search_type: str, value: str) -> List[ResultCard]:
        fireintel_type = _CTIWATCH_TO_FIREINTEL.get(search_type)
        if not fireintel_type:
            return []
        records = await self.search_records(fireintel_type, value, page=1, page_size=MAX_SEARCH_RESULTS)
        return [self._to_card(rec) for rec in records[:MAX_SEARCH_RESULTS]]

    def search(self, search_type: str, value: str) -> List[ResultCard]:
        """Synchronous entry point invoked by SearchService inside a worker thread."""
        return asyncio.run(self.async_search(search_type, value))

    @staticmethod
    def _to_card(record: Dict[str, Any]) -> ResultCard:
        raw = record.get("raw_payload") if isinstance(record.get("raw_payload"), dict) else {}
        actor = record.get("threat_actor") or "unknown"
        target = record.get("target_name") or "exposure"
        rtype = record.get("record_type") or "stealer_log"

        label = "Stealer log" if rtype == "stealer_log" else "Breach record"
        title = sanitize_for_html(f"{label} ({actor}) - {target}")

        bits = []
        if raw.get("source_db"):
            bits.append(f"Source: {raw['source_db']}")
        if raw.get("email"):
            bits.append(f"Email: {raw['email']}")
        if raw.get("username"):
            bits.append(f"Username: {raw['username']}")
        if raw.get("url"):
            bits.append(f"URL: {raw['url']}")
        machine = raw.get("machine_info") if isinstance(raw.get("machine_info"), dict) else {}
        if machine.get("computer_name"):
            bits.append(f"Host: {machine['computer_name']}")
        if raw.get("other_fields"):
            bits.append(f"Details: {raw['other_fields']}")

        data_types = [rtype]
        if raw.get("email"):
            data_types.append("email")
        if raw.get("url"):
            data_types.append("url")
        if raw.get("username"):
            data_types.append("username")
        for redacted in raw.get("_redacted_fields") or []:
            if redacted not in data_types:
                data_types.append(redacted)

        return ResultCard(
            source=SOURCE_NAME,
            title=title,
            category="credential_leak",
            risk_level="HIGH",
            date=record.get("discovered_at") or record.get("fetched_at"),
            data_types=data_types,
            snippet=sanitize_for_html(" | ".join(bits)),
            ref=record.get("external_id"),
        )
