"""
External provider: XposedOrNot API (v1).

Plugs into CTIWatch's Search Registry as an opt-in external source ("xposedornot")
for public data breach exposure checks and company/domain breach catalog lookups:
  * Detailed Email Analytics:  GET /v1/breach-analytics?email={email}
  * Fast Email Check:          GET /v1/check-email/{email}
  * Breach Catalog / Domain:   GET /v1/breaches  and  GET /v1/breaches?domain={domain}

Public endpoints require NO API key (always configured).
Aggressive MongoDB cache-aside protects the strict 25 req/hour IP rate limit:
  * Email lookups are stored directly in `provider_records` as `breach_exposure`
    (external_id = email).
  * Catalog/domain breaches are stored directly as `breach_catalog`
    (external_id = breach_name, target_name = domain).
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

log = logging.getLogger(__name__)

SOURCE_NAME = "xposedornot"
DEFAULT_HTTP_TIMEOUT = 15.0
MAX_SEARCH_RESULTS = 20
VALID_RISK_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_ml_metadata() -> Dict[str, Any]:
    return {
        "ml_labels": [],
        "reviewed": False,
        "dataset_ready": True,
    }


def _encode_segment(name: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return quote(value.strip(), safe="")


def _parse_data_classes(value: Any) -> List[str]:
    """Normalize XposedOrNot exposed data classes (semicolon string or list) into clean names."""
    if isinstance(value, list):
        raw_items = [str(v).strip() for v in value if str(v).strip()]
    elif isinstance(value, str):
        raw_items = [part.strip() for part in value.replace(",", ";").split(";") if part.strip()]
    else:
        raw_items = []
    # Deduplicate while preserving order
    seen = set()
    result = []
    for item in raw_items:
        low = item.lower()
        if low not in seen:
            seen.add(low)
            result.append(low)
    return result


def _normalize_breach_item(item: Dict[str, Any]) -> Dict[str, Any]:
    """
    XposedOrNot uses slightly different field names between /v1/breach-analytics
    (breach, xposed_date, xposed_data, details) and /v1/breaches
    (breachID, breachedDate, exposedData, exposureDescription).
    Normalize both into one consistent dict for card rendering & storage metadata.
    """
    name = str(item.get("breach") or item.get("breachID") or item.get("name") or "").strip()
    domain = str(item.get("domain") or "").strip().lower()
    date_val = str(item.get("xposed_date") or item.get("breachedDate") or "").strip()
    data_classes = _parse_data_classes(item.get("xposed_data") or item.get("exposedData"))
    details = str(item.get("details") or item.get("exposureDescription") or "").strip()
    password_risk = str(item.get("password_risk") or item.get("passwordRisk") or "").strip().lower()
    references = str(item.get("references") or item.get("referenceURL") or "").strip()
    records = item.get("xposed_records")
    if records is None:
        records = item.get("exposedRecords")
    industry = str(item.get("industry") or "").strip()
    return {
        "name": name or domain or "unknown_breach",
        "domain": domain,
        "date": date_val,
        "data_classes": data_classes,
        "details": details,
        "password_risk": password_risk,
        "references": references,
        "records": records,
        "industry": industry,
    }


def _risk_level_for_breach(breach: Dict[str, Any], overall_risk: Optional[str] = None) -> str:
    pw_risk = (breach.get("password_risk") or "").lower()
    if pw_risk == "plaintext":
        return "CRITICAL"
    if pw_risk in ("easytocrack", "easy_to_crack"):
        return "HIGH"
    if overall_risk and overall_risk.upper() in VALID_RISK_LEVELS:
        return overall_risk.upper()
    if "passwords" in (breach.get("data_classes") or []):
        return "HIGH"
    return "MEDIUM"


def _extract_overall_risk(payload: Dict[str, Any]) -> Optional[str]:
    metrics = payload.get("BreachMetrics")
    if not isinstance(metrics, dict):
        return None
    risk_list = metrics.get("risk")
    if isinstance(risk_list, list) and risk_list and isinstance(risk_list[0], dict):
        label = str(risk_list[0].get("risk_label") or "").strip().upper()
        if label in VALID_RISK_LEVELS:
            return label
    return None


def _extract_catalog_items(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [i for i in payload if isinstance(i, dict)]
    if isinstance(payload, dict):
        for key in ("exposedBreaches", "ExposedBreaches", "breaches", "data"):
            val = payload.get(key)
            if isinstance(val, list):
                return [i for i in val if isinstance(i, dict)]
            if isinstance(val, dict) and isinstance(val.get("breaches_details"), list):
                return [i for i in val["breaches_details"] if isinstance(i, dict)]
    return []


class XposedOrNotSource(Source):
    """XposedOrNot API v1 provider with direct MongoDB cache-aside storage."""

    name = SOURCE_NAME
    description = "XposedOrNot API: public data breach exposure by email and company domain breach catalog"
    accepts = ("email", "domain")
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
        self.base_url = (base_url or config.XPOSEDORNOT_BASE_URL).rstrip("/")
        self.timeout = timeout
        self._transport = transport

    def _api_key(self) -> str:
        if self._api_key_override is not None:
            return self._api_key_override.strip()
        return (config.XPOSEDORNOT_API_KEY or "").strip()

    def is_configured(self) -> bool:
        """Public endpoints (breach-analytics, check-email, breaches) need no API key."""
        return True

    # ------------------------------------------------------------------
    # Async HTTP helper (httpx.AsyncClient only, never sync requests)
    # ------------------------------------------------------------------
    async def _get_json(self, path: str, *, allow_not_found: bool = True) -> Any:
        headers = {"Accept": "application/json", "User-Agent": "CTIWatch/1.0"}
        client_kwargs: Dict[str, Any] = {
            "base_url": self.base_url,
            "headers": headers,
            "timeout": self.timeout,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.get(path)
        except httpx.TimeoutException:
            raise SourceError("XposedOrNot request timed out")
        except httpx.HTTPError:
            raise SourceError("could not reach XposedOrNot")

        if response.status_code == 404 and allow_not_found:
            return None

        if response.status_code == 429:
            retry_after = (response.headers.get("Retry-After") or "").strip()
            if not retry_after:
                try:
                    err_body = response.json()
                    if isinstance(err_body, dict):
                        val = err_body.get("retry_after") or err_body.get("reset_time")
                        if val is not None:
                            retry_after = str(val).strip()
                except ValueError:
                    pass
            if retry_after:
                raise SourceError(f"XposedOrNot rate limit reached; retry after {retry_after}")
            raise SourceError("XposedOrNot rate limit reached (25 req/hour limit)")

        if response.status_code in (401, 403):
            raise SourceError("XposedOrNot rejected the request (auth/access error)")
        if response.status_code >= 400:
            raise SourceError(f"XposedOrNot returned HTTP {response.status_code}")

        try:
            return response.json()
        except ValueError:
            raise SourceError("XposedOrNot returned invalid JSON")

    # ------------------------------------------------------------------
    # Direct MongoDB cache-aside helpers & schema mapping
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
    def _build_exposure_doc(email: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        exposed = payload.get("ExposedBreaches")
        details_list = (
            exposed.get("breaches_details")
            if isinstance(exposed, dict) and isinstance(exposed.get("breaches_details"), list)
            else []
        )
        normalized = [_normalize_breach_item(b) for b in details_list if isinstance(b, dict)]
        dates = sorted((b["date"] for b in normalized if b["date"]), reverse=True)
        text_parts = [email]
        for b in normalized:
            text_parts.extend([b["name"], b["domain"], " ".join(b["data_classes"]), b["details"]])

        return {
            "source": SOURCE_NAME,
            "record_type": "breach_exposure",
            "external_id": email,
            "threat_actor": "unknown",
            "target_name": email,
            "country_code": "",
            "discovered_at": dates[0] if dates else "",
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(" ".join(p for p in text_parts if p)),
            "raw_payload": payload,
            "ml_metadata": _default_ml_metadata(),
        }

    @staticmethod
    def _build_catalog_doc(item: Dict[str, Any], fallback_domain: str = "") -> Dict[str, Any]:
        b = _normalize_breach_item(item)
        domain = b["domain"] or fallback_domain
        text_parts = [b["name"], domain, b["industry"], " ".join(b["data_classes"]), b["details"]]
        return {
            "source": SOURCE_NAME,
            "record_type": "breach_catalog",
            "external_id": b["name"],
            "threat_actor": "unknown",
            "target_name": domain,
            "country_code": "",
            "discovered_at": b["date"],
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(" ".join(p for p in text_parts if p)),
            "raw_payload": item,
            "ml_metadata": _default_ml_metadata(),
        }

    # ------------------------------------------------------------------
    # 1. Detailed Email Breach Analytics (Primary Email Search)
    # ------------------------------------------------------------------
    async def check_email_analytics(self, email: str, *, force_refresh: bool = False) -> Dict[str, Any]:
        """
        GET /v1/breach-analytics?email={email} with direct MongoDB cache-aside.
        Checks MongoDB first; returns the stored `breach_exposure` doc immediately on hit.
        Treats HTTP 404 or {"Error": "Not found"} cleanly as 0 breaches and caches it.
        """
        norm_email = str(email or "").strip().lower()
        encoded_email = _encode_segment("email", norm_email)

        if not force_refresh:
            cached = self._cache_get("breach_exposure", norm_email)
            if cached is not None:
                return cached

        payload = await self._get_json(f"/v1/breach-analytics?email={encoded_email}", allow_not_found=True)
        if payload is None or not isinstance(payload, dict) or payload.get("Error"):
            payload = {"BreachesSummary": {"site": ""}, "ExposedBreaches": {"breaches_details": []}}

        return self._cache_upsert(self._build_exposure_doc(norm_email, payload))

    # ------------------------------------------------------------------
    # 2. Fast Email Check (Lightweight Fallback)
    # ------------------------------------------------------------------
    async def check_email_fast(self, email: str) -> List[str]:
        """GET /v1/check-email/{email} -> returns a flat list of breach names (404 -> [])."""
        norm_email = str(email or "").strip().lower()
        encoded_email = _encode_segment("email", norm_email)

        payload = await self._get_json(f"/v1/check-email/{encoded_email}", allow_not_found=True)
        if not isinstance(payload, dict) or payload.get("Error"):
            return []
        breaches = payload.get("breaches")
        if isinstance(breaches, list) and breaches:
            first = breaches[0]
            if isinstance(first, list):
                return [str(b).strip() for b in first if str(b).strip()]
            return [str(b).strip() for b in breaches if str(b).strip()]
        return []

    # ------------------------------------------------------------------
    # 3. Breach Catalog Lookup (Company/Domain Check & Full Sync)
    # ------------------------------------------------------------------
    async def search_breaches_by_domain(
        self,
        domain: str,
        *,
        force_refresh: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        GET /v1/breaches?domain={domain} with MongoDB cache-aside.
        Checks locally cached/synced `breach_catalog` records by target_name first.
        """
        norm_domain = str(domain or "").strip().lower()
        encoded_domain = _encode_segment("domain", norm_domain)

        if not force_refresh and self.storage is not None:
            cached_list = self.storage.find_provider_records(
                SOURCE_NAME, "breach_catalog", target_name=norm_domain, limit=MAX_SEARCH_RESULTS
            )
            if cached_list:
                return cached_list

        payload = await self._get_json(f"/v1/breaches?domain={encoded_domain}", allow_not_found=True)
        if payload is None or (isinstance(payload, dict) and payload.get("Error")):
            return []

        items = _extract_catalog_items(payload)
        return [self._cache_upsert(self._build_catalog_doc(item, fallback_domain=norm_domain)) for item in items]

    async def sync_breach_catalog(self) -> int:
        """
        GET /v1/breaches -> sync the full breach catalog into MongoDB locally so
        future domain lookups run offline without hitting API rate limits.
        """
        payload = await self._get_json("/v1/breaches", allow_not_found=False)
        items = _extract_catalog_items(payload)
        count = 0
        for item in items:
            self._cache_upsert(self._build_catalog_doc(item))
            count += 1
        return count

    # ------------------------------------------------------------------
    # Unified Search Contract (SearchService bridge)
    # ------------------------------------------------------------------
    async def async_search(self, search_type: str, value: str) -> List[ResultCard]:
        if search_type == "email":
            doc = await self.check_email_analytics(value)
            return self._exposure_doc_to_cards(doc)[:MAX_SEARCH_RESULTS]
        if search_type == "domain":
            docs = await self.search_breaches_by_domain(value)
            return [self._catalog_doc_to_card(d) for d in docs[:MAX_SEARCH_RESULTS]]
        return []

    def search(self, search_type: str, value: str) -> List[ResultCard]:
        """Synchronous entry point invoked by SearchService inside a worker thread."""
        return asyncio.run(self.async_search(search_type, value))

    @classmethod
    def _breach_to_card(cls, raw_item: Dict[str, Any], overall_risk: Optional[str] = None) -> ResultCard:
        b = _normalize_breach_item(raw_item)
        title_raw = f"{b['name']} ({b['domain']})" if b["domain"] else b["name"]

        bits = []
        if b["details"]:
            bits.append(b["details"])
        if b["records"] is not None:
            bits.append(f"Records: {b['records']}")
        if b["password_risk"]:
            bits.append(f"Password risk: {b['password_risk']}")
        if b["references"]:
            bits.append(f"Ref: {b['references']}")

        explore_url = b["references"] if b["references"].lower().startswith(("http://", "https://")) else "https://xposedornot.com/xposed"

        return ResultCard(
            source=SOURCE_NAME,
            title=sanitize_for_html(title_raw),
            category="data_breach",
            risk_level=_risk_level_for_breach(b, overall_risk=overall_risk),
            date=b["date"] or None,
            data_types=b["data_classes"] or ["data_breach"],
            snippet=sanitize_for_html(" | ".join(bits)),
            ref=b["name"],
            url=explore_url,
        )

    @classmethod
    def _exposure_doc_to_cards(cls, doc: Dict[str, Any]) -> List[ResultCard]:
        raw = doc.get("raw_payload") if isinstance(doc.get("raw_payload"), dict) else {}
        exposed = raw.get("ExposedBreaches")
        details_list = (
            exposed.get("breaches_details")
            if isinstance(exposed, dict) and isinstance(exposed.get("breaches_details"), list)
            else []
        )
        overall_risk = _extract_overall_risk(raw)
        return [
            cls._breach_to_card(item, overall_risk=overall_risk)
            for item in details_list
            if isinstance(item, dict)
        ]

    @classmethod
    def _catalog_doc_to_card(cls, doc: Dict[str, Any]) -> ResultCard:
        raw = doc.get("raw_payload") if isinstance(doc.get("raw_payload"), dict) else {}
        return cls._breach_to_card(raw)
