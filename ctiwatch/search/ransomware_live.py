"""
External provider: Ransomware.live (API PRO).

Plugs into CTIWatch's Search Registry as an opt-in external source ("ransomware_live")
and provides async httpx methods for fetching & caching:
  * Victims:       /victims/recent, /victims/search, /victim/{victim_id}
  * Negotiations:  /negotiations, /negotiations/{group}, /negotiations/{group}/{chat_id}
  * Ransom notes:  /ransomnotes, /ransomnotes/{group}, /ransomnotes/{group}/{note_name}
  * Group IOCs:    /iocs, /iocs/{group}, /groups, /group/{groupname}
  * Health check:  /validate

All fetched records are upserted into MongoDB (`provider_records`) with a deterministic
composite key (source + record_type + external_id), untouched `raw_payload`, and
`ml_metadata` ready for offline ML dataset extraction.
"""
import asyncio
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import httpx

from ctiwatch import config
from ctiwatch.cleaner import clean_text
from ctiwatch.dates import parse_date
from ctiwatch.search.models import ResultCard
from ctiwatch.search.sources import Source, SourceError, sanitize_for_html

log = logging.getLogger(__name__)

SOURCE_NAME = "ransomware_live"
DEFAULT_HTTP_TIMEOUT = 30.0
MAX_SEARCH_RESULTS = 20
VALID_RECENT_ORDERS = ("discovered", "attacked")


def _encode_segment(name: str, value: str) -> str:
    """Validate and URL-encode a single path parameter (spaces, '#', '!', '/' -> %XX)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return quote(value.strip(), safe="")


def _iso_timestamp(value: Any) -> str:
    """Convert provider timestamps into ISO-8601 UTC strings when parseable."""
    if not value:
        return ""
    dt = parse_date(value)
    return dt.isoformat() if dt else str(value).strip()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_ml_metadata() -> Dict[str, Any]:
    return {
        "ml_labels": [],
        "reviewed": False,
        "dataset_ready": True,
    }


def _extract_items(payload: Any, list_keys: tuple) -> List[Dict[str, Any]]:
    """Ransomware.live endpoints may return a raw list or a dict wrapping a list."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in list_keys:
            items = payload.get(key)
            if isinstance(items, list):
                return [item for item in items if isinstance(item, dict)]
    return []


def _collect_strings(obj: Any) -> List[str]:
    """Flatten nested JSON payloads into text fragments for searchable_text."""
    parts: List[str] = []
    if isinstance(obj, str):
        if obj.strip():
            parts.append(obj.strip())
    elif isinstance(obj, dict):
        for val in obj.values():
            parts.extend(_collect_strings(val))
    elif isinstance(obj, list):
        for item in obj:
            parts.extend(_collect_strings(item))
    return parts


class RansomwareLiveSource(Source):
    """Ransomware.live Pro API provider with MongoDB cache-aside upserts."""

    name = SOURCE_NAME
    description = "Ransomware.live Pro API: ransomware victim claims, negotiations, ransom notes, and group IOCs"
    accepts = ("domain", "text")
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
        self.base_url = (base_url or config.RANSOMWARE_LIVE_BASE_URL).rstrip("/")
        self.timeout = timeout
        self._transport = transport

    def _api_key(self) -> str:
        if self._api_key_override is not None:
            return self._api_key_override.strip()
        return (config.RANSOMWARE_LIVE_API_KEY or "").strip()

    def is_configured(self) -> bool:
        return bool(self._api_key())

    # ------------------------------------------------------------------
    # Async HTTP transport (httpx.AsyncClient only, never sync requests)
    # ------------------------------------------------------------------
    async def _get_json(self, path: str, params: Optional[Dict[str, str]] = None,
                        allow_not_found: bool = False) -> Any:
        key = self._api_key()
        if not key:
            raise SourceError("Ransomware.live API key is not configured")

        # Auth header is strictly case-sensitive per Ransomware.live API PRO docs.
        # Short connect timeout (6s) + 1 retry recovers cleanly from intermittent TCP SYN drops.
        headers = {"X-API-KEY": key, "Accept": "application/json"}
        timeout_cfg = httpx.Timeout(
            connect=min(6.0, float(self.timeout)),
            read=float(self.timeout),
            write=10.0,
            pool=10.0,
        )
        client_kwargs: Dict[str, Any] = {
            "base_url": self.base_url,
            "headers": headers,
            "timeout": timeout_cfg,
            "follow_redirects": True,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        response = None
        last_exc: Optional[Exception] = None
        for attempt in range(2):
            try:
                async with httpx.AsyncClient(**client_kwargs) as client:
                    response = await client.get(path, params=params)
                break
            except (httpx.TimeoutException, httpx.ConnectError) as exc:
                last_exc = exc
                if attempt == 0:
                    if self._transport is None:
                        await asyncio.sleep(0.3)
                    continue
                if isinstance(exc, httpx.TimeoutException):
                    raise SourceError("Ransomware.live request timed out")
                raise SourceError("could not reach Ransomware.live")
            except httpx.HTTPError:
                raise SourceError("could not reach Ransomware.live")

        if response is None:
            if isinstance(last_exc, httpx.TimeoutException):
                raise SourceError("Ransomware.live request timed out")
            raise SourceError("could not reach Ransomware.live")

        if response.status_code == 429:
            retry_after = (response.headers.get("Retry-After") or "").strip()
            if retry_after:
                raise SourceError(f"Ransomware.live rate limit reached; retry after {retry_after}s")
            raise SourceError("Ransomware.live rate limit reached")
        if response.status_code in (401, 403):
            raise SourceError("Ransomware.live rejected the API key")
        if response.status_code == 404:
            if allow_not_found:
                return None
            raise SourceError("requested record was not found on Ransomware.live")
        if response.status_code >= 400:
            raise SourceError(f"Ransomware.live returned HTTP {response.status_code}")

        try:
            return response.json()
        except ValueError:
            raise SourceError("Ransomware.live returned invalid JSON")

    # ------------------------------------------------------------------
    # Cache-aside helpers & schema normalization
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
    def _build_victim_doc(item: Dict[str, Any], fallback_id: Optional[str] = None) -> Dict[str, Any]:
        group = str(item.get("group_name") or item.get("group") or "").strip()
        target = str(item.get("post_title") or item.get("victim") or "").strip()
        raw_id = item.get("id")
        if raw_id is not None and str(raw_id).strip():
            external_id = str(raw_id).strip()
        elif fallback_id and fallback_id.strip():
            external_id = fallback_id.strip()
        else:
            basis = f"{group}|{target}|{item.get('discovered') or item.get('attackdate') or ''}"
            external_id = hashlib.md5(basis.encode("utf-8")).hexdigest()

        discovered_at = _iso_timestamp(
            item.get("discovered") or item.get("attackdate") or item.get("published")
        )
        text_parts = [
            group,
            target,
            str(item.get("website") or ""),
            str(item.get("country") or ""),
            str(item.get("activity") or ""),
            str(item.get("description") or ""),
        ]
        return {
            "source": SOURCE_NAME,
            "record_type": "victim_claim",
            "external_id": external_id,
            "threat_actor": group,
            "target_name": target,
            "country_code": str(item.get("country") or "").strip().upper(),
            "discovered_at": discovered_at,
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(" ".join(p for p in text_parts if p)),
            "raw_payload": item,
            "ml_metadata": _default_ml_metadata(),
        }

    @staticmethod
    def _build_negotiation_doc(group: str, chat_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        actor = str(payload.get("group") or group).strip()
        messages = payload.get("messages") if isinstance(payload.get("messages"), list) else []
        first_ts = ""
        msg_texts: List[str] = []
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            if not first_ts and msg.get("timestamp"):
                first_ts = _iso_timestamp(msg["timestamp"])
            if msg.get("content"):
                msg_texts.append(str(msg["content"]))

        ransom_info = payload.get("ransom_info") if isinstance(payload.get("ransom_info"), dict) else {}
        text_parts = [
            actor,
            chat_id,
            str(ransom_info.get("initial_demand") or ""),
            str(ransom_info.get("negotiated_price") or ""),
            *msg_texts,
        ]
        return {
            "source": SOURCE_NAME,
            "record_type": "negotiation_chat",
            "external_id": f"{group.strip()}/{chat_id.strip()}",
            "threat_actor": actor,
            "target_name": "",
            "country_code": "",
            "discovered_at": first_ts,
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(" ".join(p for p in text_parts if p)),
            "raw_payload": payload,
            "ml_metadata": _default_ml_metadata(),
        }

    @staticmethod
    def _build_ransomnote_doc(group: str, note_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        actor = str(payload.get("group") or group).strip()
        content = str(payload.get("content") or "")
        return {
            "source": SOURCE_NAME,
            "record_type": "ransom_note",
            "external_id": f"{group.strip()}/{note_name.strip()}",
            "threat_actor": actor,
            "target_name": "",
            "country_code": "",
            "discovered_at": "",
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(f"{actor} {note_name} {content}"),
            "raw_payload": payload,
            "ml_metadata": _default_ml_metadata(),
        }

    @staticmethod
    def _build_ioc_doc(group: str, payload: Any) -> Dict[str, Any]:
        actor = group.strip()
        if isinstance(payload, dict) and payload.get("group"):
            actor = str(payload["group"]).strip()
        fragments = [actor, *_collect_strings(payload)]
        return {
            "source": SOURCE_NAME,
            "record_type": "ioc",
            "external_id": group.strip(),
            "threat_actor": actor,
            "target_name": "",
            "country_code": "",
            "discovered_at": "",
            "fetched_at": _utc_now_iso(),
            "searchable_text": clean_text(" ".join(fragments)),
            "raw_payload": payload,
            "ml_metadata": _default_ml_metadata(),
        }

    # ------------------------------------------------------------------
    # 1. API Key Health Check
    # ------------------------------------------------------------------
    async def validate_key(self) -> Dict[str, Any]:
        """GET /validate -> verifies the configured X-API-KEY."""
        return await self._get_json("/validate")

    # ------------------------------------------------------------------
    # 2. Victims (Live Feed & Search)
    # ------------------------------------------------------------------
    async def get_recent_victims(self, order: str = "discovered") -> List[Dict[str, Any]]:
        """GET /victims/recent?order=discovered|attacked -> fetch & upsert latest enriched victims."""
        clean_order = str(order or "discovered").strip().lower()
        if clean_order not in VALID_RECENT_ORDERS:
            raise ValueError(f"order must be one of: {', '.join(VALID_RECENT_ORDERS)}")
        payload = await self._get_json("/victims/recent", params={"order": clean_order})
        items = _extract_items(payload, ("victims", "data", "results"))
        return [self._cache_upsert(self._build_victim_doc(item)) for item in items]

    def get_cached_recent_victims(self, limit: int = 25) -> List[Dict[str, Any]]:
        """Return latest cached victim claims from MongoDB as an offline/timeout fallback."""
        if self.storage is None:
            return []
        return self.storage.find_provider_records(SOURCE_NAME, "victim_claim", limit=limit)

    async def search_victims(
        self,
        keyword: Optional[str] = None,
        group: Optional[str] = None,
        sector: Optional[str] = None,
        country: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """GET /victims/search -> search victims and upsert results into MongoDB."""
        params: Dict[str, str] = {}
        if keyword and keyword.strip():
            params["q"] = keyword.strip()
        if group and group.strip():
            params["group"] = group.strip()
        if sector and sector.strip():
            params["sector"] = sector.strip()
        if country and country.strip():
            params["country"] = country.strip().upper()

        payload = await self._get_json("/victims/search", params=params or None, allow_not_found=True)
        if payload is None:
            return []
        items = _extract_items(payload, ("victims", "data", "results"))
        return [self._cache_upsert(self._build_victim_doc(item)) for item in items]

    async def get_victim(self, victim_id: str, *, force_refresh: bool = False) -> Dict[str, Any]:
        """GET /victim/{victim_id} with MongoDB cache-aside lookup."""
        vid = str(victim_id or "").strip()
        encoded_id = _encode_segment("victim_id", vid)
        if not force_refresh:
            cached = self._cache_get("victim_claim", vid)
            if cached is not None:
                return cached
        payload = await self._get_json(f"/victim/{encoded_id}")
        if not isinstance(payload, dict):
            raise SourceError("Ransomware.live returned an unexpected victim payload")
        return self._cache_upsert(self._build_victim_doc(payload, fallback_id=vid))

    # ------------------------------------------------------------------
    # 3. Negotiations (Cache-Aside)
    # ------------------------------------------------------------------
    async def list_negotiations(self, group: Optional[str] = None) -> Any:
        """GET /negotiations or GET /negotiations/{group}."""
        if group is not None:
            return await self._get_json(f"/negotiations/{_encode_segment('group', group)}")
        return await self._get_json("/negotiations")

    async def get_negotiation(
        self,
        group: str,
        chat_id: str,
        *,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """
        GET /negotiations/{group}/{chat_id} with MongoDB cache-aside.
        Checks MongoDB first; returns cached document immediately without calling
        Ransomware.live if already stored.
        """
        enc_group = _encode_segment("group", group)
        enc_chat = _encode_segment("chat_id", chat_id)
        external_id = f"{group.strip()}/{chat_id.strip()}"

        if not force_refresh:
            cached = self._cache_get("negotiation_chat", external_id)
            if cached is not None:
                return cached

        payload = await self._get_json(f"/negotiations/{enc_group}/{enc_chat}")
        if not isinstance(payload, dict):
            raise SourceError("Ransomware.live returned an unexpected negotiation payload")
        return self._cache_upsert(self._build_negotiation_doc(group, chat_id, payload))

    # ------------------------------------------------------------------
    # 4. Ransom Notes (Cache-Aside)
    # ------------------------------------------------------------------
    async def list_ransomnotes(self, group: Optional[str] = None) -> Any:
        """GET /ransomnotes or GET /ransomnotes/{group}."""
        if group is not None:
            return await self._get_json(f"/ransomnotes/{_encode_segment('group', group)}")
        return await self._get_json("/ransomnotes")

    async def get_ransomnote(
        self,
        group: str,
        note_name: str,
        *,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """
        GET /ransomnotes/{group}/{note_name} with MongoDB cache-aside.
        URL-encodes filenames containing spaces, '#', or '!', and checks MongoDB first.
        """
        enc_group = _encode_segment("group", group)
        enc_note = _encode_segment("note_name", note_name)
        external_id = f"{group.strip()}/{note_name.strip()}"

        if not force_refresh:
            cached = self._cache_get("ransom_note", external_id)
            if cached is not None:
                return cached

        payload = await self._get_json(f"/ransomnotes/{enc_group}/{enc_note}")
        if not isinstance(payload, dict):
            raise SourceError("Ransomware.live returned an unexpected ransom note payload")
        return self._cache_upsert(self._build_ransomnote_doc(group, note_name, payload))

    # ------------------------------------------------------------------
    # 5. Group IOCs & Group Metadata (Cache-Aside)
    # ------------------------------------------------------------------
    async def list_iocs(self) -> Any:
        """GET /iocs -> overview of groups with available IOCs."""
        return await self._get_json("/iocs")

    async def get_group_iocs(self, group: str, *, force_refresh: bool = False) -> Dict[str, Any]:
        """GET /iocs/{group} with MongoDB cache-aside upserts."""
        enc_group = _encode_segment("group", group)
        external_id = group.strip()

        if not force_refresh:
            cached = self._cache_get("ioc", external_id)
            if cached is not None:
                return cached

        payload = await self._get_json(f"/iocs/{enc_group}")
        return self._cache_upsert(self._build_ioc_doc(group, payload))

    async def list_groups(self) -> Any:
        """GET /groups -> list known ransomware groups."""
        return await self._get_json("/groups")

    async def get_group(self, groupname: str) -> Any:
        """GET /group/{groupname} -> metadata for one ransomware group."""
        return await self._get_json(f"/group/{_encode_segment('groupname', groupname)}")

    # ------------------------------------------------------------------
    # Unified Search Contract (SearchService bridge)
    # ------------------------------------------------------------------
    async def async_search(self, search_type: str, value: str) -> List[ResultCard]:
        """Search Ransomware.live victim claims and map to safe ResultCards."""
        if not self.can_search(search_type):
            return []
        records = await self.search_victims(keyword=value)
        return [self._to_card(rec) for rec in records[:MAX_SEARCH_RESULTS]]

    def search(self, search_type: str, value: str) -> List[ResultCard]:
        """Synchronous entry point invoked by SearchService inside a worker thread."""
        return asyncio.run(self.async_search(search_type, value))

    @staticmethod
    def _to_card(record: Dict[str, Any]) -> ResultCard:
        raw = record.get("raw_payload") if isinstance(record.get("raw_payload"), dict) else {}
        actor = record.get("threat_actor") or "unknown group"
        target = record.get("target_name") or "unnamed victim"
        title = sanitize_for_html(f"{target} ({actor})")

        desc = str(raw.get("description") or "").strip()
        meta_bits = []
        if record.get("country_code"):
            meta_bits.append(f"Country: {record['country_code']}")
        if raw.get("activity"):
            meta_bits.append(f"Sector: {raw['activity']}")
        if raw.get("website"):
            meta_bits.append(f"Website: {raw['website']}")
        snippet_raw = desc or " | ".join(meta_bits)

        data_types = ["victim_claim"]
        if raw.get("website"):
            data_types.append("domain")
        if raw.get("post_url"):
            data_types.append("onion_url")

        permalink = str(raw.get("permalink") or "").strip()
        if permalink.startswith("https://") and ".onion" not in permalink.lower():
            explore_url = permalink
        elif actor and actor != "unknown group":
            explore_url = f"https://www.ransomware.live/group/{quote(actor.lower(), safe='')}"
        else:
            explore_url = "https://www.ransomware.live"

        return ResultCard(
            source=SOURCE_NAME,
            title=title,
            category="ransomware",
            risk_level="HIGH",
            date=record.get("discovered_at") or record.get("fetched_at"),
            data_types=data_types,
            snippet=sanitize_for_html(snippet_raw),
            ref=record.get("external_id"),
            url=explore_url,
        )
