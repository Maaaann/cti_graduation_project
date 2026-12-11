# Provider: ThreatFox (abuse.ch)
- **Purpose in App:** Query malware and botnet IOCs (IPs, domains, URLs, file hashes) and collect pre-labeled indicators for AI classifier training.
- **Base URL:** `https://threatfox.abuse.ch/api/`
- **Auth:** Required on all requests via header `Auth-Key: ${THREATFOX_AUTH_KEY}` (free account via abuse.ch Authentication Portal).
- **Transport:** Every request is an HTTP `POST` with a JSON payload selecting the action via `"query"`.
- **Data Quirks:**
  - Empty searches still return `HTTP 200` with `"query_status": "no_result"`. Always verify `query_status == "ok"` before reading `data`.
  - IOCs older than 6 months are expired and excluded from API search responses.

---

## Endpoints to Implement (All `POST /api/v1/`)

### 1. Search IOC (`search_ioc`) — Primary Dashboard Search
- **Payload:** `{"query": "search_ioc", "search_term": "198.51.100.42", "exact_match": false}`
- **Notes:** Set `exact_match` to `true` for strict IP/domain matching, or `false` for substring/wildcard lookups.

### 2. Search by File Hash (`search_hash`)
- **Payload:** `{"query": "search_hash", "hash": "<md5_or_sha256_string>"}`
- **Purpose:** Finds C2 URLs and domains linked to a specific malware sample hash.

### 3. Poll Recent IOCs (`get_iocs`) — Feed & Dataset Collection
- **Payload:** `{"query": "get_iocs", "days": 3}` (`days` accepts `1` to `7`, default `3`).
- **Purpose:** Sync recent confirmed IOCs into MongoDB for local search and AI training.

### 4. Search by Malware Family (`malwareinfo`)
- **Payload:** `{"query": "malwareinfo", "malware": "Cobalt Strike", "limit": 100}` (`limit` max `1000`).

### Sample Item Structure (`data[0]`)
```json
{
  "id": "9001",
  "ioc": "203.0.113.10:8443",
  "threat_type": "botnet_cc",
  "ioc_type": "ip:port",
  "malware_printable": "RedLine Stealer",
  "confidence_level": 75,
  "first_seen": "2026-12-10 10:15:00 UTC",
  "tags": ["stealer", "c2"]
}
```

---

## FastAPI Implementation Rules
1. **Async HTTP:** Use `httpx.AsyncClient(timeout=15.0)` for all `POST` calls; never use synchronous `requests`.
2. **Response Validation:** Check `payload.get("query_status") == "ok"`; treat `"no_result"` as an empty list `[]`.
3. **Cache-Aside & Deduplication:** Query MongoDB first before hitting ThreatFox, and upsert results using composite key (`source="threatfox"` + `external_id=str(item["id"])`).
4. **XSS Sanitization:** Escape `ioc`, `reference`, and `comment` fields before rendering in HTML.

---

## MongoDB Document & AI-Training Schema Mapping
- `source`: `"threatfox"`
- `record_type`: `"ioc"`
- `external_id`: `<item.id>`
- `threat_actor`: `<item.malware_printable>`
- `target_name`: `<item.ioc>`
- `discovered_at`: `<item.first_seen>`
- `searchable_text`: `<ioc + malware_printable + threat_type + tags>`
- `raw_payload`: `<exact_untouched_item_object>`
- `ml_metadata`: `{"ml_labels": ["<ioc_type>", "<threat_type>", "<malware_printable>"], "confidence": "<confidence_level>", "reviewed": false, "dataset_ready": true}`
