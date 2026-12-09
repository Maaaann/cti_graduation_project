# Provider: Ransomware.live (API PRO)
- **Purpose in App:** Fetch ransomware victim claims, negotiation chat transcripts, ransom notes, and IOCs into MongoDB for live search and AI dataset training (cybercriminal slang & IOC classification).
- **Base URL:** `https://api-pro.ransomware.live`
- **Auth:** Required on all endpoints via HTTP header `X-API-KEY: ${RANSOMWARE_LIVE_API_KEY}` (case-sensitive).
- **Rate Limits:** 60 requests/minute and 500,000 requests/month. Returns `HTTP 429` with `X-RateLimit-*` and `Retry-After` headers when exceeded.
- **Data Conventions:**
  - `attackdate`: Estimated attack/publication date.
  - `discovered`: Timestamp when Ransomware.live first observed the listing.
  - `country`: ISO 3166-1 alpha-2 two-letter country code (e.g., `EG`, `US`, `IT`).

---

## Endpoints to Implement

### 1. API Key Health Check
- **Method & Path:** `GET /validate`
- **Response (`200 OK`):**
  ```json
  {
    "status": "valid",
    "client": "user@example.com"
  }
  ```

### 2. Victim Leaks & Search (Live Feed)
- **Latest Victims:** `GET /victims/recent`
- **Search Victims:** `GET /victims/search` (supports keyword, group, sector, and ISO country filters)
- **Victim Details by ID:** `GET /victim/{victim_id}`
- **Sample Item:**
  ```json
  {
    "id": "12345",
    "post_title": "Target Corp",
    "group_name": "lockbit3",
    "discovered": "2026-12-09 14:22:10.000000",
    "published": "2026-12-09 14:00:00.000000",
    "description": "Victim details and sample leak summary...",
    "website": "targetcorp.com",
    "country": "US",
    "activity": "Manufacturing",
    "post_url": "http://example.onion"
  }
  ```

### 3. Negotiations (Chat Transcripts) — PRIORITY
- **List All Chats / By Group:** `GET /negotiations` and `GET /negotiations/{group}`
  - Use to discover available `group` names and `chat_id` values.
- **Get Full Chat Transcript:** `GET /negotiations/{group}/{chat_id}`
  - **Path Params:**
    - `group` (string, required): Ransomware group name (e.g., `lockbit`, `akira`, `rhysida`).
    - `chat_id` (string, required): Unique negotiation chat identifier.
  - **Response (`200 OK`):**
    ```json
    {
      "group": "lockbit",
      "chat_id": "20231015_abc123",
      "messages": [
        {
          "party": "victim | attacker",
          "timestamp": "2023-10-15T12:30:00Z",
          "content": "Raw negotiation message text..."
        }
      ],
      "ransom_info": {
        "initial_demand": "\$500,000",
        "negotiated_price": "\$150,000",
        "paid": false
      }
    }
    ```

### 4. Ransom Notes — PRIORITY
- **List Groups / Notes:** `GET /ransomnotes` and `GET /ransomnotes/{group}`
  - Use to discover valid `group` and `note_name` filenames.
- **Get Specific Ransom Note:** `GET /ransomnotes/{group}/{note_name}`
  - **Path Params:**
    - `group` (string, required): Ransomware group name (e.g., `lockbit`).
    - `note_name` (string, required): Exact ransom note filename (e.g., `Restore-My-Files.txt`).
  - **Response (`200 OK`):**
    ```json
    {
      "group": "lockbit",
      "note_name": "Restore-My-Files.txt",
      "content": "Full raw text of the ransom note..."
    }
    ```

### 5. Group IOCs (Indicators of Compromise)
- **All / Group-Specific IOCs:** `GET /iocs` and `GET /iocs/{group}`
- **Group Metadata:** `GET /groups` and `GET /group/{groupname}`

---

## FastAPI Implementation Rules
1. **Async HTTP Only:** Always use `httpx.AsyncClient(timeout=15.0)`. Never use synchronous `requests`.
2. **Safe URL Encoding:** Always URL-encode `{group}`, `{chat_id}`, and `{note_name}` via `urllib.parse.quote(val, safe="")` before building request paths (filenames often contain spaces, `#`, or `!`).
3. **Rate-Limit Handling:** Handle `HTTP 429` gracefully by respecting the `Retry-After` header.
4. **XSS Prevention:** Store raw text untouched for ML training, but sanitize/escape `messages[].content`, `description`, and ransom note `content` before rendering in any HTML frontend.
5. **Cache-Aside / Read-Through:** Before calling `/negotiations/{group}/{chat_id}` or `/ransomnotes/{group}/{note_name}`, check MongoDB first. If already stored, return the cached document immediately without calling the external API.

---

## MongoDB Document & AI-Training Schema Rules
Upsert all fetched records into MongoDB using a deterministic composite key (`source` + `record_type` + `external_id`) so re-polling never creates duplicates, while preserving raw text for future ML model training:

```json
{
  "source": "ransomware_live",
  "record_type": "victim_claim | negotiation_chat | ransom_note | ioc",
  "external_id": "<unique_id_or_group_chatid_or_notename>",
  "threat_actor": "<group_name>",
  "target_name": "<victim_name_if_applicable>",
  "country_code": "<ISO_2_letter_code>",
  "discovered_at": "<ISO_8601_timestamp>",
  "fetched_at": "<UTC_now_ISO_8601>",
  "searchable_text": "<normalized_concatenated_text_for_mongodb_search>",
  "raw_payload": { "<exact_untouched_json_response_for_ml_dataset>" },
  "ml_metadata": {
    "ml_labels": [],
    "reviewed": false,
    "dataset_ready": true
  }
}
```
