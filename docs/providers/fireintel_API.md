# Provider: FireIntel API (v2.0.0)
- **Purpose in App:** InfoStealer log & breach exposure lookup (complements ransomware feeds with credential/machine exposure intelligence).
- **Base URL:** `https://api.fireintel.net`
- **Auth:** Required on all endpoints except `/health` via header `X-API-Key: ${FIREINTEL_API_KEY}`.
- **Tier & Credit Rules (CRITICAL):**
  - Account is currently on **Free Tier**: responses contain **masked data** (partial emails/passwords/IDs) and restricted endpoints (`/files/*`, `/cookies/domain`, `country` filter) return `HTTP 403`.
  - Every `POST /search` costs **1 credit**. Always check MongoDB cache BEFORE calling FireIntel so repeated searches cost 0 credits.

## Endpoints to Implement

### 1. Health Check (0 Credits, No Auth)
- **Method & Path:** `GET /health`
- **Response (`200 OK`):** `{"status": "ok", "timestamp": "2026-12-10T12:00:00Z", "uptime": 12345.67}`

### 2. Primary Search (`POST /search`) — 1 Credit
- **Supported Search `type` Values:** `email`, `emaildomain`, `url`, `username`, `ip`, `stealer_family`, `sourcedb`, `logid`
- **Request Body:**
  ```json
  {
    "type": "emaildomain",
    "query": "example.com",
    "page": 1,
    "pageSize": 20,
    "wildcard": false,
    "regex": false,
    "full_log": false
  }
  ```
- **Response (`200 OK`):**
  ```json
  {
    "success": true,
    "data": {
      "results": [
        {
          "log_id": "550e8400-e29b-41d4-a716-446655440000",
          "email": "te***@example.com",
          "url": "https://example.com",
          "stealer_family": "RedLine",
          "source_db": "stealer_logs",
          "date_added": "2026-11-15T08:30:00Z"
        }
      ],
      "total": 1,
      "page": 1,
      "pageSize": 20,
      "cached": false
    }
  }
  ```

### 3. Log Drill-Down (`GET /search/log/{logId}`) — On-Demand Only
- **Purpose:** Retrieve `machine_info`, `credentials`, and `stealer` metadata for a specific `log_id` UUID when requested by the user.

## FastAPI Implementation Rules
1. **Async HTTP:** Use `httpx.AsyncClient(timeout=15.0)`. Never use synchronous `requests`.
2. **Credit & Error Protection:**
   - Strictly query MongoDB cache first; never auto-poll `POST /search` in background cron jobs so Free-tier credits are not drained.
   - Handle `HTTP 402` (`Insufficient credits`) and `HTTP 403` (`Tier restriction`) gracefully without crashing the registry fan-out.
3. **XSS Sanitization:** Sanitize `url`, `computer_name`, and `other_fields` before rendering in HTML.

## MongoDB Document & AI-Training Schema Mapping
- `source`: `"fireintel"`
- `record_type`: `"stealer_log"` or `"breach_record"`
- `external_id`: `<log_id_or_docid>`
- `threat_actor`: `<stealer_family>` (e.g., `"RedLine"`, `"Raccoon"`, or `"unknown"`)
- `target_name`: `<emaildomain_or_url_host>`
- `discovered_at`: `<date_added>`
- `raw_payload`: `<exact_untouched_result_object>`
- `ml_metadata`: `{"ml_labels": [], "reviewed": false, "dataset_ready": false, "is_masked_free_tier": true}`
