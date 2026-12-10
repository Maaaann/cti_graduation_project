# Provider: XposedOrNot API (v1)
- **Purpose in App:** Data breach exposure lookup by email address and breach catalog search (fills the breach-search gap alongside FireIntel's stealer-log search).
- **Base URL:** `https://api.xposedornot.com`
- **Auth:** None required for public endpoints (`check-email`, `breach-analytics`, `breaches`). Optional `x-api-key: ${XPOSEDORNOT_API_KEY}` only if querying verified owned domains via `POST /v1/domain-breaches/`.
- **Rate Limits (Strict IP Caps):**
  - `GET /v1/check-email/{email}` & `GET /v1/breach-analytics`: **2 req/sec, 25 req/hour, 100 req/day**.
  - `GET /v1/breaches`: **2 req/sec, 50 req/hour, 100 req/day**.
  - Exceeding limits returns `HTTP 429` with `Retry-After` header and JSON `retry_after` / `reset_time`.

---

## Endpoints to Implement

### 1. Detailed Email Breach Analytics (Primary Search)
- **Method & Path:** `GET /v1/breach-analytics?email={email}`
- **Notes:** Prefer this single endpoint over `/v1/check-email/{email}` because 1 request returns `BreachesSummary`, `ExposedBreaches` (breach descriptions, exposed data classes, dates, record counts), `BreachMetrics` (risk score), and `PastesSummary`.
- **Response (`200 OK`):**
  ```json
  {
    "BreachesSummary": {
      "site": "Canva;Adobe"
    },
    "ExposedBreaches": {
      "breaches_details": [
        {
          "breach": "Canva",
          "domain": "canva.com",
          "industry": "Design",
          "logo": "canva.png",
          "password_risk": "plaintext",
          "references": "https://...",
          "searchable": "Yes",
          "verified": "Yes",
          "xposed_data": "Email addresses;Names;Passwords;Usernames",
          "xposed_date": "2019",
          "xposed_records": 137272116,
          "details": "In May 2019, graphic design site Canva suffered a data breach..."
        }
      ]
    },
    "BreachMetrics": {
      "risk": [{"risk_label": "High", "risk_score": 85}]
    },
    "PastesSummary": {
      "cnt": 0,
      "domain": "",
      "tmpstmp": ""
    }
  }
  ```

### 2. Fast Email Check (Lightweight Fallback)
- **Method & Path:** `GET /v1/check-email/{email}`
- **Response (`200 OK`):**
  ```json
  {
    "breaches": [["Canva", "Tumblr", "Deezer"]],
    "email": "test@example.com",
    "status": "success"
  }
  ```
- **Not Found Response (`404 Not Found`):** `{"Error": "Not found"}` — treat `404` as a valid "0 breaches found" result, not a server error.

### 3. Breach Catalog Lookup (Company/Domain Breach Check)
- **Method & Path:** `GET /v1/breaches` (optional query param `?domain={domain}`)
- **Purpose:** Check if a specific company domain appears as a cataloged data breach event, or sync the 800+ breach catalog into MongoDB locally so catalog searches cost 0 API calls.

---

## FastAPI Implementation Rules
1. **Async HTTP:** Always use `httpx.AsyncClient(timeout=15.0)`. Never use synchronous `requests`.
2. **Safe URL Encoding:** URL-encode `{email}` (`urllib.parse.quote(email, safe="")`) when building request URLs.
3. **Aggressive MongoDB Cache-Aside (Critical for 25 req/hr Limit):**
   - Always check MongoDB first before calling `api.xposedornot.com`.
   - Sync the full breach catalog (`GET /v1/breaches`) once into MongoDB so domain/breach-name lookups run 100% locally without touching rate limits.
4. **404 & 429 Handling:** Handle `HTTP 404` cleanly as an empty breach list (`[]`). On `HTTP 429`, read `Retry-After` and return a graceful rate-limit warning to the dashboard without crashing other registry providers.
5. **XSS Sanitization:** Sanitize `details` and `references` strings before rendering in HTML.

---

## MongoDB Document & AI-Training Schema Mapping
Upsert each breach hit or catalog entry into MongoDB using composite key (`source` + `record_type` + `external_id`):

```json
{
  "source": "xposedornot",
  "record_type": "breach_exposure | breach_catalog",
  "external_id": "<breach_name_or_email_plus_breach>",
  "threat_actor": "unknown",
  "target_name": "<breach_domain_or_queried_email>",
  "country_code": null,
  "discovered_at": "<xposed_date>",
  "fetched_at": "<UTC_now_ISO_8601>",
  "searchable_text": "<email_breach_name_domain_xposed_data_details>",
  "raw_payload": { "<exact_untouched_json_response>" },
  "ml_metadata": {
    "ml_labels": [],
    "reviewed": false,
    "dataset_ready": true
  }
}
```
