# CTI-Watch — Complete Code Walkthrough Handbook (Function-by-Function & Class-by-Class)

Use this handbook alongside VS Code during your graduation defense. It follows the exact order data flows through CTI-Watch across **6 layers**.

---

## Round 1 — Runners & Configuration

These 6 files are the **entry points** (how you start each part of the system) and the **central settings & date helpers** shared by every other module.

### 1. `ctiwatch/config.py` — Central Settings & Secret Loading
- **No classes — constants + 3 helper functions.**
- **How secrets stay safe:** Calls `load_dotenv(BASE_DIR / ".env")` at import time so API keys, Telegram credentials, MongoDB URI, and Tor proxy settings are read from `.env` (never hardcoded in Python and never committed to Git).
- **Key settings groups:**
  - Paths: `BASE_DIR`, `DATA_DIR`, `LOG_DIR`, `CHANNELS_FILE`, `ONION_URLS_FILE`, `SESSION_PATH`
  - Storage & API: `STORAGE_BACKEND` (`"mongo"` or `"file"`), `MONGO_URI`, `MONGO_DB`, `API_KEY`, `API_HOST` (`127.0.0.1`), `API_PORT` (`8000`)
  - External Providers: API keys & base URLs for `Ransomware.live`, `FireIntel`, `XposedOrNot`, `ThreatFox`, and `CIRCL CVE`
  - Collectors & Pipeline: `COLLECT_INTERVAL_SECONDS`, `FETCH_LIMIT`, `TOR_PROXY` (`socks5h://127.0.0.1:9050`), `DARKWEB_WORKERS` (`4`), `MIN_CLEAN_CHARS` (`15`), `MIN_CLEAN_CHARS_WITH_FILES` (`8`)
- **Functions:**
  - `normalize_channel(name)` — Cleans any Telegram format (`https://t.me/Foo`, `t.me/Foo`, `@Foo`) into just `Foo` using regex + `.lstrip("@")`.
  - `load_channels()` — Reads `channels.txt`, skips blank lines and `#` comments, and normalizes every channel name.
  - `load_onion_urls(path=None)` — Reads `onion_urls.txt`, skips blank lines and `#` comments, and returns a list of `.onion` URLs.

### 2. `ctiwatch/dates.py` — Consistent UTC Date Parsing
- **Why this file exists:** Older/external records mix date formats (e.g., `"2026-10-14 22:00:00+00:00"` with a space vs. `"2026-11-30T09:00:00+00:00"` with a `T`). Sorting mixed strings alphabetically breaks chronological order!
- **Functions:**
  - `parse_date(value)` — Accepts a `datetime` or ISO string, parses it via `datetime.fromisoformat()`, assumes UTC if no timezone is attached, and returns a timezone-aware UTC `datetime` (or `None` if unparseable).
  - `to_mongo_dt(value)` — Calls `parse_date()` and strips `tzinfo` (naive UTC `datetime`) because MongoDB stores dates in UTC and returns them without `tzinfo`. Keeps storage and date-range queries (`$gte`) 100% consistent.

### 3. `run_api.py` — Start the Web Server & Dashboard
- Checks two guardrails before starting: `API_KEY` must exist in `.env`, and `STORAGE_BACKEND` must be `"mongo"` (fast-fail with helpful instructions instead of cryptic runtime crashes).
- Runs `uvicorn.run("ctiwatch.api.app:app", host=config.API_HOST, port=config.API_PORT)` to serve both the FastAPI REST routes and the web dashboard at `http://127.0.0.1:8000`.

### 4. `run_collector.py` — Start the Live Telegram Collector
- `setup_logging()` — Logs to both the terminal (`StreamHandler`) and `logs/ctiwatch.log` (`FileHandler`, UTF-8).
- `main()` — Validates `TELEGRAM_API_ID`/`HASH` and `channels.txt`, creates `storage = get_storage()`, `pipeline = Pipeline(storage)`, and `TelegramCollector(...)`, then runs `asyncio.run(collector.run_forever())` cleanly until `Ctrl+C` (printing final pipeline stats on exit).

### 5. `run_darkweb.py` — Start the Tor Dark Web Collector
- `setup_logging()` — Same dual terminal + file logging as `run_collector.py`.
- `main()` — Parses `--once` CLI flag (`argparse`), reads `onion_urls.txt`, creates `storage`, `pipeline`, and `DarkWebCollector(pipeline, storage, urls)` (catching `ValueError` if `TOR_PROXY` is misconfigured), and runs either `collector.run_once()` or `collector.run_forever()`.

### 6. `run_batch.py` — Offline Batch Re-Processor
- `main()` — Accepts `--reset` (`storage.reset_processed()` drops only `threats`, never `raw_messages` or `provider_records`), then replays every record from `storage.iter_raw()` through `Pipeline.process()`. Used whenever you upgrade `cleaner.py`, `classifier.py`, or `risk.py` so existing raw data gets re-classified cleanly!
