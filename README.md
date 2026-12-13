# CTIWatch

## Setup (once)
    python -m venv venv
    venv\Scripts\activate            (Windows)   |   source venv/bin/activate (Mac/Linux)
    pip install -r requirements.txt
    pip install -r requirements-dev.txt          (needed to run MongoDB and API tests)
    copy .env.example .env                       then fill in TELEGRAM_API_ID, TELEGRAM_API_HASH, STORAGE_BACKEND=mongo, API_KEY
    add channel usernames to channels.txt

## Run
    python scripts/login_qr.py                   log in to Telegram by QR code (first time)
    python run_collector.py                      live Telegram collection + automatic processing (Ctrl+C to stop)
    python run_darkweb.py --once                 collect .onion URLs from onion_urls.txt via Tor (--once or loop)
    python scripts/build_dataset.py              build balanced training dataset (data/dataset.csv) from MongoDB
    python scripts/train_classifier.py           train & evaluate TF-IDF + Logistic Regression model (models/classifier.joblib)
    python run_batch.py                          re-process raw data (--reset to rebuild)
    python scripts/migrate_files_to_mongo.py     copy raw JSONL files into MongoDB
    python run_api.py                            start Dashboard (http://127.0.0.1:8000) & API docs (/docs)
    python -m unittest                           run all tests (inside the activated venv)

## API endpoints (header: `X-API-Key`)
    GET  /health             server check (no key required)
    GET  /threats            list threats with filters, sorting and pagination
    GET  /threats/{id}       one threat in full
    GET  /leaks/latest       newest credential / data leaks
    GET  /cve/{cve_id}       threats mentioning a CVE
    GET  /stats              summary counts for the dashboard
    GET  /sources            registered search sources and their status
    POST /search             unified search across local and opt-in external sources

## Data flow
    Telegram -> raw storage (JSONL or MongoDB raw_messages, untouched)
             -> Pipeline: clean -> dedupe -> IOCs -> classify -> risk score
             -> MongoDB threats -> FastAPI -> Unified Search / Dashboard
