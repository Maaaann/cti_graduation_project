# CTIWatch

## Setup (once)
    python -m venv venv
    venv\Scripts\activate            (Windows)   |   source venv/bin/activate (Mac/Linux)
    pip install -r requirements.txt
    copy .env.example .env           then put your API_ID and API_HASH in .env
    add channel usernames to channels.txt

## Run
    python run_collector.py          live collection + automatic processing (Ctrl+C to stop)
    python run_batch.py              re-process data already collected (--reset to rebuild)
    python -m unittest -v            run all tests

## Data flow
    Telegram -> data/raw/telegram.jsonl            (untouched originals)
             -> Pipeline: clean -> dedupe -> IOCs -> classify -> risk (Step 6)
             -> data/processed/processed.jsonl     (dashboard reads this; MongoDB )
