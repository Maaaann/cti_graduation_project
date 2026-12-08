"""
START HERE:   python run_collector.py

Collects from the channels in channels.txt every few minutes and sends each
new message through the whole pipeline automatically. Stop with Ctrl+C.
"""
import asyncio
import logging
import sys

from ctiwatch import config
from ctiwatch.collectors.telegram import TelegramCollector
from ctiwatch.pipeline import Pipeline
from ctiwatch.storage import get_storage


def setup_logging():
    config.LOG_DIR.mkdir(exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-7s %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(config.LOG_DIR / "ctiwatch.log", encoding="utf-8"),
        ],
    )


def main():
    setup_logging()
    if not config.TELEGRAM_API_ID or not config.TELEGRAM_API_HASH:
        sys.exit("Missing TELEGRAM_API_ID / TELEGRAM_API_HASH. Copy .env.example to .env and fill it in.")
    channels = config.load_channels()
    if not channels:
        sys.exit("channels.txt is empty. Add one channel username per line.")

    storage = get_storage()
    pipeline = Pipeline(storage)
    collector = TelegramCollector(
        pipeline, storage, channels, config.TELEGRAM_API_ID, config.TELEGRAM_API_HASH
    )
    try:
        asyncio.run(collector.run_forever())
    except KeyboardInterrupt:
        logging.info("Stopped by user. Stats: %s", dict(pipeline.stats))


if __name__ == "__main__":
    main()
