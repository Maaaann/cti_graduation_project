"""
Dark web collector entry point (requires Tor running locally).

Run one pass:         python run_darkweb.py --once
Run continuously:     python run_darkweb.py   (Ctrl+C to stop)

Targets live in onion_urls.txt (one .onion URL per line).
Proxy comes from TOR_PROXY in .env (9050 = Tor service, 9150 = Tor Browser).
"""
import argparse
import logging
import sys

from ctiwatch import config
from ctiwatch.collectors.darkweb import DarkWebCollector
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
    parser = argparse.ArgumentParser(description="Collect public .onion pages through Tor")
    parser.add_argument("--once", action="store_true", help="run one pass over onion_urls.txt and exit")
    args = parser.parse_args()

    setup_logging()
    urls = config.load_onion_urls()
    if not urls:
        sys.exit("onion_urls.txt is empty. Add one .onion URL per line (lines starting with # are ignored).")

    storage = get_storage()
    pipeline = Pipeline(storage)
    try:
        collector = DarkWebCollector(pipeline, storage, urls)
    except ValueError as exc:
        sys.exit(str(exc))

    try:
        if args.once:
            collector.run_once()
        else:
            collector.run_forever()
    except KeyboardInterrupt:
        logging.info("Stopped by user. Stats: %s", dict(pipeline.stats))


if __name__ == "__main__":
    main()
