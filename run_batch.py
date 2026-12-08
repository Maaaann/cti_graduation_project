"""
Re-process everything already collected:   python run_batch.py
Start from scratch (e.g. after changing the classifier):   python run_batch.py --reset

Reads data/raw/*.jsonl and sends each record through the same pipeline
the live collector uses. Safe to run twice: duplicates are skipped.
"""
import argparse
import logging

from ctiwatch.pipeline import Pipeline
from ctiwatch.storage import get_storage


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset", action="store_true",
                        help="delete processed.jsonl first and rebuild it from the raw data")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    storage = get_storage()
    if args.reset:
        storage.reset_processed()
        print("Processed data cleared.")

    pipeline = Pipeline(storage)
    total = 0
    for record in storage.iter_raw():
        total += 1
        try:
            pipeline.process(record)
        except Exception:
            pipeline.stats["errors"] += 1
            logging.exception("Failed on a record")

    s = pipeline.stats
    print(f"\nRaw records read:     {total}")
    print(f"Processed and saved:  {s['processed']}")
    print(f"Skipped (duplicate):  {s['skipped_duplicate']}")
    print(f"Skipped (too short):  {s['skipped_short']}")
    print(f"Errors:               {s['errors']}")


if __name__ == "__main__":
    main()
