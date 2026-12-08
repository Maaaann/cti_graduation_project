"""
Copy your existing data/raw/*.jsonl files (and the collector's saved position)
into MongoDB.   Run from the project root:

    python scripts/migrate_files_to_mongo.py

Safe to run more than once: every raw message has a fixed id, so nothing is duplicated.
It does NOT delete your files. After it finishes:
    1. put STORAGE_BACKEND=mongo in .env
    2. python run_batch.py --reset      (rebuilds the processed data inside MongoDB)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ctiwatch.storage import MongoStorage, Storage     # noqa: E402


def migrate(files, mongo):
    """Returns (raw_records_copied, channels_copied)."""
    copied = 0
    for record in files.iter_raw():
        mongo.save_raw(record)
        copied += 1
    state = files.load_state()
    if state:
        mongo.save_state(state)
    return copied, len(state)


def main():
    files = Storage()
    mongo = MongoStorage()
    copied, channels = migrate(files, mongo)
    print(f"Copied {copied} raw records into MongoDB.")
    print(f"Copied the saved position for {channels} channel(s).")
    print(f"MongoDB now holds {mongo.raw.count_documents({})} raw messages.")
    print("\nNext: set STORAGE_BACKEND=mongo in .env, then run:  python run_batch.py --reset")


if __name__ == "__main__":
    main()
