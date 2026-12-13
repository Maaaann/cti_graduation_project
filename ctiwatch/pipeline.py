"""
THE one door every message goes through:

    record -> clean -> dedupe -> IOCs -> classify -> risk -> save

Telegram uses it today, the dark web collector will use it later.
"""
import logging
from collections import Counter
from datetime import datetime, timezone

from ctiwatch import config
from ctiwatch.classifier import classify, detect_signals
from ctiwatch.cleaner import (clean_text, detect_language, filename_to_words,
                              fingerprint)
from ctiwatch.ioc_extractor import IOCExtractor
from ctiwatch.risk import assess

log = logging.getLogger(__name__)


class Pipeline:
    def __init__(self, storage, extractor=None):
        self.storage = storage
        self.extractor = extractor or IOCExtractor()
        self.seen = storage.load_fingerprints()
        self.stats = Counter()

    def process(self, record):
        """Returns the processed record, or None if skipped (short / duplicate)."""
        raw = record.get("message_raw") or ""
        files = record.get("files") or []

        # Text the AI reads = message text + file names (leak posts are often just a file)
        file_words = " ".join(filename_to_words(f.get("filename")) for f in files)
        clean = clean_text(f"{raw} {file_words}")

        min_chars = config.MIN_CLEAN_CHARS_WITH_FILES if files else config.MIN_CLEAN_CHARS
        if len(clean) < min_chars:
            self.stats["skipped_short"] += 1
            return None

        fp = fingerprint(clean)
        if fp in self.seen:
            self.storage.record_sighting(fp, record)      # MongoDB counts it, files ignore it
            self.stats["skipped_duplicate"] += 1
            return None

        extraction = self.extractor.extract(raw)      # IOCs come from the ORIGINAL text
        iocs = extraction["iocs"]
        result = classify(clean, iocs)

        out = dict(record)                            # never modify the raw record
        out.update({
            "message_clean": clean,
            "language": detect_language(clean),
            "fingerprint": fp,
            "iocs": iocs,
            "ioc_values": sorted({i["value"] for i in iocs}),
            "rejected_candidates": extraction["rejected"],
            "ioc_summary": dict(Counter(i["type"] for i in iocs)),
            "signals": detect_signals(clean, iocs, files),
            "category": result["category"],
            "confidence": result["confidence"],
            "classifier_method": result["method"],
            "processed_at": datetime.now(timezone.utc).isoformat(),
        })

        out.update(assess(out))                       # adds risk_score, risk_level, risk_reasons

        self.storage.save_processed(out)
        self.seen.add(fp)                             # only after a successful save
        self.stats["processed"] += 1
        return out
