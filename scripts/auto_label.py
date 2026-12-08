"""
Step 8 (later): make labeling.csv for the AI training data.
Run from the project root:   python scripts/auto_label.py
Uses the same keyword classifier as the pipeline, then you fix mistakes in Excel.
"""
import csv
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ctiwatch.classifier import classify     # noqa: E402
from ctiwatch.storage import get_storage         # noqa: E402

counts = Counter()
with open("labeling.csv", "w", encoding="utf-8-sig", newline="") as f:
    w = csv.writer(f)
    w.writerow(["id", "channel", "text", "auto_label", "final_label"])
    for i, rec in enumerate(get_storage().iter_processed(), start=1):
        label = classify(rec["message_clean"], rec.get("iocs"))["category"]
        counts[label] += 1
        w.writerow([i, rec["channel"], rec["message_clean"][:300], label, label])

print("Total rows:", sum(counts.values()))
for k, v in counts.most_common():
    print(f"  {k}: {v}")
