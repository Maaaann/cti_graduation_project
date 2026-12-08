import random
import sys

from ctiwatch.storage import Storage

category = sys.argv[1] if len(sys.argv) > 1 else "credential_leak"
records = [r for r in Storage().iter_processed() if r["category"] == category]
print(f"{len(records)} records in category '{category}'. Showing up to 10 random ones:\n")
for r in random.sample(records, min(10, len(records))):
    print(f"[{r['channel']}] {r['risk_level']} {r['risk_score']} | {r['message_clean'][:120]}")