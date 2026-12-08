"""What kind of messages does the AK2010AK channel contain? (read-only check)"""
import re
from collections import Counter

from ctiwatch.storage import Storage

CHANNEL = "AK2010AK"
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
PAIR = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+\s*[:|;,]\s*\S+")   # email:password style line

stats = Counter()
others = []
for r in Storage().iter_processed():
    if r["channel"] != CHANNEL:
        continue
    text = r["message_raw"]
    stats["total messages"] += 1

    hit = re.search(r"查询结果\D{0,5}(\d+)\s*条", text)
    if hit and int(hit.group(1)) > 0:
        stats["bot reply: results found"] += 1
    elif "没结果" in text:
        stats["bot reply: no results"] += 1
    elif re.match(r"\s*s\s+\S+", text):
        stats["search command (s domain)"] += 1
    else:
        stats["other"] += 1
        others.append(EMAIL.sub("[email]", text)[:100])    # emails hidden in the printout

    if EMAIL.search(text):
        stats["contains an email address"] += 1
    if PAIR.search(text):
        stats["contains an email:password style line"] += 1

for key, value in stats.items():
    print(f"{key:<42} {value}")
print("\nSamples of 'other' (emails hidden):")
for sample in others[:5]:
    print("  -", sample)