"""
Try the new query methods on your real data (no API needed yet).

    python try_queries.py                  stats, latest leaks, highest risk
    python try_queries.py CVE-2024-3094    also search that CVE
"""
import sys

from ctiwatch.storage import get_storage

store = get_storage()


def show(items, limit=5):
    for i in items[:limit]:
        print(f"  {i['risk_level']:<8} {i['risk_score']:>3}  {i['category']:<16} x{i.get('sightings', 1)}  {i['message_clean'][:60]}")


print("=== stats ===")
st = store.stats()
print("threats:", st["total_threats"], "| raw:", st["total_raw_messages"],
      "| sightings:", st["total_sightings"], "| last 24h:", st["last_24h"])
print("by risk:    ", st["by_risk_level"])
print("by category:", st["by_category"])
print("per day:    ", [(d["date"][5:], d["count"]) for d in st["per_day"]])

print("\n=== latest leaks (5) ===")
show(store.latest_leaks(limit=5))

print("\n=== highest risk first ===")
r = store.list_threats(sort="risk", page_size=5)
print(f"  {r['total']} threats in total, {r['pages']} pages")
show(r["items"])

if len(sys.argv) > 1:
    print(f"\n=== CVE search: {sys.argv[1]} ===")
    try:
        c = store.find_by_cve(sys.argv[1])
        print(f"  {c['total']} threat(s) mention {c['cve']}")
        show(c["items"])
    except ValueError as e:
        print("  ", e)
