"""
Build a clean, balanced training dataset (data/dataset.csv) from CTI-Watch's MongoDB.

Run from the project root:
    python scripts/build_dataset.py

Labels come from real structural sources (not from old keyword rules), with
per-source caps so no single template dominates:
  * ransomware      -> Ransomware.live claims/notes + capped dark web victim cards
  * data_breach     -> XposedOrNot public data breach descriptions
  * exploit_cve     -> CIRCL Vulnerability-Lookup CVE 5.0 summaries
  * credential_leak -> FireIntel stealer metadata + ThreatFox stealers + plaintext-password breaches + capped AK2010AK
  * irrelevant      -> Bug-bounty educational write-ups (dailybountywriteup) + general cyber news
"""
import asyncio
import csv
import random
import re
import sys
from collections import Counter
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ctiwatch import config                                      # noqa: E402
from ctiwatch.cleaner import clean_text                          # noqa: E402
from ctiwatch.feeds import fetch_cyber_news                      # noqa: E402
from ctiwatch.search.circl_cve import CirclCveSource, extract_cve_fields  # noqa: E402
from ctiwatch.search.ransomware_live import RansomwareLiveSource  # noqa: E402
from ctiwatch.storage import get_storage                         # noqa: E402

OUTPUT_PATH = config.DATA_DIR / "dataset.csv"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MIN_TEXT_LEN = 25
STEALER_RE = re.compile(r"stealer|redline|lumma|vidar|raccoon|stealc|risepro|aurora|meta", re.I)


def _sample(items, cap, rng):
    if len(items) <= cap:
        return list(items)
    return rng.sample(items, cap)


async def top_up_providers(storage):
    """Fetch extra CVE summaries and recent ransomware claims if MongoDB has too few."""
    cve_count = storage.provider_records.count_documents({"source": "circl_cve", "record_type": "cve"})
    kev_count = storage.provider_records.count_documents({"source": "cisa_kev", "record_type": "cve"})
    if cve_count + kev_count < 140:
        print(f"Topping up CVE summaries (CIRCL={cve_count}, CISA KEV={kev_count})...")
        try:
            await CirclCveSource(storage).get_latest_cves(limit=30)
        except Exception as exc:
            print(f"  CIRCL top-up skipped ({exc}).")
        try:
            async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
                resp = await client.get(CISA_KEV_URL)
                if resp.status_code == 200:
                    vulns = (resp.json().get("vulnerabilities") or [])[:180]
                    for v in vulns:
                        cid = str(v.get("cveID") or "").strip().upper()
                        if not cid:
                            continue
                        storage.upsert_provider_record({
                            "source": "cisa_kev",
                            "record_type": "cve",
                            "external_id": cid,
                            "threat_actor": "",
                            "target_name": f"{v.get('vendorProject', '')} {v.get('product', '')}".strip(),
                            "country_code": "",
                            "discovered_at": str(v.get("dateAdded") or ""),
                            "searchable_text": clean_text(f"{cid} {v.get('vulnerabilityName', '')} {v.get('shortDescription', '')}"),
                            "raw_payload": v,
                            "ml_metadata": {"ml_labels": ["exploit_cve"], "reviewed": False, "dataset_ready": True},
                        })
                    print(f"  Cached {len(vulns)} real exploited CVEs from CISA KEV.")
        except Exception as exc:
            print(f"  CISA KEV top-up skipped ({exc}).")

    rw_count = storage.provider_records.count_documents({"source": "ransomware_live", "record_type": "victim_claim"})
    rw_src = RansomwareLiveSource(storage)
    if rw_count < 120 and rw_src.is_configured():
        print(f"Topping up Ransomware.live recent victims (currently {rw_count})...")
        try:
            fetched = await rw_src.get_recent_victims()
            print(f"  Fetched {len(fetched)} recent victims from Ransomware.live.")
        except Exception as exc:
            print(f"  Ransomware.live top-up skipped ({exc}).")

    news_count = storage.provider_records.count_documents({"source": "cyber_news", "record_type": "news_article"})
    if news_count < 20:
        print(f"Topping up cyber news headlines (currently {news_count})...")
        try:
            await fetch_cyber_news(storage=storage, force_refresh=True, limit=30)
        except Exception as exc:
            print(f"  News top-up skipped ({exc}).")


def collect_rows(storage, seed=42):
    """Gather balanced (text, label, origin) tuples from MongoDB."""
    rng = random.Random(seed)
    rows = []

    def add_group(items, label, origin):
        for text in items:
            cleaned = clean_text(text)
            if len(cleaned) >= MIN_TEXT_LEN:
                rows.append((cleaned, label, origin))

    # 1. RANSOMWARE: natural text from Ransomware.live claims/notes + capped darkweb cards (no synthetic prefixes)
    rw_live_texts = []
    for doc in storage.provider_records.find({"source": "ransomware_live", "record_type": {"$in": ["victim_claim", "ransom_note"]}}):
        raw = doc.get("raw_payload") or {}
        if doc["record_type"] == "victim_claim":
            parts = [
                str(doc.get("threat_actor") or ""),
                str(doc.get("target_name") or ""),
                str(raw.get("activity") or ""),
                str(raw.get("description") or ""),
            ]
            rw_live_texts.append(" ".join(p for p in parts if p))
        else:
            rw_live_texts.append(f"{doc.get('threat_actor', '')} {str(raw.get('content') or '')[:600]}")
    add_group(_sample(rw_live_texts, 120, rng), "ransomware", "ransomware_live")

    dw_texts = [
        doc.get("message_clean") or ""
        for doc in storage.processed.find({"source": "darkweb"}, {"message_clean": 1})
    ]
    add_group(_sample(dw_texts, 60, rng), "ransomware", "darkweb")

    # 2. DATA BREACH + CREDENTIAL LEAK (natural XposedOrNot text, split cleanly)
    breach_texts = []
    cred_breach_texts = []
    for doc in storage.provider_records.find({"source": "xposedornot", "record_type": "breach_catalog"}):
        raw = doc.get("raw_payload") or {}
        details = str(raw.get("exposureDescription") or raw.get("details") or "").strip()
        data_cls = raw.get("exposedData") or raw.get("xposed_data") or ""
        if isinstance(data_cls, list):
            data_cls = " ".join(str(x) for x in data_cls)
        pw_risk = str(raw.get("passwordRisk") or raw.get("password_risk") or "").lower()
        name = str(doc.get("external_id") or "")
        text = f"{name} {data_cls} {details}".strip()
        if pw_risk == "plaintext":
            cred_breach_texts.append(text)
        else:
            breach_texts.append(text)

    add_group(_sample(breach_texts, 180, rng), "data_breach", "xposedornot")

    # 3. EXPLOIT / CVE: CIRCL CVE 5.0 + CISA KEV real descriptions (skip "Unknown" placeholders)
    cve_texts = []
    for doc in storage.provider_records.find({"source": "circl_cve", "record_type": "cve"}):
        raw = doc.get("raw_payload") or {}
        f = extract_cve_fields(raw, fallback_cve_id=doc.get("external_id") or "")
        bits = [doc.get("external_id", ""), f["title"], f["summary"]]
        if f["cwe"] and f["cwe"] != "Unknown":
            bits.append(f["cwe"])
        cve_texts.append(" ".join(b for b in bits if b))
    for doc in storage.provider_records.find({"source": "cisa_kev", "record_type": "cve"}):
        raw = doc.get("raw_payload") or {}
        cve_texts.append(f"{doc.get('external_id', '')} {raw.get('vulnerabilityName', '')} {raw.get('shortDescription', '')}")
    add_group(_sample(cve_texts, 180, rng), "exploit_cve", "cve_feeds")

    # 4. CREDENTIAL LEAK: natural text from plaintext breaches + FireIntel + ThreatFox stealers + capped AK2010AK
    add_group(_sample(cred_breach_texts, 60, rng), "credential_leak", "xposedornot_plaintext")

    fire_texts = []
    for doc in storage.provider_records.find({"source": "fireintel", "record_type": {"$in": ["stealer_log", "breach_record"]}}):
        txt = re.sub(r"\bunknown\b", "", doc.get("searchable_text") or "", flags=re.I)
        fire_texts.append(txt)
    add_group(_sample(fire_texts, 40, rng), "credential_leak", "fireintel")

    tf_stealers = []
    for doc in storage.provider_records.find({"source": "threatfox", "record_type": "ioc"}):
        actor = str(doc.get("threat_actor") or "")
        if STEALER_RE.search(actor):
            raw = doc.get("raw_payload") or {}
            tags = " ".join(raw.get("tags") or [])
            clean_actor = re.sub(r"\bunknown\b", "", actor, flags=re.I).strip()
            tf_stealers.append(f"{clean_actor} {raw.get('threat_type', '')} {tags}")
    tf_stealers = list(dict.fromkeys(tf_stealers))
    add_group(_sample(tf_stealers, 40, rng), "credential_leak", "threatfox_stealer")

    ak_texts = [
        doc.get("message_clean") or ""
        for doc in storage.processed.find({"channel": "AK2010AK"}, {"message_clean": 1})
    ]
    add_group(_sample(ak_texts, 40, rng), "credential_leak", "telegram_ak")

    # 5. IRRELEVANT: bug-bounty educational write-ups + general cyber news
    bounty_texts = [
        doc.get("message_clean") or ""
        for doc in storage.processed.find({"channel": "dailybountywriteup"}, {"message_clean": 1})
    ]
    add_group(bounty_texts, "irrelevant", "telegram_bounty_writeup")

    news_texts = [
        doc.get("searchable_text") or ""
        for doc in storage.provider_records.find({"source": "cyber_news", "record_type": "news_article"})
    ]
    add_group(news_texts, "irrelevant", "cyber_news")

    # Deduplicate by cleaned text and shuffle reproducibly
    deduped = []
    seen = set()
    for text, label, origin in rows:
        if text not in seen:
            seen.add(text)
            deduped.append((text, label, origin))

    rng.shuffle(deduped)
    return deduped


def main():
    storage = get_storage()
    asyncio.run(top_up_providers(storage))
    rows = collect_rows(storage)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label", "origin"])
        writer.writerows(rows)

    counts = Counter(label for _, label, _ in rows)
    print(f"\nSaved {len(rows)} balanced rows to {OUTPUT_PATH}")
    for label, count in sorted(counts.items()):
        print(f"  {label:<18} {count}")


if __name__ == "__main__":
    main()
