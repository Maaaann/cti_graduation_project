"""
CTIWatch - PLACEHOLDER classifier (keyword rules)

This exists so the whole pipeline can run before the AI model is trained.
Later you replace the body of classify() with the trained model.
Nothing else in the project changes, because the output format stays the same:

    {"category": "credential_leak", "confidence": 0.8, "method": "keyword_rules"}
"""

import re

CATEGORIES = ["credential_leak", "data_breach", "ransomware", "exploit_cve", "irrelevant"]

RULES = {
    "exploit_cve": r"\bcve-\d{4}-\d+|\b0-?day\b|\bpoc\b|\bexploit\b|\brce\b",
    "ransomware": r"ransom|lockbit|blackcat|alphv|\bclop\b|\bconti\b|\bakira\b|encryptor",
    "credential_leak": r"combo|stealer|\blogs?\b|credentials?|passwords?|\baccounts?\b|cookies",
    "data_breach": r"database|\bdb\b|dump|breach|\bleak(ed|s)?\b|records|\bsql\b",
}

# Safe high-level threat signal tags (flags mentions ONLY — never stores secrets or card numbers).
SIGNAL_RULES = {
    "credentials": r"\bcombo\b|stealer|credentials?|passwords?|\blogins?\b|cookies",
    "database_dump": r"database|\bsql\b|\bdump\b|breach|\bleak(ed|s)?\b|\brecords\b",
    "ransomware": r"ransom|lockbit|blackcat|alphv|\bclop\b|\bconti\b|\bakira\b|encryptor",
    "exploit_cve": r"\bcve-\d{4}-\d+|\b0-?day\b|\bpoc\b|\bexploit\b|\brce\b",
    "financial_bin_cards": r"\bbins?\b|\bcvv\b|\bfullz\b|credit\s*cards?|cc\s*dump|bank\s*logs?|\biban\b|\bswift\b",
    "intellectual_property": r"source\s*code|blueprints?|proprietary|internal\s*docs?|confidential|trade\s*secrets?|git\s*repo",
}


def detect_signals(text, iocs=None, files=None):
    """Return sorted list of safe threat-signal tags mentioned in a post."""
    t = (text or "").lower()
    tags = {name for name, pattern in SIGNAL_RULES.items() if re.search(pattern, t)}
    if iocs:
        types = {i.get("type") for i in iocs}
        if "cve" in types:
            tags.add("exploit_cve")
        if "email" in types:
            tags.add("credentials")
    if files:
        names = " ".join((f.get("filename") or "").lower() for f in files)
        if any(ext in names for ext in (".sql", ".csv", ".db")):
            tags.add("database_dump")
    return sorted(tags)


def classify(text, iocs=None):
    """Return the category with the most keyword hits. Same interface as the future model."""
    t = (text or "").lower()
    hits = {cat: len(re.findall(p, t)) for cat, p in RULES.items()}

    # A CVE found by the IOC extractor is strong evidence on its own.
    if iocs and any(i["type"] == "cve" for i in iocs):
        hits["exploit_cve"] += 2

    best = max(hits, key=hits.get)
    if hits[best] == 0:
        return {"category": "irrelevant", "confidence": 0.5, "method": "keyword_rules"}

    confidence = 0.6 if hits[best] == 1 else 0.8
    return {"category": best, "confidence": confidence, "method": "keyword_rules"}


if __name__ == "__main__":
    tests = [
        "fresh combo 50k gmail accounts",
        "new lockbit victim published",
        "working poc for CVE-2024-3094",
        "facebook 2019 database dump free",
        "good morning everyone",
    ]
    for t in tests:
        print(f"{t:<40} -> {classify(t)}")
