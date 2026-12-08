"""
Step 6: rule-based risk scoring.

    record (from the pipeline)  ->  assess(record)  ->  risk_score, risk_level, risk_reasons

It is NOT an AI model. Risk has no "correct answer" to learn from, so we use
transparent rules. The AI classifier's output (category + confidence) is one input.
Every point added comes with a plain-English reason.

Five signals:  category x confidence | evidence (IOCs) | files | recency
(Watchlist match and sightings come in later steps.)

TUNE THE WEIGHTS HERE, at the top of the file.
"""
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# WEIGHTS: change these numbers to tune the scoring
# ---------------------------------------------------------------------------
CATEGORY_POINTS = {            # how dangerous is this KIND of threat (max 40)
    "ransomware": 40,
    "data_breach": 35,
    "credential_leak": 35,
    "exploit_cve": 30,
    "irrelevant": 0,
}

EVIDENCE_CAP = 25              # most points the IOCs can add
EMAIL_TIERS = [(20, 10), (5, 6), (1, 3)]   # (at least N emails, points), largest first
CVE_POINTS = 8
HASH_POINTS = 5
ONION_POINTS = 4
NETWORK_POINTS = 3             # a public IP, URL or domain is present

FILE_CAP = 15
FILE_TYPES = {"zip", "rar", "7z", "txt", "csv", "sql", "json"}
FILE_TYPE_POINTS = 4
FILE_KEYWORDS = ("database", "dump", "combo", "logs", "leak", "breach",
                 "stealer", "creds", "passwords", "accounts")
FILE_KEYWORD_POINTS = 5
FILE_SIZE_TIERS_KB = [(100 * 1024, 6), (10 * 1024, 3)]   # (at least N KB, points), largest first

RECENCY_TIERS_DAYS = [(1, 15), (7, 10), (30, 5)]         # (within N days, points)

LEVELS = [(75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM")]  # (score at least N, level)
DEFAULT_LEVEL = "LOW"


# ---------------------------------------------------------------------------
# Signal 1: category x confidence
# ---------------------------------------------------------------------------
def category_points(record):
    category = record.get("category", "irrelevant")
    confidence = record.get("confidence") or 0
    base = CATEGORY_POINTS.get(category, 0)
    points = round(base * confidence)
    reason = f"category {category}: {base} x confidence {confidence:.2f} = {points}"
    return points, [reason]


# ---------------------------------------------------------------------------
# Signal 2: evidence (IOCs found in the message)
# ---------------------------------------------------------------------------
def _counts(iocs):
    """Count only trustworthy IOCs: skip low confidence and non-public IPs."""
    counts = {}
    for ioc in iocs or []:
        if ioc.get("confidence") == "low" or "non_public_ip" in ioc.get("flags", []):
            continue
        counts[ioc["type"]] = counts.get(ioc["type"], 0) + 1
    return counts


def evidence_points(iocs):
    counts = _counts(iocs)
    points, reasons = 0, []

    if counts.get("cve"):
        points += CVE_POINTS
        reasons.append(f"mentions a CVE (+{CVE_POINTS})")

    emails = counts.get("email", 0)
    for minimum, pts in EMAIL_TIERS:
        if emails >= minimum:
            points += pts
            reasons.append(f"{emails} email address(es) (+{pts})")
            break

    if any(counts.get(t) for t in ("md5", "sha1", "sha256")):
        points += HASH_POINTS
        reasons.append(f"file hash present (+{HASH_POINTS})")

    if counts.get("onion_url") or counts.get("onion_domain"):
        points += ONION_POINTS
        reasons.append(f"onion address present (+{ONION_POINTS})")

    if any(counts.get(t) for t in ("ipv4", "ipv6", "url", "domain")):
        points += NETWORK_POINTS
        reasons.append(f"public IP, URL or domain present (+{NETWORK_POINTS})")

    if points > EVIDENCE_CAP:
        reasons.append(f"evidence capped at {EVIDENCE_CAP}")
        points = EVIDENCE_CAP
    return points, reasons


# ---------------------------------------------------------------------------
# Signal 3: attached files
# ---------------------------------------------------------------------------
def file_points(files):
    points, reasons = 0, []
    files = files or []

    names = [(f.get("filename") or "").lower() for f in files]
    if any(n.rsplit(".", 1)[-1] in FILE_TYPES for n in names if "." in n):
        points += FILE_TYPE_POINTS
        reasons.append(f"archive or data file attached (+{FILE_TYPE_POINTS})")

    if any(word in n for n in names for word in FILE_KEYWORDS):
        points += FILE_KEYWORD_POINTS
        reasons.append(f"file name looks like a leak (+{FILE_KEYWORD_POINTS})")

    biggest = max((f.get("size_kb") or 0 for f in files), default=0)
    for minimum, pts in FILE_SIZE_TIERS_KB:
        if biggest >= minimum:
            points += pts
            reasons.append(f"large file, {biggest / 1024:.0f} MB (+{pts})")
            break

    if points > FILE_CAP:
        reasons.append(f"file signal capped at {FILE_CAP}")
        points = FILE_CAP
    return points, reasons


# ---------------------------------------------------------------------------
# Signal 4: recency (uses the message's own date, not our collection time)
# ---------------------------------------------------------------------------
def _parse_date(value):
    try:
        dt = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)      # assume UTC when no timezone is given
    return dt


def recency_points(collected_at, now=None):
    now = now or datetime.now(timezone.utc)
    posted = _parse_date(collected_at)
    if posted is None:
        return 0, ["post date unknown (no recency points)"]
    age_days = (now - posted).total_seconds() / 86400
    for within_days, pts in RECENCY_TIERS_DAYS:
        if age_days <= within_days:
            return pts, [f"posted within {within_days} day(s) (+{pts})"]
    return 0, ["older than 30 days (+0)"]


# ---------------------------------------------------------------------------
# Score -> level, and the one function the pipeline calls
# ---------------------------------------------------------------------------
def score_to_level(score):
    for minimum, level in LEVELS:
        if score >= minimum:
            return level
    return DEFAULT_LEVEL


def assess(record, now=None):
    """Returns {"risk_score", "risk_level", "risk_reasons"} for a processed record."""
    # Rule: an irrelevant message is always LOW, whatever else it contains.
    if record.get("category", "irrelevant") == "irrelevant":
        return {"risk_score": 0, "risk_level": "LOW",
                "risk_reasons": ["classified as irrelevant"]}

    total, reasons = 0, []
    for points, why in (
        category_points(record),
        evidence_points(record.get("iocs")),
        file_points(record.get("files")),
        recency_points(record.get("collected_at"), now),
    ):
        total += points
        reasons.extend(why)

    total = min(total, 100)
    return {"risk_score": total, "risk_level": score_to_level(total), "risk_reasons": reasons}
