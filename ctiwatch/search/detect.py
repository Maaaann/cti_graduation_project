"""
Step 3.1: what kind of thing is the user searching for?

    resolve_query("EXAMPLE[.]com")           -> {"type": "domain", "value": "example.com", "auto": True}
    resolve_query("john_doe", "username")    -> {"type": "username", "value": "john_doe", "auto": False}

Two ways in:
  * the user PICKED a type  -> we trust the choice but check the input fits it
  * type is "auto" / empty  -> we detect it with the existing IOCExtractor

Nothing here stores or logs the query.
"""
import re

from ctiwatch.ioc_extractor import IOCExtractor
from ctiwatch.storage import MongoStorage

SEARCH_TYPES = ("email", "domain", "ip", "cve", "hash", "username", "text")
MAX_QUERY_LENGTH = 200
MIN_TEXT_LENGTH = 3

USERNAME_RE = re.compile(r"[A-Za-z0-9_.\-]{3,64}")

# IOC extractor type -> our search type
_IOC_TO_SEARCH = {
    "email": "email",
    "domain": "domain",
    "onion_domain": "domain",
    "url": "domain",          # a pasted URL is searched by its host
    "onion_url": "domain",
    "ipv4": "ip",
    "ipv6": "ip",
    "cve": "cve",
    "md5": "hash",
    "sha1": "hash",
    "sha256": "hash",
}

_extractor = IOCExtractor()


def _host_of(ioc):
    """For URL IOCs, the value to search is the host, not the whole URL."""
    details = ioc.get("details") or {}
    return details.get("host") or details.get("hostname")


def _single_indicator(query):
    """Return (search_type, value) if the whole query is ONE indicator, else None."""
    if re.search(r"\s", query):
        return None                       # several words = free text
    # A lone hash has no context words, so the extractor rates it "low": accept that for hashes only.
    iocs = [i for i in _extractor.extract(query)["iocs"]
            if i.get("confidence") != "low" or i["type"] in ("md5", "sha1", "sha256")]
    if len(iocs) != 1:
        return None
    ioc = iocs[0]
    search_type = _IOC_TO_SEARCH.get(ioc["type"])
    if not search_type:
        return None
    value = ioc["value"]
    if ioc["type"] in ("url", "onion_url"):
        value = _host_of(ioc)
        if not value:
            return None
    return search_type, value


def _normalize(search_type, value):
    if search_type in ("email", "domain", "hash"):
        return value.lower()
    if search_type == "cve":
        return MongoStorage.normalize_cve(value)
    return value


def resolve_query(query, forced_type=None):
    """
    Decide the search type and the cleaned value.
    Raises ValueError (with a clear message) if the input is empty, too long,
    or does not fit the type the user picked.
    """
    if not isinstance(query, str):
        raise ValueError("query must be text")
    query = query.strip()
    if not query:
        raise ValueError("query is empty")
    if len(query) > MAX_QUERY_LENGTH:
        raise ValueError(f"query is too long (max {MAX_QUERY_LENGTH} characters)")

    forced_type = (forced_type or "auto").strip().lower()
    if forced_type != "auto" and forced_type not in SEARCH_TYPES:
        raise ValueError(f"type must be 'auto' or one of: {', '.join(SEARCH_TYPES)}")

    # --- the user picked a type ---------------------------------------------
    if forced_type == "username":
        if not USERNAME_RE.fullmatch(query.lstrip("@")):
            raise ValueError("not a valid username (3-64 letters, digits, _ . -)")
        return {"type": "username", "value": query.lstrip("@"), "auto": False}

    if forced_type == "text":
        if len(query) < MIN_TEXT_LENGTH:
            raise ValueError(f"text search needs at least {MIN_TEXT_LENGTH} characters")
        return {"type": "text", "value": query, "auto": False}

    if forced_type != "auto":
        found = _single_indicator(query)
        if not found or found[0] != forced_type:
            raise ValueError(f"the input is not a valid {forced_type}")
        return {"type": forced_type, "value": _normalize(*found), "auto": False}

    # --- auto-detect ---------------------------------------------------------
    found = _single_indicator(query)
    if found:
        return {"type": found[0], "value": _normalize(*found), "auto": True}
    if len(query) < MIN_TEXT_LENGTH:
        raise ValueError(f"text search needs at least {MIN_TEXT_LENGTH} characters")
    return {"type": "text", "value": query, "auto": True}
