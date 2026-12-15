"""
Where data lives. Two backends with the SAME method names:

    Storage        JSONL files   (data/raw, data/processed, data/state.json)
    MongoStorage   MongoDB       (collections: raw_messages, threats, collector_state)

The rest of the project calls get_storage(), which picks one using
STORAGE_BACKEND in .env ("file" or "mongo").
"""
import hashlib
import json
import math
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ctiwatch import config
from ctiwatch.dates import to_mongo_dt

LEAK_CATEGORIES = ("credential_leak", "data_breach")     # what "latest leaks" shows
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
SORTS = {                                                # sort name -> MongoDB sort
    "newest": [("collected_at_dt", -1), ("_id", 1)],
    "risk": [("risk_score", -1), ("collected_at_dt", -1), ("_id", 1)],
    "sightings": [("sightings", -1), ("collected_at_dt", -1), ("_id", 1)],
}


class Storage:
    def __init__(self, data_dir=None):
        self.data_dir = Path(data_dir or config.DATA_DIR)
        self.raw_dir = self.data_dir / "raw"
        self.processed_path = self.data_dir / "processed" / "processed.jsonl"
        self.state_path = self.data_dir / "state.json"
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.processed_path.parent.mkdir(parents=True, exist_ok=True)

    # -- writing ---------------------------------------------------------
    @staticmethod
    def _append(path, record):
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def save_raw(self, record, source="telegram"):
        self._append(self.raw_dir / f"{source}.jsonl", record)

    def save_processed(self, record):
        self._append(self.processed_path, record)

    # -- reading ---------------------------------------------------------
    @staticmethod
    def _read_jsonl(path):
        if not Path(path).exists():
            return
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue            # skip a half-written line instead of crashing

    def iter_raw(self):
        """All raw records. Old files used the key 'message'; it is renamed to 'message_raw'."""
        for path in sorted(self.raw_dir.glob("*.jsonl")):
            for rec in self._read_jsonl(path):
                if "message_raw" not in rec and "message" in rec:
                    rec["message_raw"] = rec.pop("message")
                yield rec

    def iter_processed(self):
        yield from self._read_jsonl(self.processed_path)

    def load_fingerprints(self):
        """So a restart never stores the same message twice."""
        return {r["fingerprint"] for r in self.iter_processed() if "fingerprint" in r}

    def reset_processed(self):
        if self.processed_path.exists():
            self.processed_path.unlink()

    def record_sighting(self, fingerprint, record):
        """The file backend does not count repeats (MongoDB does)."""
        return None

    def _needs_mongo(self, *args, **kwargs):
        raise NotImplementedError("Searching and the API need STORAGE_BACKEND=mongo in .env")

    list_threats = get_threat = latest_leaks = find_by_cve = stats = _needs_mongo
    find_by_indicator = search_text = _needs_mongo
    get_provider_record = upsert_provider_record = find_provider_records = search_provider_records = _needs_mongo

    # -- collector state -------------------------------------------------
    def load_state(self):
        if self.state_path.exists():
            try:
                return json.loads(self.state_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                return {}
        return {}

    def save_state(self, state):
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)       # atomic: never leaves a broken file


# ---------------------------------------------------------------------------
# MongoDB backend
# ---------------------------------------------------------------------------
class MongoStorage:
    """
    Same methods as Storage, so pipeline.py and the collector do not change.

    raw_messages     every collected message, untouched
                     _id = "source:channel:message_id", so saving twice is harmless
    threats          processed records (what the API/dashboard will read)
                     _id = the message fingerprint, so the same message can only
                     exist once. Repeats are counted in "sightings" and "channels"
                     ("message_keys" remembers which raw messages were already counted).
    collector_state  last message id seen per channel
    """

    def __init__(self, uri=None, db_name=None, client=None):
        if client is None:
            from pymongo import MongoClient       # imported here so file mode needs no pymongo
            client = MongoClient(uri or config.MONGO_URI, serverSelectionTimeoutMS=5000)
        self.client = client
        self.db = client[db_name or config.MONGO_DB]
        self.raw = self.db["raw_messages"]
        self.processed = self.db["threats"]
        self.state = self.db["collector_state"]
        self.provider_records = self.db["provider_records"]
        self._ensure_indexes()

    def _ensure_indexes(self):
        self.processed.create_index("category")
        self.processed.create_index("risk_level")
        self.processed.create_index("channels")
        self.processed.create_index([("collected_at_dt", -1)])
        self.processed.create_index([("risk_score", -1)])
        self.processed.create_index([("iocs.type", 1), ("iocs.value", 1)])   # IOC and CVE lookups
        self.processed.create_index("ioc_values")                            # easy flat lookup in Compass
        self.processed.create_index("signals")                               # leak-signal tags
        self.provider_records.create_index(
            [("source", 1), ("record_type", 1), ("external_id", 1)], unique=True
        )
        self.provider_records.create_index([("source", 1), ("record_type", 1), ("target_name", 1)])
        self.provider_records.create_index("threat_actor")
        self.provider_records.create_index("country_code")
        self.provider_records.create_index([("discovered_at", -1)])

    # -- raw -------------------------------------------------------------
    @staticmethod
    def _raw_id(record):
        source = record.get("source", "telegram")
        if record.get("channel") and record.get("message_id") is not None:
            return f"{source}:{record['channel']}:{record['message_id']}"
        # very old records have no message_id: derive a stable id from the content
        basis = f"{record.get('channel')}|{record.get('collected_at')}|{record.get('message_raw') or record.get('message')}"
        return f"{source}:hash:{hashlib.md5(basis.encode('utf-8')).hexdigest()}"

    def save_raw(self, record, source="telegram"):
        doc = dict(record)
        doc.setdefault("source", source)
        doc["_id"] = self._raw_id(doc)
        self.raw.replace_one({"_id": doc["_id"]}, doc, upsert=True)

    def iter_raw(self):
        for doc in self.raw.find():
            doc.pop("_id", None)
            if "message_raw" not in doc and "message" in doc:
                doc["message_raw"] = doc.pop("message")
            yield doc

    # -- processed ---------------------------------------------------------
    def save_processed(self, record):
        from pymongo.errors import DuplicateKeyError
        fp = record["fingerprint"]
        now = record.get("processed_at") or datetime.now(timezone.utc).isoformat()
        doc = dict(record)
        doc.update({
            "_id": fp,
            "sightings": 1,
            "first_seen": now,
            "last_seen": now,
            "channels": [record.get("channel")],
            "message_keys": [self._raw_id(record)],     # which raw messages were already counted
            "collected_at_dt": to_mongo_dt(record.get("collected_at")),   # real date, for sorting
        })
        try:
            self.processed.insert_one(doc)
        except DuplicateKeyError:                 # already stored: count it instead
            self.record_sighting(fp, record)

    def record_sighting(self, fingerprint, record):
        """
        A DIFFERENT raw message with the same text appeared (maybe in another channel): count it.
        Re-reading a message that was already counted changes nothing, so running
        run_batch.py again never inflates the numbers.
        """
        key = self._raw_id(record)
        self.processed.update_one(
            {"_id": fingerprint, "message_keys": {"$ne": key}},     # only if not counted yet
            {
                "$inc": {"sightings": 1},
                "$set": {"last_seen": datetime.now(timezone.utc).isoformat()},
                "$addToSet": {"channels": record.get("channel"), "message_keys": key},
            },
        )

    def iter_processed(self):
        for doc in self.processed.find():
            doc.pop("_id", None)                  # same shape as the file backend
            yield doc

    def load_fingerprints(self):
        return {d["_id"] for d in self.processed.find({}, {"_id": 1})}

    def reset_processed(self):
        self.processed.delete_many({})

    # -- collector state ---------------------------------------------------
    def load_state(self):
        return {d["_id"]: d["last_id"] for d in self.state.find()}

    def save_state(self, state):
        for channel, last_id in state.items():
            self.state.update_one({"_id": channel}, {"$set": {"last_id": last_id}}, upsert=True)


    # ======================================================================
    # Queries used by the API
    # ======================================================================
    @staticmethod
    def _clean_str(name, value):
        """Filters must be plain text. A dict like {"$ne": ""} would change the query."""
        if value is None or value == "":
            return None
        if not isinstance(value, str):
            raise ValueError(f"{name} must be text")
        return value.strip()

    @staticmethod
    def _snippet(text, term=None, max_len=300):
        """Return up to max_len chars, centered around `term` when it appears in text."""
        text = text or ""
        if len(text) <= max_len or not term:
            return text[:max_len]
        idx = text.lower().find(str(term).lower())
        if idx == -1:
            return text[:max_len]
        half = (max_len - len(term)) // 2
        start = max(0, idx - max(20, half))
        end = min(len(text), start + max_len)
        snippet = text[start:end].strip()
        if start > 0:
            snippet = "..." + snippet
        if end < len(text):
            snippet = snippet + "..."
        return snippet[:max_len]

    @classmethod
    def _public(cls, doc, summary=False, snippet_term=None):
        """What the API may show: no internal fields. The id is the message fingerprint."""
        doc = dict(doc)
        doc["id"] = doc.pop("_id")
        for hidden in ("message_keys", "collected_at_dt"):
            doc.pop(hidden, None)
        if summary:                                     # list view: short and light
            doc.pop("rejected_candidates", None)
            doc.pop("message_raw", None)
            doc["message_clean"] = cls._snippet(doc.get("message_clean"), snippet_term)
        return doc

    def _paged(self, query, sort, page, page_size, snippet_term=None):
        page = max(1, int(page))
        page_size = min(max(1, int(page_size)), MAX_PAGE_SIZE)
        total = self.processed.count_documents(query)
        cursor = (self.processed.find(query).sort(sort)
                  .skip((page - 1) * page_size).limit(page_size))
        return {
            "items": [self._public(d, summary=True, snippet_term=snippet_term) for d in cursor],
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": math.ceil(total / page_size),
        }

    def list_threats(self, category=None, risk_level=None, channel=None, source=None, q=None,
                     days=None, sort="newest", page=1, page_size=DEFAULT_PAGE_SIZE):
        query = {}
        category = self._clean_str("category", category)
        if category:
            query["category"] = category.lower()
        risk_level = self._clean_str("risk_level", risk_level)
        if risk_level:
            query["risk_level"] = risk_level.upper()
        channel = self._clean_str("channel", channel)
        if channel:
            query["channels"] = channel                 # seen in this channel at least once
        source = self._clean_str("source", source)
        if source:
            query["source"] = source.lower()            # e.g. "telegram" or "darkweb"
        q = self._clean_str("q", q)
        snippet_term = None
        if q:
            words = q.split()[:self.MAX_TEXT_WORDS]
            if words:
                snippet_term = words[0]
                query["$and"] = [
                    {"$or": [
                        {"message_clean": {"$regex": re.escape(w), "$options": "i"}},
                        {"channel": {"$regex": re.escape(w), "$options": "i"}},
                    ]}
                    for w in words
                ]
        if days is not None:
            days = int(days)
            if days < 1:
                raise ValueError("days must be 1 or more")
            since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
            query["collected_at_dt"] = {"$gte": since}
        if sort not in SORTS:
            raise ValueError(f"sort must be one of: {', '.join(SORTS)}")
        return self._paged(query, SORTS[sort], page, page_size, snippet_term=snippet_term)

    def get_threat(self, threat_id):
        threat_id = self._clean_str("threat_id", threat_id)
        doc = self.processed.find_one({"_id": threat_id}) if threat_id else None
        return self._public(doc) if doc else None

    def latest_leaks(self, limit=20):
        limit = min(max(1, int(limit)), MAX_PAGE_SIZE)
        query = {"category": {"$in": list(LEAK_CATEGORIES)}}
        return self._paged(query, SORTS["newest"], 1, limit)["items"]

    @staticmethod
    def normalize_cve(value):
        """'cve-2024-3094' -> 'CVE-2024-3094'. Raises ValueError for anything else."""
        text = str(value or "").strip().upper()
        text = re.sub("[\u2010-\u2015]", "-", text)          # fancy dashes -> normal dash
        match = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", text)
        if not match:
            raise ValueError("not a valid CVE id (expected CVE-YYYY-NNNN)")
        return f"CVE-{match.group(1)}-{match.group(2)}"

    def find_by_cve(self, cve_id, page=1, page_size=DEFAULT_PAGE_SIZE):
        cve = self.normalize_cve(cve_id)
        query = {"iocs": {"$elemMatch": {"type": "cve", "value": cve}}}
        result = self._paged(query, SORTS["newest"], page, page_size)
        result["cve"] = cve
        return result

    # search type -> the IOC types stored in the database that it should match
    INDICATOR_TYPES = {
        "email": ["email"],
        "domain": ["domain", "onion_domain"],
        "ip": ["ipv4", "ipv6"],
        "cve": ["cve"],
        "hash": ["md5", "sha1", "sha256"],
    }
    TEXT_FIELDS = ("message_clean", "message_raw")
    MAX_TEXT_WORDS = 5

    def find_by_indicator(self, search_type, value, page=1, page_size=DEFAULT_PAGE_SIZE):
        """Exact match on an extracted IOC (email, domain, ip, cve, hash)."""
        ioc_types = self.INDICATOR_TYPES.get(search_type)
        if not ioc_types:
            raise ValueError(f"indicator search does not support type '{search_type}'")
        value = self._clean_str("value", value)
        if not value:
            raise ValueError("value is empty")
        query = {"iocs": {"$elemMatch": {"type": {"$in": ioc_types}, "value": value}}}
        return self._paged(query, SORTS["newest"], page, page_size, snippet_term=value)

    def search_text(self, text, field="message_clean", page=1, page_size=DEFAULT_PAGE_SIZE):
        """Every word must appear (case-insensitive). Words are escaped, so they are
        plain text and can never act as a regex or a MongoDB operator."""
        if field not in self.TEXT_FIELDS:
            raise ValueError("unsupported text field")
        text = self._clean_str("text", text)
        words = (text or "").split()[:self.MAX_TEXT_WORDS]
        if not words:
            raise ValueError("text is empty")
        query = {"$and": [{field: {"$regex": re.escape(w), "$options": "i"}} for w in words]}
        return self._paged(query, SORTS["newest"], page, page_size, snippet_term=words[0])

    def stats(self, days=7):
        days = min(max(1, int(days)), 90)

        def count_by(field):
            rows = self.processed.aggregate([{"$group": {"_id": "$" + field, "count": {"$sum": 1}}}])
            return {(r["_id"] or "unknown"): r["count"] for r in rows}

        by_risk = {level: 0 for level in RISK_LEVELS}
        by_risk.update(count_by("risk_level"))

        total_sightings = 0
        for row in self.processed.aggregate([{"$group": {"_id": None, "n": {"$sum": "$sightings"}}}]):
            total_sightings = row["n"]

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        start = today - timedelta(days=days - 1)
        per_day = {(start + timedelta(days=i)).date().isoformat(): 0 for i in range(days)}
        for doc in self.processed.find({"collected_at_dt": {"$gte": start}}, {"collected_at_dt": 1}):
            key = doc["collected_at_dt"].date().isoformat()
            if key in per_day:
                per_day[key] += 1

        return {
            "total_threats": self.processed.count_documents({}),
            "total_raw_messages": self.raw.count_documents({}),
            "total_sightings": total_sightings,
            "last_24h": self.processed.count_documents({"collected_at_dt": {"$gte": now - timedelta(days=1)}}),
            "by_risk_level": by_risk,
            "by_category": count_by("category"),
            "by_source": count_by("source"),
            "by_classifier": count_by("classifier_method"),
            "by_channel": count_by("channel"),
            "per_day": [{"date": d, "count": c} for d, c in per_day.items()],
        }

    # ======================================================================
    # External provider cache-aside records (e.g. Ransomware.live)
    # ======================================================================
    @classmethod
    def _provider_id(cls, source, record_type, external_id):
        src = cls._clean_str("source", source)
        rtype = cls._clean_str("record_type", record_type)
        ext_id = cls._clean_str("external_id", external_id)
        if not src or not rtype or not ext_id:
            raise ValueError("source, record_type, and external_id are required")
        return f"{src}:{rtype}:{ext_id}"

    def get_provider_record(self, source, record_type, external_id):
        """Cache-aside lookup by composite key (source, record_type, external_id)."""
        doc_id = self._provider_id(source, record_type, external_id)
        doc = self.provider_records.find_one({"_id": doc_id})
        if doc is None:
            return None
        doc = dict(doc)
        doc.pop("_id", None)
        return doc

    def find_provider_records(self, source, record_type, target_name=None, limit=50):
        """Find cached provider records by source, record_type, and optional exact target_name."""
        src = self._clean_str("source", source)
        rtype = self._clean_str("record_type", record_type)
        if not src or not rtype:
            raise ValueError("source and record_type are required")
        query = {"source": src, "record_type": rtype}
        target = self._clean_str("target_name", target_name)
        if target:
            query["target_name"] = target
        limit = min(max(1, int(limit)), MAX_PAGE_SIZE)
        docs = []
        for doc in self.provider_records.find(query).sort("discovered_at", -1).limit(limit):
            item = dict(doc)
            item.pop("_id", None)
            docs.append(item)
        return docs

    PROVIDER_SEARCH_FIELDS = ("target_name", "threat_actor", "searchable_text")

    def search_provider_records(self, source, record_type, text, field="searchable_text", limit=20):
        """Case-insensitive escaped substring match on cached provider records."""
        if field not in self.PROVIDER_SEARCH_FIELDS:
            raise ValueError("unsupported provider search field")
        src = self._clean_str("source", source)
        rtype = self._clean_str("record_type", record_type)
        term = self._clean_str("text", text)
        if not src or not rtype or not term:
            raise ValueError("source, record_type, and text are required")
        limit = min(max(1, int(limit)), MAX_PAGE_SIZE)
        query = {
            "source": src,
            "record_type": rtype,
            field: {"$regex": re.escape(term), "$options": "i"},
        }
        docs = []
        for doc in self.provider_records.find(query).sort("discovered_at", -1).limit(limit):
            item = dict(doc)
            item.pop("_id", None)
            docs.append(item)
        return docs

    def upsert_provider_record(self, record):
        """
        Idempotent upsert for an external provider record.
        Uses a deterministic composite _id so re-polling never creates duplicates,
        and preserves existing ml_metadata labels on subsequent upserts.
        """
        source = self._clean_str("source", record.get("source"))
        record_type = self._clean_str("record_type", record.get("record_type"))
        external_id = self._clean_str("external_id", record.get("external_id"))
        doc_id = self._provider_id(source, record_type, external_id)

        ml_metadata = record.get("ml_metadata") or {
            "ml_labels": [],
            "reviewed": False,
            "dataset_ready": True,
        }
        payload_fields = {
            "source": source,
            "record_type": record_type,
            "external_id": external_id,
            "threat_actor": record.get("threat_actor") or "",
            "target_name": record.get("target_name") or "",
            "country_code": (record.get("country_code") or "").upper(),
            "discovered_at": record.get("discovered_at") or "",
            "fetched_at": record.get("fetched_at") or datetime.now(timezone.utc).isoformat(),
            "searchable_text": record.get("searchable_text") or "",
            "raw_payload": record.get("raw_payload") if record.get("raw_payload") is not None else {},
        }
        self.provider_records.update_one(
            {"_id": doc_id},
            {"$set": payload_fields, "$setOnInsert": {"ml_metadata": dict(ml_metadata)}},
            upsert=True,
        )
        return self.get_provider_record(source, record_type, external_id)


def get_storage():
    """Pick the backend from STORAGE_BACKEND in .env (default: files)."""
    if config.STORAGE_BACKEND == "mongo":
        return MongoStorage()
    return Storage()
