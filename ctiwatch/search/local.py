"""
Step 3.4: the LOCAL source, searches your own MongoDB (the data you collected).

It is always on, never leaves your machine, and never stores the query.
"""
from typing import List

from ctiwatch.cleaner import clean_text
from ctiwatch.search.models import ResultCard
from ctiwatch.search.sources import Source

MAX_RESULTS = 20


class LocalSource(Source):
    name = "local"
    description = "Messages collected by CTIWatch (Telegram & Dark Web), stored in your MongoDB"
    accepts = ("email", "domain", "ip", "cve", "hash", "username", "text")
    external = False

    def __init__(self, storage):
        self.storage = storage

    def search(self, search_type: str, value: str) -> List[ResultCard]:
        if search_type == "text":
            # stored text is cleaned (lowercase, no punctuation), so clean the query the same way
            cleaned = clean_text(value)
            if not cleaned:                 # only punctuation: nothing searchable, so no results
                return []
            result = self.storage.search_text(cleaned, page_size=MAX_RESULTS)
        elif search_type == "username":
            # cleaning removes '.' and '-', so look in the original text instead
            result = self.storage.search_text(value, field="message_raw", page_size=MAX_RESULTS)
        else:
            result = self.storage.find_by_indicator(search_type, value, page_size=MAX_RESULTS)
        return [self._to_card(item) for item in result["items"]]

    @staticmethod
    def _to_card(item: dict) -> ResultCard:
        category = item.get("category") or "unclassified"
        channels = item.get("channels") or [item.get("channel")]
        channel = next((c for c in channels if c), "unknown channel")
        data_types = sorted((item.get("ioc_summary") or {}).keys())
        if item.get("files"):
            data_types.append("files")
        for sig in item.get("signals") or []:
            if sig not in data_types:
                data_types.append(sig)
        return ResultCard(
            source="local",
            title=f"{category.replace('_', ' ')} in {channel}",
            category=item.get("category"),
            risk_level=item.get("risk_level"),
            date=item.get("collected_at"),
            data_types=data_types,
            snippet=item.get("message_clean") or "",
            ref=item.get("id"),
        )
