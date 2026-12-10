"""
Step 3.2b: the SOURCE CONTRACT, what every search source must provide.

To add a new platform later (HIBP, Hudson Rock ...), write ONE class like this:

    class MySource(Source):
        name = "mysource"
        description = "what it is"
        accepts = ("email", "domain")
        def is_configured(self): return bool(config.MY_KEY)
        def search(self, search_type, value): ... return [ResultCard(...), ...]

then register it (registry.py, next step). Nothing else in the project changes.
"""
from abc import ABC, abstractmethod
import html
from typing import List, Optional

from ctiwatch.search.models import ResultCard, SourceInfo


def sanitize_for_html(text: Optional[str]) -> str:
    """Escape raw provider text before displaying it in any HTML frontend (XSS protection)."""
    return html.escape(str(text or ""), quote=True)


class SourceError(Exception):
    """A source raises this for an expected failure (bad key, rate limit, timeout)
    with a SAFE message: never put the user's query or a secret in it."""


class Source(ABC):
    name: str = ""                 # short unique id, e.g. "local"
    description: str = ""
    accepts: tuple = ()            # search types it can answer, see detect.SEARCH_TYPES
    external: bool = False         # True = sends the query to a third party (opt-in only)

    def is_configured(self) -> bool:
        """False if it needs an API key that is missing. Unconfigured sources are skipped."""
        return True

    def can_search(self, search_type: str) -> bool:
        return search_type in self.accepts

    @abstractmethod
    def search(self, search_type: str, value: str) -> List[ResultCard]:
        """Return result cards (an empty list means 'nothing found').
        Must never store or log `value`."""

    def info(self) -> SourceInfo:
        return SourceInfo(name=self.name, description=self.description,
                          accepts=list(self.accepts), configured=self.is_configured())
