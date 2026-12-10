"""
Step 3.5: the SEARCH SERVICE, one search, many sources.

    query + type  ->  resolve_query  ->  pick sources  ->  ask them in parallel
                  ->  merge the cards  ->  report how each source did

* A slow source is cut off after `timeout` seconds; a crashing source is reported
  as an error. Neither stops the other sources.
* The query is NEVER logged or stored. Log lines only contain the source name and
  the kind of error.
"""
import logging
from concurrent.futures import ThreadPoolExecutor, wait

from ctiwatch.search.detect import resolve_query
from ctiwatch.search.models import SearchResponse, SourceStatus
from ctiwatch.search.sources import SourceError

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 36.0   # just above FireIntel's 35s httpx timeout


class SearchService:
    def __init__(self, registry, timeout=DEFAULT_TIMEOUT_SECONDS):
        self.registry = registry
        self.timeout = timeout

    def search(self, query, search_type=None, source_names=None) -> SearchResponse:
        """Raises ValueError for a bad query or an unknown source name."""
        resolved = resolve_query(query, search_type)
        sources = self.registry.select(resolved["type"], source_names)

        cards, statuses = [], []
        if sources:
            pool = ThreadPoolExecutor(max_workers=len(sources))
            futures = {pool.submit(s.search, resolved["type"], resolved["value"]): s for s in sources}
            done, not_done = wait(futures, timeout=self.timeout)
            pool.shutdown(wait=False, cancel_futures=True)       # never wait for a stuck source

            for future, source in futures.items():          # keep the registry order
                if future in not_done:
                    statuses.append(SourceStatus(name=source.name, status="timeout",
                                                 error=f"no answer within {self.timeout:g}s"))
                    continue
                try:
                    found = future.result()
                except SourceError as exc:
                    statuses.append(SourceStatus(name=source.name, status="error", error=str(exc)))
                except Exception as exc:                    # a bug in one source must not break the search
                    log.warning("source %s failed: %s", source.name, type(exc).__name__)
                    statuses.append(SourceStatus(name=source.name, status="error",
                                                 error="the source failed unexpectedly"))
                else:
                    cards.extend(found)
                    statuses.append(SourceStatus(name=source.name, status="ok", count=len(found)))

        cards.sort(key=lambda c: c.date or "", reverse=True)    # newest first, undated last
        return SearchResponse(
            type=resolved["type"], auto_detected=resolved["auto"], value=resolved["value"],
            total=len(cards), results=cards, sources=statuses,
        )
