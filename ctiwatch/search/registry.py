"""
Step 3.3: the REGISTRY, the list of sources that can answer a search.

A new platform plugs in here with ONE line:   registry.register(MySource())
"""
from typing import List, Optional

from ctiwatch.search.models import SourceInfo
from ctiwatch.search.sources import Source


class Registry:
    def __init__(self):
        self._sources = {}

    def register(self, source: Source):
        if not source.name:
            raise ValueError("a source needs a name")
        if source.name in self._sources:
            raise ValueError(f"source '{source.name}' is already registered")
        self._sources[source.name] = source

    def get(self, name: str) -> Optional[Source]:
        return self._sources.get(name)

    def all(self) -> List[Source]:
        return list(self._sources.values())

    def info(self) -> List[SourceInfo]:
        """What GET /sources shows."""
        return [s.info() for s in self.all()]

    def select(self, search_type: str, names: Optional[List[str]] = None) -> List[Source]:
        """
        Which sources should answer this search?
          * names given   -> exactly those (unknown name = error). External sources run
                             ONLY if named here: they are opt-in.
          * names omitted -> every configured LOCAL source that accepts the type.
        Sources that are unconfigured or don't accept the type are skipped.
        """
        if names:
            chosen = []
            for name in dict.fromkeys(names):          # remove duplicates, keep order
                source = self.get(name)
                if source is None:
                    raise ValueError(f"unknown source '{name}'")
                chosen.append(source)
        else:
            chosen = [s for s in self.all() if not s.external]
        return [s for s in chosen if s.is_configured() and s.can_search(search_type)]
