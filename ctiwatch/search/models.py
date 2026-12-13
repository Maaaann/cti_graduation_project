"""
Step 3.2a: the RESULT CARD, the one shape every source must return.

The dashboard only ever has to understand this card, whether the answer came
from your own MongoDB or from an external platform added later.

Safety by design: the card has no field for passwords, password hashes or
leaked file content. A source can only say THAT something was found
(name, date, kind of data), never hand over the secret itself.
"""
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_SNIPPET = 300
MAX_TITLE = 200


class ResultCard(BaseModel):
    model_config = ConfigDict(extra="forbid")      # unknown fields are an error, not silently kept

    source: str                                    # which source found it, e.g. "local"
    title: str                                     # short headline, e.g. "Adobe breach (2013)"
    category: Optional[str] = None                 # credential_leak, data_breach, ransomware ...
    risk_level: Optional[str] = None               # LOW / MEDIUM / HIGH / CRITICAL
    date: Optional[str] = None                     # ISO text: when it happened or was collected
    data_types: List[str] = Field(default_factory=list)   # e.g. ["emails", "usernames"]. Names only
    snippet: str = ""                              # short, already-cleaned context text
    ref: Optional[str] = None                      # id to open the full record (local: threat id)
    url: Optional[str] = None                      # safe clearnet reference link to continue exploring

    @field_validator("title")
    @classmethod
    def _short_title(cls, v):
        return v.strip()[:MAX_TITLE] or "(untitled)"

    @field_validator("snippet")
    @classmethod
    def _short_snippet(cls, v):
        return v.strip()[:MAX_SNIPPET]

    @field_validator("url")
    @classmethod
    def _safe_url(cls, v):
        if not v:
            return None
        val = str(v).strip()
        low = val.lower()
        # Allow only clearnet http/https links (never javascript: or .onion links)
        if not low.startswith(("http://", "https://")) or ".onion" in low:
            return None
        return val[:500]


class SearchRequest(BaseModel):
    """The JSON body of POST /search (a body, not the URL, so queries stay out of logs)."""
    model_config = ConfigDict(extra="forbid")

    query: str = Field(..., min_length=1, max_length=200)
    type: str = Field("auto", max_length=20, description="auto, email, domain, ip, cve, hash, username or text")
    sources: Optional[List[str]] = Field(None, max_length=10, description="omit = local sources only")


class SourceInfo(BaseModel):
    """What GET /sources shows for each source."""
    name: str
    description: str
    accepts: List[str]
    configured: bool


class SourceStatus(BaseModel):
    """How one source did during one search."""
    name: str
    status: str                       # "ok", "error" or "timeout"
    count: int = 0
    error: Optional[str] = None       # short safe message, never the query


class SearchResponse(BaseModel):
    type: str                         # the search type that was used
    auto_detected: bool
    value: str                        # the cleaned query (returned to the caller only, never stored)
    total: int
    results: List[ResultCard]
    sources: List[SourceStatus]
