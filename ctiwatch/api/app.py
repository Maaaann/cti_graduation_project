"""
Step 2: YOUR API (FastAPI).

A thin layer: every route calls ONE method of the storage object and returns the
result. The real work (filters, sorting, pages, CVE lookup, stats) lives in storage.py.

    GET /health              is the server up?                (no key needed)
    GET /threats             list + filters + pages
    GET /threats/{id}        one threat in full
    GET /leaks/latest        newest credential / data leaks
    GET /cve/{cve_id}        threats that mention a CVE
    GET /stats               numbers for the dashboard
    POST /search             one search, many sources (query goes in the JSON body)
    GET /sources             which search sources exist and are configured
    GET /feeds/recent        overview feeds (ransomware, CVEs, C2 IOCs, cyber news)

Every route except /health needs the header   X-API-Key: <your key from .env>
Open http://127.0.0.1:8000/docs to try them in the browser.
"""
import secrets
from pathlib import Path as FilePath
from typing import List, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Security
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ctiwatch import config
from ctiwatch.cleaner import clean_text, detect_language
from ctiwatch.classifier import detect_signals, explain as explain_classification
from ctiwatch.feeds import get_dashboard_feeds
from ctiwatch.ioc_extractor import IOCExtractor
from ctiwatch.risk import assess
from ctiwatch.search.circl_cve import CirclCveSource
from ctiwatch.search.fireintel import FireIntelSource
from ctiwatch.search.local import LocalSource
from ctiwatch.search.models import SearchRequest, SearchResponse, SourceInfo
from ctiwatch.search.ransomware_live import RansomwareLiveSource
from ctiwatch.search.registry import Registry
from ctiwatch.search.service import SearchService
from ctiwatch.search.sources import SourceError
from ctiwatch.search.threatfox import ThreatFoxSource
from ctiwatch.search.xposedornot import XposedOrNotSource
from ctiwatch.storage import get_storage

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
WEB_DIR = FilePath(__file__).resolve().parent.parent / "web"


class AiClassifyRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)


def create_app(store=None, api_key=None, registry=None):
    """
    store    a storage object (tests pass a fake one; normally None = use get_storage())
    api_key  overrides API_KEY from .env (used by tests)
    registry the search sources (None = just the local source; external ones are added later)
    """
    app = FastAPI(
        title="CTIWatch API",
        version="0.1",
        description="Threat data collected from Telegram, classified and risk-scored.",
    )
    holder = {"store": store, "search": None}

    # ---- dependencies (small helpers that routes ask for) -------------------------------
    def get_store():
        if holder["store"] is None:
            holder["store"] = get_storage()        # connects on the first request
        return holder["store"]

    def get_search_service():
        if holder["search"] is None:
            reg = registry
            if reg is None:
                store_obj = get_store()
                reg = Registry()
                reg.register(LocalSource(store_obj))
                reg.register(RansomwareLiveSource(store_obj))
                reg.register(FireIntelSource(store_obj))
                reg.register(XposedOrNotSource(store_obj))
                reg.register(ThreatFoxSource(store_obj))
                reg.register(CirclCveSource(store_obj))
            holder["search"] = SearchService(reg)
        return holder["search"]

    def require_key(provided: Optional[str] = Security(api_key_header)):
        expected = api_key if api_key is not None else config.API_KEY
        if not expected:
            raise HTTPException(503, "API_KEY is not set on the server")
        if not provided or not secrets.compare_digest(provided.encode(), expected.encode()):
            raise HTTPException(401, "Missing or wrong API key")

    protected = [Depends(require_key)]

    # ---- turn storage errors into clean HTTP answers -------------------------------------
    @app.exception_handler(ValueError)
    async def bad_input(request, exc):             # e.g. "not a valid CVE id"
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(NotImplementedError)
    async def needs_mongo(request, exc):           # STORAGE_BACKEND is still "file"
        return JSONResponse(status_code=503, content={"detail": str(exc)})

    @app.exception_handler(SourceError)
    async def provider_error(request, exc):
        return JSONResponse(status_code=502, content={"detail": str(exc)})

    # ---- routes ---------------------------------------------------------------------------
    if WEB_DIR.exists():
        @app.middleware("http")
        async def no_cache_ui(request, call_next):
            response = await call_next(request)
            if request.url.path == "/" or request.url.path.startswith("/static/"):
                response.headers["Cache-Control"] = "no-store"
            return response

        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def dashboard():
            return FileResponse(WEB_DIR / "index.html")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/threats", dependencies=protected)
    def list_threats(
        category: Optional[str] = Query(None, max_length=40, description="e.g. credential_leak"),
        risk_level: Optional[str] = Query(None, max_length=10, description="LOW, MEDIUM, HIGH or CRITICAL"),
        channel: Optional[str] = Query(None, max_length=80, description="seen in this channel"),
        source: Optional[Literal["telegram", "darkweb"]] = Query(None, description="telegram or darkweb"),
        q: Optional[str] = Query(None, max_length=120, description="search company or keyword mentions"),
        days: Optional[int] = Query(None, ge=1, le=3650, description="only the last N days"),
        sort: Literal["newest", "risk", "sightings"] = "newest",
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=100),
        store=Depends(get_store),
    ):
        return store.list_threats(category=category, risk_level=risk_level, channel=channel,
                                  source=source, q=q, days=days, sort=sort, page=page, page_size=page_size)

    @app.get("/threats/{threat_id}", dependencies=protected)
    def get_threat(threat_id: str = Path(..., max_length=64), store=Depends(get_store)):
        threat = store.get_threat(threat_id)
        if threat is None:
            raise HTTPException(404, "Threat not found")
        threat = dict(threat)
        threat["ai_explanation"] = explain_classification(
            threat.get("message_clean") or "",
            threat.get("iocs"),
        )
        return threat

    @app.post("/ai/classify", dependencies=protected)
    def ai_classify_sandbox(body: AiClassifyRequest):
        """Read-only live Explainable AI test endpoint (never writes to MongoDB)."""
        raw = body.text.strip()
        if not raw:
            raise ValueError("text is empty")
        cleaned = clean_text(raw)
        extraction = IOCExtractor().extract(raw)
        iocs = extraction["iocs"]
        explanation = explain_classification(cleaned, iocs)
        signals = detect_signals(cleaned, iocs)
        risk = assess({
            "category": explanation["category"],
            "confidence": explanation["confidence"],
            "iocs": iocs,
            "files": [],
            "sightings": 1,
        })
        return {
            "raw_text": raw,
            "cleaned_text": cleaned,
            "language": detect_language(cleaned) if cleaned else "unknown",
            "category": explanation["category"],
            "confidence": explanation["confidence"],
            "method": explanation["method"],
            "probabilities": explanation["probabilities"],
            "top_features": explanation["top_features"],
            "iocs": iocs,
            "signals": signals,
            "risk_score": risk["risk_score"],
            "risk_level": risk["risk_level"],
            "risk_reasons": risk["risk_reasons"],
        }

    @app.get("/leaks/latest", dependencies=protected)
    def latest_leaks(limit: int = Query(20, ge=1, le=100), store=Depends(get_store)):
        return {"items": store.latest_leaks(limit=limit)}

    @app.get("/cve/{cve_id}", dependencies=protected)
    def threats_by_cve(
        cve_id: str = Path(..., max_length=30),
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=100),
        store=Depends(get_store),
    ):
        return store.find_by_cve(cve_id, page=page, page_size=page_size)

    @app.get("/stats", dependencies=protected)
    def stats(days: int = Query(7, ge=1, le=90), store=Depends(get_store)):
        return store.stats(days=days)

    @app.post("/search", response_model=SearchResponse, dependencies=protected)
    def search(body: SearchRequest, service=Depends(get_search_service)):
        return service.search(body.query, body.type, body.sources)

    @app.get("/sources", response_model=List[SourceInfo], dependencies=protected)
    def sources(service=Depends(get_search_service)):
        return service.registry.info()

    @app.get("/feeds/recent", dependencies=protected)
    def recent_feeds(
        limit: int = Query(6, ge=1, le=20),
        refresh_news: bool = Query(False, description="force a fresh RSS news fetch"),
        store=Depends(get_store),
    ):
        return get_dashboard_feeds(store, limit=limit, refresh_news=refresh_news)

    # ---- Ransomware.live explorer (negotiations, ransom notes, group IOCs) ---------------
    def get_rw_source(service=Depends(get_search_service)):
        src = service.registry.get("ransomware_live")
        if src is None or not src.is_configured():
            raise HTTPException(503, "Ransomware.live API key is not configured")
        return src

    @app.get("/ransomware/recent", dependencies=protected)
    async def ransomware_recent_victims(
        order: Literal["discovered", "attacked"] = Query("discovered"),
        limit: int = Query(25, ge=1, le=100),
        rw=Depends(get_rw_source),
    ):
        try:
            docs = await rw.get_recent_victims(order=order)
            sliced = docs[:limit]
            return {"order": order, "cached": False, "count": len(sliced), "items": sliced}
        except SourceError as exc:
            cached = rw.get_cached_recent_victims(limit=limit)
            if cached:
                return {
                    "order": order,
                    "cached": True,
                    "notice": f"Live Ransomware.live API unavailable ({exc}); showing cached victims from MongoDB.",
                    "count": len(cached),
                    "items": cached,
                }
            raise

    @app.get("/ransomware/negotiations", dependencies=protected)
    async def ransomware_negotiations(
        group: Optional[str] = Query(None, max_length=80),
        chat_id: Optional[str] = Query(None, max_length=120),
        rw=Depends(get_rw_source),
    ):
        if group and chat_id:
            return {"mode": "detail", "data": await rw.get_negotiation(group, chat_id)}
        if group:
            return {"mode": "chats", "group": group.strip(), "data": await rw.list_negotiations(group)}
        return {"mode": "groups", "data": await rw.list_negotiations()}

    @app.get("/ransomware/ransomnotes", dependencies=protected)
    async def ransomware_notes(
        group: Optional[str] = Query(None, max_length=80),
        note_name: Optional[str] = Query(None, max_length=160),
        rw=Depends(get_rw_source),
    ):
        if group and note_name:
            return {"mode": "detail", "data": await rw.get_ransomnote(group, note_name)}
        if group:
            return {"mode": "notes", "group": group.strip(), "data": await rw.list_ransomnotes(group)}
        return {"mode": "groups", "data": await rw.list_ransomnotes()}

    @app.get("/ransomware/iocs/{group}", dependencies=protected)
    async def ransomware_group_iocs(
        group: str = Path(..., max_length=80),
        rw=Depends(get_rw_source),
    ):
        return {"group": group.strip(), "data": await rw.get_group_iocs(group)}

    return app


app = create_app()
