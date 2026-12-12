"""
Simple cybersecurity news feed (RSS) + dashboard feed aggregator.

Pulls headlines from trusted cybersecurity RSS feeds (no API keys, no extra packages):
  * The Hacker News    (cybersecurity news - not YC Hacker News)
  * BleepingComputer
  * CISA Advisories

Articles are cached in MongoDB (`provider_records`, source="cyber_news") and
automatically refreshed every 30 minutes when the dashboard loads.
"""
import asyncio
import hashlib
import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional

import httpx

from ctiwatch.cleaner import clean_text
from ctiwatch.dates import parse_date
from ctiwatch.search.circl_cve import extract_cve_fields
from ctiwatch.search.sources import sanitize_for_html

log = logging.getLogger(__name__)

NEWS_SOURCE = "cyber_news"
NEWS_RECORD_TYPE = "news_article"
NEWS_TTL_MINUTES = 30
HTTP_TIMEOUT = 10.0

# Add or remove a cybersecurity RSS source here (1 line each).
NEWS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]

_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text: Optional[str]) -> str:
    plain = _HTML_TAG_RE.sub(" ", str(text or ""))
    return re.sub(r"\s+", " ", plain).strip()


def _safe_url(url: Optional[str]) -> str:
    """Allow only http:// or https:// links (blocks javascript: XSS links)."""
    val = str(url or "").strip()
    if val.lower().startswith(("http://", "https://")):
        return val
    return ""


def _parse_pub_date(value: Optional[str]) -> str:
    if not value:
        return ""
    text = value.strip()
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        dt = parse_date(text)
        return dt.isoformat() if dt else text


def parse_rss(xml_text: str, source_name: str, limit: int = 8) -> List[Dict[str, str]]:
    """Parse an RSS 2.0 or Atom XML string into a simple list of article dicts."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    articles: List[Dict[str, str]] = []

    # RSS 2.0: <channel><item>...</item></channel>
    for item in root.findall(".//item")[:limit]:
        title = _strip_html(item.findtext("title"))
        link = _safe_url(item.findtext("link"))
        summary = _strip_html(item.findtext("description"))[:260]
        published = _parse_pub_date(item.findtext("pubDate"))
        if title and link:
            articles.append({
                "source_name": source_name,
                "title": title,
                "summary": summary,
                "link": link,
                "published": published,
            })

    # Atom fallback: <entry>...</entry>
    if not articles:
        for entry in root.findall(".//{http://www.w3.org/2005/Atom}entry")[:limit]:
            title = _strip_html(entry.findtext("{http://www.w3.org/2005/Atom}title"))
            link_el = entry.find("{http://www.w3.org/2005/Atom}link")
            link = _safe_url(link_el.attrib.get("href") if link_el is not None else "")
            summary = _strip_html(
                entry.findtext("{http://www.w3.org/2005/Atom}summary")
                or entry.findtext("{http://www.w3.org/2005/Atom}content")
            )[:260]
            published = _parse_pub_date(
                entry.findtext("{http://www.w3.org/2005/Atom}published")
                or entry.findtext("{http://www.w3.org/2005/Atom}updated")
            )
            if title and link:
                articles.append({
                    "source_name": source_name,
                    "title": title,
                    "summary": summary,
                    "link": link,
                    "published": published,
                })

    return articles


def _is_fresh(cached_docs: List[Dict[str, Any]], ttl_minutes: int) -> bool:
    if not cached_docs:
        return False
    newest = max((parse_date(d.get("fetched_at")) for d in cached_docs), default=None)
    if newest is None:
        return False
    return datetime.now(timezone.utc) - newest < timedelta(minutes=ttl_minutes)


def _article_to_public(doc: Dict[str, Any]) -> Dict[str, str]:
    raw = doc.get("raw_payload") if isinstance(doc.get("raw_payload"), dict) else {}
    return {
        "source": sanitize_for_html(raw.get("source_name") or doc.get("target_name") or "News"),
        "title": sanitize_for_html(raw.get("title") or ""),
        "summary": sanitize_for_html(raw.get("summary") or ""),
        "link": _safe_url(raw.get("link")),
        "published": str(doc.get("discovered_at") or raw.get("published") or ""),
    }


async def _fetch_one_feed(client: httpx.AsyncClient, name: str, url: str) -> List[Dict[str, str]]:
    try:
        resp = await client.get(url)
        if resp.status_code >= 400:
            log.warning("news feed %s returned HTTP %s", name, resp.status_code)
            return []
        return parse_rss(resp.text, name)
    except httpx.HTTPError as exc:
        log.warning("news feed %s failed: %s", name, type(exc).__name__)
        return []


async def fetch_cyber_news(
    storage=None,
    *,
    force_refresh: bool = False,
    ttl_minutes: int = NEWS_TTL_MINUTES,
    limit: int = 10,
    feeds: Optional[List[tuple]] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> List[Dict[str, str]]:
    """
    Return the newest cybersecurity news articles.
    Uses MongoDB cache when younger than `ttl_minutes`; otherwise fetches RSS feeds in parallel.
    """
    if storage is not None and not force_refresh:
        cached = storage.find_provider_records(NEWS_SOURCE, NEWS_RECORD_TYPE, limit=limit)
        if _is_fresh(cached, ttl_minutes):
            return [_article_to_public(d) for d in cached[:limit]]

    feed_list = feeds if feeds is not None else NEWS_FEEDS
    client_kwargs: Dict[str, Any] = {
        "timeout": HTTP_TIMEOUT,
        "follow_redirects": True,
        "headers": {"User-Agent": "CTIWatch/1.0"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        batches = await asyncio.gather(*(_fetch_one_feed(client, name, url) for name, url in feed_list))

    now_iso = datetime.now(timezone.utc).isoformat()
    all_articles = [art for batch in batches for art in batch]

    if storage is not None and all_articles:
        for art in all_articles:
            ext_id = hashlib.md5(art["link"].encode("utf-8")).hexdigest()
            storage.upsert_provider_record({
                "source": NEWS_SOURCE,
                "record_type": NEWS_RECORD_TYPE,
                "external_id": ext_id,
                "threat_actor": "",
                "target_name": art["source_name"],
                "country_code": "",
                "discovered_at": art["published"] or now_iso,
                "fetched_at": now_iso,
                "searchable_text": clean_text(f"{art['source_name']} {art['title']} {art['summary']}"),
                "raw_payload": art,
                "ml_metadata": {"ml_labels": ["cyber_news"], "reviewed": False, "dataset_ready": False},
            })
        stored = storage.find_provider_records(NEWS_SOURCE, NEWS_RECORD_TYPE, limit=limit)
        return [_article_to_public(d) for d in stored[:limit]]

    # If all feeds failed, fall back to any stale cached articles in MongoDB
    if storage is not None:
        stale = storage.find_provider_records(NEWS_SOURCE, NEWS_RECORD_TYPE, limit=limit)
        if stale:
            return [_article_to_public(d) for d in stale[:limit]]

    all_articles.sort(key=lambda a: a.get("published") or "", reverse=True)
    return [
        {
            "source": sanitize_for_html(a["source_name"]),
            "title": sanitize_for_html(a["title"]),
            "summary": sanitize_for_html(a["summary"]),
            "link": a["link"],
            "published": a["published"],
        }
        for a in all_articles[:limit]
    ]


def get_dashboard_feeds(
    storage,
    *,
    limit: int = 6,
    refresh_news: bool = False,
    news_transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """
    Collect the 4 overview feeds from MongoDB (plus auto-refreshed RSS news):
      * ransomware_leaks   (cached Ransomware.live victim claims)
      * latest_cves        (cached CIRCL CVE 5.0 records)
      * c2_iocs            (cached ThreatFox IOCs)
      * news               (multi-source cybersecurity RSS articles)
    """
    limit = min(max(1, int(limit)), 20)

    rw_docs = storage.find_provider_records("ransomware_live", "victim_claim", limit=limit)
    ransomware_leaks = [
        {
            "id": d.get("external_id"),
            "actor": sanitize_for_html(d.get("threat_actor") or "unknown"),
            "victim": sanitize_for_html(d.get("target_name") or "unnamed victim"),
            "country": d.get("country_code") or "",
            "date": d.get("discovered_at") or d.get("fetched_at") or "",
            "source": "ransomware_live",
        }
        for d in rw_docs
    ]

    cve_docs = storage.find_provider_records("circl_cve", "cve", limit=limit)
    latest_cves = []
    for d in cve_docs:
        raw = d.get("raw_payload") if isinstance(d.get("raw_payload"), dict) else {}
        fields = extract_cve_fields(raw, fallback_cve_id=d.get("external_id") or "")
        latest_cves.append({
            "cve_id": d.get("external_id") or "",
            "title": sanitize_for_html(fields["title"]),
            "summary": sanitize_for_html(fields["summary"][:220]),
            "severity": fields["severity"],
            "cwe": fields["cwe"],
            "published_date": fields["published_date"],
        })

    ioc_docs = storage.find_provider_records("threatfox", "ioc", limit=limit)
    c2_iocs = []
    for d in ioc_docs:
        raw = d.get("raw_payload") if isinstance(d.get("raw_payload"), dict) else {}
        c2_iocs.append({
            "id": d.get("external_id") or "",
            "ioc": sanitize_for_html(d.get("target_name") or ""),
            "ioc_type": raw.get("ioc_type") or "",
            "threat_type": raw.get("threat_type") or "",
            "malware": sanitize_for_html(d.get("threat_actor") or "unknown"),
            "confidence": raw.get("confidence_level"),
            "date": d.get("discovered_at") or "",
        })

    news = asyncio.run(
        fetch_cyber_news(storage=storage, force_refresh=refresh_news, limit=limit, transport=news_transport)
    )

    return {
        "ransomware_leaks": ransomware_leaks,
        "latest_cves": latest_cves,
        "c2_iocs": c2_iocs,
        "news": news,
    }
