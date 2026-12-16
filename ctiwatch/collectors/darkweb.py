"""
Dark web collector (plain synchronous Python, wired into the shared Pipeline).

Reads target .onion URLs from onion_urls.txt and fetches them through a local
Tor SOCKS5h proxy (up to 4 sites at once with ThreadPoolExecutor).

For every fetched page (on the main thread, so deduplication stays thread-safe):
    1. save the RAW record first   (storage.save_raw(..., source="darkweb"))
    2. send it through Pipeline    (clean -> dedupe -> IOCs -> classify -> risk -> save)

Safety rules:
  * Only .onion URLs are accepted (clearnet URLs are skipped).
  * Proxy MUST use socks5h:// so DNS is resolved inside Tor (no DNS leaks).
  * Only text/html and text/plain pages up to 500 KB are read (no file downloads).
  * Redirects are not followed, so a .onion site cannot redirect to clearnet.
"""
import hashlib
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import unquote, urlparse

import httpx

from ctiwatch import config

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 30.0
MAX_PAGE_BYTES = 2 * 1024 * 1024   # 2 MB cap for large HTML pages (binary files still blocked)
MAX_POST_CHARS = 1500              # keep every threat document small and readable
MIN_POST_CHARS = 40                # skip tiny menu/button fragments
MAX_POSTS_PER_PAGE = 1000          # safety cap per page
ALLOWED_CONTENT_TYPES = ("text/html", "text/plain")
SKIP_TAGS = {"script", "style", "noscript"}
CHROME_TAGS = {"script", "style", "noscript", "nav", "header", "footer"}

# Tier 1: single post/card class tokens (excludes outer wrappers like "pane-leaked" or "card-list")
CARD_CLASS_TOKENS = {"card", "post", "victim", "entry", "item", "listing", "topic", "thread", "victim-card", "post-card"}
WRAPPER_HINTS = ("wrap", "wrapper", "list", "grid", "container", "pane", "panel", "row", "group")
LEAK_FILE_EXTS = (".zip", ".rar", ".7z", ".tar", ".gz", ".csv", ".sql", ".txt", ".json", ".db", ".torrent")


def is_onion_url(url):
    """Return True only for http:// or https:// URLs whose host ends with .onion."""
    if not isinstance(url, str):
        return False
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    return parsed.scheme in ("http", "https") and host.endswith(".onion") and len(host) > 6


def check_tor_proxy(proxy):
    """Require socks5h:// so .onion hostnames resolve inside Tor, never on your ISP."""
    val = (proxy or "").strip()
    if not val.lower().startswith("socks5h://"):
        raise ValueError("TOR_PROXY must start with 'socks5h://' (e.g. socks5h://127.0.0.1:9050)")
    return val


class _VisibleTextParser(HTMLParser):
    """Tiny stdlib HTML parser that skips <script>/<style> and keeps title + visible text."""

    def __init__(self):
        super().__init__()
        self._skip_depth = 0
        self._in_title = False
        self.title_parts = []
        self.text_parts = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in SKIP_TAGS:
            self._skip_depth += 1
        elif t == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        else:
            self.text_parts.append(data)


# Collapse CSS rolling-odometer countdowns ("84 83 82 ... 00 h") into "84h"
_COUNTDOWN_RUN_RE = re.compile(r"(?:\b\d{1,3}\s+){4,}\d{1,3}\s*([dhms])\b", re.I)


def collapse_countdown_noise(text):
    """Collapse rolling CSS countdown digit lists into a short readable timer (e.g. '84h 51m')."""
    if not text:
        return ""
    return _COUNTDOWN_RUN_RE.sub(
        lambda m: f"{m.group(0).split()[0]}{m.group(1).lower()}",
        text,
    )


def extract_text_from_html(html):
    """Extract (title, visible_text) from an HTML string using Python's built-in parser."""
    parser = _VisibleTextParser()
    parser.feed(html or "")
    parser.close()
    title = re.sub(r"\s+", " ", " ".join(parser.title_parts)).strip()
    text = collapse_countdown_noise(re.sub(r"\s+", " ", " ".join(parser.text_parts)).strip())
    return title, text


def split_into_chunks(text, max_chars=MAX_POST_CHARS):
    """Split a long block of text into readable chunks on word boundaries."""
    clean = re.sub(r"\s+", " ", text or "").strip()
    if not clean:
        return []
    if len(clean) <= max_chars:
        return [clean]

    chunks = []
    start = 0
    while start < len(clean):
        end = min(start + max_chars, len(clean))
        if end < len(clean):
            space = clean.rfind(" ", start + max_chars // 2, end)
            if space != -1:
                end = space
        piece = clean[start:end].strip()
        if piece:
            chunks.append(piece)
        start = end + 1 if end < len(clean) and clean[end] == " " else end
    return chunks


def _strip_fragment(url):
    """Remove browser #fragments (e.g. #leaked) since HTTP servers never receive them."""
    return (url or "").split("#", 1)[0].strip()


def _extract_href_filename(href):
    """If an <a href> points to a leak archive/data file, return its basename ONLY (never download)."""
    if not href:
        return None
    path = urlparse(href.strip()).path
    name = unquote(path.rsplit("/", 1)[-1]).strip()
    if not name:
        return None
    low = name.lower()
    if any(low.endswith(ext) for ext in LEAK_FILE_EXTS):
        return name
    return None


def _filename_domain_hint(filename):
    """'zpmc.com.zip' -> 'zpmc.com', 'example.com.csv' -> 'example.com' (None if no dot left)."""
    low = (filename or "").lower()
    for ext in LEAK_FILE_EXTS:
        if low.endswith(ext):
            stem = filename[: -len(ext)].strip(" ._/-")
            if "." in stem:
                return stem
    return None


def _make_file_entry(filename):
    return {"filename": filename, "size_kb": 0, "mime_type": None}


class _PostBlockParser(HTMLParser):
    """
    Two-tier plain-Python HTML parser:
      * mode="cards"    -> captures leaf <article> and card/post <div> blocks (skips wrappers & <li>)
      * mode="fallback" -> captures <section>, <tr>, <li> when a site has no card/article blocks
    Also records any leak filenames from <a href="..."> inside each block (metadata only).
    """

    def __init__(self, mode="cards"):
        super().__init__()
        self.mode = mode
        self._skip_depth = 0
        self._in_title = False
        self._stack = []               # list of {"tag", "depth", "text", "files", "has_child_card"}
        self.title_parts = []
        self.blocks = []               # list of {"text": str, "files": [dict, ...]}
        self.page_files = []           # leak filenames seen anywhere on the page

    def _is_container(self, tag, attrs):
        if self.mode == "cards":
            if tag == "article":
                return True
            if tag == "div":
                cls = (dict(attrs).get("class") or "").lower()
                tokens = set(cls.split())
                if any(w in cls for w in WRAPPER_HINTS) and "card" not in tokens:
                    return False
                return bool(tokens & CARD_CLASS_TOKENS)
            return False
        return tag in ("section", "tr", "li")

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in CHROME_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = True
            return

        if t == "a":
            fname = _extract_href_filename(dict(attrs).get("href"))
            if fname:
                if fname not in self.page_files:
                    self.page_files.append(fname)
                if self._stack and fname not in self._stack[-1]["files"]:
                    self._stack[-1]["files"].append(fname)
            return

        if self._is_container(t, attrs):
            if self._stack:
                self._stack[-1]["has_child_card"] = True
            self._stack.append({"tag": t, "depth": 1, "text": [], "files": [], "has_child_card": False})
        elif self._stack and t == self._stack[-1]["tag"]:
            self._stack[-1]["depth"] += 1

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in CHROME_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = False
            return
        if self._stack and t == self._stack[-1]["tag"]:
            self._stack[-1]["depth"] -= 1
            if self._stack[-1]["depth"] == 0:
                frame = self._stack.pop()
                if not frame["has_child_card"]:          # keep leaf cards only (never outer wrappers)
                    text = collapse_countdown_noise(re.sub(r"\s+", " ", " ".join(frame["text"])).strip())
                    if len(text) >= MIN_POST_CHARS:
                        self.blocks.append({
                            "text": text,
                            "files": [_make_file_entry(f) for f in frame["files"]],
                        })

    def handle_data(self, data):
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        elif self._stack:
            self._stack[-1]["text"].append(data)


def extract_posts_from_html(html, max_chars=MAX_POST_CHARS, max_posts=MAX_POSTS_PER_PAGE):
    """
    Extract (title, [{"text": ..., "files": [...]}, ...]) from an HTML page.
    Tier 1: real <article> and card/post <div> items (ignores wrappers & bullet lists).
    Tier 2: falls back to <section>/<tr>/<li> or 1,500-char chunks if no cards exist.
    """
    p1 = _PostBlockParser(mode="cards")
    p1.feed(html or "")
    p1.close()
    title = re.sub(r"\s+", " ", " ".join(p1.title_parts)).strip()
    raw_blocks = p1.blocks

    if not raw_blocks:
        p2 = _PostBlockParser(mode="fallback")
        p2.feed(html or "")
        p2.close()
        raw_blocks = p2.blocks

    if not raw_blocks:
        title, full_text = extract_text_from_html(html)
        page_files = [_make_file_entry(f) for f in p1.page_files]
        raw_blocks = [{"text": full_text, "files": page_files}] if full_text else []

    posts = []
    seen = set()
    for block in raw_blocks:
        files = block.get("files") or []
        for chunk in split_into_chunks(block["text"], max_chars=max_chars):
            key = (chunk, tuple(f["filename"] for f in files))
            if key not in seen:
                seen.add(key)
                posts.append({"text": chunk, "files": files})
                if len(posts) >= max_posts:
                    return title, posts
    return title, posts


def _download_raw(url, proxy, timeout=DEFAULT_TIMEOUT, transport=None):
    """Download one .onion text/HTML page through Tor (shared by fetch helpers)."""
    if not is_onion_url(url):
        raise ValueError(f"not a valid .onion URL: {url}")
    proxy = check_tor_proxy(proxy)

    client_kwargs = {
        "timeout": timeout,
        "follow_redirects": False,
        "headers": {"User-Agent": "CTIWatch/1.0"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    else:
        client_kwargs["proxy"] = proxy

    with httpx.Client(**client_kwargs) as client:
        with client.stream("GET", url) as resp:
            if resp.status_code >= 300:
                raise RuntimeError(f"HTTP {resp.status_code}")

            ctype = (resp.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
            if ctype and ctype not in ALLOWED_CONTENT_TYPES:
                raise ValueError(f"blocked non-text content-type: {ctype}")

            chunks = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > MAX_PAGE_BYTES:
                    chunks.append(chunk[: max(0, MAX_PAGE_BYTES - (total - len(chunk)))])
                    break
                chunks.append(chunk)

            raw_text = b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")
    return ctype, raw_text


def fetch_onion_page(url, proxy, timeout=DEFAULT_TIMEOUT, transport=None):
    """Fetch one .onion page through Tor and return (title, full_visible_text)."""
    ctype, raw_text = _download_raw(url, proxy, timeout=timeout, transport=transport)
    if ctype == "text/plain":
        return "", re.sub(r"\s+", " ", raw_text).strip()
    return extract_text_from_html(raw_text)


def fetch_onion_posts(url, proxy, timeout=DEFAULT_TIMEOUT, transport=None):
    """Fetch one .onion page through Tor and split it into (title, [{"text", "files"}, ...])."""
    ctype, raw_text = _download_raw(url, proxy, timeout=timeout, transport=transport)
    if ctype == "text/plain":
        return "", [{"text": c, "files": []} for c in split_into_chunks(raw_text)]
    return extract_posts_from_html(raw_text)


def page_to_record(url, title, text, files=None):
    """Turn a fetched .onion post into the exact dict format Pipeline.process() expects."""
    files = list(files or [])
    body = f"{title}\n{text}".strip() if title else (text or "").strip()
    if not body and not files:
        return None

    # If a linked filename holds an infected domain (e.g. zpmc.com.zip -> zpmc.com),
    # include that domain hint in message_raw so IOCExtractor picks it up cleanly.
    domain_hints = []
    for f in files:
        hint = _filename_domain_hint(f.get("filename"))
        if hint and hint.lower() not in body.lower() and hint not in domain_hints:
            domain_hints.append(hint)
    if domain_hints:
        body = f"{body}\nDomains from files: {' '.join(domain_hints)}".strip()

    host = (urlparse(url).hostname or "unknown.onion").lower()
    file_sig = ",".join(f.get("filename") or "" for f in files)
    content_id = hashlib.md5(f"{url}|{body}|{file_sig}".encode("utf-8")).hexdigest()
    return {
        "source": "darkweb",
        "channel": host,
        "message_id": content_id,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "message_raw": body,
        "files": files,
        "url": url,
    }


class DarkWebCollector:
    """Fetches .onion pages in parallel (ThreadPoolExecutor), then runs Pipeline on the main thread."""

    def __init__(self, pipeline, storage, urls, proxy=None, interval=None,
                 max_workers=None, timeout=DEFAULT_TIMEOUT, transport=None):
        self.pipeline = pipeline
        self.storage = storage
        self.urls = list(urls)
        self.proxy = check_tor_proxy(proxy or config.TOR_PROXY)
        self.interval = interval or config.DARKWEB_INTERVAL_SECONDS
        self.max_workers = max(1, int(max_workers or config.DARKWEB_WORKERS))
        self.timeout = timeout
        self._transport = transport

    def run_once(self):
        """Fetch all valid .onion URLs once (up to max_workers in parallel) and process them."""
        valid_urls = []
        seen_urls = set()
        for url in self.urls:
            clean_url = _strip_fragment(url)
            if not is_onion_url(clean_url):
                log.warning("Skipping non-.onion URL: %s", url)
                continue
            if clean_url not in seen_urls:
                seen_urls.add(clean_url)
                valid_urls.append(clean_url)

        summary = {"fetched": 0, "saved": 0, "failed": 0}
        if not valid_urls:
            return summary

        workers = min(self.max_workers, len(valid_urls))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(fetch_onion_posts, url, self.proxy, self.timeout, self._transport): url
                for url in valid_urls
            }
            for future in as_completed(futures):
                url = futures[future]
                try:
                    title, posts = future.result()
                except Exception as exc:
                    summary["failed"] += 1
                    log.warning("Failed %s: %s", url, exc)
                    continue

                summary["fetched"] += 1
                for post in posts:
                    record = page_to_record(url, title, post["text"], files=post["files"])
                    if record is None:
                        continue
                    self.storage.save_raw(record, source="darkweb")     # 1. raw first
                    summary["saved"] += 1
                    try:
                        self.pipeline.process(record)                   # 2. shared pipeline (main thread)
                    except Exception:
                        self.pipeline.stats["errors"] += 1
                        log.exception("Pipeline failed on %s", url)

        log.info("Dark web pass done: %s | pipeline: %s", summary, dict(self.pipeline.stats))
        return summary

    def run_forever(self):
        """Run one pass every `interval` seconds until Ctrl+C."""
        log.info("Dark web collector started: %d URL(s) via %s (every %ds)",
                 len(self.urls), self.proxy, self.interval)
        while True:
            self.run_once()
            time.sleep(self.interval)
