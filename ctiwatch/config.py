"""All settings in one place. Secrets come from the .env file, never from code."""
import os
import re
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:          # python-dotenv not installed: fall back to real env vars
    load_dotenv = None

BASE_DIR = Path(__file__).resolve().parent.parent
if load_dotenv:
    load_dotenv(BASE_DIR / ".env")

# Folders and files
DATA_DIR = Path(os.getenv("CTIWATCH_DATA_DIR", BASE_DIR / "data"))
LOG_DIR = BASE_DIR / "logs"
CHANNELS_FILE = BASE_DIR / "channels.txt"
ONION_URLS_FILE = BASE_DIR / "onion_urls.txt"
SESSION_PATH = str(BASE_DIR / "ctiwatch_session")   # Telethon login session

# Telegram credentials
TELEGRAM_API_ID = os.getenv("TELEGRAM_API_ID")
TELEGRAM_API_HASH = os.getenv("TELEGRAM_API_HASH")

# Where data is stored: "file" (JSONL files, the default) or "mongo"
STORAGE_BACKEND = os.getenv("STORAGE_BACKEND", "file").lower()

# MongoDB (the default works for a local install; override in .env on a server)
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB = os.getenv("MONGO_DB", "ctiwatch")

# Your own API (Step 2)
API_KEY = os.getenv("API_KEY")                    # required: callers send it in the X-API-Key header
API_HOST = os.getenv("API_HOST", "127.0.0.1")     # 127.0.0.1 = only this computer can reach it
API_PORT = int(os.getenv("API_PORT", "8000"))

# External providers (opt-in search sources)
RANSOMWARE_LIVE_API_KEY = os.getenv("RANSOMWARE_LIVE_API_KEY")
RANSOMWARE_LIVE_BASE_URL = os.getenv("RANSOMWARE_LIVE_BASE_URL", "https://api-pro.ransomware.live").rstrip("/")
FIREINTEL_API_KEY = os.getenv("FIREINTEL_API_KEY")
FIREINTEL_BASE_URL = os.getenv("FIREINTEL_BASE_URL", "https://api.fireintel.net").rstrip("/")
XPOSEDORNOT_API_KEY = os.getenv("XPOSEDORNOT_API_KEY")       # optional (public endpoints need no key)
XPOSEDORNOT_BASE_URL = os.getenv("XPOSEDORNOT_BASE_URL", "https://api.xposedornot.com").rstrip("/")
THREATFOX_AUTH_KEY = os.getenv("THREATFOX_AUTH_KEY")         # free abuse.ch Auth-Key header
THREATFOX_API_URL = os.getenv("THREATFOX_API_URL", "https://threatfox-api.abuse.ch/api/v1/")
CIRCL_CVE_BASE_URL = os.getenv("CIRCL_CVE_BASE_URL", "https://vulnerability.circl.lu/api").rstrip("/")

# Collector behaviour
COLLECT_INTERVAL_SECONDS = int(os.getenv("COLLECT_INTERVAL_SECONDS", "600"))
FETCH_LIMIT = int(os.getenv("FETCH_LIMIT", "100"))
DELAY_BETWEEN_CHANNELS = 3

# Dark web collector (Tor SOCKS5h proxy: 9050 = Tor service, 9150 = Tor Browser)
TOR_PROXY = os.getenv("TOR_PROXY", "socks5h://127.0.0.1:9050")
DARKWEB_INTERVAL_SECONDS = int(os.getenv("DARKWEB_INTERVAL_SECONDS", "900"))
DARKWEB_WORKERS = int(os.getenv("DARKWEB_WORKERS", "4"))

# Pipeline behaviour
MIN_CLEAN_CHARS = 15              # skip text messages shorter than this
MIN_CLEAN_CHARS_WITH_FILES = 8    # file posts have short text, so the bar is lower


def normalize_channel(name):
    """'https://t.me/Foo', 't.me/Foo', '@Foo' -> 'Foo'. Invite links ('+abc') are kept."""
    name = name.strip()
    name = re.sub(r"^(https?://)?(www\.)?t\.me/", "", name, flags=re.I)
    return name.lstrip("@").strip("/")


def load_channels():
    if not CHANNELS_FILE.exists():
        return []
    channels = []
    for line in CHANNELS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            channels.append(normalize_channel(line))
    return channels


def load_onion_urls(path=None):
    """Read target .onion URLs from onion_urls.txt (blank lines and # comments are ignored)."""
    target = Path(path) if path else ONION_URLS_FILE
    if not target.exists():
        return []
    urls = []
    for line in target.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls
