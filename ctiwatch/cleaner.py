"""Step 2: text cleaning helpers (no file I/O here, just functions)."""
import hashlib
import re

from ftfy import fix_text
from langdetect import DetectorFactory, LangDetectException, detect

DetectorFactory.seed = 0      # makes language detection give the same answer every run


def clean_text(text):
    text = fix_text(text or "")
    text = text.lower()
    text = re.sub(r"\bh(?:xx|\*\*)ps?(?:://|\[:\]//|\[://\])\S+", " ", text, flags=re.I)  # defanged URLs
    text = re.sub(r"https?://\S+|www\.\S+", " ", text)   # URLs add noise for the AI
    text = re.sub(r"[^\w\s]", " ", text)                 # emojis/symbols, keeps all languages
    text = re.sub(r"\s+", " ", text).strip()
    return text


def detect_language(text):
    try:
        return detect(text)
    except LangDetectException:
        return "unknown"


def fingerprint(text):
    """Same text -> same fingerprint. Used to detect duplicates and forwards."""
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def filename_to_words(name):
    """'fb_leak_2019.zip' -> 'fb leak 2019 zip' so the classifier can read it."""
    return re.sub(r"[_\-.]+", " ", name or "").strip()
