"""
CTIWatch - Domain-specific threat classifier (TF-IDF + Logistic Regression)
with automatic keyword-rule fallback when no trained model file exists yet.

Output format stays identical across both methods:
    {"category": "credential_leak", "confidence": 0.87, "method": "tfidf_logreg"}
"""
import logging
import re
from pathlib import Path

try:
    import joblib
except ImportError:
    joblib = None

log = logging.getLogger(__name__)

CATEGORIES = ["credential_leak", "data_breach", "ransomware", "exploit_cve", "irrelevant"]
MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "classifier.joblib"
CONFIDENCE_THRESHOLD = 0.45

RULES = {
    "exploit_cve": r"\bcve-\d{4}-\d+|\b0-?day\b|\bpoc\b|\bexploit\b|\brce\b",
    "ransomware": r"ransom|lockbit|blackcat|alphv|\bclop\b|\bconti\b|\bakira\b|encryptor",
    "credential_leak": r"combo|stealer|\blogs?\b|credentials?|passwords?|\baccounts?\b|cookies",
    "data_breach": r"database|\bdb\b|dump|breach|\bleak(ed|s)?\b|records|\bsql\b",
}

# Safe high-level threat signal tags (flags mentions ONLY — never stores secrets or card numbers).
SIGNAL_RULES = {
    "credentials": r"\bcombo\b|stealer|credentials?|passwords?|\blogins?\b|cookies",
    "database_dump": r"database|\bsql\b|\bdump\b|breach|\bleak(ed|s)?\b|\brecords\b",
    "ransomware": r"ransom|lockbit|blackcat|alphv|\bclop\b|\bconti\b|\bakira\b|encryptor",
    "exploit_cve": r"\bcve-\d{4}-\d+|\b0-?day\b|\bpoc\b|\bexploit\b|\brce\b",
    "financial_bin_cards": r"\bbins?\b|\bcvv\b|\bfullz\b|credit\s*cards?|cc\s*dump|bank\s*logs?|\biban\b|\bswift\b",
    "intellectual_property": r"source\s*code|blueprints?|proprietary|internal\s*docs?|confidential|trade\s*secrets?|git\s*repo",
}

_MODEL_CACHE = {}


def detect_signals(text, iocs=None, files=None):
    """Return sorted list of safe threat-signal tags mentioned in a post."""
    t = (text or "").lower()
    tags = {name for name, pattern in SIGNAL_RULES.items() if re.search(pattern, t)}
    if iocs:
        types = {i.get("type") for i in iocs}
        if "cve" in types:
            tags.add("exploit_cve")
        if "email" in types:
            tags.add("credentials")
    if files:
        names = " ".join((f.get("filename") or "").lower() for f in files)
        if any(ext in names for ext in (".sql", ".csv", ".db")):
            tags.add("database_dump")
    return sorted(tags)


def keyword_classify(text, iocs=None):
    """Rule-based baseline classifier (used as fallback and benchmark)."""
    t = (text or "").lower()
    hits = {cat: len(re.findall(p, t)) for cat, p in RULES.items()}

    # A CVE found by the IOC extractor is strong evidence on its own.
    if iocs and any(i["type"] == "cve" for i in iocs):
        hits["exploit_cve"] += 2

    best = max(hits, key=hits.get)
    if hits[best] == 0:
        return {"category": "irrelevant", "confidence": 0.5, "method": "keyword_rules"}

    confidence = 0.6 if hits[best] == 1 else 0.8
    return {"category": best, "confidence": confidence, "method": "keyword_rules"}


def load_model(model_path=None):
    """Load and cache the trained scikit-learn Pipeline, or return None if unavailable."""
    if joblib is None:
        return None
    path = Path(model_path) if model_path is not None else MODEL_PATH
    key = str(path)
    if key in _MODEL_CACHE:
        return _MODEL_CACHE[key]
    if not path.exists():
        return None
    try:
        model = joblib.load(path)
    except Exception as exc:
        log.warning("Could not load AI classifier %s: %s", path, exc)
        return None
    _MODEL_CACHE[key] = model
    return model


def reset_model_cache():
    """Clear the cached model (useful after retraining or inside unit tests)."""
    _MODEL_CACHE.clear()


def classify(text, iocs=None, model_path=None, use_model=True, min_confidence=CONFIDENCE_THRESHOLD):
    """
    Hybrid classifier: uses the trained TF-IDF + Logistic Regression model when
    confident (>= min_confidence), and falls back to keyword_classify() when no
    trained model exists or the model is uncertain on short/unseen slang.
    """
    if use_model:
        model = load_model(model_path)
        if model is not None:
            t = (text or "").strip()
            if not t:
                return {"category": "irrelevant", "confidence": 0.5, "method": "tfidf_logreg"}
            probs = model.predict_proba([t])[0]
            best_idx = int(probs.argmax())
            category = str(model.classes_[best_idx])
            confidence = round(float(probs[best_idx]), 4)
            if confidence >= min_confidence:
                return {"category": category, "confidence": confidence, "method": "tfidf_logreg"}
    return keyword_classify(text, iocs)


def explain(text, iocs=None, model_path=None, top_n=5):
    """
    Return the classification result plus Explainable AI (XAI) details:
      * probabilities: {category: probability} across all 5 classes
      * top_features:  [{"term": word, "weight": score}, ...] showing the exact
                       words in THIS message that pushed the predicted category.
    Read-only helper — never modifies classify() behavior or storage.
    """
    result = classify(text, iocs=iocs, model_path=model_path)
    probabilities = {}
    top_features = []

    model = load_model(model_path)
    t = (text or "").strip()
    if model is not None and t:
        vec = model.named_steps["tfidf"].transform([t])
        clf = model.named_steps["clf"]
        probs = clf.predict_proba(vec)[0]
        classes = [str(c) for c in clf.classes_]
        probabilities = {cls: round(float(p), 4) for cls, p in zip(classes, probs)}

        target = result["category"]
        if target in classes:
            cls_idx = classes.index(target)
            names = model.named_steps["tfidf"].get_feature_names_out()
            weights = clf.coef_[cls_idx]
            contributions = []
            for feat_idx, tfidf_val in zip(vec.indices, vec.data):
                score = float(tfidf_val * weights[feat_idx])
                if score > 0:
                    contributions.append((str(names[feat_idx]), score))
            contributions.sort(key=lambda item: item[1], reverse=True)
            top_features = [
                {"term": term, "weight": round(score, 4)}
                for term, score in contributions[:top_n]
            ]

    return {
        **result,
        "probabilities": probabilities,
        "top_features": top_features,
    }


if __name__ == "__main__":
    tests = [
        "fresh combo 50k gmail accounts",
        "new lockbit victim published",
        "working poc for CVE-2024-3094",
        "facebook 2019 database dump free",
        "good morning everyone",
    ]
    for t in tests:
        print(f"{t:<40} -> {classify(t)}")
