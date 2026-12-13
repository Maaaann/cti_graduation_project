"""
Train and evaluate CTI-Watch's domain-specific AI threat classifier
(TF-IDF + Logistic Regression) and compare it against the old keyword baseline.

Run from the project root:
    python scripts/train_classifier.py

Reads:   data/dataset.csv       (built by scripts/build_dataset.py)
Writes:  models/classifier.joblib
         models/metrics.json
"""
import csv
import json
import sys
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ctiwatch import config                                # noqa: E402
from ctiwatch.classifier import CATEGORIES, keyword_classify  # noqa: E402

DATASET_PATH = config.DATA_DIR / "dataset.csv"
MODELS_DIR = config.BASE_DIR / "models"
MODEL_PATH = MODELS_DIR / "classifier.joblib"
METRICS_PATH = MODELS_DIR / "metrics.json"


def load_dataset(path=DATASET_PATH):
    texts, labels = [], []
    with open(path, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            text = (row.get("text") or "").strip()
            label = (row.get("label") or "").strip()
            if text and label in CATEGORIES:
                texts.append(text)
                labels.append(label)
    return texts, labels


def build_pipeline():
    """TF-IDF (1-2 word phrases) + balanced Logistic Regression."""
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=8000, sublinear_tf=True, min_df=2)),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
    ])


def top_features_per_class(model, top_n=8):
    """Return the highest-weight words/phrases the model learned for each threat category."""
    names = model.named_steps["tfidf"].get_feature_names_out()
    clf = model.named_steps["clf"]
    result = {}
    for idx, label in enumerate(clf.classes_):
        weights = clf.coef_[idx]
        top_idx = weights.argsort()[-top_n:][::-1]
        result[str(label)] = [str(names[i]) for i in top_idx]
    return result


def train_and_evaluate(dataset_path=DATASET_PATH, model_path=MODEL_PATH, metrics_path=METRICS_PATH):
    texts, labels = load_dataset(dataset_path)
    if len(texts) < 25:
        raise ValueError(f"Need at least 25 labeled rows to train (found {len(texts)})")

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, stratify=labels, random_state=42
    )

    # 1. Baseline: old keyword rules on the exact same held-out test set
    kw_preds = [keyword_classify(t)["category"] for t in X_test]
    kw_acc = accuracy_score(y_test, kw_preds)
    kw_f1 = f1_score(y_test, kw_preds, average="macro", zero_division=0)

    # 2. 5-fold cross-validation on training split
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(build_pipeline(), X_train, y_train, cv=cv, scoring="f1_macro")

    # 3. Train on 80% split and evaluate on the 20% held-out test set
    eval_model = build_pipeline()
    eval_model.fit(X_train, y_train)
    ml_preds = eval_model.predict(X_test)
    ml_acc = accuracy_score(y_test, ml_preds)
    ml_f1 = f1_score(y_test, ml_preds, average="macro", zero_division=0)

    present_labels = [c for c in CATEGORIES if c in set(labels)]
    cm = confusion_matrix(y_test, ml_preds, labels=present_labels)
    report_text = classification_report(y_test, ml_preds, labels=present_labels, zero_division=0)
    report_dict = classification_report(y_test, ml_preds, labels=present_labels, output_dict=True, zero_division=0)

    # 4. Refit final model on 100% of data and save
    final_model = build_pipeline()
    final_model.fit(texts, labels)
    top_words = top_features_per_class(final_model, top_n=8)

    Path(model_path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, model_path)

    metrics = {
        "total_samples": len(texts),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "labels": present_labels,
        "keyword_baseline": {"accuracy": round(kw_acc, 4), "macro_f1": round(kw_f1, 4)},
        "tfidf_logreg": {
            "cv5_macro_f1_mean": round(float(cv_scores.mean()), 4),
            "cv5_macro_f1_std": round(float(cv_scores.std()), 4),
            "test_accuracy": round(ml_acc, 4),
            "test_macro_f1": round(ml_f1, 4),
            "per_class": {k: report_dict[k] for k in present_labels if k in report_dict},
            "confusion_matrix": cm.tolist(),
        },
        "top_features": top_words,
    }
    Path(metrics_path).write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    return metrics, report_text, present_labels, cm


def main():
    if not DATASET_PATH.exists():
        sys.exit(f"Dataset not found at {DATASET_PATH}. Run: python scripts/build_dataset.py")

    metrics, report_text, present_labels, cm = train_and_evaluate()

    print("\n=== CTI-Watch AI Evaluation (Held-out 20% Test Set) ===")
    print(f"Dataset size: {metrics['total_samples']} rows ({metrics['train_samples']} train / {metrics['test_samples']} test)")
    kw = metrics["keyword_baseline"]
    ml = metrics["tfidf_logreg"]
    print(f"Keyword baseline:            Accuracy = {kw['accuracy']:.2%}  |  Macro-F1 = {kw['macro_f1']:.2%}")
    print(f"TF-IDF + LogisticRegression: Accuracy = {ml['test_accuracy']:.2%}  |  Macro-F1 = {ml['test_macro_f1']:.2%}")
    print(f"5-fold CV Macro-F1 (train):  {ml['cv5_macro_f1_mean']:.2%} (+/- {ml['cv5_macro_f1_std']:.2%})")

    print("\n=== Per-Class Classification Report ===")
    print(report_text)

    print("=== Confusion Matrix (rows = true, cols = predicted) ===")
    header = " " * 18 + " ".join(f"{lbl[:10]:>11}" for lbl in present_labels)
    print(header)
    for lbl, row in zip(present_labels, cm):
        print(f"{lbl:<18}" + " ".join(f"{val:>11}" for val in row))

    print("\n=== Top Learned Words / Phrases per Category ===")
    for lbl, words in metrics["top_features"].items():
        print(f"  {lbl:<18} {', '.join(words)}")

    print(f"\nSaved trained model to: {MODEL_PATH}")
    print(f"Saved metrics JSON to:  {METRICS_PATH}")


if __name__ == "__main__":
    main()
