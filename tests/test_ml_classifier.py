"""Tests for the TF-IDF + Logistic Regression threat classifier and keyword fallback."""
import csv
import tempfile
import unittest
from pathlib import Path

try:
    import joblib  # noqa: F401
    import sklearn  # noqa: F401
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

from ctiwatch.classifier import CATEGORIES, classify, explain, keyword_classify, reset_model_cache
from scripts.train_classifier import train_and_evaluate


def _make_sample_dataset(path: Path):
    rows = [
        # ransomware
        ("lockbit ransomware victim published 40gb corporate files deadline expired torrent", "ransomware"),
        ("akira ransomware group claims attack on logistics firm encryptor ransom note", "ransomware"),
        ("blackcat alphv ransomware victim not paid leaked archive deadline", "ransomware"),
        ("clop ransomware victim claims stolen financial records ransom demand", "ransomware"),
        ("conti ransomware encryptor attack hospital network not paid leaked", "ransomware"),
        ("rhysida ransomware group published victim organization deadline expired", "ransomware"),
        # data_breach
        ("in may 2019 design website suffered a data breach exposing customer database records", "data_breach"),
        ("major retail database dump breached 5 million customer profiles and addresses", "data_breach"),
        ("online forum suffered data breach exposing user records and email addresses", "data_breach"),
        ("healthcare portal data breach exposed patient records in sql database dump", "data_breach"),
        ("telecom company suffered data breach leaking subscriber database records", "data_breach"),
        ("ecommerce platform data breach exposed customer order history database", "data_breach"),
        # credential_leak
        ("fresh redline stealer logs 50k gmail accounts combo list passwords cookies", "credential_leak"),
        ("lumma stealer infostealer logs credentials logins cookies accounts pack", "credential_leak"),
        ("vidar stealer logs leaked plaintext passwords credentials email accounts", "credential_leak"),
        ("raccoon stealer combo list fresh passwords accounts logins stealer logs", "credential_leak"),
        ("stealc infostealer logs dump browser cookies saved passwords credentials", "credential_leak"),
        ("fresh combo 100k email accounts passwords leaked plaintext credentials", "credential_leak"),
        # exploit_cve
        ("cve 2024 3094 critical vulnerability remote code execution poc exploit cvss 10", "exploit_cve"),
        ("cve 2026 76530 improper authentication cwe 647 cvss high vulnerability advisory", "exploit_cve"),
        ("cve 2021 44228 apache log4j remote code execution exploit vulnerability cwe 502", "exploit_cve"),
        ("working zero day poc exploit released for cve 2025 1111 buffer overflow", "exploit_cve"),
        ("critical rce vulnerability cve 2025 2222 allows unauthenticated code execution", "exploit_cve"),
        ("cve 2025 3333 sql injection vulnerability in web server cwe 89 cvss high", "exploit_cve"),
        # irrelevant
        ("bug bounty writeup how i found an idor vulnerability and got rewarded 500", "irrelevant"),
        ("daily bug bounty tips tutorial on web reconnaissance and burp suite workflow", "irrelevant"),
        ("good morning everyone happy friday check out this new python tutorial", "irrelevant"),
        ("security podcast episode discussing career advice for cybersecurity students", "irrelevant"),
        ("conference schedule announced for annual developer meetup next month", "irrelevant"),
        ("how to learn linux basics and bash scripting for beginners writeup", "irrelevant"),
    ]
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["text", "label", "origin"])
        for text, label in rows:
            w.writerow([text, label, "test"])


class MlClassifierTests(unittest.TestCase):
    def tearDown(self):
        reset_model_cache()

    def test_falls_back_cleanly_to_keyword_rules_when_model_file_missing(self):
        with tempfile.TemporaryDirectory() as d:
            missing = Path(d) / "does_not_exist.joblib"
            res = classify("new lockbit ransomware victim published", model_path=missing)
            self.assertEqual(res["category"], "ransomware")
            self.assertEqual(res["method"], "keyword_rules")

    def test_keyword_classify_still_works_directly(self):
        res = keyword_classify("working poc for cve-2024-3094")
        self.assertEqual((res["category"], res["method"]), ("exploit_cve", "keyword_rules"))

    @unittest.skipUnless(SKLEARN_AVAILABLE, "pip install scikit-learn joblib to run ML tests")
    def test_train_save_load_and_predict_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            dataset = tmp / "dataset.csv"
            model_path = tmp / "classifier.joblib"
            metrics_path = tmp / "metrics.json"
            _make_sample_dataset(dataset)

            metrics, report, labels, cm = train_and_evaluate(
                dataset_path=dataset,
                model_path=model_path,
                metrics_path=metrics_path,
            )
            self.assertTrue(model_path.exists())
            self.assertTrue(metrics_path.exists())
            self.assertEqual(metrics["total_samples"], 30)
            self.assertEqual(len(labels), 5)
            self.assertIn("tfidf_logreg", metrics)
            self.assertIn("keyword_baseline", metrics)

            # Predict using the freshly trained model file
            pred = classify("new lockbit ransomware victim deadline expired", model_path=model_path)
            self.assertEqual(pred["method"], "tfidf_logreg")
            self.assertIn(pred["category"], CATEGORIES)
            self.assertEqual(pred["category"], "ransomware")
            self.assertGreaterEqual(pred["confidence"], 0.0)
            self.assertLessEqual(pred["confidence"], 1.0)

            cve_pred = classify("critical cve 2025 9999 remote code execution vulnerability", model_path=model_path)
            self.assertEqual(cve_pred["category"], "exploit_cve")

            # Low-confidence model output falls back cleanly to keyword rules
            low_conf = classify(
                "working poc released for cve-2024-3094 today",
                model_path=model_path,
                min_confidence=0.99,
            )
            self.assertEqual((low_conf["category"], low_conf["method"]), ("exploit_cve", "keyword_rules"))

            # Explainable AI returns probabilities + top contributing words for the input
            xai = explain("new lockbit ransomware victim deadline expired", model_path=model_path)
            self.assertEqual(xai["category"], "ransomware")
            self.assertEqual(len(xai["probabilities"]), 5)
            self.assertTrue(any(f["term"] == "ransomware" for f in xai["top_features"]))

            # Empty text stays safe
            empty_pred = classify("   ", model_path=model_path)
            self.assertEqual((empty_pred["category"], empty_pred["method"]), ("irrelevant", "tfidf_logreg"))


if __name__ == "__main__":
    unittest.main()
