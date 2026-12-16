"""Explainable SMS/message scam detector using a trained scikit-learn model.

The bundled CSV is a small, manually authored demonstration dataset. It is
intended for development and academic demonstration, not production claims.
"""
from pathlib import Path
import re
import joblib
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = BASE_DIR / "data" / "message_dataset.csv"

INDICATORS = [
    (r"\b(otp|one[- ]time password|pin|password|cvv|verification code)\b",
     "Requests or mentions sensitive authentication information"),
    (r"\b(urgent|immediately|right now|today|final warning|act now)\b",
     "Uses urgency or pressure"),
    (r"\b(blocked|suspended|disconnected|legal action|police case|arrest|warrant)\b",
     "Uses a threat or consequence to pressure the recipient"),
    (r"\b(prize|won|winner|free gift|cash reward|lottery|lucky draw)\b",
     "Mentions a prize or reward that may be used as bait"),
    (r"\b(click|verify|claim|pay now|update your kyc|confirm your account|sign in)\b",
     "Prompts the recipient to click, verify, claim, sign in, or pay"),
    (r"\b(bank|account|card|payment|transaction|wallet|refund)\b",
     "References a financial account or transaction"),
    (r"\b(job offer|work from home|work-from-home|selected for (?:a )?job|recruitment fee|registration fee|employment opportunity|guaranteed income)\b",
     "References a job offer or an upfront recruitment payment"),
    (r"\b(bank (?:security|manager|officer)|cyber police|police officer|tax department|government (?:agent|officer)|customer support agent|official from (?:the )?bank)\b",
     "Claims to represent a financial institution or authority"),
    (r"\b(?:https?://)?(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|goo\.gl|ow\.ly|buff\.ly|rebrand\.ly)/\S+",
     "Contains a URL from a common link-shortening service"),
]


def build_model():
    """Combine word and character TF-IDF features for varied message patterns."""
    features = FeatureUnion([
        ("word_tfidf", TfidfVectorizer(
            analyzer="word", ngram_range=(1, 2), min_df=1,
            strip_accents="unicode", sublinear_tf=True,
        )),
        ("char_tfidf", TfidfVectorizer(
            analyzer="char_wb", ngram_range=(3, 5), min_df=1,
            sublinear_tf=True, max_features=50000,
        )),
    ])
    return Pipeline([
        ("features", features),
        ("classifier", LogisticRegression(
            max_iter=1500, class_weight="balanced", random_state=42,
        )),
    ])


class MessageDetector:
    def __init__(self, model_path):
        self.path = Path(model_path)
        self.model = None
        self.model_metadata = {}
        if self.path.exists():
            try:
                saved = joblib.load(self.path)
                # Support the new versioned bundle and the previous bare Pipeline.
                if isinstance(saved, dict) and "model" in saved:
                    self.model = saved["model"]
                    self.model_metadata = saved.get("metadata", {})
                else:
                    self.model = saved
                    self.model_metadata = {"model_version": "legacy"}
            except Exception:
                self.model = None
        self.is_trained = self.model is not None

    def train_from_csv(self, dataset_path=DEFAULT_DATASET):
        import csv
        dataset_path = Path(dataset_path)
        if not dataset_path.exists():
            raise FileNotFoundError(f"Training dataset not found: {dataset_path}")
        with dataset_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not {"text", "label"}.issubset(reader.fieldnames or []):
                raise ValueError("Dataset must contain 'text' and 'label' columns.")
            rows = [(row["text"].strip(), int(row["label"])) for row in reader
                    if row.get("text") and row.get("label") in {"0", "1"}]
        texts = [text for text, _ in rows]
        labels = [label for _, label in rows]
        if len(set(labels)) != 2:
            raise ValueError("Training dataset must contain both labels 0 and 1.")
        self.model = build_model().fit(texts, labels)
        self.model_metadata = {
            "model_version": "2.0-word-char-tfidf-logistic-regression",
            "training_rows": int(len(rows)),
            "classes": {"0": "legitimate", "1": "potential_scam"},
            "dataset": str(dataset_path.name),
            "probability_note": "Model confidence is not a calibrated real-world probability.",
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "metadata": self.model_metadata}, self.path)
        self.is_trained = True
        return self.model_metadata

    def analyze(self, text):
        cleaned = str(text).strip()
        probability = float(self.model.predict_proba([cleaned])[0][1])
        predicted_label = int(self.model.predict([cleaned])[0])
        reasons = [reason for pattern, reason in INDICATORS
                   if re.search(pattern, cleaned.lower())]
        # Retain the existing API's 0-100 heuristic risk score, now informed by
        # the trained ML model and transparent text indicators.
        score = round(min(100, probability * 75 + min(len(reasons), 4) * 6))
        level = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
        if not reasons:
            reasons = ["No obvious keyword-based scam indicators were found."]
        reasons.insert(0, "Machine-learning model classified this message as " +
                       ("potentially suspicious." if predicted_label == 1 else "more likely legitimate."))
        return {
            "type": "message",
            "risk_score": score,
            "risk_level": level,
            "classification": "Potential scam" if score >= 40 else "No strong scam indicators detected",
            "model_prediction": "potential_scam" if predicted_label == 1 else "legitimate",
            "model_score": round(probability * 100, 2),
            "model_version": self.model_metadata.get("model_version", "unknown"),
            "reasons": reasons,
            "disclaimer": "Prototype assessment using a small demonstration dataset. Model score is not a calibrated probability; verify requests independently through official channels.",
        }
