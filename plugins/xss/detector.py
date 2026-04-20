# plugins/xss/detector.py
import joblib
import re
from utils.feature_extractor import extract_features
import os

# Patterns that strongly indicate XSS
XSS_PATTERNS = re.compile(
    r'(<script|</script|<img|<svg|<iframe|<body|<input|javascript:|'
    r'onerror\s*=|onload\s*=|onclick\s*=|onmouseover\s*=|onfocus\s*=|'
    r'alert\s*\(|prompt\s*\(|confirm\s*\(|document\.cookie|document\.write|'
    r'&lt;script|&#60;script|%3cscript)',
    re.IGNORECASE
)

# Patterns that strongly indicate SQL — if present and no XSS signal, skip XSS detection
SQL_OVERRIDE_PATTERNS = re.compile(
    r"('\s*(or|and)\s+['\d])|"               # ' OR '1 or ' OR 1
    r"--\s*$|--\s*\n|#\s*$|"                 # SQL comments at end
    r"\bunion\b.+\bselect\b|"                # UNION SELECT
    r"\bselect\b.+\bfrom\b|"                 # SELECT FROM
    r"\bdrop\s+table\b",
    re.IGNORECASE
)


class XSSDetector:
    def __init__(self):
        model_path = os.path.join(os.path.dirname(__file__), "model.pkl")
        try:
            self.model = joblib.load(model_path)
            print(f"✅ XSS detector loaded from {model_path}")
            self.confidence_threshold = 0.6
        except Exception as e:
            print(f"❌ Error loading XSS model: {e}")
            self.model = None

    def _get_payload_str(self, request):
        url = request.get("url", "")
        params = request.get("params", "")
        if isinstance(params, dict):
            params = " ".join(str(v) for v in params.values())
        return f"{url} {params}"

    def detect(self, request):
        if self.model is None:
            return None

        payload = self._get_payload_str(request)

        has_xss_signal = bool(XSS_PATTERNS.search(payload))

        # If there's no XSS signal at all, don't bother — avoids false positives
        # from SQL payloads that share special characters
        if not has_xss_signal:
            # Still run ML but require a higher threshold when no pattern match
            try:
                features = extract_features(request)
                prediction = self.model.predict([features])[0]
                probabilities = self.model.predict_proba([features])[0]
                confidence = float(probabilities[1]) if len(probabilities) > 1 else float(probabilities[0])

                HIGH_THRESHOLD = 0.90  # Much stricter without pattern evidence
                if prediction == 1 and confidence >= HIGH_THRESHOLD:
                    return {
                        "vulnerability": "Cross Site Scripting (XSS)",
                        "confidence": confidence
                    }
            except Exception as e:
                print(f"Error in XSS detection: {e}")
            return None

        # XSS pattern found — use normal ML + threshold
        try:
            features = extract_features(request)
            features_2d = [features]

            prediction = self.model.predict(features_2d)[0]
            probabilities = self.model.predict_proba(features_2d)[0]

            confidence = float(probabilities[1]) if len(probabilities) > 1 else float(probabilities[0])

            if prediction == 1 and confidence >= self.confidence_threshold:
                return {
                    "vulnerability": "Cross Site Scripting (XSS)",
                    "confidence": confidence
                }

        except Exception as e:
            print(f"Error in XSS detection: {e}")

        return None
