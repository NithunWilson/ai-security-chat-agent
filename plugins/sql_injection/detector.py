# plugins/sql_injection/detector.py
import joblib
import re
from utils.feature_extractor import extract_features
import os

# Patterns that strongly indicate XSS — if present, skip SQL detection
XSS_OVERRIDE_PATTERNS = re.compile(
    r'(<script|</script|<img|<svg|<iframe|<body|<input|javascript:|'
    r'onerror\s*=|onload\s*=|onclick\s*=|onmouseover\s*=|onfocus\s*=|'
    r'alert\s*\(|prompt\s*\(|confirm\s*\()',
    re.IGNORECASE
)

# Patterns that strongly indicate SQL injection
SQL_PATTERNS = re.compile(
    r"'\s*(or|and)\s+.*(=|>|<)|"
    r"('|\"|`)\s*(or|and)\s+[\w'\"]=|"       # ' OR x=x
    r"--\s*$|--\s*\n|#\s*$|\/\*|\*\/|"       # SQL comments
    r"\bunion\b.+\bselect\b|"                 # UNION SELECT
    r"\bselect\b.+\bfrom\b|"                  # SELECT ... FROM
    r"\bdrop\b.+\btable\b|"                   # DROP TABLE
    r"\binsert\b.+\binto\b|"                  # INSERT INTO
    r"\bexec\b|\bexecute\b|"                  # EXEC
    r"xp_cmdshell|"                           # SQL Server
    r"waitfor\s+delay|sleep\s*\(",            # Time-based blind
    re.IGNORECASE
)


class SQLInjectionDetector:
    def __init__(self):
        model_path = os.path.join(os.path.dirname(__file__), "model.pkl")
        try:
            self.model = joblib.load(model_path)
            print(f"✅ SQL detector loaded from {model_path}")
            self.confidence_threshold = 0.7
        except Exception as e:
            print(f"❌ Error loading SQL model: {e}")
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

        # If the payload looks like XSS, don't flag as SQL injection
        if XSS_OVERRIDE_PATTERNS.search(payload):
            return None

        # Require at least one actual SQL pattern before trusting the ML model
        has_sql_signal = bool(SQL_PATTERNS.search(payload))

        try:
            features = extract_features(request)
            features_2d = [features]

            prediction = self.model.predict(features_2d)[0]
            probabilities = self.model.predict_proba(features_2d)[0]

            confidence = float(probabilities[1]) if len(probabilities) > 1 else float(probabilities[0])

            # Only report if:
            #   - ML says it's an attack AND confidence >= threshold
            #   - AND there's at least one real SQL pattern in the payload
            if prediction == 1 and confidence >= self.confidence_threshold and has_sql_signal:
                return {
                    "vulnerability": "SQL Injection",
                    "confidence": confidence
                }

        except Exception as e:
            print(f"Error in SQL detection: {e}")

        return None
