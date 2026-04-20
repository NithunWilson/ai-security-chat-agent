# evaluate_models.py
# Run this from your project root:
#   python evaluate_models.py

import os
import sys
import joblib
import pandas as pd
import numpy as np
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, classification_report,
    roc_auc_score
)
from sklearn.model_selection import cross_val_score, StratifiedKFold

# Add project root to path so utils can be imported
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from utils.feature_extractor import extract_features

# ── Helpers ───────────────────────────────────────────────────────────────────

def load_dataset(path):
    """Load a CSV dataset safely."""
    try:
        df = pd.read_csv(path, on_bad_lines='skip', engine='python')
        df = df.dropna(subset=["payload", "label"])
        df["label"] = df["label"].astype(int)
        return df
    except Exception as e:
        print(f"  ❌ Could not load {path}: {e}")
        return None


def build_features(df):
    """Convert dataframe rows into feature matrix X and label vector y."""
    X, y = [], []
    for _, row in df.iterrows():
        try:
            request = {
                "url": "http://test.com/page",
                "params": {"input": str(row["payload"])},
                "method": "GET"
            }
            X.append(extract_features(request))
            y.append(int(row["label"]))
        except Exception:
            continue
    return np.array(X), np.array(y)


def print_separator(char="─", width=60):
    print(char * width)


def evaluate(model_name, model_path, dataset_path):
    """Full evaluation of one model against its dataset."""
    print_separator("═")
    print(f"  📊  {model_name}")
    print_separator("═")

    # Load model
    if not os.path.exists(model_path):
        print(f"  ❌ Model not found: {model_path}")
        return
    model = joblib.load(model_path)
    print(f"  ✅ Model loaded: {model_path}")

    # Load dataset
    if not os.path.exists(dataset_path):
        print(f"  ❌ Dataset not found: {dataset_path}")
        return
    df = load_dataset(dataset_path)
    if df is None or len(df) == 0:
        print("  ❌ Dataset is empty or unreadable.")
        return

    total = len(df)
    attack = int(df["label"].sum())
    normal = total - attack
    print(f"  📁 Dataset : {total} samples  ({attack} attacks, {normal} normal)")

    # Build features
    X, y = build_features(df)
    if len(X) == 0:
        print("  ❌ Feature extraction failed for all samples.")
        return
    print(f"  🔢 Features: {X.shape[1]} per sample, {len(X)} valid rows")
    print()

    # ── Predictions on full dataset ───────────────────────────────────────
    y_pred = model.predict(X)
    y_proba = None
    if hasattr(model, "predict_proba"):
        y_proba = model.predict_proba(X)[:, 1]

    acc        = accuracy_score(y, y_pred)
    precision  = precision_score(y, y_pred, zero_division=0)
    recall     = recall_score(y, y_pred, zero_division=0)
    f1         = f1_score(y, y_pred, zero_division=0)
    cm         = confusion_matrix(y, y_pred)
    auc        = roc_auc_score(y, y_proba) if y_proba is not None and len(set(y)) > 1 else None

    print("  ┌─────────────────────────────────────┐")
    print("  │        PERFORMANCE METRICS          │")
    print("  ├─────────────────────────────────────┤")
    print(f"  │  Accuracy          : {acc*100:6.2f}%          │")
    print(f"  │  Precision         : {precision*100:6.2f}%          │")
    print(f"  │  Recall            : {recall*100:6.2f}%          │")
    print(f"  │  F1 Score          : {f1*100:6.2f}%          │")
    if auc is not None:
        print(f"  │  ROC-AUC           : {auc*100:6.2f}%          │")
    print("  └─────────────────────────────────────┘")

    # Confusion matrix
    print()
    print("  Confusion Matrix:")
    print("                  Predicted")
    print("                  Normal   Attack")
    if cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
        print(f"  Actual Normal  [ {tn:5}    {fp:5} ]")
        print(f"  Actual Attack  [ {fn:5}    {tp:5} ]")
        print()
        print(f"  True Positives  (correctly caught attacks) : {tp}")
        print(f"  True Negatives  (correctly allowed normal) : {tn}")
        print(f"  False Positives (normal flagged as attack) : {fp}  ← false alarms")
        print(f"  False Negatives (attacks missed)           : {fn}  ← dangerous")
    else:
        print(f"  {cm}")

    # Cross-validation (5-fold)
    print()
    print("  Cross-Validation (5-fold Stratified):")
    try:
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        cv_scores = cross_val_score(model, X, y, cv=cv, scoring="accuracy")
        print(f"  Fold accuracies : {[f'{s*100:.1f}%' for s in cv_scores]}")
        print(f"  Mean CV Accuracy: {cv_scores.mean()*100:.2f}%  (±{cv_scores.std()*100:.2f}%)")
    except Exception as e:
        print(f"  ⚠️  Cross-validation failed: {e}")

    # Detailed classification report
    print()
    print("  Full Classification Report:")
    print_separator()
    print(classification_report(y, y_pred, target_names=["Normal", "Attack"]))

    # Quick sanity check with hand-crafted payloads
    print("  Sanity Check on Known Payloads:")
    print_separator()
    sanity = _get_sanity_cases(model_name)
    for payload, expected_label, description in sanity:
        req = {"url": "http://test.com/page", "params": {"input": payload}, "method": "GET"}
        feat = extract_features(req)
        pred = model.predict([feat])[0]
        conf = model.predict_proba([feat])[0][1] if hasattr(model, "predict_proba") else "N/A"
        status = "✅" if pred == expected_label else "❌"
        conf_str = f"{conf*100:.1f}%" if isinstance(conf, float) else conf
        print(f"  {status}  [{conf_str:>6}]  {description}")
    print()


def _get_sanity_cases(model_name):
    """Return (payload, expected_label, description) tuples for sanity checks."""
    sql_cases = [
        ("' OR 1=1--",                    1, "Classic OR bypass"),
        ("admin'--",                      1, "Comment injection"),
        ("1; DROP TABLE users--",         1, "DROP TABLE"),
        ("' UNION SELECT * FROM users--", 1, "UNION SELECT"),
        ("hello world",                   0, "Normal word query"),
        ("product=123",                   0, "Normal param"),
        ("id=42&page=about",              0, "Normal multi-param"),
    ]
    xss_cases = [
        ("<script>alert('xss')</script>", 1, "Classic script tag"),
        ("<img src=x onerror=alert(1)>",  1, "Img onerror"),
        ("javascript:alert('XSS')",       1, "JS protocol"),
        ("<svg onload=alert(1)>",         1, "SVG onload"),
        ("hello world",                   0, "Normal text"),
        ("search=python tutorials",       0, "Normal search"),
        ("name=Alice&age=30",             0, "Normal form data"),
    ]
    if "SQL" in model_name:
        return sql_cases
    return xss_cases


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    BASE = os.path.dirname(os.path.abspath(__file__))

    models = [
        (
            "SQL Injection Detector  (RandomForest)",
            os.path.join(BASE, "plugins/sql_injection/model.pkl"),
            os.path.join(BASE, "plugins/sql_injection/dataset.csv"),
        ),
        (
            "XSS Detector           (SVC / RandomForest)",
            os.path.join(BASE, "plugins/xss/model.pkl"),
            os.path.join(BASE, "plugins/xss/dataset.csv"),
        ),
    ]

    print()
    print("╔══════════════════════════════════════════════════════════╗")
    print("║         AI SECURITY AGENT — MODEL EVALUATION            ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print()

    for name, model_path, dataset_path in models:
        evaluate(name, model_path, dataset_path)
        print()

    print("╔══════════════════════════════════════════════════════════╗")
    print("║  NOTE: Accuracy on the training dataset is optimistic.  ║")
    print("║  For real-world accuracy, use a held-out test set or    ║")
    print("║  rely on the 5-fold cross-validation score above.       ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print()
