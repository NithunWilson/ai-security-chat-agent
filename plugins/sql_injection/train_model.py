import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import joblib
from utils.feature_extractor import extract_features
import os

BASE_DIR = os.path.dirname(__file__)
dataset_path = os.path.join(BASE_DIR, "dataset.csv")

data = pd.read_csv(dataset_path, on_bad_lines='skip', engine='python')
data = data.dropna(subset=["label"])
data["label"] = data["label"].astype(int)

X = []
y = []

for payload, label in zip(data["payload"], data["label"]):
    request = {"url": payload, "params": ""}
    features = extract_features(request)
    X.append(features)
    y.append(label)

# Split into train/test for honest evaluation
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# class_weight penalises false positives on normal traffic
# min_samples_leaf reduces overfitting
model = RandomForestClassifier(
    n_estimators=200,
    class_weight={0: 2, 1: 1},
    min_samples_leaf=4,
    random_state=42
)

model.fit(X_train, y_train)

# Evaluate on held-out test set
y_pred = model.predict(X_test)
print("\n--- Test Set Results ---")
print(classification_report(y_test, y_pred, target_names=["Normal", "Attack"]))

cm = confusion_matrix(y_test, y_pred)
tn, fp, fn, tp = cm.ravel()
print(f"True Positives  : {tp}")
print(f"True Negatives  : {tn}")
print(f"False Positives : {fp}  ← false alarms")
print(f"False Negatives : {fn}  ← missed attacks")

model_path = os.path.join(BASE_DIR, "model.pkl")
joblib.dump(model, model_path)
print("\nSQL Injection model trained")
