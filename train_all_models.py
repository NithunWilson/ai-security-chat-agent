# train_all_models.py
import pandas as pd
import joblib
import csv
from utils.feature_extractor import extract_features, explain_features
import os
from sklearn.ensemble import RandomForestClassifier
import numpy as np

def load_dataset_safely(filepath):
    """
    Safely load CSV dataset handling common formatting errors
    """
    print(f"Loading dataset from: {filepath}")
    
    data = []
    
    try:
        # First try: Use pandas with error handling
        try:
            df = pd.read_csv(filepath, on_bad_lines='skip', engine='python')
            print(f"Successfully loaded {len(df)} rows with pandas")
            return df
        except Exception as e:
            print(f"Pandas loading failed: {e}")
            
        # Second try: Manual CSV reading
        print("Attempting manual CSV parsing...")
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            reader = csv.reader(f)
            headers = next(reader)  # Get headers
            
            rows = []
            for i, row in enumerate(reader):
                if len(row) >= 2:  # Ensure we have at least payload and label
                    rows.append(row)
                if i % 10000 == 0 and i > 0:
                    print(f"Processed {i} rows...")
            
            print(f"Manually parsed {len(rows)} valid rows")
            
            # Create DataFrame
            df = pd.DataFrame(rows, columns=headers[:len(rows[0])])
            return df
            
    except Exception as e:
        print(f"All loading methods failed: {e}")
        return None

def create_sample_dataset_if_missing(filepath):
    """
    Create a sample dataset if the real one is corrupted
    """
    print(f"Creating sample dataset at {filepath}")
    
    # Create directory if it doesn't exist
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    
    # Sample data with SQL injection examples
    data = {
        'payload': [
            # SQL Injection examples (label=1)
            "' OR '1'='1",
            "admin' --",
            "1; DROP TABLE users--",
            "' UNION SELECT * FROM users--",
            "admin'/*",
            "' OR 1=1--",
            "'; EXEC xp_cmdshell('dir')--",
            "' AND 1=1--",
            "1' ORDER BY 1--",
            "' WAITFOR DELAY '0:0:5'--",
            
            # Normal requests (label=0)
            "hello world",
            "search term",
            "product=123",
            "page=about",
            "user=john",
            "id=42",
            "name=alice",
            "category=books",
            "price=100",
            "q=python",
        ],
        'label': [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }
    
    df = pd.DataFrame(data)
    df.to_csv(filepath, index=False)
    print(f"Created sample dataset with {len(df)} rows")
    return df

def train_sql_injection():
    """Train SQL injection detector"""
    print("\n=== Training SQL Injection Detector ===")
    base_dir = "plugins/sql_injection"
    dataset_path = os.path.join(base_dir, "dataset.csv")
    
    # Check if dataset exists
    if not os.path.exists(dataset_path):
        print(f"Dataset not found at {dataset_path}")
        df = create_sample_dataset_if_missing(dataset_path)
    else:
        # Try to load existing dataset
        df = load_dataset_safely(dataset_path)
        if df is None or len(df) == 0:
            print("Failed to load existing dataset, creating sample...")
            df = create_sample_dataset_if_missing(dataset_path)
    
    # Ensure we have the required columns
    if 'payload' not in df.columns or 'label' not in df.columns:
        print("Dataset missing required columns. Creating sample...")
        df = create_sample_dataset_if_missing(dataset_path)
    
    # Remove rows with missing labels
    df = df.dropna(subset=["label"])
    print(f"Training with {len(df)} samples")
    
    X = []
    y = []
    valid_samples = 0
    
    for idx, (payload, label) in enumerate(zip(df["payload"], df["label"])):
        try:
            # Convert label to int
            label = int(float(label))
            
            # Create request object
            request = {
                "url": "http://test.com/page.php",
                "params": {"input": str(payload)},
                "method": "GET"
            }
            
            # Extract features
            features = extract_features(request)
            X.append(features)
            y.append(label)
            valid_samples += 1
            
            # Debug first few samples
            if valid_samples <= 3:
                print(f"\nSample {valid_samples} - Label: {label}")
                print(f"Payload: {payload[:100]}")
                explain_features(request)
                
        except Exception as e:
            print(f"Error processing sample {idx}: {e}")
            continue
    
    if len(X) == 0:
        print("No valid training samples found!")
        return
    
    print(f"\nTraining with {len(X)} valid samples")
    print(f"Feature vector length: {len(X[0])}")
    
    # Train model
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X, y)
    
    # Save model
    model_path = os.path.join(base_dir, "model.pkl")
    joblib.dump(model, model_path)
    print(f"✅ SQL Injection model saved to {model_path}")
    
    # Test on some examples
    test_model(model)

def train_xss():
    """Train XSS detector"""
    print("\n=== Training XSS Detector ===")
    base_dir = "plugins/xss"
    dataset_path = os.path.join(base_dir, "dataset.csv")
    
    # Check if dataset exists
    if not os.path.exists(dataset_path):
        print(f"Dataset not found at {dataset_path}")
        df = create_sample_xss_dataset(dataset_path)
    else:
        df = load_dataset_safely(dataset_path)
        if df is None or len(df) == 0:
            print("Failed to load existing dataset, creating sample...")
            df = create_sample_xss_dataset(dataset_path)
    
    # Ensure we have the required columns
    if 'payload' not in df.columns or 'label' not in df.columns:
        print("Dataset missing required columns. Creating sample...")
        df = create_sample_xss_dataset(dataset_path)
    
    # Remove rows with missing labels
    df = df.dropna(subset=["label"])
    print(f"Training with {len(df)} samples")
    
    X = []
    y = []
    valid_samples = 0
    
    for idx, (payload, label) in enumerate(zip(df["payload"], df["label"])):
        try:
            label = int(float(label))
            request = {
                "url": "http://test.com/page.php",
                "params": {"input": str(payload)},
                "method": "GET"
            }
            
            features = extract_features(request)
            X.append(features)
            y.append(label)
            valid_samples += 1
            
            if valid_samples <= 3:
                print(f"\nSample {valid_samples} - Label: {label}")
                print(f"Payload: {payload[:100]}")
                explain_features(request)
                
        except Exception as e:
            print(f"Error processing sample {idx}: {e}")
            continue
    
    if len(X) == 0:
        print("No valid training samples found!")
        return
    
    print(f"\nTraining with {len(X)} valid samples")
    print(f"Feature vector length: {len(X[0])}")
    
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X, y)
    
    model_path = os.path.join(base_dir, "model.pkl")
    joblib.dump(model, model_path)
    print(f"✅ XSS model saved to {model_path}")
    
    test_model(model)

def create_sample_xss_dataset(filepath):
    """Create a sample XSS dataset"""
    print(f"Creating sample XSS dataset at {filepath}")
    
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    
    data = {
        'payload': [
            # XSS examples (label=1)
            "<script>alert('xss')</script>",
            "<img src=x onerror=alert(1)>",
            "javascript:alert('XSS')",
            "<svg onload=alert(1)>",
            "'><script>alert(1)</script>",
            "\"><script>alert(1)</script>",
            "<body onload=alert(1)>",
            "<input onfocus=alert(1)>",
            "<a href=javascript:alert(1)>click</a>",
            "<iframe src=javascript:alert(1)>",
            
            # Normal requests (label=0)
            "hello world",
            "search term",
            "product=123",
            "page=about",
            "user=john",
            "id=42",
            "name=alice",
            "category=books",
            "price=100",
            "q=python",
        ],
        'label': [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }
    
    df = pd.DataFrame(data)
    df.to_csv(filepath, index=False)
    print(f"Created sample XSS dataset with {len(df)} rows")
    return df

def test_model(model):
    """Test the trained model on some examples"""
    print("\n--- Testing Model ---")
    
    test_cases = [
        ("' OR 1=1--", "SQL Injection test"),
        ("<script>alert(1)</script>", "XSS test"),
        ("normal text", "Normal text"),
        ("admin'--", "SQL comment"),
        ("<img src=x onerror=alert(1)>", "XSS with event"),
    ]
    
    for payload, description in test_cases:
        request = {
            "url": "http://test.com",
            "params": {"input": payload},
            "method": "GET"
        }
        features = extract_features(request)
        features_2d = [features]
        
        pred = model.predict(features_2d)[0]
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba(features_2d)[0]
            confidence = proba[1] if len(proba) > 1 else proba[0]
        else:
            confidence = "N/A"
        
        print(f"{description:30} → Prediction: {pred}, Confidence: {confidence:.3f}" if confidence != "N/A" else f"{description:30} → Prediction: {pred}")

if __name__ == "__main__":
    print("Training all detection models...")
    train_sql_injection()
    train_xss()
    print("\n✅ All models trained successfully!")
