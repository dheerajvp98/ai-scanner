import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from src.feature_extraction import FeatureExtractor
import random

def generate_synthetic_data(num_samples=1000):
    """Generates synthetic URLs for training."""
    data = []
    labels = []
    
    safe_domains = ['google.com', 'wikipedia.org', 'amazon.com', 'github.com', 'microsoft.com', 'stackoverflow.com', 'apple.com']
    phish_keywords = ['login', 'secure', 'account', 'verify', 'update', 'banking', 'webscr']
    tlds = ['.com', '.net', '.org', '.io', '.co']
    suspicious_tlds = ['.xyz', '.tk', '.gq', '.top']

    for _ in range(num_samples // 2):
        # Generate SAFE URLs
        domain = random.choice(safe_domains)
        path = "".join(random.choices('abcdefghijklmnopqrstuvwxyz', k=random.randint(5, 10)))
        url = f"https://{domain}/{path}"
        data.append(url)
        labels.append(0)  # 0 = Safe

        # Generate PHISHING URLs
        # 1. Long random subdomains
        sub = "".join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=random.randint(10, 20)))
        kw = random.choice(phish_keywords)
        tld = random.choice(suspicious_tlds)
        
        # Mix of patterns
        if random.random() > 0.5:
            # IP based
            base = f"http://{random.randint(10,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
            url = f"{base}/{kw}"
        else:
            # Domain spoofing pattern
            target = random.choice(safe_domains).replace('.', '-')
            url = f"http://{target}-{kw}{tld}/{sub}"
            
        data.append(url)
        labels.append(1)  # 1 = Phishing

    return pd.DataFrame({'url': data, 'label': labels})

def train():
    print("Generating synthetic dataset...")
    df = generate_synthetic_data(1000)
    
    print("Extracting features (this may take a moment)...")
    # Extract features for each URL
    features_list = []
    for url in df['url']:
        extractor = FeatureExtractor(url)
        features_list.append(extractor.get_feature_vector())
    
    X = np.array(features_list)
    y = df['label'].values

    # Train/Test Split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # Train Model
    print("Training Random Forest Classifier...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)

    # Evaluate
    y_pred = model.predict(X_test)
    print(f"Model Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print("\nClassification Report:\n", classification_report(y_test, y_pred))

    # Save Model
    joblib.dump(model, 'phishing_model.pkl')
    print("Model saved to phishing_model.pkl")

if __name__ == "__main__":
    train()
