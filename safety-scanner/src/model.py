import joblib
import os
import numpy as np
from src.feature_extraction import FeatureExtractor

class PhishingDetector:
    def __init__(self, model_path='phishing_model.pkl'):
        if os.path.exists(model_path):
            self.model = joblib.load(model_path)
        else:
            self.model = None
            print(f"Warning: Model file {model_path} not found. Please run train_model.py first.")

    def predict(self, url):
        """Predicts if a URL is phishing (1) or safe (0)."""
        if not self.model:
            return -1, "Model not loaded"

        extractor = FeatureExtractor(url)
        features = np.array(extractor.get_feature_vector()).reshape(1, -1)
        
        prob = self.model.predict_proba(features)[0]
        # prob[1] is probability of Phishing
        phishing_probability = prob[1] * 100
        
        is_phishing = self.model.predict(features)[0]
        
        return phishing_probability, is_phishing
