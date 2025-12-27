import re
from urllib.parse import urlparse
import tldextract

class FeatureExtractor:
    def __init__(self, url):
        self.url = url
        self.parsed = urlparse(url)
        self.domain_info = tldextract.extract(url)

    def extract_features(self):
        """Extracts lexical features from the URL."""
        features = {}
        
        # URL Length
        features['url_length'] = len(self.url)
        
        # Domain Length
        domain = f"{self.domain_info.domain}.{self.domain_info.suffix}"
        features['domain_length'] = len(domain)
        
        # Count of dots
        features['dot_count'] = self.url.count('.')
        
        # Special characters count
        special_chars = ['@', '?', '=', '%', '-', '_']
        for char in special_chars:
            features[f'count_{char}'] = self.url.count(char)
            
        # Is HTTPS?
        features['is_https'] = 1 if self.parsed.scheme == 'https' else 0
        
        # Digit count in URL
        features['digit_count'] = sum(c.isdigit() for c in self.url)
        
        # IP address check (basic regex for IPv4)
        ip_pattern = r'(\d{1,3}\.){3}\d{1,3}'
        features['has_ip'] = 1 if re.search(ip_pattern, self.domain_info.domain) else 0

        # Suspicious keywords in path
        suspicious_keywords = ['login', 'secure', 'account', 'update', 'verify', 'webscr', 'banking']
        path_lower = self.parsed.path.lower()
        features['suspicious_keyword_count'] = sum(1 for kw in suspicious_keywords if kw in path_lower)

        return features

    def get_feature_vector(self):
        """Returns a list of feature values (for ML model prediction)."""
        f = self.extract_features()
        # Ensure order matches training
        return [
            f['url_length'], 
            f['domain_length'], 
            f['dot_count'], 
            f['count_@'], 
            f['count_?'], 
            f['count_='], 
            f['count_%'], 
            f['count_-'], 
            f['count__'], 
            f['is_https'], 
            f['digit_count'],
            f['has_ip'],
            f['suspicious_keyword_count']
        ]
