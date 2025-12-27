import requests
from bs4 import BeautifulSoup
import warnings

warnings.filterwarnings("ignore")

class PageScanner:
    def __init__(self, url):
        self.url = url
        self.content = None
        self.soup = None

    def fetch_page(self):
        try:
            # Timeout is important to avoid hanging
            response = requests.get(self.url, timeout=5)
            if response.status_code == 200:
                self.content = response.text
                self.soup = BeautifulSoup(self.content, 'html.parser')
                return True
        except Exception as e:
            return False
        return False

    def scan_content(self):
        """Scans the fetched page for suspicious elements."""
        if not self.soup:
            return {"error": "Could not fetch page content"}
        
        risks = []
        risk_score = 0

        # Check for multiple input password fields (phishing often asks for sensitive info)
        password_inputs = self.soup.find_all('input', {'type': 'password'})
        if len(password_inputs) > 0:
            risks.append(f"Found {len(password_inputs)} password input field(s).")
            risk_score += 20

        # Check for hidden IFrames
        iframes = self.soup.find_all('iframe')
        for iframe in iframes:
            style = iframe.get('style', '').lower()
            width = iframe.get('width', '100')
            height = iframe.get('height', '100')
            if 'display:none' in style or 'visibility:hidden' in style or width == '0' or height == '0':
                risks.append("Hidden iframe detected.")
                risk_score += 30

        # Check for external script loads from known suspicious TLDs (simple heuristc)
        scripts = self.soup.find_all('script', src=True)
        suspicious_tlds = ['.xyz', '.top', '.gq', '.tk']
        for script in scripts:
            src = script['src'].lower()
            if any(tld in src for tld in suspicious_tlds):
                risks.append(f"Script loaded from suspicious TLD: {src}")
                risk_score += 15

        return {
            "risks_found": risks,
            "content_risk_score": min(risk_score, 100)
        }
