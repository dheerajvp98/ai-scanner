class ReputationChecker:
    def __init__(self):
        # In a real system, verify with APIs like Google Safe Browsing, VirusTotal, etc.
        # Here we verify against a local mock blacklist/whitelist.
        self.blacklist = [
            'example-phish.com', 'malicious-site.net', 'secure-login-fake.com'
        ]
        self.whitelist = [
            'google.com', 'github.com', 'microsoft.com', 'stackoverflow.com', 'wikipedia.org'
        ]

    def check_reputation(self, domain):
        """Checks if domain is in blacklist or whitelist."""
        if domain in self.blacklist:
            return "Blacklisted"
        if domain in self.whitelist:
            return "Trusted"
        return "Neutral"

    def get_score(self, domain):
        """Returns a reputation score penalty (0-100). Higher is worse."""
        status = self.check_reputation(domain)
        if status == "Blacklisted":
            return 100
        if status == "Trusted":
            return 0
        return 10  # Slight caution for unknown domains
