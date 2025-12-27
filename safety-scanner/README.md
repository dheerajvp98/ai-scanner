# AI-Powered Cloud Browser Safety Scanner

## Overview
The **AI-Powered Cloud Browser Safety Scanner** is a secure and user-friendly platform designed to detect phishing pages, scam websites, and malicious links. By leveraging machine learning and real-time website analysis, it provides users with a safety score and detailed threat breakdown, helping to prevent cyberattacks.

## Key Features
- **URL Feature Extraction**: Analyzes URL patterns, length, and lexical features.
- **Machine Learning Detection**: Uses a Random Forest classifier to predict valid vs. phishing URLs.
- **Live Webpage Scanner**: inspects HTML content for hidden forms and suspicious scripts.
- **Reputation Analysis**: Checks domain trust (simulation/blocklist).
- **Interactive Dashboard**: Built with Streamlit for real-time user interaction.

## Installation

1. Clone the repository or download the files.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

1. **Train the Model** (first run only):
   Generates a synthetic dataset and trains the model.
   ```bash
   python train_model.py
   ```
   This will save `phishing_model.pkl` and `vectorizer.pkl`.

2. **Run the Application**:
   ```bash
   streamlit run app.py
   ```

3. Open the provided local URL in your browser, enter a URL to scan, and view the safety report.

## Technologies Used
- **Frontend**: Streamlit
- **Backend**: Python
- **ML**: Scikit-Learn
- **Scanning**: Requests, BeautifulSoup, tldextract

## Disclaimer
This tool provides a safety assessment based on probabilistic models and heuristics. It does not guarantee 100% protection. Always exercise caution when visiting unknown links.
