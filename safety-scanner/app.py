import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import os
from src.feature_extraction import FeatureExtractor
from src.model import PhishingDetector
from src.scanner import PageScanner
from src.reputation import ReputationChecker

# Page Configuration
st.set_page_config(page_title="AI Safety Scanner", page_icon="🛡️", layout="wide")

# Custom CSS for aesthetics
st.markdown("""
    <style>
    .main {
        background-color: #f5f5f5;
    }
    .stButton>button {
        width: 100%;
        background-color: #ff4b4b;
        color: white;
    }
    .report-card {
        padding: 20px;
        border-radius: 10px;
        background-color: white;
        box_shadow: 0 4px 6px rgba(0,0,0,0.1);
    }
    </style>
    """, unsafe_allow_html=True)

# Application Title
st.title("🛡️ AI-Powered Cloud Browser Safety Scanner")
st.markdown("### Protect yourself from Phishing, Scam, and Malicious Websites")
st.markdown("---")

# Sidebar
st.sidebar.header("Scanner Settings")
check_content = st.sidebar.checkbox("Deep Live Scan (Slower)", value=True)
check_reputation = st.sidebar.checkbox("Check Reputation", value=True)

# Input Section
url_input = st.text_input("Enter Website URL:", placeholder="e.g., https://example-login.com")

if st.button("Analyze Website"):
    if not url_input:
        st.warning("Please enter a URL to scan.")
    else:
        with st.spinner("Analyzing... Please wait"):
            # 1. Feature Extraction & ML Analysis
            detector = PhishingDetector()
            if not detector.model:
                st.error("Model not found! Please run 'python train_model.py' first.")
                st.stop()
            
            phishing_prob, prediction = detector.predict(url_input)
            
            # 2. Live Page Scanning
            content_risk = 0
            scanner_results = {}
            if check_content:
                scanner = PageScanner(url_input)
                if scanner.fetch_page():
                    scanner_results = scanner.scan_content()
                    content_risk = scanner_results.get("content_risk_score", 0)
                else:
                    st.warning("⚠️ Could not fetch live page content. Scanning ML features only.")

            # 3. Reputation Check
            rep_score = 0
            rep_status = "N/A"
            if check_reputation:
                rep_checker = ReputationChecker()
                domain_info = FeatureExtractor(url_input).domain_info
                domain = f"{domain_info.domain}.{domain_info.suffix}"
                rep_status = rep_checker.check_reputation(domain)
                rep_score = rep_checker.get_score(domain)

            # Final Score Calculation
            # Weighted Average: ML (50%), Content (30%), Reputation (20%)
            final_risk = (phishing_prob * 0.5) + (content_risk * 0.3) + (rep_score * 0.2)
            safety_score = 100 - final_risk

            # Feature Display Setup
            extractor = FeatureExtractor(url_input)
            features = extractor.extract_features()

            # --- Results Display ---
            st.markdown("### 🔍 Security Report")
            
            col1, col2, col3 = st.columns(3)
            
            with col1:
                # Gauge Chart for Safety Score
                color = "green" if safety_score > 70 else "orange" if safety_score > 40 else "red"
                st.markdown(f"""
                <div style="text-align: center; border: 2px solid {color}; padding: 10px; border-radius: 10px;">
                    <h2 style="color: {color};">{safety_score:.1f}%</h2>
                    <p>Safety Score</p>
                </div>
                """, unsafe_allow_html=True)

            with col2:
                st.metric("ML Phishing Probability", f"{phishing_prob:.1f}%")
            
            with col3:
                st.metric("Domain Reputation", rep_status)

            st.markdown("---")
            
            # Detailed Analysis Columns
            c1, c2 = st.columns(2)
            
            with c1:
                st.subheader("🚩 Threat Indicators")
                if prediction == 1:
                    st.error("ML Model detects high phishing patterns.")
                if content_risk > 0:
                    for risk in scanner_results.get("risks_found", []):
                        st.warning(f"Content Alert: {risk}")
                if rep_score > 0:
                     st.warning(f"Reputation Alert: Domain is marked as {rep_status}")
                
                if prediction == 0 and content_risk == 0 and rep_score == 0:
                    st.success("No significant threats detected.")

            with c2:
                st.subheader("📊 URL Features")
                feature_df = pd.DataFrame(list(features.items()), columns=['Feature', 'Value'])
                st.dataframe(feature_df, height=300)

            # Visualizations
            st.subheader("Risk Factor Breakdown")
            risk_data = {
                'Factor': ['Lexical/ML Risk', 'Content Risk', 'Reputation Risk'],
                'Score': [phishing_prob, content_risk, rep_score]
            }
            fig, ax = plt.subplots()
            ax.barh(risk_data['Factor'], risk_data['Score'], color=['#ff9999', '#66b3ff', '#99ff99'])
            ax.set_xlim(0, 100)
            st.pyplot(fig)
