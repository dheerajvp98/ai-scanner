How to Run
Prerequisites
Ensure you have Python installed. The dependencies have been installed, but if you move the folder, verify requirements:
1.python -m venv venv    
2. venv\Scripts\activate
3. pip install -r requirements.txt
4. Launch the Application
To start the dashboard, run:
5. streamlit run app.py
This will open the application in your browser (usually at http://localhost:8501).

Usage
Enter a URL (e.g., https://google.com or a suspicious link).
Click Analyze Website.
View the Safety Score, Threat Indicators, and detailed feature breakdown.

TIP
You can toggle "Deep Live Scan" in the sidebar. Disable it for faster, offline-only ML predictions.