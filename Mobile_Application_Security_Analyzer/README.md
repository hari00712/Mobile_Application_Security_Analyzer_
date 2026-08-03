# Mobile Application Security Analyser (v2)

Static APK security auditor with color-coded CLI output and a web UI.

## Setup
pip install -r requirements.txt

## Run (command line)
python main.py test_apks/insecurebankv2.apk

## Run (web UI)
streamlit run streamlit_app.py
Then open the local URL it prints, and upload any APK through the browser.

## What's new in v2
- Reads compiled DEX code strings, not just resource files - catches far more
- Detects 5 OWASP categories instead of 1: Improper Platform Usage, Insecure
  Communication, Insufficient Cryptography, Extraneous Functionality, Insecure Data Storage
- Color-coded terminal output (red/yellow/green by severity)
- Streamlit web UI: upload an APK, see results with metrics + bar chart, download HTML report
