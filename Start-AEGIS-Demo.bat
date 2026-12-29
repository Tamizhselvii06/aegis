@echo off
cd /d "%~dp0"
python -m streamlit run demo_ui.py --server.address 127.0.0.1 --browser.gatherUsageStats false
pause
