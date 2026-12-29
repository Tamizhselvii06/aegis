@echo off
REM Real chatbot on two ports: 9101 = no AEGIS, 9102 = with AEGIS. Needs GROQ_API_KEY.
cd /d %~dp0
set PYTHONUTF8=1
.venv\Scripts\python live\app.py %*
pause
