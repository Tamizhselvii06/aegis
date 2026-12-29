@echo off
REM Live demo: open http://127.0.0.1:9100. Chatbots: 9101 = no AEGIS, 9102 = with AEGIS. Needs GROQ_API_KEY.
cd /d %~dp0
set PYTHONUTF8=1
start "" /min cmd /c "timeout /t 4 >nul & start http://127.0.0.1:9100"
.venv\Scripts\python live\console.py %*
pause
