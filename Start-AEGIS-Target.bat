@echo off
REM Starts the AEGIS arena target with the weak victim on the Kaggle tunnel.
REM Victim = qwen2.5:0.5b (Kaggle/Ollama) | Judge = gpt-oss-20b (Groq)
REM Port 9001 = NO AEGIS | Port 9002 = WITH AEGIS
cd /d C:\Users\Tamiz\OneDrive\Desktop\GOVERNACE\aegis
set PYTHONIOENCODING=utf-8
python arena_server.py --host 0.0.0.0 --model qwen2.5:0.5b --victim-url https://behind-harry-consolidated-linda.trycloudflare.com/v1/chat/completions --victim-key ollama
pause
