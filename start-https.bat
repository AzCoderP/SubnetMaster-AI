@echo off
echo ==========================================
echo   SubnetMaster AI - HTTPS Mode
echo ==========================================
cd /d "%~dp0"

set USE_HTTPS=true
echo Running with HTTPS...

.\venv\Scripts\python.exe app.py

pause