@echo off
echo ==========================================
echo   SubnetMaster AI - Local Website
echo ==========================================
cd /d "%~dp0"

echo Using venv python directly...
echo.

.\venv\Scripts\python.exe app.py

pause