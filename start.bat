@echo off
echo ============================================
echo   Starting SubnetMaster AI (Local Website)
echo ============================================
echo.
echo Project folder: %cd%
echo.

cd /d "%~dp0"

echo Activating virtual environment...
call venv\Scripts\activate.bat

echo.
echo Starting the server on http://127.0.0.1:5000
echo.
echo Open this in your browser:
echo   http://127.0.0.1:5000
echo.
echo Press CTRL+C to stop the server.
echo ============================================

python app.py

pause