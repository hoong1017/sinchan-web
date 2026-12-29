@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
)
if "%FOURK_APP_KEY%"=="" (
  echo FOURK_APP_KEY is missing. Set the provider API key first.
  pause
  exit /b 1
)
if "%FOURK_APP_SECRET%"=="" (
  echo FOURK_APP_SECRET is missing. Set the provider API secret first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" app.py
pause
