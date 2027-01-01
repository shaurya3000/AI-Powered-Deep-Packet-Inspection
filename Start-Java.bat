@echo off
cd /d "%~dp0"
py -3.12 -V >nul 2>&1
if errorlevel 1 (
  python scripts\run_local.py
) else (
  py -3.12 scripts\run_local.py
)
if errorlevel 1 pause
