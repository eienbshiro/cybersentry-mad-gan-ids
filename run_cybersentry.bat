@echo off
rem Double-click to start the all-in-one CyberSentry app with the project venv.
rem Other modes: run_cybersentry.bat login | dashboard | api | evaluate <csv> | demo [<csv>] | replay-check [<csv>] | tests
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_cybersentry.ps1" %*
if errorlevel 1 pause
