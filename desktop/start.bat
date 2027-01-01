@echo off
rem CyberSentinel desktop app - double-click to start
cd /d "%~dp0"
python app.py
if errorlevel 1 pause
