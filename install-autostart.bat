@echo off
:: ============================================================
:: Project Hub - Install Background Auto-Start
:: Runs install-autostart.ps1 (handles the tricky bits).
:: ============================================================
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-autostart.ps1"
