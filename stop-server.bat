@echo off
:: ============================================================
:: Project Hub - Stop Background Server
:: ============================================================
echo.
echo Stopping Project Hub server...

for /f "tokens=5" %%p in ('netstat -ano ^| findstr /R /C:":3000 .*LISTENING"') do (
    echo  Killing PID %%p
    taskkill /F /PID %%p >nul 2>&1
)

echo.
echo Server stopped.
echo.
pause
