@echo off
:: ============================================================
:: Project Hub - Firewall Fix
:: Fixes: Windows blocks inbound to node.exe on the Private
:: profile, which overrides the port 3000 allow rule.
:: Right-click this file and "Run as administrator".
:: ============================================================
net session >nul 2>&1
if %errorLevel% NEQ 0 (
    echo ERROR: Please right-click this file and select
    echo        "Run as administrator"
    echo.
    pause
    exit /b 1
)

echo.
echo Disabling Windows "Block" rules that override port 3000...
powershell -NoProfile -Command "Get-NetFirewallRule -Direction Inbound -Action Block | Where-Object { $_.DisplayName -like '*Node.js*' } | Disable-NetFirewallRule"
echo.

echo Ensuring port 3000 is allowed...
netsh advfirewall firewall show rule name="Project Hub (port 3000)" >nul 2>&1
if %errorLevel% NEQ 0 (
    netsh advfirewall firewall add rule name="Project Hub (port 3000)" dir=in action=allow protocol=TCP localport=3000 >nul
    echo [ADDED] Port 3000 allow rule.
) else (
    echo [OK] Port 3000 allow rule already present.
)

echo.
echo Remaining inbound block rules for node.exe:
powershell -NoProfile -Command "Get-NetFirewallRule -Direction Inbound -Action Block | Where-Object { $_.DisplayName -like '*Node.js*' -and $_.Enabled -eq 'True' } | Format-Table DisplayName,Enabled,Profile -AutoSize"
echo.
echo ============================================================
echo  DONE. Other devices can now open:
echo  http://172.16.9.102:3000
echo ============================================================
echo.
pause