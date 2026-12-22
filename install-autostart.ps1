$ErrorActionPreference = 'Continue'

$dir       = Split-Path -Parent $MyInvocation.MyCommand.Path
$vbs       = Join-Path $dir 'server-hidden.vbs'
$taskName  = 'ProjectHubServer'
$startup   = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
$lnkPath   = Join-Path $startup 'Project Hub.lnk'
$targetIp  = '172.16.9.103'
$port      = 3000

Write-Host ''
Write-Host '============================================================'
Write-Host ' Project Hub - Installing Background Auto-Start'
Write-Host '============================================================'
Write-Host ''

if (-not (Test-Path $vbs)) {
    Write-Host "ERROR: server-hidden.vbs not found at $vbs" -ForegroundColor Red
    Read-Host 'Press Enter to exit'
    exit 1
}

Write-Host 'Stopping any server already running on port 3000...'
$listeners = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
foreach ($l in $listeners) {
    try {
        Stop-Process -Id $l.OwningProcess -Force -ErrorAction Stop
        Write-Host "  stopped PID $($l.OwningProcess)"
    } catch {
        Write-Host "  could not stop PID $($l.OwningProcess)"
    }
}
Start-Sleep -Seconds 1

# Method 1: Scheduled task (requires admin)
Write-Host ''
Write-Host 'Registering to start at logon...'
$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
   ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$scheduled = $false
if ($isAdmin) {
    try {
        if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        }
        $action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ('"{0}"' -f $vbs)
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
            -Settings $settings -Description 'Project Hub local web server' -Force | Out-Null
        Write-Host "  [OK] Scheduled task '$taskName' registered." -ForegroundColor Green
        $scheduled = $true
    } catch {
        Write-Host "  [WARN] Scheduled task failed: $($_.Exception.Message)" -ForegroundColor Yellow
    }
} else {
    Write-Host '  [i] Not running as admin - skipping scheduled task.' -ForegroundColor DarkGray
}

# Method 2: Startup folder shortcut (works without admin)
try {
    if (-not (Test-Path $startup)) {
        New-Item -ItemType Directory -Path $startup -Force | Out-Null
    }
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($lnkPath)
    $lnk.TargetPath = 'wscript.exe'
    $lnk.Arguments = '"{0}"' -f $vbs
    $lnk.WorkingDirectory = $dir
    $lnk.WindowStyle = 7   # minimized
    $lnk.Description = 'Project Hub local web server'
    $lnk.Save()
    Write-Host "  [OK] Startup shortcut added (starts when you log in)." -ForegroundColor Green
    $scheduled = $true
} catch {
    Write-Host "  [WARN] Could not create Startup shortcut: $($_.Exception.Message)" -ForegroundColor Yellow
}

if (-not $scheduled) {
    Write-Host ''
    Write-Host '  Auto-start could not be registered. Run this script as administrator.' -ForegroundColor Yellow
}

# Start it now
Write-Host ''
Write-Host 'Starting server in the background now...'
Start-Process -FilePath 'wscript.exe' -ArgumentList ('"{0}"' -f $vbs) -WindowStyle Hidden
Start-Sleep -Seconds 3

# Verify
Write-Host ''
Write-Host 'Checking status...'
try {
    $resp = Invoke-WebRequest -Uri ("http://{0}:{1}/" -f $targetIp, $port) -UseBasicParsing -TimeoutSec 10
    Write-Host ("  http://{0}:{1} -> HTTP {2}" -f $targetIp, $port, $resp.StatusCode) -ForegroundColor Green
    Write-Host '  Running in the background.' -ForegroundColor Green
} catch {
    Write-Host '  WARNING: Could not reach the server. Check server.log.' -ForegroundColor Yellow
}

Write-Host ''
Write-Host '============================================================'
Write-Host (" Site:  http://{0}:{1}" -f $targetIp, $port)
Write-Host (" Logs:  {0}" -f (Join-Path $dir 'server.log'))
Write-Host ' Stop:  stop-server.bat'
Write-Host '============================================================'
Write-Host ''
Read-Host 'Press Enter to close'
