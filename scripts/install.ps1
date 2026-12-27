#Requires -Version 5.1
<#
.SYNOPSIS
    Deploys TimeTracker (standalone native program, zero browser extensions) in
    Hardened Windows Service Mode (Admin) or Portable User Mode.
#>
[CmdletBinding()]
param(
    [switch]$PortableUserMode,
    [string]$InstallDir = "$env:ProgramFiles\TimeTracker",
    [string]$DataDir = "$env:ProgramData\TimeTracker",
    [string]$BindAddr = "127.0.0.1:47821"
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$SourceRoot = $PSScriptRoot
$SourceExe = Join-Path $SourceRoot "timetracker.exe"
if (-not (Test-Path $SourceExe)) {
    $Candidate = Join-Path (Split-Path $PSScriptRoot -Parent) "dist\TimeTracker-Portable\timetracker.exe"
    if (Test-Path $Candidate) {
        $SourceExe = $Candidate
        $SourceRoot = Split-Path $Candidate -Parent
    } else {
        throw "timetracker.exe not found next to install.ps1. Run scripts\build.ps1 first."
    }
}

if ($PortableUserMode) {
    $LocalData = Join-Path $SourceRoot "data"
    Write-Host "Installing TimeTracker in Portable User Mode ($SourceRoot)..." -ForegroundColor Cyan

    if (-not (Test-Path (Join-Path $LocalData "config.json"))) {
        & $SourceExe setup --data-dir $LocalData --bind $BindAddr
        if ($LASTEXITCODE -ne 0) { throw "Master password setup failed." }
    }

    $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    $CmdVal = "`"$SourceExe`" start --data-dir `"$LocalData`""
    Set-ItemProperty -Path $RunKey -Name "TimeTracker" -Value $CmdVal

    & $SourceExe start --data-dir $LocalData
    if ($LASTEXITCODE -ne 0) { throw "Failed to start TimeTracker." }

    Write-Host "`nPortable installation complete! Dashboard: http://$BindAddr" -ForegroundColor Green
    exit 0
}

if (-not (Test-IsAdmin)) {
    throw "Hardened Windows Service installation requires an Administrator PowerShell window (or pass -PortableUserMode)."
}

Write-Host "[1/5] Copying timetracker.exe to $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

Copy-Item -Force $SourceExe (Join-Path $InstallDir "timetracker.exe")
$UninstSrc = Join-Path $SourceRoot "uninstall.ps1"
if (Test-Path $UninstSrc) { Copy-Item -Force $UninstSrc (Join-Path $InstallDir "uninstall.ps1") }

$InstalledExe = Join-Path $InstallDir "timetracker.exe"

Write-Host "[2/5] Configuring Master Password and SQLite storage..." -ForegroundColor Cyan
if (-not (Test-Path (Join-Path $DataDir "config.json"))) {
    & $InstalledExe setup --data-dir $DataDir --bind $BindAddr
    if ($LASTEXITCODE -ne 0) { throw "Master password setup failed." }
} else {
    Write-Host "  Existing config.json found in $DataDir; preserving current Master Password."
}

Write-Host "[3/5] Locking NTFS ACLs to prevent standard-user tampering..." -ForegroundColor Cyan
& icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null
& icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

Write-Host "[4/5] Registering paired LocalSystem Windows Services (TimeTrackerSvc + TimeTrackerWatchdogSvc)..." -ForegroundColor Cyan
& $InstalledExe install-service --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { throw "Service registration failed." }

Write-Host "[5/5] Registering Task Scheduler logon fallback for interactive session agent..." -ForegroundColor Cyan
$Action = New-ScheduledTaskAction -Execute $InstalledExe -Argument "agent --data-dir `"$DataDir`""
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
$Principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Limited
Register-ScheduledTask -TaskName "TimeTrackerSessionAgent" -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null

Write-Host "`nHardened installation complete! No browser extensions needed." -ForegroundColor Green
Write-Host "  Services:  TimeTrackerSvc + TimeTrackerWatchdogSvc (LocalSystem, Automatic)"
Write-Host "  Browser:   Native Windows UI Automation (Chrome, Edge, Brave, Opera, Vivaldi, Firefox)"
Write-Host "  Dashboard: http://$BindAddr (Master Password required)"
