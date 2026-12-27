#Requires -Version 5.1
<#
.SYNOPSIS
    Deploys ScreenLog (standalone native tracker + minimal local GUI, zero browser extensions) in
    Hardened Windows Service Mode (Admin) or Portable User Mode, pinning an unremovable Desktop shortcut.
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

function New-ProtectedDesktopShortcut {
    param(
        [string]$ShortcutPath,
        [string]$TargetExe,
        [string]$Arguments,
        [bool]$ServiceMode
    )

    if (Test-Path $ShortcutPath) {
        & icacls $ShortcutPath /remove:d "Users" 2>$null | Out-Null
        if ($env:USERNAME) {
            & icacls $ShortcutPath /remove:d "$env:USERDOMAIN\$env:USERNAME" 2>$null | Out-Null
            & icacls $ShortcutPath /remove:d "$env:USERNAME" 2>$null | Out-Null
        }
        & icacls $ShortcutPath /reset 2>$null | Out-Null
        Set-ItemProperty -Path $ShortcutPath -Name IsReadOnly -Value $false -ErrorAction SilentlyContinue
    }

    $Wsh = New-Object -ComObject WScript.Shell
    $Sc = $Wsh.CreateShortcut($ShortcutPath)
    $Sc.TargetPath = $TargetExe
    $Sc.Arguments = $Arguments
    $Sc.WorkingDirectory = Split-Path $TargetExe -Parent
    $Sc.Description = "ScreenLog - Local Activity Monitor"
    $Sc.IconLocation = "$env:SystemRoot\System32\timedate.cpl,0"
    $Sc.Save()

    Set-ItemProperty -Path $ShortcutPath -Name IsReadOnly -Value $true -ErrorAction SilentlyContinue
    if ($ServiceMode) {
        & icacls $ShortcutPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" "Users:(RX)" | Out-Null
    } else {
        $Acct = if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME }
        & icacls $ShortcutPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" "${Acct}:(RX)" | Out-Null
    }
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
$SourceGuiExe = Join-Path $SourceRoot "screenlog-gui.exe"

if ($PortableUserMode) {
    $LocalData = Join-Path $SourceRoot "data"
    Write-Host "Installing ScreenLog in Portable User Mode ($SourceRoot)..." -ForegroundColor Cyan

    if (-not (Test-Path (Join-Path $LocalData "config.json"))) {
        & $SourceExe setup --data-dir $LocalData --bind $BindAddr
        if ($LASTEXITCODE -ne 0) { throw "Master password setup failed." }
    }

    $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    if (Test-Path $SourceGuiExe) {
        $CmdVal = "`"$SourceGuiExe`" --start --data-dir `"$LocalData`""
    } else {
        $CmdVal = "`"$SourceExe`" start --data-dir `"$LocalData`""
    }
    Set-ItemProperty -Path $RunKey -Name "TimeTracker" -Value $CmdVal

    $DesktopPath = [Environment]::GetFolderPath("Desktop")
    $ShortcutPath = Join-Path $DesktopPath "ScreenLog.lnk"
    if (Test-Path $SourceGuiExe) {
        New-ProtectedDesktopShortcut -ShortcutPath $ShortcutPath -TargetExe $SourceGuiExe -Arguments "--bind $BindAddr" -ServiceMode $false
    } else {
        New-ProtectedDesktopShortcut -ShortcutPath $ShortcutPath -TargetExe $SourceExe -Arguments "gui --bind $BindAddr" -ServiceMode $false
    }

    & $SourceExe start --data-dir $LocalData
    if ($LASTEXITCODE -ne 0) { throw "Failed to start ScreenLog." }

    Write-Host "`nPortable installation complete!" -ForegroundColor Green
    Write-Host "  Desktop App: $ShortcutPath (locked & self-healing; opens directly with no password)"
    exit 0
}

if (-not (Test-IsAdmin)) {
    throw "Hardened Windows Service installation requires an Administrator PowerShell window (or pass -PortableUserMode)."
}

Write-Host "[1/6] Copying ScreenLog binaries to $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

# Ensure parent ACLs and child inheritance are healthy before copying (recovers any broken ACLs from prior failed installs).
& icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" 2>$null | Out-Null
& icacls "$InstallDir\*" /reset /T 2>$null | Out-Null
& icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" 2>$null | Out-Null
& icacls "$DataDir\*" /reset /T 2>$null | Out-Null

Copy-Item -Force $SourceExe (Join-Path $InstallDir "timetracker.exe")
if (Test-Path $SourceGuiExe) {
    Copy-Item -Force $SourceGuiExe (Join-Path $InstallDir "screenlog-gui.exe")
}
$UninstSrc = Join-Path $SourceRoot "uninstall.ps1"
if (Test-Path $UninstSrc) { Copy-Item -Force $UninstSrc (Join-Path $InstallDir "uninstall.ps1") }

$InstalledExe = Join-Path $InstallDir "timetracker.exe"
$InstalledGuiExe = Join-Path $InstallDir "screenlog-gui.exe"

Write-Host "[2/6] Configuring Master Password and SQLite storage..." -ForegroundColor Cyan
if (-not (Test-Path (Join-Path $DataDir "config.json"))) {
    & $InstalledExe setup --data-dir $DataDir --bind $BindAddr
    if ($LASTEXITCODE -ne 0) { throw "Master password setup failed." }
} else {
    Write-Host "  Existing config.json found in $DataDir; preserving current Master Password."
}

Write-Host "[3/6] Locking NTFS ACLs to prevent standard-user tampering..." -ForegroundColor Cyan
& icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null
& icacls "$InstallDir\*" /reset /T 2>$null | Out-Null
& icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
& icacls "$DataDir\*" /reset /T 2>$null | Out-Null

Write-Host "[4/6] Pinning protected ScreenLog shortcut to Public Desktop..." -ForegroundColor Cyan
$PublicDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
if (-not $PublicDesktop) { $PublicDesktop = "$env:PUBLIC\Desktop" }
$ShortcutPath = Join-Path $PublicDesktop "ScreenLog.lnk"
if (Test-Path $InstalledGuiExe) {
    New-ProtectedDesktopShortcut -ShortcutPath $ShortcutPath -TargetExe $InstalledGuiExe -Arguments "--bind $BindAddr" -ServiceMode $true
} else {
    New-ProtectedDesktopShortcut -ShortcutPath $ShortcutPath -TargetExe $InstalledExe -Arguments "gui --bind $BindAddr" -ServiceMode $true
}

Write-Host "[5/6] Registering paired LocalSystem Windows Services (TimeTrackerSvc + TimeTrackerWatchdogSvc)..." -ForegroundColor Cyan
& $InstalledExe install-service --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { throw "Service registration failed." }

Write-Host "[6/6] Registering silent Task Scheduler logon fallback for interactive session agent..." -ForegroundColor Cyan
if (Test-Path $InstalledGuiExe) {
    $Action = New-ScheduledTaskAction -Execute $InstalledGuiExe -Argument "--agent --data-dir `"$DataDir`""
} else {
    $Action = New-ScheduledTaskAction -Execute $InstalledExe -Argument "agent --data-dir `"$DataDir`""
}
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
$Principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Limited
Register-ScheduledTask -TaskName "TimeTrackerSessionAgent" -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName "TimeTrackerSessionAgent" -ErrorAction SilentlyContinue

Write-Host "`nHardened installation complete! No browser extensions needed." -ForegroundColor Green
Write-Host "  Desktop App: $ShortcutPath (locked & self-healing; opens directly with no password)"
Write-Host "  Services:    TimeTrackerSvc + TimeTrackerWatchdogSvc (LocalSystem, Automatic)"
Write-Host "  Browser:     Native Windows UI Automation (Chrome, Edge, Brave, Opera, Vivaldi, Firefox)"
