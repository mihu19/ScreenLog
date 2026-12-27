#Requires -Version 5.1
<#
.SYNOPSIS
    Master-Password-Gated Uninstaller for ScreenLog.
.DESCRIPTION
    Verifies the Master Password against the stored Argon2id hash before stopping services,
    removing auto-start entries, unlocking & removing the protected Desktop shortcut,
    or deleting any files. Fails immediately if password is invalid.
#>
[CmdletBinding()]
param(
    [switch]$PortableUserMode,
    [switch]$PurgeData,
    [string]$InstallDir = "$env:ProgramFiles\TimeTracker",
    [string]$DataDir = "$env:ProgramData\TimeTracker"
)

$ErrorActionPreference = "Stop"

function Remove-ProtectedDesktopShortcut {
    param([string]$ShortcutPath)
    if (-not $ShortcutPath -or -not (Test-Path $ShortcutPath)) { return }
    & icacls $ShortcutPath /remove:d "Users" 2>$null | Out-Null
    if ($env:USERNAME) {
        & icacls $ShortcutPath /remove:d "$env:USERDOMAIN\$env:USERNAME" 2>$null | Out-Null
        & icacls $ShortcutPath /remove:d "$env:USERNAME" 2>$null | Out-Null
    }
    & icacls $ShortcutPath /reset 2>$null | Out-Null
    Set-ItemProperty -Path $ShortcutPath -Name IsReadOnly -Value $false -ErrorAction SilentlyContinue
    Remove-Item -Force $ShortcutPath -ErrorAction SilentlyContinue
}

if ($PortableUserMode) {
    $Exe = Join-Path $PSScriptRoot "timetracker.exe"
    $LocalData = Join-Path $PSScriptRoot "data"
    if (-not (Test-Path $Exe)) { throw "timetracker.exe not found in $PSScriptRoot" }

    Write-Host "Master Password verification required to stop and uninstall ScreenLog." -ForegroundColor Yellow
    & $Exe stop --data-dir $LocalData
    if ($LASTEXITCODE -ne 0) {
        throw "Master password verification FAILED. Uninstall aborted."
    }

    Get-Process -Name "screenlog-gui" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "TimeTracker" -ErrorAction SilentlyContinue

    $UserShortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "ScreenLog.lnk"
    Remove-ProtectedDesktopShortcut -ShortcutPath $UserShortcut

    if ($PurgeData -and (Test-Path $LocalData)) {
        Start-Sleep -Seconds 2
        Remove-Item -Recurse -Force $LocalData
    }
    Write-Host "Portable ScreenLog uninstalled cleanly." -ForegroundColor Green
    exit 0
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Administrator privileges are required to uninstall Windows Services."
}

$Exe = Join-Path $InstallDir "timetracker.exe"
if (-not (Test-Path $Exe)) {
    $Exe = Join-Path $PSScriptRoot "timetracker.exe"
}
if (-not (Test-Path $Exe)) {
    throw "Cannot locate timetracker.exe to verify Master Password. Uninstall refused."
}

Write-Host "Master Password verification required to stop and uninstall ScreenLog." -ForegroundColor Yellow
& $Exe uninstall-service --data-dir $DataDir
if ($LASTEXITCODE -ne 0) {
    throw "Master password verification FAILED. Services remain active and uninstall is aborted."
}

Unregister-ScheduledTask -TaskName "TimeTrackerSessionAgent" -Confirm:$false -ErrorAction SilentlyContinue

Start-Sleep -Seconds 2
Get-Process -Name "screenlog-gui" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Get-Process -Name "timetracker" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$PublicDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
if (-not $PublicDesktop) { $PublicDesktop = "$env:PUBLIC\Desktop" }
Remove-ProtectedDesktopShortcut -ShortcutPath (Join-Path $PublicDesktop "ScreenLog.lnk")

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
}
if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force $DataDir -ErrorAction SilentlyContinue
}

Write-Host "ScreenLog successfully uninstalled." -ForegroundColor Green
