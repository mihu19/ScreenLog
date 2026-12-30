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
$IcaclsExe = Join-Path $env:SystemRoot "System32\icacls.exe"

function Test-HasReparsePoint {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $cur = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    while ($cur.Length -gt 3) {
        if (Test-Path -LiteralPath $cur) {
            if ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                return $true
            }
        }
        $parent = Split-Path -Path $cur -Parent
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent
    }
    return $false
}

function Stop-ScreenLogProcessesInDir {
    param([string]$Dir)
    $prefix = [IO.Path]::GetFullPath($Dir).TrimEnd('\').ToLowerInvariant() + "\"
    $procs = Get-CimInstance Win32_Process -Filter "Name='timetracker.exe' OR Name='screenlog-gui.exe'" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        if ($p.ExecutablePath -and $p.ExecutablePath.ToLowerInvariant().StartsWith($prefix)) {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
}

function Remove-ProtectedDesktopShortcut {
    param([string]$ShortcutPath)
    if (-not $ShortcutPath -or -not (Test-Path -LiteralPath $ShortcutPath)) { return }
    $item = Get-Item -LiteralPath $ShortcutPath -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        Remove-Item -LiteralPath $ShortcutPath -Force -ErrorAction SilentlyContinue
        return
    }
    & $IcaclsExe $ShortcutPath /L /remove:d "*S-1-5-32-545" 2>$null | Out-Null
    $userSid = "*" + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & $IcaclsExe $ShortcutPath /L /remove:d $userSid 2>$null | Out-Null
    & $IcaclsExe $ShortcutPath /L /reset 2>$null | Out-Null
    Set-ItemProperty -LiteralPath $ShortcutPath -Name IsReadOnly -Value $false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $ShortcutPath -Force -ErrorAction SilentlyContinue
}

if ($PortableUserMode) {
    $Exe = Join-Path $PSScriptRoot "timetracker.exe"
    $LocalData = Join-Path $PSScriptRoot "data"
    if (-not (Test-Path -LiteralPath $Exe)) { throw "timetracker.exe not found in $PSScriptRoot" }

    Write-Host "Master Password verification required to stop and uninstall ScreenLog." -ForegroundColor Yellow
    & $Exe stop --data-dir $LocalData
    if ($LASTEXITCODE -ne 0) {
        throw "Master password verification FAILED. Uninstall aborted."
    }

    Stop-ScreenLogProcessesInDir -Dir $PSScriptRoot
    Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "TimeTracker" -ErrorAction SilentlyContinue

    $UserShortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "ScreenLog.lnk"
    Remove-ProtectedDesktopShortcut -ShortcutPath $UserShortcut

    if ($PurgeData -and (Test-Path -LiteralPath $LocalData) -and -not (Test-HasReparsePoint -Path $LocalData)) {
        Start-Sleep -Seconds 2
        Remove-Item -LiteralPath $LocalData -Recurse -Force
    }
    Write-Host "Portable ScreenLog uninstalled cleanly." -ForegroundColor Green
    exit 0
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Administrator privileges are required to uninstall Windows Services."
}

# Derive authoritative Service Mode install binary from TimeTrackerSvc registry entry (never trust arbitrary $InstallDir or $PSScriptRoot fallback).
$SvcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\TimeTrackerSvc"
if (Test-Path $SvcRegPath) {
    $img = (Get-ItemProperty -Path $SvcRegPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    if ($img -match '^"([^"]+timetracker\.exe)"' -or $img -match '^(\S+timetracker\.exe)') {
        $RegExe = $Matches[1]
        if (Test-Path -LiteralPath $RegExe) {
            $InstallDir = Split-Path -Path $RegExe -Parent
        }
    }
}

$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$DataDir = [IO.Path]::GetFullPath($DataDir).TrimEnd('\')

$PfRoot = [IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\') + "\"
$PdRoot = [IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\') + "\"
if (-not $InstallDir.StartsWith($PfRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to uninstall from non-ProgramFiles InstallDir: $InstallDir"
}
if (-not $DataDir.StartsWith($PdRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to operate on non-ProgramData DataDir: $DataDir"
}
if ((Test-HasReparsePoint -Path $InstallDir) -or (Test-HasReparsePoint -Path $DataDir)) {
    throw "Refusing to uninstall through symlink/junction path."
}

$Exe = Join-Path $InstallDir "timetracker.exe"
if (-not (Test-Path -LiteralPath $Exe)) {
    throw "Cannot locate installed timetracker.exe under $InstallDir to verify Master Password. Uninstall refused."
}

Write-Host "Master Password verification required to stop and uninstall ScreenLog." -ForegroundColor Yellow
& $Exe uninstall-service --data-dir $DataDir
if ($LASTEXITCODE -ne 0) {
    throw "Master password verification FAILED. Services remain active and uninstall is aborted."
}

Stop-ScheduledTask -TaskName "TimeTrackerSessionAgent" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "TimeTrackerSessionAgent" -Confirm:$false -ErrorAction SilentlyContinue

Start-Sleep -Seconds 2
Stop-ScreenLogProcessesInDir -Dir $InstallDir

$PublicDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
if ($PublicDesktop) {
    Remove-ProtectedDesktopShortcut -ShortcutPath (Join-Path $PublicDesktop "ScreenLog.lnk")
}

if ((Test-Path -LiteralPath $InstallDir) -and -not (Test-HasReparsePoint -Path $InstallDir)) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}
if ($PurgeData -and (Test-Path -LiteralPath $DataDir) -and -not (Test-HasReparsePoint -Path $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "ScreenLog successfully uninstalled." -ForegroundColor Green
