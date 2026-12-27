#Requires -Version 5.1
<#
.SYNOPSIS
    In-place one-line updater for ScreenLog (no uninstall/reinstall required).
.DESCRIPTION
    Downloads the latest ScreenLog-Portable.zip from GitHub Releases, verifies its SHA-256 checksum,
    authorizes a clean stop with your Master Password, replaces the binaries in place (preserving
    your Master Password, config, and 30-day SQLite history), and restarts ScreenLog automatically.
.EXAMPLE
    # Update Service Mode installation (run in Administrator PowerShell):
    irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-update.ps1 | iex
.EXAMPLE
    # Update Portable User Mode installation (regular PowerShell):
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-update.ps1))) -PortableUserMode
#>
[CmdletBinding()]
param(
    [switch]$PortableUserMode,
    [string]$Version = "latest",
    [string]$Repo = "mihu19/ScreenLog",
    [string]$PortableDir = "$env:LOCALAPPDATA\ScreenLog",
    [string]$InstallDir = "$env:ProgramFiles\TimeTracker",
    [string]$DataDir = "$env:ProgramData\TimeTracker",
    [switch]$SkipChecksum
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Auto-detect Portable installation if Service Mode is not installed.
if (-not $PortableUserMode) {
    $SvcExe = Join-Path $InstallDir "timetracker.exe"
    $PortExe = Join-Path $PortableDir "timetracker.exe"
    if (-not (Test-Path $SvcExe) -and (Test-Path $PortExe)) {
        $PortableUserMode = $true
    }
}

if (-not $PortableUserMode -and -not (Test-IsAdmin)) {
    Write-Host ""
    Write-Host "Updating Service Mode requires an Administrator PowerShell window." -ForegroundColor Yellow
    Write-Host "Right-click PowerShell -> 'Run as administrator' and re-run this command." -ForegroundColor Cyan
    exit 1
}

$TargetDir = if ($PortableUserMode) { $PortableDir } else { $InstallDir }
$ActiveDataDir = if ($PortableUserMode) { Join-Path $PortableDir "data" } else { $DataDir }
$InstalledExe = Join-Path $TargetDir "timetracker.exe"

if (-not (Test-Path $InstalledExe)) {
    throw "No existing ScreenLog installation found at $TargetDir. Run web-install.ps1 for a fresh install."
}

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$ZipUrl = "$BaseUrl/ScreenLog-Portable.zip"
$ChecksumUrl = "$BaseUrl/checksums.txt"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ScreenLog-Update-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TempDir "ScreenLog-Portable.zip"
    Write-Host "[1/4] Downloading latest ScreenLog ($Version) from GitHub Releases..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing

    if (-not $SkipChecksum) {
        $ChecksumPath = Join-Path $TempDir "checksums.txt"
        try {
            Invoke-WebRequest -Uri $ChecksumUrl -OutFile $ChecksumPath -UseBasicParsing
            $ExpectedLine = Get-Content $ChecksumPath | Where-Object { $_ -match "ScreenLog-Portable\.zip$" } | Select-Object -First 1
            if ($ExpectedLine) {
                $ExpectedHash = ($ExpectedLine -split "\s+")[0].Trim().ToLower()
                $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()
                if ($ActualHash -ne $ExpectedHash) {
                    throw "SHA-256 checksum mismatch! Expected $ExpectedHash, got $ActualHash."
                }
                Write-Host "      SHA-256 checksum verified." -ForegroundColor Green
            }
        } catch {
            if ($_.Exception.Message -like "SHA-256 checksum mismatch*") { throw }
            Write-Warning "Could not verify checksums.txt ($($_.Exception.Message)); continuing."
        }
    }

    $ExtractDir = Join-Path $TempDir "bundle"
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
    Get-ChildItem -Path $ExtractDir -File | Unblock-File -ErrorAction SilentlyContinue

    Write-Host "[2/4] Authorizing clean stop (Master Password required; data & config preserved)..." -ForegroundColor Cyan
    & $InstalledExe stop --data-dir $ActiveDataDir
    if ($LASTEXITCODE -ne 0) {
        throw "Master password verification failed. Update aborted; existing installation unchanged."
    }

    if (-not $PortableUserMode) {
        & sc.exe stop TimeTrackerWatchdogSvc 2>$null | Out-Null
        & sc.exe stop TimeTrackerSvc 2>$null | Out-Null
    }

    # Wait briefly for processes to exit cleanly, then ensure file locks are released.
    $deadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $deadline) {
        $running = Get-Process -Name "timetracker", "screenlog-gui" -ErrorAction SilentlyContinue
        if (-not $running) { break }
        Start-Sleep -Milliseconds 300
    }
    Get-Process -Name "screenlog-gui", "timetracker" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500

    Write-Host "[3/4] Replacing binaries in $TargetDir..." -ForegroundColor Cyan
    if (-not $PortableUserMode) {
        & icacls $TargetDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" 2>$null | Out-Null
        & icacls "$TargetDir\*" /reset /T 2>$null | Out-Null
    }

    foreach ($fname in @("timetracker.exe", "screenlog-gui.exe", "install.ps1", "uninstall.ps1")) {
        $src = Join-Path $ExtractDir $fname
        if (Test-Path $src) {
            Copy-Item -Force $src (Join-Path $TargetDir $fname)
        }
    }

    if (-not $PortableUserMode) {
        & icacls $TargetDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null
        & icacls "$TargetDir\*" /reset /T 2>$null | Out-Null
    }

    Write-Host "[4/4] Refreshing silent logon task and restarting ScreenLog..." -ForegroundColor Cyan
    $InstalledGuiExe = Join-Path $TargetDir "screenlog-gui.exe"
    if ($PortableUserMode) {
        if (Test-Path $InstalledGuiExe) {
            Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "TimeTracker" -Value "`"$InstalledGuiExe`" --start --data-dir `"$ActiveDataDir`""
        }
    } else {
        if (Test-Path $InstalledGuiExe) {
            $Action = New-ScheduledTaskAction -Execute $InstalledGuiExe -Argument "--agent --data-dir `"$ActiveDataDir`""
            $Trigger = New-ScheduledTaskTrigger -AtLogOn
            $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
            $Principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Limited
            Register-ScheduledTask -TaskName "TimeTrackerSessionAgent" -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
        }
    }

    & $InstalledExe start --data-dir $ActiveDataDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to restart ScreenLog after update."
    }
    if (-not $PortableUserMode) {
        Start-ScheduledTask -TaskName "TimeTrackerSessionAgent" -ErrorAction SilentlyContinue
    }

    Write-Host "`nScreenLog updated successfully! All activity history and settings were preserved." -ForegroundColor Green
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
    }
}
