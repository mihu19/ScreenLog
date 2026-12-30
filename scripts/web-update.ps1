#Requires -Version 5.1
<#
.SYNOPSIS
    In-place one-line updater for ScreenLog (no uninstall/reinstall required).
.DESCRIPTION
    Downloads the latest ScreenLog-Portable.zip from GitHub Releases into an ACL-hardened staging
    folder, strictly verifies its SHA-256 checksum, authorizes a clean stop with your Master Password,
    replaces the binaries in place (preserving your Master Password, config, and 30-day SQLite history),
    and restarts ScreenLog automatically.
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
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem
$IcaclsExe = Join-Path $env:SystemRoot "System32\icacls.exe"
$TakeownExe = Join-Path $env:SystemRoot "System32\takeown.exe"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-SystemTool {
    param([string]$ExePath, [string[]]$ArgsList)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $ExePath @ArgsList 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0) {
        throw "$([IO.Path]::GetFileName($ExePath)) failed (exit $code): $($out -join ' ')"
    }
}

function Invoke-SystemIcacls {
    param([string[]]$ArgsList)
    Invoke-SystemTool -ExePath $IcaclsExe -ArgsList $ArgsList
}

function Set-HardenedInstallDirACLs {
    param([string]$Dir)
    $children = @(Get-ChildItem -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue)
    $badLink = $children | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | Select-Object -First 1
    if ($badLink) {
        throw "Refusing to harden directory containing reparse point: $($badLink.FullName)"
    }
    # Reclaim Administrators ownership via takeown.exe (uses SeTakeOwnershipPrivilege; works even on empty-DACL files).
    Invoke-SystemTool -ExePath $TakeownExe -ArgsList @("/F", $Dir, "/A")
    foreach ($c in $children) {
        Invoke-SystemTool -ExePath $TakeownExe -ArgsList @("/F", $c.FullName, "/A")
    }
    # Apply /inheritance:r + (OI)(CI) strictly to the parent directory (NEVER with /T on files).
    Invoke-SystemIcacls @($Dir, "/L", "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "*S-1-5-32-545:(OI)(CI)RX")
    if ($children.Count -gt 0) {
        Invoke-SystemIcacls @("$Dir\*", "/L", "/reset", "/T", "/C")
    }
}

function New-AdminLockedTempDir {
    param([string]$Prefix)
    $base = Join-Path $env:SystemRoot "Temp"
    $path = Join-Path $base ($Prefix + [Guid]::NewGuid().ToString("N"))
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sysSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $admSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $sec.SetOwner($admSid)
    $inh = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, $full, $inh, $prop, $allow)))
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admSid, $full, $inh, $prop, $allow)))
    [void][System.IO.Directory]::CreateDirectory($path, $sec)
    return $path
}

function Expand-ScreenLogZipSafe {
    param([string]$ZipPath, [string]$DestDir)
    $allowed = @("timetracker.exe", "screenlog-gui.exe", "install.ps1", "uninstall.ps1", "readme.md")
    $destFull = [IO.Path]::GetFullPath($DestDir).TrimEnd('\') + '\'
    $maxBytes = 100MB
    $totalBytes = [int64]0

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $archive.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            if ($entry.FullName -match '[/\\]' -or $entry.FullName.Contains("..")) {
                throw "Refusing unexpected nested or traversal ZIP entry: $($entry.FullName)"
            }
            if ($allowed -notcontains $entry.Name.ToLowerInvariant()) {
                throw "Refusing unexpected file inside archive: $($entry.Name)"
            }
            $totalBytes += $entry.Length
            if ($totalBytes -gt $maxBytes) {
                throw "Archive exceeds maximum safe uncompressed size ($maxBytes bytes)."
            }
            $targetPath = [IO.Path]::GetFullPath((Join-Path $DestDir $entry.Name))
            if (-not $targetPath.StartsWith($destFull, [StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP entry resolves outside destination directory: $($entry.FullName)"
            }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
        }
    } finally {
        $archive.Dispose()
    }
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

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid Repo parameter: $Repo"
}
if ($Version -ne "latest" -and $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$') {
    throw "Invalid Version parameter: $Version"
}

# Auto-detect Portable installation if Service Mode is not installed.
if (-not $PortableUserMode) {
    $SvcExe = Join-Path $InstallDir "timetracker.exe"
    $PortExe = Join-Path $PortableDir "timetracker.exe"
    if (-not (Test-Path -LiteralPath $SvcExe) -and (Test-Path -LiteralPath $PortExe)) {
        $PortableUserMode = $true
    }
}

if (-not $PortableUserMode -and -not (Test-IsAdmin)) {
    Write-Host ""
    Write-Host "Updating Service Mode requires an Administrator PowerShell window." -ForegroundColor Yellow
    Write-Host "Right-click PowerShell -> 'Run as administrator' and re-run this command." -ForegroundColor Cyan
    exit 1
}

if (-not $PortableUserMode) {
    $SvcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\TimeTrackerSvc"
    if (Test-Path $SvcRegPath) {
        $img = (Get-ItemProperty -Path $SvcRegPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
        if ($img -match '^"([^"]+timetracker\.exe)"' -or $img -match '^(\S+timetracker\.exe)') {
            if (Test-Path -LiteralPath $Matches[1]) {
                $InstallDir = Split-Path -Path $Matches[1] -Parent
            }
        }
    }
}

if ($PortableUserMode) {
    $TargetDir = [IO.Path]::GetFullPath($PortableDir).TrimEnd('\')
    $ActiveDataDir = [IO.Path]::GetFullPath((Join-Path $PortableDir "data")).TrimEnd('\')
} else {
    $TargetDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
    $ActiveDataDir = [IO.Path]::GetFullPath($DataDir).TrimEnd('\')
}
$InstalledExe = Join-Path $TargetDir "timetracker.exe"

if (-not (Test-Path -LiteralPath $InstalledExe)) {
    throw "No existing ScreenLog installation found at $TargetDir. Run web-install.ps1 for a fresh install."
}

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$ZipUrl = "$BaseUrl/ScreenLog-Portable.zip"
$ChecksumUrl = "$BaseUrl/checksums.txt"

if ($PortableUserMode) {
    $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ScreenLog-Update-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
} else {
    $TempDir = New-AdminLockedTempDir -Prefix "ScreenLog-Update-"
}

try {
    $ZipPath = Join-Path $TempDir "ScreenLog-Portable.zip"
    Write-Host "[1/4] Downloading latest ScreenLog ($Version) from GitHub Releases..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing

    if (-not $SkipChecksum) {
        $ChecksumPath = Join-Path $TempDir "checksums.txt"
        Invoke-WebRequest -Uri $ChecksumUrl -OutFile $ChecksumPath -UseBasicParsing
        $ExpectedLine = Get-Content -LiteralPath $ChecksumPath | Where-Object { $_ -match '^[0-9a-fA-F]{64}\s+\*?ScreenLog-Portable\.zip$' } | Select-Object -First 1
        if (-not $ExpectedLine) {
            throw "SHA-256 checksum entry for ScreenLog-Portable.zip not found in checksums.txt. Update aborted."
        }
        $ExpectedHash = ($ExpectedLine -split "\s+")[0].Trim().ToLowerInvariant()
        $ActualHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum mismatch! Expected $ExpectedHash, got $ActualHash."
        }
        Write-Host "      SHA-256 checksum verified." -ForegroundColor Green
    }

    # Ensure existing binaries have healthy inherited ACLs before invoking stop (recovers any broken file ACLs).
    if (-not $PortableUserMode) {
        Set-HardenedInstallDirACLs -Dir $TargetDir
    }

    Write-Host "[2/4] Authorizing clean stop (Master Password required; data & config preserved)..." -ForegroundColor Cyan
    & $InstalledExe stop --data-dir $ActiveDataDir
    if ($LASTEXITCODE -ne 0) {
        throw "Master password verification failed. Update aborted; existing installation unchanged."
    }

    $ExtractDir = Join-Path $TempDir "bundle"
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    Expand-ScreenLogZipSafe -ZipPath $ZipPath -DestDir $ExtractDir
    Get-ChildItem -LiteralPath $ExtractDir -File | Unblock-File -ErrorAction SilentlyContinue

    if (-not (Test-Path -LiteralPath (Join-Path $ExtractDir "timetracker.exe"))) {
        throw "Downloaded archive is missing timetracker.exe. Update aborted."
    }

    if (-not $PortableUserMode) {
        Disable-ScheduledTask -TaskName "TimeTrackerSessionAgent" -ErrorAction SilentlyContinue | Out-Null
        Stop-ScheduledTask -TaskName "TimeTrackerSessionAgent" -ErrorAction SilentlyContinue
        Stop-Service -Name "TimeTrackerWatchdogSvc" -Force -ErrorAction SilentlyContinue
        Stop-Service -Name "TimeTrackerSvc" -Force -ErrorAction SilentlyContinue
    }

    # Wait briefly for processes in $TargetDir to exit cleanly, then ensure file locks are released.
    $deadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $deadline) {
        $prefix = $TargetDir.ToLowerInvariant() + "\"
        $running = Get-CimInstance Win32_Process -Filter "Name='timetracker.exe' OR Name='screenlog-gui.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -and $_.ExecutablePath.ToLowerInvariant().StartsWith($prefix) }
        if (-not $running) { break }
        Start-Sleep -Milliseconds 300
    }
    Stop-ScreenLogProcessesInDir -Dir $TargetDir
    Start-Sleep -Milliseconds 500

    Write-Host "[3/4] Replacing binaries in $TargetDir..." -ForegroundColor Cyan
    if (-not $PortableUserMode) {
        Set-HardenedInstallDirACLs -Dir $TargetDir
    }

    foreach ($fname in @("timetracker.exe", "screenlog-gui.exe", "install.ps1", "uninstall.ps1")) {
        $src = Join-Path $ExtractDir $fname
        if (Test-Path -LiteralPath $src) {
            Copy-Item -Force -LiteralPath $src -Destination (Join-Path $TargetDir $fname)
        }
    }

    if (-not $PortableUserMode) {
        Set-HardenedInstallDirACLs -Dir $TargetDir
    }

    Write-Host "[4/4] Refreshing silent logon task and restarting ScreenLog..." -ForegroundColor Cyan
    $InstalledGuiExe = Join-Path $TargetDir "screenlog-gui.exe"
    if ($PortableUserMode) {
        if (Test-Path -LiteralPath $InstalledGuiExe) {
            Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "TimeTracker" -Value "`"$InstalledGuiExe`" --start --data-dir `"$ActiveDataDir`""
        }
    } else {
        if (Test-Path -LiteralPath $InstalledGuiExe) {
            $Action = New-ScheduledTaskAction -Execute $InstalledGuiExe -Argument "--agent --data-dir `"$ActiveDataDir`""
            $Trigger = New-ScheduledTaskTrigger -AtLogOn
            $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
            $Principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Limited
            Register-ScheduledTask -TaskName "TimeTrackerSessionAgent" -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
            Enable-ScheduledTask -TaskName "TimeTrackerSessionAgent" -ErrorAction SilentlyContinue | Out-Null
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
    if ($TempDir -and (Test-Path -LiteralPath $TempDir)) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
