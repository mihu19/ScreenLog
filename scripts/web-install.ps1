#Requires -Version 5.1
<#
.SYNOPSIS
    One-line remote installer for ScreenLog (no Git or Go required).
.DESCRIPTION
    Downloads the latest prebuilt ScreenLog-Portable.zip from GitHub Releases into an ACL-hardened
    staging folder, strictly verifies its SHA-256 checksum, extracts allowlisted files safely,
    and runs install.ps1.
.EXAMPLE
    # Hardened Windows Service Mode (run in Administrator PowerShell):
    irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-install.ps1 | iex
.EXAMPLE
    # Portable User Mode (no Administrator privileges required):
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-install.ps1))) -PortableUserMode
#>
[CmdletBinding()]
param(
    [switch]$PortableUserMode,
    [string]$Version = "latest",
    [string]$Repo = "mihu19/ScreenLog",
    [string]$PortableDir = "$env:LOCALAPPDATA\ScreenLog",
    [string]$InstallDir = "$env:ProgramFiles\TimeTracker",
    [string]$DataDir = "$env:ProgramData\TimeTracker",
    [string]$BindAddr = "127.0.0.1:47821",
    [switch]$SkipChecksum
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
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

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid Repo parameter: $Repo"
}
if ($Version -ne "latest" -and $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$') {
    throw "Invalid Version parameter: $Version"
}
if ($BindAddr -notmatch '^(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})$' -or [int]$Matches[2] -gt 65535) {
    throw "Invalid loopback BindAddr: $BindAddr"
}

if (-not $PortableUserMode -and -not (Test-IsAdmin)) {
    Write-Host ""
    Write-Host "Hardened Service Mode requires an Administrator PowerShell window." -ForegroundColor Yellow
    Write-Host "Either:" -ForegroundColor Yellow
    Write-Host "  1. Right-click PowerShell -> 'Run as administrator' and re-run this command, OR"
    Write-Host "  2. Install without admin privileges using Portable User Mode:"
    Write-Host "     & ([scriptblock]::Create((irm https://raw.githubusercontent.com/$Repo/main/scripts/web-install.ps1))) -PortableUserMode" -ForegroundColor Cyan
    exit 1
}

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$ZipUrl = "$BaseUrl/ScreenLog-Portable.zip"
$ChecksumUrl = "$BaseUrl/checksums.txt"

if ($PortableUserMode) {
    $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ScreenLog-Setup-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
} else {
    # Stage exclusively inside an admin-locked SystemRoot\Temp folder to eliminate user-%TEMP% TOCTOU LPE.
    $TempDir = New-AdminLockedTempDir -Prefix "ScreenLog-Setup-"
}

try {
    $ZipPath = Join-Path $TempDir "ScreenLog-Portable.zip"
    Write-Host "[1/3] Downloading ScreenLog ($Version) from GitHub Releases..." -ForegroundColor Cyan
    try {
        Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing
    } catch {
        throw "Failed to download $ZipUrl. Make sure a GitHub Release has been published for $Repo. Details: $($_.Exception.Message)"
    }

    if (-not $SkipChecksum) {
        $ChecksumPath = Join-Path $TempDir "checksums.txt"
        Invoke-WebRequest -Uri $ChecksumUrl -OutFile $ChecksumPath -UseBasicParsing
        $ExpectedLine = Get-Content -LiteralPath $ChecksumPath | Where-Object { $_ -match '^[0-9a-fA-F]{64}\s+\*?ScreenLog-Portable\.zip$' } | Select-Object -First 1
        if (-not $ExpectedLine) {
            throw "SHA-256 checksum entry for ScreenLog-Portable.zip not found in checksums.txt. Aborting install."
        }
        $ExpectedHash = ($ExpectedLine -split "\s+")[0].Trim().ToLowerInvariant()
        $ActualHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum mismatch! Expected $ExpectedHash, got $ActualHash."
        }
        Write-Host "      SHA-256 checksum verified." -ForegroundColor Green
    }

    if ($PortableUserMode) {
        $ExtractDir = $PortableDir
        Write-Host "[2/3] Extracting Portable bundle to $ExtractDir..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    } else {
        $ExtractDir = Join-Path $TempDir "bundle"
        Write-Host "[2/3] Extracting verified installer bundle..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    }

    Expand-ScreenLogZipSafe -ZipPath $ZipPath -DestDir $ExtractDir
    Get-ChildItem -LiteralPath $ExtractDir -File | Unblock-File -ErrorAction SilentlyContinue

    $InstallScript = Join-Path $ExtractDir "install.ps1"
    if (-not (Test-Path -LiteralPath $InstallScript)) {
        throw "install.ps1 not found inside ScreenLog-Portable.zip."
    }

    Write-Host "[3/3] Running installer..." -ForegroundColor Cyan
    $InstallParams = @{ BindAddr = $BindAddr }
    if ($PortableUserMode) {
        $InstallParams["PortableUserMode"] = $true
    } else {
        $InstallParams["InstallDir"] = $InstallDir
        $InstallParams["DataDir"] = $DataDir
    }
    & $InstallScript @InstallParams

    if ($PortableUserMode) {
        Write-Host ""
        Write-Host "Installed folder: $ExtractDir" -ForegroundColor Cyan
        Write-Host "To uninstall later, run:" -ForegroundColor Cyan
        Write-Host "  powershell -ExecutionPolicy Bypass -File `"$ExtractDir\uninstall.ps1`" -PortableUserMode"
    }
}
finally {
    if ($TempDir -and (Test-Path -LiteralPath $TempDir)) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
