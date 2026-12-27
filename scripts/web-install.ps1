#Requires -Version 5.1
<#
.SYNOPSIS
    One-line remote installer for ScreenLog (no Git or Go required).
.DESCRIPTION
    Downloads the latest prebuilt ScreenLog-Portable.zip from GitHub Releases,
    verifies its SHA-256 checksum, extracts it, and runs install.ps1.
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
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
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

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ScreenLog-Setup-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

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

    if ($PortableUserMode) {
        $ExtractDir = $PortableDir
        Write-Host "[2/3] Extracting Portable bundle to $ExtractDir..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    } else {
        $ExtractDir = Join-Path $TempDir "bundle"
        Write-Host "[2/3] Extracting installer bundle..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    }

    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
    Get-ChildItem -Path $ExtractDir -File | Unblock-File -ErrorAction SilentlyContinue

    $InstallScript = Join-Path $ExtractDir "install.ps1"
    if (-not (Test-Path $InstallScript)) {
        throw "install.ps1 not found inside ScreenLog-Portable.zip."
    }

    Write-Host "[3/3] Running installer..." -ForegroundColor Cyan
    $ArgsList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallScript, "-BindAddr", $BindAddr)
    if ($PortableUserMode) {
        $ArgsList += "-PortableUserMode"
    } else {
        $ArgsList += @("-InstallDir", $InstallDir, "-DataDir", $DataDir)
    }

    & powershell.exe @ArgsList
    if ($LASTEXITCODE -ne 0) {
        throw "Installer exited with code $LASTEXITCODE."
    }

    if ($PortableUserMode) {
        Write-Host ""
        Write-Host "Installed folder: $ExtractDir" -ForegroundColor Cyan
        Write-Host "To uninstall later, run:" -ForegroundColor Cyan
        Write-Host "  powershell -ExecutionPolicy Bypass -File `"$ExtractDir\uninstall.ps1`" -PortableUserMode"
    }
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
    }
}
