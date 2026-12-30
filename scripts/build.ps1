#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutDir = "dist\TimeTracker-Portable"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot

try {
    $RepoFull = [IO.Path]::GetFullPath($RepoRoot.Path).TrimEnd('\') + '\'
    $TargetDir = [IO.Path]::GetFullPath((Join-Path $RepoRoot $OutDir)).TrimEnd('\')
    if (-not $TargetDir.StartsWith($RepoFull, [StringComparison]::OrdinalIgnoreCase) -or $TargetDir -eq $RepoFull.TrimEnd('\')) {
        throw "Refusing to clean OutDir outside repository root: $TargetDir"
    }
    if (Test-Path -LiteralPath $TargetDir) {
        Remove-Item -LiteralPath $TargetDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null

    Write-Host "[1/4] Compiling static zero-dependency Windows daemon/CLI binary (CGO_ENABLED=0)..." -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"

    $ExePath = Join-Path $TargetDir "timetracker.exe"
    & go build -trimpath -ldflags "-s -w" -o $ExePath .\cmd\timetracker
    if ($LASTEXITCODE -ne 0) {
        throw "go build (timetracker) failed with exit code $LASTEXITCODE"
    }

    Write-Host "[2/4] Compiling minimal native Windows GUI binary (screenlog-gui.exe)..." -ForegroundColor Cyan
    $GuiExePath = Join-Path $TargetDir "screenlog-gui.exe"
    & go build -trimpath -ldflags "-s -w -H=windowsgui" -o $GuiExePath .\cmd\screenlog-gui
    if ($LASTEXITCODE -ne 0) {
        throw "go build (screenlog-gui) failed with exit code $LASTEXITCODE"
    }

    Write-Host "[3/4] Copying installer and uninstaller scripts..." -ForegroundColor Cyan
    Copy-Item -Force (Join-Path $RepoRoot "scripts\install.ps1") (Join-Path $TargetDir "install.ps1")
    Copy-Item -Force (Join-Path $RepoRoot "scripts\uninstall.ps1") (Join-Path $TargetDir "uninstall.ps1")
    if (Test-Path (Join-Path $RepoRoot "README.md")) {
        Copy-Item -Force (Join-Path $RepoRoot "README.md") (Join-Path $TargetDir "README.md")
    }

    Write-Host "[4/4] Portable standalone bundle created successfully!" -ForegroundColor Green
    $fi = Get-Item $ExePath
    $gfi = Get-Item $GuiExePath
    Write-Host ("  Daemon/CLI: {0} ({1:N2} MB)" -f $ExePath, ($fi.Length / 1MB))
    Write-Host ("  Local GUI:  {0} ({1:N2} MB)" -f $GuiExePath, ($gfi.Length / 1MB))
    Write-Host ("  Bundle:     {0}" -f $TargetDir)
    Write-Host "  Zero browser extensions, zero external runtimes - copy to USB and run install.ps1."
}
finally {
    Pop-Location
}
