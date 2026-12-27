#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutDir = "dist\TimeTracker-Portable"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot

try {
    $TargetDir = Join-Path $RepoRoot $OutDir
    if (Test-Path $TargetDir) {
        Remove-Item -Recurse -Force $TargetDir
    }
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null

    Write-Host "[1/3] Compiling static zero-dependency Windows binary (CGO_ENABLED=0)..." -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"

    $ExePath = Join-Path $TargetDir "timetracker.exe"
    & go build -trimpath -ldflags "-s -w" -o $ExePath .\cmd\timetracker
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed with exit code $LASTEXITCODE"
    }

    Write-Host "[2/3] Copying installer and uninstaller scripts..." -ForegroundColor Cyan
    Copy-Item -Force (Join-Path $RepoRoot "scripts\install.ps1") (Join-Path $TargetDir "install.ps1")
    Copy-Item -Force (Join-Path $RepoRoot "scripts\uninstall.ps1") (Join-Path $TargetDir "uninstall.ps1")
    if (Test-Path (Join-Path $RepoRoot "README.md")) {
        Copy-Item -Force (Join-Path $RepoRoot "README.md") (Join-Path $TargetDir "README.md")
    }

    Write-Host "[3/3] Portable standalone bundle created successfully!" -ForegroundColor Green
    $fi = Get-Item $ExePath
    Write-Host ("  Binary: {0} ({1:N2} MB)" -f $ExePath, ($fi.Length / 1MB))
    Write-Host ("  Bundle: {0}" -f $TargetDir)
    Write-Host "  Zero browser extensions, zero external runtimes — copy to USB and run install.ps1."
}
finally {
    Pop-Location
}
