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
$IcaclsExe = Join-Path $env:SystemRoot "System32\icacls.exe"
$TakeownExe = Join-Path $env:SystemRoot "System32\takeown.exe"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-ValidLoopbackBindAddr {
    param([string]$Addr)
    if ($Addr -notmatch '^(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})$') {
        throw "BindAddr must be a valid loopback host:port (got '$Addr')."
    }
    $port = [int]$Matches[2]
    if ($port -lt 1 -or $port -gt 65535) {
        throw "BindAddr port out of range: $port"
    }
}

function Assert-SafeDirectoryPath {
    param([string]$Path, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Contains('"')) {
        throw "$Label contains invalid characters: $Path"
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $cur = $full
    while ($cur.Length -gt 3) {
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing to operate on symlink/junction in ${Label}: $cur"
            }
        }
        $parent = Split-Path -Path $cur -Parent
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent
    }
    return $full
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

function Set-HardenedDirectoryACLs {
    param(
        [string]$Dir,
        [bool]$AllowUsersReadExecute
    )
    $children = @(Get-ChildItem -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue)
    $badLink = $children | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | Select-Object -First 1
    if ($badLink) {
        throw "Refusing to harden directory containing reparse point: $($badLink.FullName)"
    }
    Invoke-SystemTool -ExePath $TakeownExe -ArgsList @("/F", $Dir, "/A")
    foreach ($c in $children) {
        Invoke-SystemTool -ExePath $TakeownExe -ArgsList @("/F", $c.FullName, "/A")
    }
    # Apply /inheritance:r + (OI)(CI) strictly to the parent directory (NEVER with /T on files).
    if ($AllowUsersReadExecute) {
        Invoke-SystemIcacls @($Dir, "/L", "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "*S-1-5-32-545:(OI)(CI)RX")
    } else {
        Invoke-SystemIcacls @($Dir, "/L", "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F")
    }
    if ($children.Count -gt 0) {
        Invoke-SystemIcacls @("$Dir\*", "/L", "/reset", "/T", "/C")
    }
}

function Test-OwnedByAdminOrSystem {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    $ownerSid = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    return ($ownerSid -eq "S-1-5-18" -or $ownerSid -eq "S-1-5-32-544")
}

function New-ProtectedDesktopShortcut {
    param(
        [string]$ShortcutPath,
        [string]$TargetExe,
        [string]$Arguments,
        [bool]$ServiceMode
    )

    if (Test-Path -LiteralPath $ShortcutPath) {
        $item = Get-Item -LiteralPath $ShortcutPath -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to follow reparse point at desktop shortcut: $ShortcutPath"
        }
        & $IcaclsExe $ShortcutPath /L /remove:d "*S-1-5-32-545" 2>$null | Out-Null
        $userSid = "*" + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        & $IcaclsExe $ShortcutPath /L /remove:d $userSid 2>$null | Out-Null
        & $IcaclsExe $ShortcutPath /L /reset 2>$null | Out-Null
        Set-ItemProperty -LiteralPath $ShortcutPath -Name IsReadOnly -Value $false -ErrorAction SilentlyContinue
    }

    $Wsh = New-Object -ComObject WScript.Shell
    $Sc = $Wsh.CreateShortcut($ShortcutPath)
    $Sc.TargetPath = $TargetExe
    $Sc.Arguments = $Arguments
    $Sc.WorkingDirectory = Split-Path $TargetExe -Parent
    $Sc.Description = "ScreenLog - Local Activity Monitor"
    $Sc.IconLocation = (Join-Path $env:SystemRoot "System32\timedate.cpl") + ",0"
    $Sc.Save()

    Set-ItemProperty -LiteralPath $ShortcutPath -Name IsReadOnly -Value $true -ErrorAction SilentlyContinue
    if ($ServiceMode) {
        Invoke-SystemIcacls @($ShortcutPath, "/L", "/setowner", "*S-1-5-32-544")
        Invoke-SystemIcacls @($ShortcutPath, "/L", "/inheritance:r", "/grant:r", "*S-1-5-18:(F)", "/grant:r", "*S-1-5-32-544:(F)", "/grant:r", "*S-1-5-32-545:(RX)")
    } else {
        $userSid = "*" + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Invoke-SystemIcacls @($ShortcutPath, "/L", "/inheritance:r", "/grant:r", "*S-1-5-18:(F)", "/grant:r", "*S-1-5-32-544:(F)", "/grant:r", "${userSid}:(RX)")
    }
}

Assert-ValidLoopbackBindAddr -Addr $BindAddr

$SourceRoot = $PSScriptRoot
$SourceExe = Join-Path $SourceRoot "timetracker.exe"
if (-not (Test-Path -LiteralPath $SourceExe)) {
    if ($PortableUserMode) {
        $Candidate = Join-Path (Split-Path $PSScriptRoot -Parent) "dist\TimeTracker-Portable\timetracker.exe"
        if (Test-Path -LiteralPath $Candidate) {
            $SourceExe = $Candidate
            $SourceRoot = Split-Path $Candidate -Parent
        }
    }
    if (-not (Test-Path -LiteralPath $SourceExe)) {
        throw "timetracker.exe not found next to install.ps1. Run scripts\build.ps1 first."
    }
}
$SourceGuiExe = Join-Path $SourceRoot "screenlog-gui.exe"

if ($PortableUserMode) {
    $LocalData = Assert-SafeDirectoryPath -Path (Join-Path $SourceRoot "data") -Label "Portable DataDir"
    Write-Host "Installing ScreenLog in Portable User Mode ($SourceRoot)..." -ForegroundColor Cyan

    if (-not (Test-Path -LiteralPath (Join-Path $LocalData "config.json"))) {
        & $SourceExe setup --data-dir $LocalData --bind $BindAddr
        if ($LASTEXITCODE -ne 0) { throw "Master password setup failed." }
    }

    $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    if (Test-Path -LiteralPath $SourceGuiExe) {
        $CmdVal = "`"$SourceGuiExe`" --start --data-dir `"$LocalData`""
    } else {
        $CmdVal = "`"$SourceExe`" start --data-dir `"$LocalData`""
    }
    Set-ItemProperty -Path $RunKey -Name "TimeTracker" -Value $CmdVal

    $DesktopPath = [Environment]::GetFolderPath("Desktop")
    $ShortcutPath = Join-Path $DesktopPath "ScreenLog.lnk"
    if (Test-Path -LiteralPath $SourceGuiExe) {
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

$InstallDir = Assert-SafeDirectoryPath -Path $InstallDir -Label "InstallDir"
$DataDir = Assert-SafeDirectoryPath -Path $DataDir -Label "DataDir"

# Refuse pre-seeded config.json inside a non-admin-owned DataDir (blocks pre-creation hijack).
$ExistingCfg = Join-Path $DataDir "config.json"
if ((Test-Path -LiteralPath $ExistingCfg) -and (-not (Test-OwnedByAdminOrSystem -Path $DataDir) -or -not (Test-OwnedByAdminOrSystem -Path $ExistingCfg))) {
    throw "Security error: existing $DataDir or config.json is not owned by Administrators/SYSTEM. Remove it manually before installing."
}

Write-Host "[1/6] Preparing & hardening directories ($InstallDir, $DataDir)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

# Reclaim NTFS ownership and lock ACLs with locale-independent SIDs and /L BEFORE copying/setup.
Set-HardenedDirectoryACLs -Dir $InstallDir -AllowUsersReadExecute $true
Set-HardenedDirectoryACLs -Dir $DataDir -AllowUsersReadExecute $false

Copy-Item -Force -LiteralPath $SourceExe -Destination (Join-Path $InstallDir "timetracker.exe")
if (Test-Path -LiteralPath $SourceGuiExe) {
    Copy-Item -Force -LiteralPath $SourceGuiExe -Destination (Join-Path $InstallDir "screenlog-gui.exe")
}
$UninstSrc = Join-Path $SourceRoot "uninstall.ps1"
if (Test-Path -LiteralPath $UninstSrc) { Copy-Item -Force -LiteralPath $UninstSrc -Destination (Join-Path $InstallDir "uninstall.ps1") }

$InstalledExe = Join-Path $InstallDir "timetracker.exe"
$InstalledGuiExe = Join-Path $InstallDir "screenlog-gui.exe"

Write-Host "[2/6] Configuring Master Password and SQLite storage..." -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath (Join-Path $DataDir "config.json"))) {
    & $InstalledExe setup --data-dir $DataDir --bind $BindAddr
    if ($LASTEXITCODE -ne 0) { throw "Master password setup failed." }
} else {
    Write-Host "  Existing config.json found in $DataDir; preserving current Master Password."
}

Write-Host "[3/6] Locking NTFS ACLs to prevent standard-user tampering..." -ForegroundColor Cyan
Set-HardenedDirectoryACLs -Dir $InstallDir -AllowUsersReadExecute $true
Set-HardenedDirectoryACLs -Dir $DataDir -AllowUsersReadExecute $false

Write-Host "[4/6] Pinning protected ScreenLog shortcut to Public Desktop..." -ForegroundColor Cyan
$PublicDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
if (-not $PublicDesktop) { throw "Unable to resolve Public Desktop folder." }
$ShortcutPath = Join-Path $PublicDesktop "ScreenLog.lnk"
if (Test-Path -LiteralPath $InstalledGuiExe) {
    New-ProtectedDesktopShortcut -ShortcutPath $ShortcutPath -TargetExe $InstalledGuiExe -Arguments "--bind $BindAddr" -ServiceMode $true
} else {
    New-ProtectedDesktopShortcut -ShortcutPath $ShortcutPath -TargetExe $InstalledExe -Arguments "gui --bind $BindAddr" -ServiceMode $true
}

Write-Host "[5/6] Registering paired LocalSystem Windows Services (TimeTrackerSvc + TimeTrackerWatchdogSvc)..." -ForegroundColor Cyan
& $InstalledExe install-service --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { throw "Service registration failed." }

Write-Host "[6/6] Registering silent Task Scheduler logon fallback for interactive session agent..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $InstalledGuiExe) {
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
