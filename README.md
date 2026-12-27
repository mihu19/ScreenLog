# ScreenLog - Standalone Tamper-Resistant Activity & Browser Tracker

A 100% local, offline-first, standalone Windows application compiled to a **single native Go binary** (`timetracker.exe`, `CGO_ENABLED=0`, zero external runtimes, **zero browser extensions**) that silently tracks active windows, idle time, and browser tab URLs/titles with a rolling 30-day SQLite retention policy and Master Password protection.

---

## 1. Install on Any Windows Computer (No Git or Go Required)

Choose whichever deployment option fits your target computer:

### Option A — One-Line PowerShell Install (Fastest, Requires Internet)

Downloads the latest prebuilt `ScreenLog-Portable.zip` from [GitHub Releases](https://github.com/mihu19/ScreenLog/releases/latest), verifies its SHA-256 checksum, and runs the installer automatically.

#### Hardened Service Mode (Recommended — Admin PowerShell)
1. Press `Win + X` → **Terminal (Admin)** or **Windows PowerShell (Admin)**.
2. Run:
   ```powershell
   irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-install.ps1 | iex
   ```
3. When prompted, enter and confirm your **Master Password** (minimum 8 characters). This protects stopping, pausing, or uninstalling ScreenLog — viewing the local desktop dashboard itself requires **no password**.

#### Portable User Mode (No Admin Rights Needed)
1. Open a regular **PowerShell** window.
2. Run:
   ```powershell
   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-install.ps1))) -PortableUserMode
   ```
3. Enter and confirm your **Master Password** when prompted. Files are installed into `%LOCALAPPDATA%\ScreenLog`.

---

### Option B — Download ZIP Manually (No Cloning, Works Without `irm | iex`)

1. Go to [Releases](https://github.com/mihu19/ScreenLog/releases/latest) and download **`ScreenLog-Portable.zip`**.
2. Right-click `ScreenLog-Portable.zip` → **Properties** → check **Unblock** (if shown) → **OK**, then **Extract All...**.
3. Open **PowerShell** inside the extracted folder (as **Administrator** for Service Mode, or standard user for Portable Mode) and run:
   - **Hardened Service Mode (Admin):**
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\install.ps1
     ```
   - **Portable User Mode (No Admin):**
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\install.ps1 -PortableUserMode
     ```
4. Set your **Master Password** when prompted.

> **Note:** Using `powershell -ExecutionPolicy Bypass -File .\install.ps1` prevents Windows' default *"running scripts is disabled on this system"* error on fresh machines.

---

### Option C — Offline / USB Stick Deployment (Zero Internet on Target PC)

1. Either download `ScreenLog-Portable.zip` once from [Releases](https://github.com/mihu19/ScreenLog/releases/latest) and extract it onto a USB drive, **or** build it locally on your dev PC:
   ```powershell
   .\scripts\build.ps1
   ```
   and copy the `dist\TimeTracker-Portable\` folder onto a USB drive.
2. Plug the USB drive into any offline Windows PC and run:
   - **Hardened Service Mode (Admin PowerShell):**
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\install.ps1
     ```
     *(After installation finishes, you can unplug the USB drive — everything is copied to `C:\Program Files\TimeTracker`.)*
   - **Portable User Mode (No Admin):**
     Copy the USB folder onto the PC (for example, `C:\Users\<Name>\AppData\Local\ScreenLog`) first so the auto-start entry stays valid after unplugging the USB, then run:
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\install.ps1 -PortableUserMode
     ```

---

## 2. Update Without Uninstalling

To update an existing installation to the latest GitHub Release **in place** (preserving your Master Password, settings, and all 30-day activity history):

- **Service Mode (Admin PowerShell):**
  ```powershell
  irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-update.ps1 | iex
  ```
- **Portable User Mode (Regular PowerShell):**
  ```powershell
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-update.ps1))) -PortableUserMode
  ```

Enter your Master Password once when prompted to authorize the temporary restart — ScreenLog downloads the latest release, swaps the binaries cleanly, and restarts automatically.

---

## 3. Service Mode vs. Portable Mode

| Feature | Hardened Service Mode (Default) | Portable User Mode (`-PortableUserMode`) |
| --- | --- | --- |
| **Admin Required** | Yes | No |
| **Install Location** | `C:\Program Files\TimeTracker` | `%LOCALAPPDATA%\ScreenLog` (or extracted folder) |
| **Data & DB Location** | `C:\ProgramData\TimeTracker` | `<InstallFolder>\data` |
| **Auto-Start** | `LocalSystem` Windows Services (`Automatic`) + logon task | Current-user Registry `Run` key |
| **Tamper Resistance** | Locked NTFS ACLs, locked service DACLs, paired self-healing services | Hardened process DACLs + paired watchdog auto-respawn |
| **Desktop Shortcut** | Pinned to Public Desktop (`ScreenLog.lnk`), Read-Only `(RX)` ACL + 5s auto-restore | Pinned to User Desktop (`ScreenLog.lnk`), Read-Only `(RX)` ACL + 5s auto-restore |
| **Uninstall Protection** | Master Password + Admin required | Master Password required |

---

## 4. Using the Local Desktop App, CLI, and Uninstaller

### Local Desktop App (`ScreenLog` Desktop Shortcut — Windows Explorer Style)
Installation automatically pins a **ScreenLog** shortcut onto the Desktop that opens the local Windows File Explorer-style desktop GUI (`screenlog-gui.exe`):
- **No Password Needed to View:** Opens straight into your local activity dashboard with **zero login prompt**.
- **Local Desktop Only (No Browser UI):** There is no browser dashboard; the activity dashboard opens exclusively from the Desktop app.
- **Windows File Explorer Layout:** Clean top Command Bar (`Refresh`, `Today / 7 Days / 30 Days`, `Active` status badge), Address Breadcrumb & live Search Bar, Left `Quick access` Navigation Pane (`Overview`, `App Usage`, `Web Domains`, `Browser History`, `Sessions`), native Explorer-themed Details ListView, and bottom Status Bar (`screenlog-gui.exe` is excluded from App Usage).
- **Protected & Unremovable Shortcut:** Hardened with `ReadOnly` + allow-only `(RX)` NTFS ACLs so deleting or renaming it from the Desktop is blocked (`Access Denied`) while double-clicking opens normally. If removed by force, the running service/daemon automatically restores it within **5 seconds**. It is only removed during a Master-Password-authorized uninstall.

### CLI Commands
From the install folder (`C:\Program Files\TimeTracker` in Service Mode, or `%LOCALAPPDATA%\ScreenLog` in Portable Mode):
```powershell
.\timetracker.exe status
.\timetracker.exe report --view summary --days 7
.\timetracker.exe report --view apps --days 7
.\timetracker.exe report --view browser --days 7
.\timetracker.exe report --view tamper
.\timetracker.exe export --format csv --kind activity --days 30 --out activity.csv
.\timetracker.exe export --format json --kind all --days 30 --out backup.json
.\timetracker.exe pause
.\timetracker.exe resume
.\timetracker.exe passwd
```
*(In Portable Mode, pass `--data-dir .\data` if invoking from outside the folder.)*

### Uninstall (Master Password Required)
- **Hardened Service Mode (Admin PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File "C:\Program Files\TimeTracker\uninstall.ps1"
  ```
  Add `-PurgeData` to also delete the SQLite database and config in `C:\ProgramData\TimeTracker`.
- **Portable User Mode:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\ScreenLog\uninstall.ps1" -PortableUserMode
  ```
  Add `-PurgeData` to also delete the `data` folder.

---

## 5. Architecture Overview

### Chosen Stack
- **Language:** **Go 1.26** (`CGO_ENABLED=0 -trimpath -ldflags "-s -w"`) compiled to a single static Windows binary (`~11 MB`, `< 25 MB` RAM, `< 1%` average CPU, zero Python/Node/.NET/DLL dependencies).
- **Database:** Embedded pure-Go SQLite (`modernc.org/sqlite`) in **WAL mode** (`journal_mode=WAL`, `synchronous=NORMAL`, `cache_size=-4000`).
- **Authentication:** Salted **Argon2id** (`m=65536 KiB, t=3, p=4`, 16-byte CSPRNG salt, constant-time verify + exponential brute-force lockout). Zero hardcoded passwords or plaintext secrets.
- **OS Abstraction Layer (`internal/platform`):** All Win32 hooks, COM UI Automation, Windows SCM services, and NTFS ACLs live behind clean Go interfaces (`ActivityMonitor`, `BrowserTabExtractor`) with `_windows.go` and `_other.go` files so macOS/Linux backends can be added cleanly.

### Native Extension-Free Browser Tab Tracking
Tracks active browser tab **URLs and page titles directly from Windows** with **no browser extensions to install, pair, or tamper with**:
- Supports **Chrome, Edge, Brave, Opera, Vivaldi, Arc, Firefox** (and Firefox forks like Waterfox/LibreWolf/Zen).
- Uses a pure-Go COM **Windows UI Automation (`IUIAutomation`)** client (`internal/platform/win_uia_windows.go`) running on a dedicated MTA thread:
  1. **Address Bar Extraction:** Queries `Edit` controls via `AutomationId` (e.g., Firefox's `urlbar-input`), localized address-bar `Name` patterns, and URL pattern heuristics to read the exact URL via `UIA_ValueValuePropertyId`.
  2. **Document Control Fallback:** If the browser is in fullscreen (`F11`) or hides the toolbar, reads the active `Document` control's `Value` property to recover the page URL.
  3. **Incognito / Private Windows:** Automatically works in Incognito/InPrivate/Private Browsing windows without needing any browser permission, flagging `is_incognito = 1` when private title markers are present.
  4. **Zero-Load Caching:** Only invokes UIA when a browser window is focused and either the window handle/title changes (caught immediately via `SetWinEventHook`) or every 2 seconds.

### Process Model (Service + Watchdog + Session 0 Bridge)
1. **Hardened Service Mode:**
   - **`TimeTrackerSvc` (`LocalSystem`, `Automatic`):** Owns the SQLite database (`C:\ProgramData\TimeTracker\activity.db`), Argon2id config (`config.json`), authenticated `127.0.0.1:47821` dashboard/API, 30-day retention loop, and supervises both peers.
   - **`TimeTrackerWatchdogSvc` (`LocalSystem`, `Automatic`):** Monitors `TimeTrackerSvc` every 2 seconds via Windows SCM + health probe; restarts it immediately and logs `WATCHDOG_RESTART` if stopped without an HMAC-signed master-password shutdown token. Conversely, `TimeTrackerSvc` restarts `TimeTrackerWatchdogSvc` if killed. Both services have SCM crash recovery (`1s / 2s / 5s`) and locked service DACLs (`sc sdset`).
   - **`timetracker.exe agent` (Interactive User Session):** Launched into the active desktop session by `TimeTrackerSvc` via `WTSQueryUserToken` + `CreateProcessAsUser` (plus Task Scheduler logon fallback) to bridge Windows Session 0 isolation. Runs `SetWinEventHook`, `GetLastInputInfo`, power/lid/lock listeners, and Windows UI Automation, posting snapshots over loopback authenticated with `X-TT-Internal-Secret`.
2. **Portable Standalone Mode:**
   - Runs paired hidden `daemon` and `watchdog` processes with hardened process DACLs (blocking unauthorized `Stop-Process` / Task Manager termination by standard users) and mutual ~2-second auto-respawn.

---

## 6. Building from Source & Publishing New Releases

### Build Locally
Requires **Go 1.26+** on Windows:
```powershell
go test ./...
.\scripts\build.ps1
```
This outputs `dist\TimeTracker-Portable\` with `timetracker.exe`, `install.ps1`, `uninstall.ps1`, and `README.md`.

### Publish a New GitHub Release
Tag and push a version to trigger the GitHub Actions workflow (`.github/workflows/release.yml`), which runs tests, builds `ScreenLog-Portable.zip` + `checksums.txt`, and publishes a Release automatically:
```powershell
git tag v1.0.1
git push origin v1.0.1
```

---

## 7. Project Layout

```text
ScreenLog/
├── .github/workflows/release.yml      # Automated Windows binary & GitHub Release workflow
├── cmd/
│   ├── timetracker/main.go            # Single unified portable CLI, daemon, agent, watchdog, SCM service
│   └── screenlog-gui/main.go          # Minimal native Windows GUI binary (-H=windowsgui)
├── internal/
│   ├── auth/password.go               # Argon2id PHC hashing, constant-time verify, rate limiter, HMAC shutdown tokens
│   ├── config/config.go               # Atomic config.json & portable/ProgramData path resolution
│   ├── gui/                           # Local-only Windows File Explorer-style native Win32 GUI & loopback API client
│   ├── storage/
│   │   ├── schema.sql                 # SQLite CREATE TABLE & 30-day query indexes
│   │   └── sqlite.go                  # WAL store, crash recovery, session consolidation, 30-day purge, CSV/JSON export
│   ├── platform/
│   │   ├── types.go                   # Cross-platform interfaces (ActivityMonitor, BrowserTabExtractor)
│   │   ├── win_activity_windows.go    # Win32 SetWinEventHook, polling fallback, GetLastInputInfo, power/lid/lock events
│   │   ├── win_uia_windows.go         # Pure-Go COM IUIAutomation native browser URL & title extractor
│   │   ├── win_shortcut_windows.go    # Pure-Go COM Desktop shortcut creator, Deny-Delete ACL lock & self-healing
│   │   ├── win_service_windows.go     # Windows SCM services, crash recovery, restricted service DACLs
│   │   ├── win_proc_windows.go        # Session 0 -> user session launcher, NTFS ACL & process DACL hardening
│   │   └── stub_other.go              # Non-Windows extension stub (macOS/Linux ready)
│   ├── tracker/engine.go              # Session consolidation, idle back-dating, native UIA browser correlation
│   ├── ipc/
│   │   ├── server.go                  # Loopback-only 127.0.0.1 HTTP API & dashboard auth
│   │   └── client.go                  # Local IPC client for CLI, agent, watchdog
│   ├── watchdog/watchdog.go           # Paired process & Windows Service self-healing supervision
└── scripts/
    ├── web-install.ps1                # One-line GitHub Release remote installer (no clone/Go required)
    ├── web-update.ps1                 # One-line in-place updater (no uninstall/reinstall required)
    ├── build.ps1                      # Builds static timetracker.exe, screenlog-gui.exe & USB portable bundle
    ├── install.ps1                    # Hardened Windows Service + NTFS ACL + protected Desktop shortcut installer
    └── uninstall.ps1                  # Master-password-gated uninstaller (unlocks & removes Desktop shortcut)
```
