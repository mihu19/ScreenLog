# TimeTracker — Standalone Tamper-Resistant Activity & Browser Tracker

A 100% local, offline-first, standalone desktop application compiled to a **single native Go binary** (`timetracker.exe`, `CGO_ENABLED=0`, zero external runtimes, **zero browser extensions**) that silently tracks active windows, idle time, and browser tab URLs/titles with a rolling 30-day SQLite retention policy and Master Password protection.

---

## 1. Architecture Overview

### Chosen Stack
- **Language:** **Go 1.26** (`CGO_ENABLED=0 -trimpath -ldflags "-s -w"`) compiled to a single static Windows binary (`~11 MB`, `< 25 MB` RAM, `< 1%` average CPU, zero Python/Node/.NET/DLL dependencies).
- **Database:** Embedded pure-Go SQLite (`modernc.org/sqlite`) in **WAL mode** (`journal_mode=WAL`, `synchronous=NORMAL`, `cache_size=-4000`).
- **Authentication:** Salted **Argon2id** (`m=65536 KiB, t=3, p=4`, 16-byte CSPRNG salt, constant-time verify + exponential brute-force lockout). Zero hardcoded passwords or plaintext secrets.
- **OS Abstraction Layer (`internal/platform`):** All Win32 hooks, COM UI Automation, Windows SCM services, and NTFS ACLs live behind clean Go interfaces (`ActivityMonitor`, `BrowserTabExtractor`) with `_windows.go` and `_other.go` files so macOS/Linux backends can be added cleanly.

### Native Extension-Free Browser Tab Tracking
TimeTracker tracks active browser tab **URLs and page titles directly from Windows** with **no browser extensions to install, pair, or tamper with**:
- Supports **Chrome, Edge, Brave, Opera, Vivaldi, Arc, Firefox** (and Firefox forks like Waterfox/LibreWolf/Zen).
- Uses a pure-Go COM **Windows UI Automation (`IUIAutomation`)** client (`internal/platform/win_uia_windows.go`) running on a dedicated MTA thread:
  1. **Address Bar Extraction:** Queries `Edit` controls via `AutomationId` (e.g., Firefox's `urlbar-input`), localized address-bar `Name` patterns, and URL pattern heuristics to read the exact URL via `UIA_ValueValuePropertyId`.
  2. **Document Control Fallback:** If the browser is in fullscreen (`F11`) or hides the toolbar, reads the active `Document` control's `Value` property to recover the page URL.
  3. **Incognito / Private Windows:** Automatically works in Incognito/InPrivate/Private Browsing windows without needing any browser permission, flagging `is_incognito = 1` when private title markers are present.
  4. **Zero-Load Caching:** Only invokes UIA when a browser window is focused and either the window handle/title changes (caught immediately via `SetWinEventHook`) or every 2 seconds.

### Process Model (Service + Watchdog + Session 0 Bridge)
1. **Hardened Service Mode (`install.ps1`):**
   - **`TimeTrackerSvc` (`LocalSystem`, `Automatic`):** Owns the SQLite database (`C:\ProgramData\TimeTracker\activity.db`), Argon2id config (`config.json`), authenticated `127.0.0.1:47821` dashboard/API, 30-day retention loop, and supervises both peers.
   - **`TimeTrackerWatchdogSvc` (`LocalSystem`, `Automatic`):** Monitors `TimeTrackerSvc` every 2 seconds via Windows SCM + health probe; restarts it immediately and logs `WATCHDOG_RESTART` if stopped without an HMAC-signed master-password shutdown token. Conversely, `TimeTrackerSvc` restarts `TimeTrackerWatchdogSvc` if killed. Both services have SCM crash recovery (`1s / 2s / 5s`) and locked service DACLs (`sc sdset`).
   - **`timetracker.exe agent` (Interactive User Session):** Launched into the active desktop session by `TimeTrackerSvc` via `WTSQueryUserToken` + `CreateProcessAsUser` (plus Task Scheduler logon fallback) to bridge Windows Session 0 isolation. Runs `SetWinEventHook`, `GetLastInputInfo`, power/lid/lock listeners, and Windows UI Automation, posting snapshots over loopback authenticated with `X-TT-Internal-Secret`.
2. **Portable Standalone Mode (`timetracker start` or `install.ps1 -PortableUserMode`):**
   - Runs paired hidden `daemon` and `watchdog` processes with hardened process DACLs (blocking unauthorized `Stop-Process` / Task Manager termination by standard users) and mutual ~2-second auto-respawn.

---

## 2. Project Layout

```text
Time_Tracker/
├── cmd/timetracker/main.go            # Single unified portable CLI, daemon, agent, watchdog, SCM service
├── internal/
│   ├── auth/password.go               # Argon2id PHC hashing, constant-time verify, rate limiter, HMAC shutdown tokens
│   ├── config/config.go               # Atomic config.json & portable/ProgramData path resolution
│   ├── storage/
│   │   ├── schema.sql                 # SQLite CREATE TABLE & 30-day query indexes
│   │   └── sqlite.go                  # WAL store, crash recovery, session consolidation, 30-day purge, CSV/JSON export
│   ├── platform/
│   │   ├── types.go                   # Cross-platform interfaces (ActivityMonitor, BrowserTabExtractor)
│   │   ├── win_activity_windows.go    # Win32 SetWinEventHook, polling fallback, GetLastInputInfo, power/lid/lock events
│   │   ├── win_uia_windows.go         # Pure-Go COM IUIAutomation native browser URL & title extractor
│   │   ├── win_service_windows.go     # Windows SCM services, crash recovery, restricted service DACLs
│   │   ├── win_proc_windows.go        # Session 0 -> user session launcher, NTFS ACL & process DACL hardening
│   │   └── stub_other.go              # Non-Windows extension stub (macOS/Linux ready)
│   ├── tracker/engine.go              # Session consolidation, idle back-dating, native UIA browser correlation
│   ├── ipc/
│   │   ├── server.go                  # Loopback-only 127.0.0.1 HTTP API & dashboard auth
│   │   └── client.go                  # Local IPC client for CLI, agent, watchdog
│   ├── watchdog/watchdog.go           # Paired process & Windows Service self-healing supervision
│   └── web/static/index.html          # Zero-dependency offline password-protected web dashboard
└── scripts/
    ├── build.ps1                      # Builds static timetracker.exe & USB portable bundle
    ├── install.ps1                    # Hardened Windows Service + NTFS ACL installer (or -PortableUserMode)
    └── uninstall.ps1                  # Master-password-gated uninstaller
```

---

## 3. Build & Deployment Guide

### Build the Single Portable Bundle
```powershell
.\scripts\build.ps1
```
Outputs `dist\TimeTracker-Portable\` containing just `timetracker.exe`, `install.ps1`, `uninstall.ps1`, and `README.md`. Copy onto a USB drive and deploy anywhere with zero prerequisites.

### Deploy on Any Windows PC
- **Hardened Production Mode (Admin PowerShell):**
  ```powershell
  .\install.ps1
  ```
- **Portable User Mode (No Admin Required):**
  ```powershell
  .\install.ps1 -PortableUserMode
  ```
- **Password-Gated Uninstall:**
  ```powershell
  .\uninstall.ps1
  ```

### Inspect Logs & Local Dashboard
- Open `http://127.0.0.1:47821` in any browser and sign in with your Master Password, or use the CLI:
  ```powershell
  .\timetracker.exe status
  .\timetracker.exe report --view summary --days 7
  .\timetracker.exe report --view apps --days 7
  .\timetracker.exe report --view browser --days 7
  .\timetracker.exe report --view tamper
  .\timetracker.exe export --format csv --kind activity --days 30 --out activity.csv
  .\timetracker.exe export --format json --kind all --days 30 --out backup.json
  ```
