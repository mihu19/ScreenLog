# ScreenLog

**ScreenLog** is a lightweight, private Windows app that automatically tracks which applications and websites you use — and lets you review your activity anytime from a simple desktop app.

- **100% Private & Offline** — Everything is saved locally on your computer. Nothing is uploaded or shared.
- **No Browser Extensions Needed** — Automatically works with Chrome, Edge, Brave, Firefox, Opera, Vivaldi, and Arc (including Private/Incognito windows).
- **Automatic 30-Day History** — Keeps a rolling 30-day history of your app and website activity.
- **Password-Protected Controls** — Anyone can open the app to view activity, while your **Master Password** protects pausing, stopping, or uninstalling ScreenLog.

---

## How to Install (Windows)

### Recommended: Standard Install (Best Protection)

Use this option if you have **Administrator** access on the computer. ScreenLog will run quietly in the background for all users and start automatically whenever Windows boots.

1. Press **`Win + X`** on your keyboard and select **Terminal (Admin)** or **Windows PowerShell (Admin)**.
2. Copy and paste this command, then press **Enter**:
   ```powershell
   irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-install.ps1 | iex
   ```
3. Follow the prompt to create a **Master Password** (at least 8 characters). Keep this password safe — you will need it if you ever want to pause, update, or uninstall ScreenLog.

### No Admin Rights? Use Portable Mode

If you do not have Administrator access, you can install ScreenLog just for your Windows user account:

1. Open **Windows PowerShell** (no Admin required).
2. Copy and paste this command, then press **Enter**:
   ```powershell
   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-install.ps1))) -PortableUserMode
   ```
3. Create your **Master Password** when prompted.

<details>
<summary><strong>Offline PC or Manual ZIP Download?</strong> (Click to expand)</summary>

1. Download **`ScreenLog-Portable.zip`** from the [Latest Release](https://github.com/mihu19/ScreenLog/releases/latest) page.
2. Right-click the ZIP file → **Properties** → check **Unblock** (if shown) → click **OK**, then **Extract All**.
   - *To install on an offline computer, copy the extracted folder onto a USB drive first.*
3. Open **PowerShell** inside the extracted folder (as **Administrator** for Standard Install, or normal PowerShell for Portable Mode):
   - **Standard Install (Admin):**
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\install.ps1
     ```
   - **Portable Mode (No Admin):** *(Copy the folder onto the PC first if installing from a USB drive.)*
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\install.ps1 -PortableUserMode
     ```
4. Enter and confirm your **Master Password** when prompted.

</details>

---

## Viewing Your Activity

After installing, double-click the **ScreenLog** shortcut on your Desktop.

- **No password is needed** to open the app and view reports.
- Use the left sidebar to switch views:
  - **Overview** — Quick summary of your screen time and top apps
  - **App Usage** — Time spent in each program (with search and a 30-day calendar picker)
  - **Web Domains** — Websites visited most often
  - **Browser History** — Specific pages and titles visited
  - **Sessions** — Timeline of active sessions
- The Desktop shortcut is protected against accidental deletion and will restore itself automatically if removed.

---

## How to Update

Updating keeps your Master Password and all saved 30-day history intact. Open PowerShell and run the command matching your install type, then enter your Master Password when prompted:

- **Standard Install (Admin PowerShell):**
  ```powershell
  irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-update.ps1 | iex
  ```
- **Portable Mode (Regular PowerShell):**
  ```powershell
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mihu19/ScreenLog/main/scripts/web-update.ps1))) -PortableUserMode
  ```

---

## How to Uninstall

You will be asked for your **Master Password** to confirm removal.

- **Standard Install (Admin PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File "C:\Program Files\TimeTracker\uninstall.ps1"
  ```
- **Portable Mode (Regular PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\ScreenLog\uninstall.ps1" -PortableUserMode
  ```

> **Tip:** Add `-PurgeData` to the end of the command above if you also want to permanently delete all saved activity history and settings.

---

## Standard Install vs. Portable Mode

| | Standard Install (Default) | Portable Mode |
| --- | --- | --- |
| **Administrator required** | Yes | No |
| **Starts automatically** | Yes (Windows Service) | Yes (when you sign in) |
| **Protection against closing** | High (system service + self-healing) | Medium (background watchdog) |
| **Install folder** | `C:\Program Files\TimeTracker` | `%LOCALAPPDATA%\ScreenLog` |
| **Data folder** | `C:\ProgramData\TimeTracker` | `%LOCALAPPDATA%\ScreenLog\data` |

---

## For Advanced Users & Developers

<details>
<summary><strong>Command-Line Tools & Exporting Data</strong></summary>

From the install folder (`C:\Program Files\TimeTracker` or `%LOCALAPPDATA%\ScreenLog`):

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

*(In Portable Mode, add `--data-dir .\data` if running from outside the install folder.)*

</details>

<details>
<summary><strong>Building from Source</strong></summary>

ScreenLog is written in **Go** (1.26+) with an embedded SQLite database and native Win32 desktop UI — zero external runtime dependencies.

```powershell
go test ./...
.\scripts\build.ps1
```

This creates a ready-to-use portable bundle in `dist\TimeTracker-Portable\`. Pushing a version tag (for example, `v1.0.1`) automatically builds and publishes a GitHub Release via `.github/workflows/release.yml`.

</details>

---

## Community & Policies

- **License:** [MIT License](LICENSE)
- **Contributing:** [Contributing Guidelines](CONTRIBUTING.md)
- **Code of Conduct:** [Code of Conduct](CODE_OF_CONDUCT.md)
- **Security:** [Security Policy](SECURITY.md)
- **Accessibility:** [Accessibility Statement](ACCESSIBILITY.md)
