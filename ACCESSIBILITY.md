# Accessibility Statement

## Our Commitment

**ScreenLog** aims to be usable and accessible to as many people as possible, including people who rely on assistive technologies, keyboard navigation, high-DPI displays, or command-line tools.

---

## Supported Environments

ScreenLog is built for **Windows 10** and **Windows 11** (64-bit) and provides two interfaces:

- **Desktop App (`screenlog-gui.exe`)** — Native Win32 desktop dashboard launched from the Desktop shortcut.
- **Command-Line Interface (`timetracker.exe`)** — Text-based CLI runnable in Windows Terminal, PowerShell, or Command Prompt.

---

## Current Accessibility Features

- **Display Scaling (High-DPI):** The desktop app is DPI-aware and scales fonts, layout geometry, and vector icons according to your Windows display scaling settings.
- **Standard Windows Controls:** Activity tables use native Windows ListView controls and the search box uses a standard Windows text input, supporting familiar Windows scrolling, selection, and text editing behavior.
- **Text-Only CLI & Data Exports:** All activity summaries, app usage, browser history, status checks, and settings can be accessed through `timetracker.exe` in a screen-reader-friendly terminal, or exported to standard **CSV** and **JSON** files for use in accessible tools such as Microsoft Excel or text editors.
- **Plain-Language Documentation:** Documentation aims to stay concise and easy to read for non-technical users.

---

## Known Limitations

We are transparent about areas where ScreenLog's desktop UI still needs improvement:

1. **Keyboard Navigation & Screen Readers in the Desktop App:** While the data table and search input use native Windows controls, the custom-drawn navigation sidebar, top toolbar buttons, and 30-day calendar picker currently rely primarily on mouse interaction and do not yet expose full keyboard tab order or custom UI Automation (UIA) labels.
   - *Workaround:* Use the `timetracker.exe` CLI (`status`, `report`, `export`) in Windows Terminal or PowerShell for full keyboard and screen-reader access to all data.
2. **Windows High Contrast & Dark Mode:** The desktop app currently uses a fixed light color palette and does not yet automatically adapt to Windows High Contrast themes or system Dark Mode.

---

## Reporting Accessibility Barriers

If you encounter an accessibility barrier in ScreenLog or its documentation, please let us know so we can prioritize improvements:

- **GitHub Issues:** Open a [Bug Report](.github/ISSUE_TEMPLATE/bug_report.md) or [Feature Request](.github/ISSUE_TEMPLATE/feature_request.md) and mention `accessibility` in the title or description.
- **Email:** Contact `mihai.botezat19@gmail.com` with the subject `[ScreenLog Accessibility]`.

When reporting a barrier, it helps to share:

- Which part of ScreenLog you were using (Desktop app, installer, CLI, or documentation)
- Your Windows version and any assistive technology or display settings used (such as Narrator, NVDA, JAWS, Magnifier, High Contrast, or custom DPI scaling)
- What happened and what you expected to happen
