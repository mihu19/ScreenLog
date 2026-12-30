# Contributing to ScreenLog

Thank you for your interest in contributing to **ScreenLog**! Whether you are reporting a bug, suggesting an improvement, improving documentation, or submitting code, your help is welcome.

Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md) in all interactions within this project.

---

## Ways to Contribute

- **Report a Bug:** Open an issue using the [Bug Report template](.github/ISSUE_TEMPLATE/bug_report.md). Include your Windows version, ScreenLog version, install mode (Standard Service Mode or Portable Mode), and steps to reproduce.
- **Suggest a Feature:** Open an issue using the [Feature Request template](.github/ISSUE_TEMPLATE/feature_request.md).
- **Improve Documentation:** Fix typos, clarify instructions, or make guides easier to follow for non-technical users.
- **Submit Code:** Fix bugs, add tests, improve accessibility, or implement enhancements via a Pull Request.
- **Report Security Issues Privately:** Please do **not** open a public issue for security vulnerabilities. Follow our [Security Policy](SECURITY.md) instead.

---

## Development Setup

### Prerequisites

- **Windows 10 or 11 (x64)** for building and testing Windows-specific features (GUI, Windows Services, UI Automation browser tracking)
- **Go 1.26+** (see `go.mod` for the exact version)
- **PowerShell 5.1+** (for running the build and installer scripts)

### Getting Started

1. Fork the repository on GitHub and clone your fork locally:
   ```powershell
   git clone https://github.com/<your-username>/ScreenLog.git
   cd ScreenLog
   ```
2. Create a new branch for your change:
   ```powershell
   git checkout -b fix/short-description
   ```
3. Run the existing test suite to verify your setup:
   ```powershell
   go test -count=1 ./...
   ```
4. Build the local Windows binaries and portable bundle:
   ```powershell
   .\scripts\build.ps1
   ```
   Build output is placed in `dist\TimeTracker-Portable\`.

---

## Project Layout

- `cmd/timetracker/` — Main CLI, background daemon, Windows Service, agent, and watchdog binary
- `cmd/screenlog-gui/` — Native Windows desktop dashboard (`screenlog-gui.exe`)
- `internal/auth/` — Master Password hashing (Argon2id), rate limiting, and shutdown tokens
- `internal/config/` — Configuration loading and path resolution
- `internal/gui/` — Native Win32 desktop UI and local API client
- `internal/ipc/` — Loopback-only (`127.0.0.1`) HTTP API server and client
- `internal/platform/` — OS-specific integrations (Win32 hooks, UI Automation, SCM services, ACLs) with `_windows.go` / `_other.go` separation
- `internal/storage/` — Embedded SQLite storage, 30-day retention, and CSV/JSON export
- `internal/tracker/` — Activity session consolidation and browser tab correlation
- `internal/watchdog/` — Self-healing process and service supervision
- `scripts/` — PowerShell build, install, update, and uninstall scripts

---

## Submitting a Pull Request

1. Keep pull requests focused on a single bug fix or feature.
2. Format Go code with `gofmt` and run `go vet ./...` before committing:
   ```powershell
   gofmt -w .
   go vet ./...
   go test -count=1 ./...
   ```
3. Add or update unit tests for new behavior or bug fixes where practical.
4. Keep Windows-specific code behind `//go:build windows` with corresponding `_other.go` stubs where appropriate so packages remain cleanly structured.
5. Update `README.md` or other docs if your change affects user-facing behavior or CLI flags.
6. Open a Pull Request against `main` and fill out the [Pull Request template](.github/PULL_REQUEST_TEMPLATE.md).
