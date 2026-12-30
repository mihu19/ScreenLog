# Security Policy

## Supported Versions

Security fixes are provided for the latest release of **ScreenLog** and the `main` branch.

| Version | Supported |
| --- | --- |
| Latest release (`v1.x`) | :white_check_mark: |
| Older releases | :x: |

We recommend keeping ScreenLog up to date using the built-in update command in the [README](README.md#how-to-update).

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using one of the following methods:

1. **GitHub Private Vulnerability Reporting (Preferred):** Open a private security advisory at
   [https://github.com/mihu19/ScreenLog/security/advisories/new](https://github.com/mihu19/ScreenLog/security/advisories/new)
2. **Email:** Send details to `mihai.botezat19@gmail.com` with the subject line `[ScreenLog Security] <short summary>`.

### What to Include

To help us investigate quickly, please include:

- A clear description of the vulnerability and its potential impact
- ScreenLog version and install mode (**Standard Service Mode** or **Portable Mode**)
- Windows version (e.g., Windows 10/11, Home/Pro)
- Step-by-step instructions or a proof of concept to reproduce the issue
- Any suggested remediation, if known

### What to Expect

- **Acknowledgment:** We aim to acknowledge receipt of your report within **72 hours**.
- **Assessment & Updates:** We will investigate, confirm whether the issue is in scope, and keep you updated on remediation progress.
- **Coordinated Disclosure:** Please allow time for a fix and release to be published before disclosing details publicly. Credit will be given to reporters who wish to be acknowledged.

---

## Security Scope & Threat Model Notes

ScreenLog is designed as a **100% local, offline-first** Windows activity tracker:

- **In Scope:**
  - Authentication or rate-limiting bypasses affecting the Master Password (Argon2id / shutdown tokens)
  - Unauthorized access to the local IPC server (`127.0.0.1`) or privilege escalation between user and `LocalSystem` service components
  - Command injection, path traversal, or script tampering in the PowerShell install/update/uninstall scripts
  - Tamper-resistance bypasses achievable by an **unprivileged standard Windows user** in Hardened Service Mode
  - Unexpected network exfiltration of local activity data

- **Out of Scope:**
  - Attacks requiring full **Windows Administrator** or **SYSTEM** privileges to bypass local tamper-resistance (an administrator controls the operating system, services, and NTFS ownership)
  - Physical hardware attacks (e.g., offline disk modification outside Windows)
  - Issues in third-party browsers or Windows itself
