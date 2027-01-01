# Changelog

All notable changes to Byakko Sentinel are documented in this file.

## [0.7.1] - 2027-01-01

### Single-Module Re-Check & Offline Device Center
- **Single-Module Re-Check (Overview Finding Inspector)**:
  - Added a one-click **Re-check module** button directly inside the finding details pane on the Overview screen.
  - Re-runs only the selected module in 1-2 seconds, merges the fresh findings into the current audit run, re-applies accepted risks, preserves manual self-checks on all other modules, recalculates the security score and counters live, and persists the update in SQLite.
- **Offline Device Center (Reports & History)**:
  - Added a new **Device Center** tab under **Reports & History** for 100% offline multi-device visibility across your Linux PC, Windows computer, Android smartphone, and Android TV (zero cloud services, zero accounts, zero network calls).
  - Import standalone JSON reports exported from your other devices into local SQLite (schema v3) with strict schema and 10 MB size validation, automatic per-device snapshot updates, multi-device summary metrics (tracked devices, average score, total critical & high issues), full read-only finding inspection, and one-click removal.

## [0.7.0] - 2027-01-01

### Deep Cross-Platform Security Engine Upgrade (22 New Read-Only Rules)
- **Android & Android TV** *(zero new manifest permissions)*:
  - **Notification Listeners (2FA / SMS visibility)**: audits third-party apps granted `enabled_notification_listeners` access, separating system packages from third-party apps, with direct settings deep-link.
  - **Unknown APK Installers (`REQUEST_INSTALL_PACKAGES`)**: detects third-party apps (excluding trusted stores and Byakko Sentinel itself) allowed to install arbitrary APKs via `AppOpsManager`.
  - **Screen Overlay Apps (`SYSTEM_ALERT_WINDOW`)**: identifies third-party apps allowed to draw over other apps (tapjacking / phishing overlay risk) with direct overlay settings deep-link.
- **Windows 10 / 11**:
  - **Ransomware Protection (Controlled Folder Access)**: checks Defender Controlled Folder Access posture (`Enabled`, `Audit`, or `Off`), automatically suppressing false alarms when a third-party antivirus manages protection via `SecurityCenter2`.
  - **WinRM / PowerShell Remoting & DNS-over-HTTPS (DoH)**: detects active WinRM listeners (`5985` HTTP / `5986` HTTPS) and checks Windows DNS-over-HTTPS configuration.
  - **SSH Private Key ACL Hygiene (`%USERPROFILE%\.ssh`)**: inspects private key ACLs for overly broad identities (`Everyone`, `BUILTIN\Users`, `Authenticated Users`) and provides exact `icacls` remediation commands.
- **Linux (Ubuntu / Debian, Fedora / RHEL, Arch / Manjaro, openSUSE)**:
  - **SSH & GPG Private Key Hygiene (`~/.ssh`, `~/.gnupg`)**: verifies restrictive `0700`/`0600` permissions on key directories and private keys.
  - **DNS-over-TLS (`systemd-resolved`)**: parses `/etc/systemd/resolved.conf` and sorted drop-in configs to report `yes`, `opportunistic`, or disabled DoT posture.
  - **Cron & User Systemd Timer Audit**: read-only inspection of system crontabs and user systemd timers for suspicious persistence patterns (`curl|sh`, `wget|sh`, `/tmp` or `/dev/shm` execution, base64 pipes).

## [0.6.4] - 2026-12-31

### Privacy-Preserving Feedback & Support Link in Settings
- **Feedback & Support in Settings (Linux, Windows, Android & Android TV)**:
  - Added a **Report a Bug / Suggest a Feature** button in **Settings** that opens the official Byakko Sentinel web form (`https://byakko-rl.github.io/feedback/sentinel/?os=<platform>&v=<version>`) in the user's system browser.
  - Preserves 100% offline / zero-telemetry guarantees: no data is ever transmitted from inside the application, and only the generic OS family (`linux`, `windows`, `android`, `android-tv`) and app version are prefilled in the URL.
  - Added strict HTTPS allowlist validation (`byakko-rl.github.io` and `github.com/byakko-rl/byakko-sentinel`) on both Desktop (`open_external_url` without shell execution) and Android (`AndroidAuditBridge.openExternalUrl`).
  - On **Android TV**, displays a compact readable short URL (`byakko-rl.github.io/feedback/sentinel`) alongside the button for easy mobile access, plus a graceful fallback address if no system browser is installed.

## [0.6.3] - 2026-12-30

### Linux `.rpm` & `.AppImage` Packages + Repository & CI Polish
- **Expanded Linux Packaging**:
  - Added signed **`.rpm`** (Fedora, RHEL, Rocky, Alma, openSUSE) and universal **`.AppImage`** (Arch, Manjaro, and other Linux distributions) release artifacts alongside `.deb`, Windows `.exe`, and Android universal `.apk`.
- **CI & Repository Infrastructure**:
  - Added automated GitHub Actions `CI` workflow verifying TypeScript, Vite production build, 100% EN/RU i18n key parity, Rust test suite, and Clippy (`-D warnings`) on every push and pull request.
  - Updated `README.md`, `README.ru.md`, `ARCHITECTURE.md`, and `ROADMAP.md` with sanitized `v0.6.x` desktop/Android screenshots, added `CONTRIBUTING.md`, and introduced GitHub Issue & PR templates (including local `diagnostics.log` bug report guidance).

## [0.6.2] - 2026-12-30

### Russian Windows 11 Fixes & Android TV D-Pad + Banner Overhaul
- **Windows 10/11 Fixes**:
  - Added pure-safe OEM CP866 console decoding in `command_runner` so Russian Windows `schtasks.exe`, `reg.exe`, `netstat.exe`, and `manage-bde.exe` output renders cleanly in reports and `diagnostics.log` instead of garbled characters.
  - Updated the Guest account disable recommendation (`WIN_PERMISSIONS_GUEST_ENABLED`) to a locale-independent SID command (`Get-LocalUser | Where-Object {$_.SID -like '*-501'} | Disable-LocalUser`).
  - Separated built-in Windows `System` (PID 4) SMB/NetBIOS ports (`139`/`445`) into a dedicated `WIN_NETWORK_SMB_PORTS_LISTENING` (`Low / Warn`) finding with proper `wf.msc` File and Printer Sharing guidance, keeping `NETWORK_SENSITIVE_PORT_EXPOSED` (`High / Fail`) strictly for third-party sensitive ports.
  - Suppressed expected `WinReg exited with Some(1)` warning noise in `diagnostics.log` when checking optional registry keys.
- **Android TV Overhaul**:
  - Replaced the legacy vector TV banner with a crisp `640×360` PNG banner featuring the real Arctic Fox Shield emblem and `BYAKKO SENTINEL` lettering.
  - Rebuilt D-pad spatial navigation (`useSpatialNavigation.ts`) with zone-aware edge-to-edge movement (`header` / `nav` / `content` / `detail`), high-visibility TV focus ring, one-press jump up to **Run Full Audit**, and zero unexpected on-screen keyboard popups on text/numeric inputs (including Overview search and Settings retention stepper).

## [0.6.1] - 2026-12-29

### Streamlined Risk Acceptance on Overview
- Moved **I accept the risk** / **Restore to score** controls directly into the **Overview** finding inspector and added an **Accepted** filter tab alongside **Priority** and **All**, updating the score, counters, and module matrix live.
- Removed the Audit Profiles selector from Settings to keep scoring transparent, single-formula, and clutter-free.

## [0.6.0] - 2026-12-29

### Local Risk Acceptance & Major Cross-Platform Engine Upgrade
- **Local Risk Acceptance on Overview (Linux, Windows, Android & Android TV)**:
  - Added **I accept the risk** (with optional reason, persisted in local SQLite `accepted_risks` via schema v2) and **Restore to score** directly in the Overview finding inspector and finding cards, plus an **Accepted** filter tab on Overview. Accepted findings immediately recalculate the score and module counters while preserving verbatim `technical_evidence`.
- **Linux Multi-Distro Support**:
  - Expanded read-only Linux auditing beyond Ubuntu/Debian to **Fedora / RHEL / Rocky / Alma / CentOS** (`dnf`, `firewalld`, SELinux `getenforce`/`sestatus`, `/etc/yum.repos.d/*.repo`), **Arch / Manjaro / EndeavourOS / CachyOS** (`checkupdates`/`pacman`, `/etc/pacman.conf`), and **openSUSE / SLES** (`zypper --no-refresh`, `firewalld`, `/etc/zypp/repos.d/*.repo`).
- **Windows 10/11 Engine Upgrade**:
  - Added read-only **Scheduled Tasks** auditing (filtering built-in `\Microsoft\Windows\*` tasks and flagging suspicious user-space/encoded triggers).
  - Added **HVCI (Memory Integrity / Core Isolation)** and **TPM 2.0** checks (gracefully reporting `Inconclusive` without admin rights instead of false failures).
  - Enhanced **SMBv1** detection combining registry and `Get-SmbServerConfiguration`.
- **Android & Android TV Engine Upgrade**:
  - Added **Private DNS (DNS-over-TLS)** posture auditing (`off` / `opportunistic` / `hostname`).
  - Added **Sideloaded APK** detection via `getInstallSourceInfo` / `getInstallerPackageName` (with trusted store allowlist and transparent self-exclusion).
  - Added active **Device Admin** auditing separating system/GMS admins from third-party apps.

## [0.5.4] - 2026-12-29

### Android OEM Hardening, Shield Branding & Android Update Checker
- **Android 16 & OEM Hardening**:
  - Fixed `dataDir` vs `filesDir` telemetry path mismatch on Android 16 (realme RMX3930 and newer OEM builds) with automatic fallback in Rust.
  - Fixed false Critical `AND_ADB_NETWORK_EXPOSED` on OEM devices with inactive `persist.adb.tcp.port` by cross-checking `init.svc.adbd`.
  - Fixed false `AND_ENCRYPTION_DISABLED` on Android TV and OEM devices by prioritizing `ro.crypto.state=encrypted`.
  - Added `hasGms` detection so devices without Google Play Services do not get a false Play Protect failure.
  - Separated built-in system/OEM Accessibility services from third-party Accessibility apps.
- **Android Update Checks**: Added opt-in GitHub Releases update checking (`latest.json`) and safe browser handoff in Settings for Android & Android TV.
- **Brand Icon & Header Polish**: Replaced the dark square icon frame with a transparent Arctic Fox Shield cutout across Linux, Windows, and Android, and replaced the `B` badge in the app header with the Arctic Fox Shield emblem.
- **Public Open-Source Release**: Published under GNU GPLv3 with polished EN/RU `README` documentation.

## [0.5.3] - 2026-12-28

### Adaptive UI Scaling, Windows UAC Fix & Local Diagnostics Logs
- **Adaptive Typography & UI Scale**: Replaced fixed `13px` root font sizing with responsive scaling for 1080p/1440p/4K displays plus a persistent `uiScale` (`Compact` / `Standard` / `Comfortable` / `Large`) selector in Settings.
- **Windows UAC Deep Audit Fix**: Fixed elevated audit launch when installation paths contain spaces (`Byakko Sentinel`) and surfaced elevation errors clearly in the modal.
- **Android Live Self-Checks**: Selecting a manual self-check answer now updates Dashboard badges, the `2×4` module matrix, and issue counters immediately without altering `technical_evidence`.
- **Local Diagnostics Logs**: Added a local-only `diagnostics.log` ring buffer (512 KiB, `0600` on Unix) with export/share/clear controls in Settings and quick export in Reports.

## [0.5.2] - 2026-12-28

### Unified Arctic Fox Brand Icon & Signed Releases
- Introduced the unified **Arctic Fox in Shield** emblem in the Arctic Neutral palette across Ubuntu Linux, Windows 10/11, Android adaptive icons, and Android TV banner.
- Fixed Windows BitLocker edge case when protection is paused (`ProtectionStatus=0` with `VolumeStatus=1`).
- Added automated CI signing for universal Android `.apk` builds alongside signed Linux `.deb` and Windows `.exe` packages.

## [0.5.1] - 2026-12-27

### Android & Android TV Support + Windows Engine Fixes
- Added native Android & Android TV support (arm64, armv7, x86_64, x86) with hybrid Rust + Kotlin read-only telemetry bridge, D-pad navigation, and manual self-check checklists.
- Fixed Windows third-party antivirus detection via `SecurityCenter2`, locale-independent BitLocker checks via `Get-BitLockerVolume`, and `%LOCALAPPDATA%` UAC probe path safety.
- Hardened Linux auto-export path permissions (`0700`/`0600`) and updater error reporting.

## [0.5.0] - 2026-12-26

### Cross-Platform Windows 10/11 Engine
- Added full read-only Windows 10/11 security auditing across all 8 modules (Windows Defender & third-party AV, Firewall profiles, Windows Update, OpenSSH/RDP exposure, Startup items, User privileges, BitLocker/Secure Boot/UAC, and Installed applications).
- Added on-demand Windows UAC elevated deep audit probe (`--privileged-probe`) and NSIS `.exe` installer packaging.

## [0.4.0] - 2026-12-25

### Localized Reports & Core Polish
- Added full Russian and English offline HTML and JSON report rendering with XSS escaping and strict CSP.
- Expanded module diagnostics, rule localization coverage, and SQLite audit history stability.

## [0.3.0] - 2026-12-23

### Applications & Packages Hygiene + Interactive Priority Findings
- Added 8th read-only security audit module **Applications & Packages** (`platform/linux/applications.rs`):
  - Audits legacy `.list` and DEB822 `.sources` APT repositories for `trusted=yes` (GPG bypass), unencrypted `http://` third-party sources, and external repo inventory.
  - Audits Snap confinement (`snap list`) for unconfined `--devmode` and `--classic` packages.
  - Audits Flatpak application permissions (`flatpak info --show-permissions`) for broad `host` / `home` filesystem, D-Bus, and `devices=all` grants.
- Made **Priority Findings** on the Dashboard interactively clickable and expandable in-place to reveal **Potential Impact** and **Recommended Action**, plus added an **Open in Findings** jump action with automatic rule filtering.
- Added full EN/RU translations for all 9 new application hygiene rules and interactive finding controls.

## [0.2.0] - 2026-12-23

### On-Demand Privileged Audit (Polkit / pkexec)
- Added a strictly read-only CLI `--privileged-probe <modules>` mode in `byakko-sentinel` invoked one-shot via `/usr/bin/pkexec` while keeping the desktop GUI permanently unprivileged.
- Enhanced Linux modules when running in privileged probe mode:
  - Firewall: inspects live `ufw status verbose` rules and flags permissive `allow (incoming)` default policies.
  - Network Exposure: reveals all root-owned listening process names via `ss -tulnp`.
  - User Permissions: audits `/etc/sudoers` and `/etc/sudoers.d/*` for active `NOPASSWD` rules.
  - System Security Configuration: appends live `aa-status` AppArmor profile enforcement summary.
- Added transparent `ElevatedAuditModal` accessible from Settings and Security Audit with per-module checkboxes, an editable & copyable terminal command preview, safe Polkit cancellation handling, and full EN/RU localization.

## [0.1.2] - 2026-12-22

### UX, VPN Safety & Signed Auto-Updater
- Added automatic read-only detection of active VPN/tunnel interfaces (`/sys/class/net/`: `tun*`, `wg*`, `tap*`, `tailscale*`, `singbox*`, etc.) in the Firewall module and added explicit EN/RU warnings explaining that enabling UFW without VPN interface allow rules will likely break VPN connectivity.
- Replaced the history retention input in Settings with a large-target `NumberStepper` (`−` / `+` buttons) supporting free keyboard editing and mouse-wheel adjustment with page-scroll locking (`Shift` for ±10).
- Added a **Browse** (`Обзор`) button next to the SQLite database path that opens the storage directory directly in the OS file manager via a safe backend IPC command (`open_storage_directory`).
- Added opt-in cryptographically signed auto-updates via `tauri-plugin-updater` + `tauri-plugin-process` (`autoCheckUpdates` disabled by default in SQLite), Settings UI update checker/installer, and `.github/workflows/release.yml` for automated GitHub Releases publishing.
- Prevented awkward line breaks between duration numbers and `ms`/`мс` on Dashboard module cards.

## [0.1.1] - 2026-12-22

### UI & Localization Fixes (WebKitGTK / Ubuntu)
- Replaced native `<select>` and `<input type="checkbox">` controls across the app (`Layout`, `Findings`, `Settings`, `Reports`, `Audit`) with custom dark-theme `DarkSelect`, `DarkSwitch`, and checkbox components, fixing unreadable white-on-white dropdowns in Linux WebKitGTK.
- Added `color-scheme: dark` in base styles for consistent native input styling.
- Added full dynamic Russian localization for all 38 security finding rules (`src/shared/i18n/findingLocalizer.ts`) plus module issue/check counters, while keeping raw technical evidence verbatim.
- Added inline monospace code formatting for shell commands inside finding descriptions and recommendations.
- Fixed Dashboard module card wrapping so long module names no longer truncate awkwardly.
- Updated SQLite storage size calculation to include active WAL file size.

## [0.1.0] - 2026-12-22

### Phase 6 — Quality Assurance & Packaging
- Completed static security audit: verified all external process execution is isolated to `engine/command_runner.rs` allowlist, zero shell (`sh -c`) invocations, zero Rust `unsafe` blocks, zero frontend network requests, and 100% EN/RU localization key parity (172 keys each).
- Resolved all Clippy lints; verified `cargo clippy --all-targets -- -D warnings`, `tsc --noEmit`, and 30 automated tests (29 unit + 1 live Ubuntu integration test).
- Built and verified the distributable Ubuntu `.deb` package via Tauri 2 (`bundle.targets = ["deb"]`).
- Added opt-in signed auto-updater via GitHub Releases to `ROADMAP.md` as the next post-MVP milestone.

## [0.1.0-phase5] - 2026-12-22

### Phase 5 — Reports & History
- Implemented audit diff engine (`reporting/diff.rs`) computing score delta, coverage delta, new findings, resolved findings, and persisting findings using stable signatures.
- Implemented versioned JSON report exporter (`reporting/json_exporter.rs`) and standalone offline, print-friendly, XSS-escaped HTML report exporter (`reporting/html_exporter.rs`) writing files with restrictive `0600` permissions on Unix.
- Added SQLite `report_exports` logging and Tauri IPC commands (`compare_audits`, `export_audit_report`, `list_report_exports`).
- Built full Reports & Audit History UI with historical audit inspection, side-by-side audit comparison, native save dialog JSON/HTML export, deletion confirmation, and export history log (EN + RU).
- Added unit tests for diffing, JSON schema, HTML XSS escaping, restrictive file permissions, and end-to-end export integration.

## [0.1.0-phase4] - 2026-12-22

### Phase 4 — Dashboard & Audit UI
- Connected frontend Dashboard, Security Audit, and Findings views to live Rust IPC (`run_security_audit`, `get_latest_audit`, `get_storage_stats`).
- Added live Security Assessment card with real score bar, check coverage percentage, audit timestamp/duration, interactive KPI drill-downs, module status grid, and priority findings preview.
- Implemented full and selective module execution on the Security Audit page with per-module status, duration, privilege limitations, and expandable findings.
- Implemented Findings Inspector with full-text search, status/severity/module filters, priority sorting, copyable raw technical evidence, potential impact, and recommended actions.

## [0.1.0-phase3] - 2026-12-22

### Phase 3 — Security Engine
- Implemented `SafeCommandRunner` with strictly allowlisted system binaries, zero shell execution, forced `LC_ALL=C`/`LANG=C`, timeouts, and capped output streams.
- Implemented transparent deterministic security scoring with per-module penalty caps and explicit coverage percentage tracking.
- Implemented all 7 read-only Ubuntu/Debian Linux security audit modules:
  - Firewall (`ufw`, `nftables`, `iptables`, `firewalld`, `/etc/ufw/ufw.conf`)
  - System Updates (`apt-check` + `apt-get -s` fallback, cache freshness, `unattended-upgrades`)
  - SSH Security (service state, `/etc/ssh/sshd_config` + `sshd_config.d/*.conf` first-match-wins)
  - Network Exposure (`ss -tulnp`, loopback vs multicast vs network-exposed classification, sensitive port detection)
  - Startup Applications & Services (`systemctl` enabled units + XDG autostart `.desktop` inspection)
  - User Permissions (UID 0 check, `sudo`/`wheel`/`docker`/`lxd` memberships, sensitive file modes)
  - System Security Configuration (OS/kernel, AppArmor/LSM, kernel sysctl hardening, LUKS disk encryption)
- Added full SQLite persistence for audit runs, module results, and findings, plus Tauri IPC commands (`run_security_audit`, `get_latest_audit`, `get_audit_by_id`, `list_audit_history`, `delete_audit`).
- Added unit tests for every parser and an end-to-end integration test executing a real read-only audit on the host.

## [0.1.0-phase2] - 2026-12-22

### Phase 1 — Architecture
- Inspected Ubuntu 26.04.1 LTS development environment, Tauri 2 native libraries, and unprivileged read-only behavior of Linux security tools.
- Defined modular Rust + React + SQLite architecture and cross-platform audit contracts.

### Phase 2 — Foundation
- Initialized Tauri 2, React 19, TypeScript (strict), Tailwind CSS v4, and Rust backend.
- Implemented least-privilege Tauri capabilities and strict CSP configuration.
- Implemented local SQLite storage (`rusqlite` bundled) with versioned migrations, `0700`/`0600` permissions, preference persistence, validation, and unit tests.
- Implemented basic read-only OS and host environment detection.
- Built dark desktop UI foundation, navigation shell, and design primitives without fake metrics or placeholder buttons.
- Implemented extensible localization with English (`en`) as the default language and Russian (`ru`) as an additional language.
- Added project documentation (`README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`, `ROADMAP.md`).
