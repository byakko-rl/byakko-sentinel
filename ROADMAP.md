# Roadmap — Byakko Sentinel

## Completed Milestones (`v0.1.0` – `v0.6.2`)

- [x] **MVP Foundation (`v0.1.0` – `v0.4.0`)**: Tauri 2 + Rust + React + SQLite architecture, strictly read-only command runner, 8 Ubuntu/Debian Linux audit modules, one-shot `pkexec` Deep Audit, transparent scoring, audit history & side-by-side diff, standalone XSS-safe HTML (strict CSP) & JSON reports in EN/RU, opt-in signed auto-updater.
- [x] **Windows 10/11 & Unified Branding (`v0.5.0` – `v0.5.2`)**: Native Windows read-only engine across all 8 modules with UAC Deep Audit and NSIS `.exe` installer; unified Arctic Fox in Shield emblem across Linux, Windows, and Android; automated signed GitHub Releases CI.
- [x] **Android & Android TV + Local Diagnostics (`v0.5.1` – `v0.5.4`)**: Hybrid Rust + Kotlin read-only telemetry bridge, Android 16 & OEM hardening (encryption, non-GMS Play Protect, system vs third-party Accessibility), in-app Android update checker, adaptive UI scaling, and local-only `diagnostics.log` export/share.
- [x] **Public Open-Source Release (`v0.5.4`)**: Published under **GNU GPLv3** with brand protection notice and bilingual `README` documentation.
- [x] **Multi-Distro Linux & Cross-Platform Engine Upgrade (`v0.6.0` – `v0.6.2`)**:
  - **Linux**: Added read-only support for **Fedora / RHEL / Rocky / Alma / CentOS** (`dnf`, `firewalld`, SELinux), **Arch / Manjaro / EndeavourOS / CachyOS** (`checkupdates`/`pacman`), and **openSUSE / SLES** (`zypper --no-refresh`).
  - **Windows**: Added **Scheduled Tasks**, **HVCI (Core Isolation)**, **TPM 2.0**, **SMBv1**, OEM CP866 Russian console decoding, and locale-independent Guest SID checks.
  - **Android & Android TV**: Added **Private DNS (DoT)**, **Sideloaded APK** detector, **Device Admin** audit, crisp PNG TV launcher banner, and rebuilt zone-aware **D-pad spatial navigation**.
  - **Local Risk Acceptance**: Added **I accept the risk** / **Restore to score** directly on Overview (SQLite Schema v2 `accepted_risks`) with live score recalculation and **Accepted** filter tab.

## Upcoming Releases

- [ ] **`v0.6.3` — Universal Linux Packaging & Automated CI**:
  - Add `.rpm` (Fedora / RHEL / openSUSE) and `.AppImage` (Arch / Universal Linux) bundles alongside `.deb`, `.exe`, and `.apk` in automated GitHub Releases.
  - Public GitHub Actions CI (`tsc`, `vite build`, 100% EN/RU i18n parity check, `cargo test`, `cargo clippy --all-targets -- -D warnings`).
- [ ] **`v0.7.0` — Targeted Module Re-Scan & Offline Device Hub**:
  - One-click re-scan of individual modules after manual hardening without running a full audit.
  - Offline **Device Hub** (import/compare standalone JSON reports from multiple personal devices locally, with zero cloud sync).
- [ ] **Future Exploration**:
  - Additional UI/report languages driven by community demand.
  - **Opt-in Guided Remediation**: Explicit per-action user confirmation and inspectable command preview — strictly never automatic.
