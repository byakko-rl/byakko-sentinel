# Architecture — Byakko Sentinel

> **Current baseline:** `v0.6.2` — Local-first, strictly read-only cybersecurity auditing for **Linux**, **Windows 10/11**, and **Android / Android TV**.

## High-Level Design

Byakko Sentinel separates UI presentation, IPC/JNI validation, audit orchestration, OS-specific read-only inspection, local SQLite persistence, local diagnostics, and offline report generation into isolated layers.

```text
Frontend (React 19 + TypeScript strict + Tailwind CSS v4)
  ├── app/Layout.tsx                  # Shell, navigation rail, Arctic Fox header, live EN/RU switcher
  ├── features/                       # Dashboard (Overview + Risk Acceptance), Security Audit,
  │                                   # Reports & History (Diff + Export), Settings
  └── shared/
        ├── api/sentinelApi.ts        # Typed Tauri IPC + Android WebView JS bridge wrappers
        ├── hooks/useSpatialNavigation.ts # Zone-aware D-pad spatial navigation for Android TV
        ├── i18n/                     # en.json / ru.json (100% parity) + modular findingLocalizer*.ts
        └── ui/                       # Theme-aware controls, ElevatedAuditModal, FindingCard
          │
          ▼ Tauri 2 IPC (validated commands, minimal capabilities)
            + Android JS/JNI Bridge (MainActivity.kt + AndroidAuditBridge.kt)
Rust Backend (src-tauri/src/)
  ├── commands/                       # Thin IPC command handlers + input validation
  ├── models/                         # Strongly typed DTOs shared across engine, storage, reports
  ├── diagnostics/mod.rs              # Local-only 512 KiB ring-buffer diagnostics.log (0600 Unix)
  ├── engine/                         # AuditCheck / PlatformProvider traits, transparent scoring,
  │   ├── command_runner.rs           # Strictly allowlisted AllowedBinary runner + timeouts +
  │   │                               # pure-safe OEM CP866 console decoder (Russian Windows)
  │   └── privileged.rs               # One-shot pkexec (Linux) & UAC (Windows) --privileged-probe
  ├── platform/                       # 3-platform read-only audit engines (8 modules each)
  │   ├── linux/                      # Ubuntu/Debian, Fedora/RHEL, Arch/Manjaro, openSUSE
  │   ├── windows/                    # Windows 10/11 (Defender, BitLocker, HVCI, TPM 2.0, Tasks, SMB)
  │   └── android/                    # Android & Android TV (consumes Kotlin telemetry JSON)
  ├── storage/                        # Bundled rusqlite (Schema v2: audit runs + accepted_risks)
  └── reporting/                      # Audit diff engine, JSON & standalone XSS-safe HTML (strict CSP)
```

## Cross-Platform Audit Engine

Platform-specific logic is isolated behind `engine::traits::AuditCheck` and `engine::traits::PlatformProvider` and compiled via `#[cfg(target_os = ...)]`. Every platform implements the same **8 read-only audit domains** without duplicating UI, scoring, storage, or reporting:

1. **Linux (`src-tauri/src/platform/linux/`)**:
   - Multi-distro OS detection (`Debian/Ubuntu`, `Fedora/RHEL/Rocky/Alma/CentOS`, `Arch/Manjaro/EndeavourOS/CachyOS`, `openSUSE/SLES`).
   - Supports `ufw` & `firewalld` (with VPN interface awareness), `apt` / `dnf` / `checkupdates` & `pacman` / `zypper --no-refresh`, `AppArmor` & `SELinux`, OpenSSH, `ss`, `systemd`/XDG, `sudoers`, and repo/Snap/Flatpak hygiene.
   - Optional one-shot `/usr/bin/pkexec --privileged-probe` keeps the GUI permanently unprivileged.
2. **Windows 10 / 11 (`src-tauri/src/platform/windows/`)**:
   - Audits Defender Firewall, Defender & third-party AV (`SecurityCenter2`), Windows Update, OpenSSH/RDP/SMBv1 & SMB ports, Startup Registry & Scheduled Tasks, Admin & Guest (`SID *-501`) accounts, BitLocker, UAC, HVCI (Core Isolation), TPM 2.0, and installed apps.
   - Optional one-shot UAC `--privileged-probe` with `%LOCALAPPDATA%` probe safety and pure-safe OEM CP866 console decoding for localized Windows output.
3. **Android & Android TV (`src-tauri/src/platform/android/` + Kotlin Bridge)**:
   - Hybrid **Rust + Kotlin** architecture: `AndroidAuditBridge.kt` collects read-only Android SDK telemetry (`PackageManager`, `DevicePolicyManager`, `Settings.Global`, `ro.crypto.state`, `hasGms`, Private DNS, sideloaded install sources, active Device Admins, Accessibility services) into app-private storage (`filesDir/android_telemetry.json`, with Android 16 `dataDir` fallback).
   - `MainActivity.kt` exposes a strict allowlisted JS bridge (`ByakkoAndroidJsBridge`) for MediaStore Downloads export, `FileProvider` sharing, local update checking (`latest.json` over HTTPS), and allowlisted GitHub Releases handoff.
   - `useSpatialNavigation.ts` provides zone-aware D-pad navigation for Android TV remotes without triggering unexpected on-screen keyboards.

## Safe Command Execution & Diagnostics

- **Zero Shell Interpolation**: External commands execute exclusively through `engine::command_runner::AllowedBinary` (an explicit enum of read-only binaries such as `Ufw`, `FirewallCmd`, `Ss`, `Dnf`, `Pacman`, `Checkupdates`, `Zypper`, `Getenforce`, `Sestatus`, `WinPowerShell`, `WinReg`, `WinSchtasks`, etc.) with strict timeouts and `0` `unsafe` Rust blocks.
- **Local Diagnostics (`src-tauri/src/diagnostics/mod.rs`)**: Captures sanitized runtime warnings/errors and UI boundary failures into a bounded local `diagnostics.log` (`0600` on Unix). Logs never contain secrets or passwords and are never uploaded automatically — users export or share them manually from *Settings* or *Reports*.

## Local Storage (SQLite — Schema v2)

- Located in the platform's standard app data directory (`sentinel.db`).
- Directory permissions: `0700` (Unix); database file permissions: `0600` (Unix).
- WAL mode and `PRAGMA foreign_keys = ON` enabled on open.
- Versioned migrations managed by `storage/migrations.rs`:
  - `schema_migrations` — applied migration versions
  - `audit_runs` — audit metadata, platform info, coverage, and score snapshots
  - `module_results` — per-module status, duration, and limitations
  - `findings` — structured findings (`rule_id`, `params_json`, immutable `technical_evidence`)
  - `accepted_risks` *(Schema v2)* — user-accepted finding rules with optional reason & timestamp (recalculates live score and counters without mutating `technical_evidence`)
  - `report_exports` — local export history
  - `preferences` — locale, theme palette/mode, UI scale, retention days, opt-in update toggle

## Localization Strategy

- **English (`en`)** is the default locale; **Russian (`ru`)** is bundled with strict 100% key parity (`en.json` / `ru.json`).
- Dynamic finding translations are modularized (`src/shared/i18n/findingLocalizer.ts` + platform `v0.6` modules `findingLocalizerLinuxV6.ts`, `findingLocalizerWindowsV6.ts`, `findingLocalizerAndroidV6.ts`).
- Findings store stable `rule_id` + structured `params_json` so historical audits, diff views, and offline HTML/JSON reports remain cleanly localizable when switching languages.
