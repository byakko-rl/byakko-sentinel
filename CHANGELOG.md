# Changelog

All notable changes to Byakko Sentinel are documented in this file.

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
