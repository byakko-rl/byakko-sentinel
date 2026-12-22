# Changelog

All notable changes to Byakko Sentinel are documented in this file.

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
