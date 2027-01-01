<p align="center">
  <img src="src-tauri/icons/icon.png" alt="Byakko Sentinel — Arctic Fox Emblem" width="120" />
</p>

<h1 align="center">BYAKKO SENTINEL</h1>

<p align="center">
  <strong>Understand. Detect. Protect.</strong><br />
  Local-first, strictly read-only security posture auditing for Linux, Windows, and Android / Android TV.
</p>

<p align="center">
  <strong>English</strong> · <a href="./README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-49AAB0?style=flat-square" alt="License: GPLv3" /></a>
  <a href="https://github.com/byakko-rl/byakko-sentinel/releases/latest"><img src="https://img.shields.io/github/v/release/byakko-rl/byakko-sentinel?style=flat-square&color=49AAB0" alt="Latest Release" /></a>
  <a href="https://github.com/byakko-rl/byakko-sentinel/actions/workflows/ci.yml"><img src="https://github.com/byakko-rl/byakko-sentinel/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20Android%20%26%20TV-172026?style=flat-square" alt="Platforms: Linux, Windows, Android & TV" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local--First-172026?style=flat-square" alt="100% Local-First" />
  <img src="https://img.shields.io/badge/Audit%20Mode-Strictly%20Read--Only-172026?style=flat-square" alt="Strictly Read-Only" />
</p>

---

**Byakko Sentinel** inspects your device's security configuration in seconds and shows **verifiable system evidence** for every finding — without cloud accounts, background daemons, telemetry, or silent system changes.

Built with **Tauri 2**, **Rust**, **React**, **TypeScript**, **SQLite**, and **Tailwind CSS**.

## Screenshots

### Desktop (Linux & Windows)

<p align="center">
  <img src="docs/screenshots/desktop-dashboard.png" alt="Byakko Sentinel Desktop Overview — Score, Priority/All/Accepted tabs, Risk Acceptance, and Evidence Inspector" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/desktop-modules.png" alt="Security Audit — Strict Read-Only Execution and 8 Modules" width="100%" /><br />
      <sub><strong>Security Audit</strong> — Strict read-only execution across 8 modules</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/desktop-reports.png" alt="Reports & History — Offline HTML/JSON Export and Diagnostics Logs" width="100%" /><br />
      <sub><strong>Reports &amp; History</strong> — Offline HTML/JSON export, diff &amp; local logs</sub>
    </td>
  </tr>
</table>

### Android & Android TV

<table align="center">
  <tr>
    <td align="center">
      <img src="docs/screenshots/android-dashboard.png" alt="Byakko Sentinel Android Overview" width="260" /><br />
      <sub><strong>Android Overview</strong> — Live score, coverage &amp; modules</sub>
    </td>
    <td align="center">
      <img src="docs/screenshots/android-modules.png" alt="Byakko Sentinel Android Audit Modules" width="260" /><br />
      <sub><strong>Android Modules</strong> — Local posture checks without root</sub>
    </td>
  </tr>
</table>

## Why Byakko Sentinel?

- **Strictly Read-Only**: Never mutates OS settings, installs packages, or runs automatic "fixes" behind your back.
- **100% Local-First & Private**: Runs completely offline with local SQLite storage (`0600` permissions on Unix). Zero accounts, zero telemetry, zero cloud APIs.
- **Evidence-Based Findings**: Every check displays real technical evidence, potential impact, and clear recommendations. Privilege-gated or unavailable checks are reported transparently — never assumed secure.
- **Local Risk Acceptance**: Mark intentional configuration choices with **I accept the risk** right from Overview (with an optional reason stored in local SQLite) — score, counters, and module matrix recalculate live while preserving verbatim evidence.
- **Standalone Offline Reports & History**: Compare audits side-by-side (diff) and export self-contained, XSS-safe HTML (strict CSP) and JSON reports in English or Russian.
- **Local Diagnostics**: Opt-in local diagnostic logs (`diagnostics.log`, `0600` on Unix) that you can export or share manually when reporting a bug — never uploaded automatically.

## Platforms & Capabilities

| Platform | Packages | Privilege Mode | What It Audits (8 Read-Only Modules) |
| :--- | :--- | :--- | :--- |
| **Linux** *(Ubuntu / Debian, Fedora / RHEL, Arch / Manjaro, openSUSE)* | `.deb`, `.rpm`, `.AppImage` | Standard + optional one-shot `pkexec` Deep Audit | Firewall (`ufw` + `firewalld` + VPN interface awareness), Updates (`apt`, `dnf`, `pacman`/`checkupdates`, `zypper`), OpenSSH config, Network Exposure (`ss`), Startup (`systemd`/XDG), User Permissions & `sudoers`, Kernel / `AppArmor` / `SELinux` / LUKS2 hardening, Package repos / Snap / Flatpak |
| **Windows 10 / 11** | `.exe` *(NSIS)* | Standard + optional one-shot UAC Deep Audit | Defender Firewall, Windows Update posture, OpenSSH / RDP / SMBv1 & Listening Ports, Startup Registry & **Scheduled Tasks**, Admin & Guest (`SID *-501`) Accounts, **BitLocker / UAC / Defender / HVCI (Core Isolation) / TPM 2.0**, Installed Applications |
| **Android & Android TV** | `.apk` *(Universal)* | Unprivileged local posture inspection + **D-pad TV spatial UI & launcher banner** | OS patch level, device encryption, security & developer settings, **Private DNS (DoT)**, **Sideloaded APK detector**, **Device Admin** audit, third-party Accessibility services, network exposure, in-app update checker, one-tap export & share |

**Shared across all platforms:**
- Live **English (`en`)** and **Russian (`ru`)** UI localization (100% key parity) and localized offline HTML/JSON reports.
- Local **Risk Acceptance** (`Priority / All / Accepted` tabs on Overview) with live score recalculation.
- Historical audit browser and side-by-side audit diff comparison.
- Light & Dark modes with curated Arctic Neutral palettes and responsive UI scaling.
- Opt-in cryptographically signed auto-updates via GitHub Releases (disabled when you want strict air-gapped use).

## Download

Pre-built, signed releases for all platforms are published on GitHub Releases:

👉 **[Download Latest Release](https://github.com/byakko-rl/byakko-sentinel/releases/latest)**

| Platform | Artifact |
| :--- | :--- |
| **Ubuntu / Debian Linux (x64)** | `Byakko.Sentinel_<version>_amd64.deb` |
| **Fedora / RHEL / openSUSE Linux (x64)** | `Byakko.Sentinel-<version>-1.x86_64.rpm` *(starting `v0.6.3`)* |
| **Arch / Manjaro / Universal Linux (x64)** | `Byakko.Sentinel_<version>_amd64.AppImage` *(starting `v0.6.3`)* |
| **Windows 10 / 11 (x64)** | `Byakko.Sentinel_<version>_x64-setup.exe` |
| **Android & Android TV (Universal)** | `Byakko.Sentinel_<version>_universal.apk` |

### Verify Checksums (`SHA-256`)

Compare the downloaded file against the published `SHA-256` hash on the [Latest Release](https://github.com/byakko-rl/byakko-sentinel/releases/latest) page:

```bash
# Linux / macOS
sha256sum Byakko.Sentinel_*_amd64.deb
```

```powershell
# Windows (PowerShell)
Get-FileHash .\Byakko.Sentinel_*_x64-setup.exe -Algorithm SHA256
```

## Build from Source

Want to inspect and compile everything yourself?

### Prerequisites (Ubuntu / Debian Linux)

- Rust toolchain (`rustc`, `cargo`)
- Node.js 20+ and `npm`
- Tauri 2 system libraries: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`, `build-essential`

### Commands

```bash
# Install frontend dependencies (includes local @tauri-apps/cli)
npm install

# Type-check and build frontend
npm run build

# Run Rust unit and integration tests
cargo test --manifest-path src-tauri/Cargo.toml

# Run desktop app in development mode
npm run tauri dev

# Build Linux packages
npm run tauri build
```

## Project Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Multi-platform architecture, IPC/JNI boundaries, SQLite Schema v2, and read-only runner design.
- [SECURITY.md](./SECURITY.md) — Threat model, allowlisted command execution rules, and privilege boundaries.
- [ROADMAP.md](./ROADMAP.md) — Completed milestones and upcoming release plans.
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Local development workflow and strict code/security invariants.
- [CHANGELOG.md](./CHANGELOG.md) — Detailed version history across releases.

## Support & Feedback

Byakko Sentinel is built in the open with zero telemetry and zero ads.
If you find it useful:
- ⭐ **Star this repository** on GitHub to help others discover it.
- 🐛 **Report bugs or suggest checks** via [GitHub Issues](https://github.com/byakko-rl/byakko-sentinel/issues) or our [no-account Feedback Form](https://byakko-rl.github.io/feedback/sentinel/) (you can attach an exported local `diagnostics.log` `.txt` from *Settings* or *Reports* to help reproduce edge cases).
- ☕ **Voluntary support** (100% optional, all features stay free and open-source):
  - **Support page:** [byakko-rl.github.io/support](https://byakko-rl.github.io/support/)
  - **Boosty:** [boosty.to/byakko.rl](https://boosty.to/byakko.rl)
  - **Crypto (ETH / USDT / USDC: Ethereum, Arbitrum, Polygon, Base, BNB Chain):** `0x633EE50577A4954a72388D4675A90DfF9FBEd82A`

## License & Brand Notice

- **Source Code**: Licensed under the **GNU General Public License v3.0 (GPLv3)** — see [LICENSE](./LICENSE). Anyone is free to inspect, audit, build, and redistribute the source code under GPLv3 terms.
- **Brand & Artwork**: The **Byakko Sentinel** name, brand identity, and the **Arctic Fox** emblem/icon artwork (`src-tauri/icons/*`, Android launcher/TV banner graphics) are **All Rights Reserved** by the author and are **not** licensed under GPLv3. Third-party forks and redistributions must use a distinct name and icon.
