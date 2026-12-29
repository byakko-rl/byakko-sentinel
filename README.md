# BYAKKO SENTINEL

> **Understand. Detect. Protect.**

Byakko Sentinel is a local-first, privacy-respecting desktop cybersecurity auditing application built with **Tauri 2**, **React**, **TypeScript**, **Rust**, **SQLite**, and **Tailwind CSS**.

## Core Principles

- **Security First**: Strictly read-only security checks; never modifies host configuration automatically.
- **Privacy First**: 100% local execution and local SQLite storage; no accounts, telemetry, or cloud APIs.
- **Evidence-Based**: Every security finding is backed by verifiable system evidence; unavailable or privilege-gated checks are reported transparently rather than assumed secure.
- **Cross-Platform**: Native local-first auditing for **Ubuntu / Debian Linux**, **Windows 10/11**, and **Android / Android TV**.

## Localization

- **Default language**: English (`en`).
- **Additional language**: Russian (`ru`), switchable live from the top bar or Settings.
- Extensible JSON locale structure for adding additional languages when needed.

## Development Prerequisites (Ubuntu Linux)

- Rust toolchain (`rustc`, `cargo`)
- Node.js 20+ and `npm`
- System libraries for Tauri 2: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`, `build-essential`

## Build & Run

```bash
# Install frontend dependencies (includes local @tauri-apps/cli)
npm install

# Type-check and build frontend
npm run build

# Run Rust unit and integration tests
cargo test --manifest-path src-tauri/Cargo.toml

# Run desktop app in development mode
npm run tauri dev

# Build Ubuntu .deb package
npm run tauri build
```

## Project Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Modular architecture, IPC boundaries, and storage schema.
- [SECURITY.md](./SECURITY.md) — Threat model, command execution safety rules, and privilege boundaries.
- [CHANGELOG.md](./CHANGELOG.md) — Version history by development phase.

## License & Brand Notice

- **Source Code**: Licensed under the **GNU General Public License v3.0 (GPLv3)** — see [LICENSE](./LICENSE). Anyone is free to inspect, audit, build, and redistribute the source code under GPLv3 terms.
- **Brand & Artwork**: The **Byakko Sentinel** name, brand identity, and the **Arctic Fox** emblem/icon artwork (`src-tauri/icons/*`, Android launcher/TV banner graphics) are **All Rights Reserved** by the author and are **not** licensed under GPLv3. Third-party forks and redistributions must use a distinct name and icon.
