# Contributing to Byakko Sentinel

Thank you for helping make **Byakko Sentinel** safer, cleaner, and more accurate across Linux, Windows, and Android / Android TV.

## Non-Negotiable Invariants

Before opening a pull request, make sure your changes preserve every core invariant of the project:

1. **Strictly Read-Only Auditing**: Security checks must **never** modify OS settings, install packages, mutate host state, or apply automatic "fixes".
2. **100% Local-First & Zero Telemetry**: Never add analytics, crash-reporting endpoints, tracking beacons, or background network calls. Network access is strictly limited to opt-in update checks (`latest.json` on GitHub Releases).
3. **Zero `unsafe` Rust**: `src-tauri/` must contain **`0` `unsafe` blocks** and pass `cargo clippy --all-targets -- -D warnings`.
4. **Strict TypeScript**: `src/` must compile cleanly with `npx tsc --noEmit` (`strict: true`, `noUncheckedIndexedAccess: true`).
5. **100% EN / RU Localization Parity**: Every new UI key added to `src/shared/i18n/locales/en.json` must also be added to `src/shared/i18n/locales/ru.json` (and new audit rules must include Russian translations in `src/shared/i18n/findingLocalizer*.ts`).
6. **Evidence & Log Privacy**: Never mutate `technical_evidence` after capture, and never log passwords, private keys, tokens, or `/etc/shadow` contents in `diagnostics.log` (`0600` on Unix).

## Local Development Setup

### Prerequisites (Ubuntu / Debian Linux)

- Rust toolchain (`rustc`, `cargo`)
- Node.js 20+ and `npm`
- Tauri 2 system libraries: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`, `build-essential`

### Run & Verify Locally

```bash
# 1. Install frontend dependencies
npm install

# 2. Type-check and build frontend
npx tsc --noEmit && npm run build

# 3. Run Rust unit & integration tests
cargo test --manifest-path src-tauri/Cargo.toml

# 4. Run Clippy with warnings denied
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings

# 5. Launch in development mode
npm run tauri dev
```

## Pull Request Guidelines

- Keep PRs focused on a single bug fix, audit rule, or platform improvement.
- Add unit tests for every new parser, OS detection rule, or edge case.
- Verify EN/RU key parity before pushing.
- For security vulnerabilities in Byakko Sentinel itself, please follow [SECURITY.md](./SECURITY.md) instead of opening a public issue.

## License & Brand

By submitting a contribution, you agree that your source code contribution is licensed under the **GNU General Public License v3.0 (GPLv3)** ([LICENSE](./LICENSE)). Brand assets (the **Byakko Sentinel** name and **Arctic Fox** artwork) remain All Rights Reserved by the author.
