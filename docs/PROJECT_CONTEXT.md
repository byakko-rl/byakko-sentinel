# Byakko Sentinel — Project Context & Engineering Handover

> Quick-start context file for new agent sessions. Current release: **v0.5.0** (Ubuntu Linux & Windows 10/11 desktop).

## 1. User Preferences & Communication Rules
- **Always communicate with the user in Russian.**
- **Default app UI language**: **English (`en`)**, with **Russian (`ru`)** switcher (`243` keys, 100% parity in `src/shared/i18n/locales/en.json` & `ru.json` + dynamic finding localization in `src/shared/i18n/findingLocalizer.ts`).
- **Safety invariants (strict)**:
  - Never install system packages or modify host OS settings without explicit user permission.
  - All security audit checks are **strictly read-only** (never auto-remediate or mutate system state).
  - Never print, log, or commit the updater signing private key (`~/.config/byakko-sentinel/updater.key`, `chmod 0600`).
- **Cross-platform roadmap (sequential, do not overengineer ahead)**:
  1. Ubuntu Linux (current, `v0.4.0`)
  2. Other Linux distributions
  3. Windows 10/11
  4. Android

---

## 2. Tech Stack & Repository Layout
- **Repo path**: `/home/byakkowf/.gemini/antigravity/scratch/byakko-sentinel`
- **GitHub private repo**: `https://github.com/byakko-rl/byakko-sentinel` (local commits await `git push origin main` with user's local git credentials).
- **Stack**: Tauri 2 + React 19 + TypeScript (strict, `noUncheckedIndexedAccess`) + Tailwind CSS v4 + Rust (`rusqlite` bundled SQLite, `0600` file permissions).
- **Signing & Auto-Update**: Opt-in signed `tauri-plugin-updater` + `.github/workflows/release.yml`.

### Key Directories
- `src/app/Layout.tsx` — `46px` top bar (`☰` toggle + breadcrumb + `Deep Audit (Root)` + `Run Full Audit`) + expandable left navigation rail (`56px` icon-only default ↔ `204px` expanded with labels; **4 sections**: Dashboard, Security Audit, Reports & History, Settings).
- `src/features/dashboard/DashboardPage.tsx` — Overview: 4-cell horizontal telemetry ribbon + Master-Detail split (`1fr / 370px`) with inline findings filters (`Priority` / `All`, search, severity, module, reset), `2×4` hairline module matrix (click filters findings), and uniform 4-box right Finding Inspector (Description, Potential Impact, Technical Evidence + Copy, Recommended Action).
- `src/features/audit/AuditPage.tsx` — Hairline list of all 8 read-only modules with checkboxes, per-module/selected run, limitations, and expandable findings.
- `src/features/reports/ReportsPage.tsx` — Audit History, Audit Diff Comparison, JSON/HTML Export Log (XSS-safe HTML export).
- `src/features/settings/SettingsPage.tsx` — 2-column architectural form: Appearance & Theme (Light/Dark + 4 Byakko palettes persisted to SQLite), Localization, SQLite Storage (`NumberStepper` with wheel-lock + Browse folder), Updates, Elevated Root Audit (`pkexec`), Privacy Guarantees.
- `src/shared/ui/` — Theme-aware WebKitGTK controls (`DarkSelect`, `DarkSwitch`, wheel-locked `NumberStepper`, `InlineCodeText`), `ElevatedAuditModal.tsx`, `Primitives.tsx`, `FindingCard.tsx`, `auditHelpers.ts`.
- `src-tauri/src/platform/linux/` — **8 read-only Linux audit modules**:
  1. `firewall.rs` (UFW + `/sys/class/net` VPN detection e.g. `tun0` with warning that enabling UFW without VPN rules may break VPN)
  2. `updates.rs` (APT cache & security origins, unattended-upgrades)
  3. `ssh.rs` (`sshd` status & OpenSSH first-match-wins config parsing)
  4. `network.rs` (`ss -tuln`/`-tulnp` loopback vs exposed classification)
  5. `startup.rs` (enabled `systemd` units & XDG autostart entries)
  6. `permissions.rs` (admin groups, UID 0, sensitive files, root `/etc/sudoers` `NOPASSWD`)
  7. `security_config.rs` (OS release, AppArmor/LSM, 7 `sysctl` hardening checks, LUKS2)
  8. `applications.rs` (APT `.list`/DEB822 `.sources`, Snap `classic`/`devmode`, Flatpak broad permissions)
- `src-tauri/src/engine/privileged.rs` — One-shot `pkexec` `--privileged-probe` allowlisted read-only runner (editable/copyable shell preview in UI; arbitrary text never passed to shell).
- `src-tauri/src/storage/repository.rs` — SQLite key-value `preferences` table (`language`, `auto_expand_evidence`, `history_retention_days`, `auto_check_updates`, `theme_concept`, `theme_mode`), audit runs, report exports.

---

## 3. Build, Test & Release Commands

### Dev Mode
```bash
cd /home/byakkowf/.gemini/antigravity/scratch/byakko-sentinel
npm run tauri dev
```

### Verification Suite
```bash
cd /home/byakkowf/.gemini/antigravity/scratch/byakko-sentinel
npx tsc --noEmit && npm run build
cd src-tauri && cargo test && cargo clippy --all-targets -- -D warnings
```

### Signed `.deb` Release Build
```bash
cd /home/byakkowf/.gemini/antigravity/scratch/byakko-sentinel
TAURI_SIGNING_PRIVATE_KEY="$(cat "$HOME/.config/byakko-sentinel/updater.key")" \
TAURI_SIGNING_PRIVATE_KEY_PASSWORD="" \
npm run tauri build -- --bundles deb
```
Output: `src-tauri/target/release/bundle/deb/Byakko Sentinel_<version>_amd64.deb` (+ `.deb.sig`).
