# Roadmap — Byakko Sentinel

## MVP Phases (Ubuntu / Debian Linux)

- [x] **Phase 1 — Architecture**: Environment inspection, security model, modular architecture, unprivileged constraints analysis.
- [x] **Phase 2 — Foundation**: Tauri 2 + React + TypeScript + Tailwind setup, design system, navigation, EN (default) + RU localization, local SQLite storage with migrations and unit tests.
- [x] **Phase 3 — Security Engine**: Safe command runner, full Linux system detection, 7 real read-only audit modules (Firewall, Updates, SSH, Network Exposure, Startup, User Permissions, System Security Config), risk classification, transparent scoring, and unit/integration tests.
- [x] **Phase 4 — Dashboard & Audit UI**: Connect UI to live audit engine, real-time execution progress, detailed findings inspector with evidence & recommendations, transparent score breakdown.
- [ ] **Phase 5 — Reports & History**: Audit history browser, side-by-side audit comparison (diff), JSON and standalone XSS-safe HTML export.
- [ ] **Phase 6 — Quality Assurance & Packaging**: Full test suite, permission & command safety audit, end-to-end verification, distributable Ubuntu `.deb` package.

## Post-MVP Platform Expansion (Sequential)

1. **Other Linux Distributions**: Fedora/RHEL (`dnf`, `firewalld`, SELinux), Arch Linux (`pacman`), openSUSE (`zypper`).
2. **Windows 10 / 11**: Windows Defender Firewall, Windows Update status, OpenSSH Server, listening ports, startup registry/tasks, Administrator group membership, BitLocker / UAC posture.
3. **Android**: Mobile-adapted local device posture auditing (OS patch level, security settings, permissions, network exposure) via Tauri Mobile.
4. **Additional Languages**: Expand localization dictionaries based on demand and maintenance value.
5. **Opt-in Guided Remediation (Future)**: Explicit per-action user confirmation and command preview—never automatic.
