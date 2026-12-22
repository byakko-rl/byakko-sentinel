# Architecture — Byakko Sentinel

## High-Level Design

Byakko Sentinel separates presentation, IPC validation, audit orchestration, OS-specific inspection, local persistence, and report generation into distinct modules.

```text
Frontend (React 19 + TypeScript + Tailwind CSS)
  ├── app/Layout.tsx          # Desktop shell, sidebar navigation, locale switcher
  ├── features/               # Dashboard, Security Audit, Findings, Reports, Settings
  └── shared/                 # Typed Tauri IPC API, i18n (en default + ru), UI primitives
          │
          ▼ Tauri IPC (validated commands, minimal capabilities)
Rust Backend (src-tauri/src/)
  ├── commands/               # Thin IPC command handlers + input validation
  ├── models/                 # Strongly typed DTOs shared across engine, storage, reports
  ├── engine/                 # Cross-platform AuditCheck / PlatformProvider traits,
  │                           # safe command execution, audit runner, transparent scoring
  ├── platform/               # OS detection and platform-specific read-only modules
  │   └── linux/              # Ubuntu/Debian implementation (Phase 3)
  ├── storage/                # Local SQLite (bundled rusqlite), versioned migrations, 0600 perms
  └── reporting/              # Audit diff engine, JSON & standalone HTML exporters (Phase 5)
```

## Cross-Platform Strategy

Platform-specific logic is isolated behind `engine::traits::AuditCheck` and `engine::traits::PlatformProvider` and gated via `#[cfg(target_os = ...)]`. This allows adding support sequentially without rewriting the UI, storage schema, scoring model, or reporting layer:

1. **Stage 1 (MVP)**: Ubuntu / Debian-based Linux.
2. **Stage 2**: Other Linux distributions (Fedora/RHEL, Arch, openSUSE).
3. **Stage 3**: Windows 10/11.
4. **Stage 4**: Android (Tauri Mobile / Android-appropriate security posture checks).

## Local Storage (SQLite)

- Located in the user's standard XDG app data directory (`sentinel.db`).
- Directory permissions: `0700` (Unix); database file permissions: `0600` (Unix).
- WAL mode and `PRAGMA foreign_keys = ON` enabled on open.
- Versioned schema managed by `storage/migrations.rs`:
  - `schema_migrations`
  - `audit_runs`
  - `module_results`
  - `findings`
  - `report_exports`
  - `preferences`

## Localization Strategy

- English (`en`) is the default locale.
- Russian (`ru`) is included as a secondary locale.
- Preferences are persisted locally in SQLite and applied immediately across the UI.
- Audit findings store both stable `rule_id` + structured `params` and descriptive fields so historical audits and exported reports remain consistent across locale switches.
