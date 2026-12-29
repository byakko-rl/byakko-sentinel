## Summary

Describe what this pull request changes and why.

## Related Issue

Closes #(issue)

## Verification Checklist

Please confirm all applicable invariants before requesting review:

- [ ] **Strictly Read-Only**: No security check modifies host OS configuration, installs packages, or runs automatic remediation.
- [ ] **Local-First & Privacy**: No telemetry, analytics, cloud calls, or secrets/passwords written to `diagnostics.log`.
- [ ] **Frontend Checks**: `npx tsc --noEmit && npm run build` passes with zero errors.
- [ ] **Rust Tests**: `cargo test --manifest-path src-tauri/Cargo.toml` passes (new parsers/rules include unit tests).
- [ ] **Rust Safety & Lint**: `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings` passes and `src-tauri/` contains `0` `unsafe` blocks.
- [ ] **EN / RU Localization Parity**: All UI keys in `src/shared/i18n/locales/en.json` and `ru.json` match 100% (and new audit rules are localized in `src/shared/i18n/findingLocalizer*.ts`).
