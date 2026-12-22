# Security Model — Byakko Sentinel

## Safety Invariants

Byakko Sentinel is designed to run safely on real production and personal systems:

1. **Strictly Read-Only Audits**: No audit module may alter firewall rules, SSH configuration, systemd units, package state, or user permissions.
2. **No Shell Execution**: External inspection tools are never invoked through `sh -c` or interpolated shell strings. Commands use `std::process::Command` with allowlisted absolute binary paths, validated static arguments, forced `LC_ALL=C`/`LANG=C`, strict timeouts, and stdout/stderr size caps.
3. **Least Privilege**: The application runs as a standard unprivileged user and never requests `root` automatically.
4. **Transparent Inconclusiveness**: When a check requires elevated privileges (for example, live `ufw status`, `nft` rulesets, process ownership of `root` listening sockets in `ss -tulnp`, or `/etc/sudoers` contents), the check is reported as `Partial` or `Inconclusive` with explicit explanation—never as "secure".
5. **Local-Only Data Handling**: Audit history and findings stay exclusively in local SQLite (`0700` directory, `0600` file on Unix). No telemetry, analytics, or external network requests exist.
6. **Strict Frontend Boundaries**:
   - Content Security Policy (CSP) restricts scripts and connections to `'self'` and Tauri IPC.
   - Tauri capabilities (`src-tauri/capabilities/default.json`) grant only `core:default` and `dialog:allow-save`. File writing during report export is handled exclusively by the Rust backend.
   - HTML report generation escapes all system-derived strings to prevent XSS from crafted hostnames, process names, or `.desktop` entries.

## Known Unprivileged Limitations (Ubuntu Linux)

| Module | Behavior Without Root |
|---|---|
| Firewall | Reads `/etc/ufw/ufw.conf` and detects installed tools; live kernel rulesets (`/etc/ufw/user.rules`, `ufw status`, `nft`) require elevated privileges and are marked `Partial` when UFW is enabled. |
| System Updates | Reads pending counts from local APT cache (`/usr/lib/update-notifier/apt-check`) without running `apt update`; reports the cache timestamp transparently. |
| SSH Security | Inspects service state and readable `/etc/ssh/sshd_config` + `sshd_config.d/*.conf`; unreadable files are flagged `Inconclusive`. |
| Network Exposure | Lists all listening TCP/UDP sockets and bind addresses via `ss -tulnp`; process names owned by `root` are omitted by the kernel without `CAP_NET_ADMIN`/`CAP_SYS_PTRACE`. |
| User Permissions | Checks group memberships and file mode bits on `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`; `/etc/sudoers` content is not readable without root. |
