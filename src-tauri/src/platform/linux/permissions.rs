use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::detect_linux_is_root;
use serde_json::json;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

pub struct PermissionsAudit;

impl AuditCheck for PermissionsAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Permissions
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let is_root = detect_linux_is_root();

        // 1. Check /etc/passwd for unexpected UID 0 accounts
        if let Ok(passwd_content) = fs::read_to_string("/etc/passwd") {
            let uid_zero_accounts = parse_uid_zero_accounts(&passwd_content);
            let extra_uid_zero: Vec<&String> = uid_zero_accounts
                .iter()
                .filter(|u| u.as_str() != "root")
                .collect();

            if !extra_uid_zero.is_empty() {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "PERMISSIONS_EXTRA_UID_ZERO".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Critical,
                    status: FindingStatus::Fail,
                    title: format!(
                        "Non-root account(s) with UID 0 detected: {}",
                        extra_uid_zero
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    description: "An account other than `root` has UID 0 in /etc/passwd, granting full superuser privileges.".to_string(),
                    technical_evidence: format!("UID 0 accounts in /etc/passwd: {}", uid_zero_accounts.join(", ")),
                    potential_impact: "Additional UID 0 accounts bypass standard sudo auditing and weaken root access accountability.".to_string(),
                    recommended_action: "Investigate these accounts immediately and remove or reassign their UID if unauthorized.".to_string(),
                    component: "/etc/passwd".to_string(),
                    requires_elevation: false,
                    params: json!({ "accounts": extra_uid_zero }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "PERMISSIONS_UID_ZERO_OK".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Only `root` holds UID 0".to_string(),
                    description: "No unexpected superuser UID 0 aliases were found in /etc/passwd.".to_string(),
                    technical_evidence: "UID 0 accounts in /etc/passwd: root".to_string(),
                    potential_impact: "Superuser identity is properly isolated to the root account.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "/etc/passwd".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 2. Administrative groups (`sudo`, `wheel`, `adm`)
        let sudo_members = query_group_members("sudo");
        let wheel_members = query_group_members("wheel");
        let mut admin_users = sudo_members.clone();
        for u in wheel_members {
            if !admin_users.contains(&u) {
                admin_users.push(u);
            }
        }

        if admin_users.len() > 2 {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "PERMISSIONS_MANY_ADMIN_USERS".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::Low,
                status: FindingStatus::Warn,
                title: format!(
                    "{} users have administrative (sudo/wheel) privileges",
                    admin_users.len()
                ),
                description: "Multiple local accounts belong to administrative groups capable of elevating to root.".to_string(),
                technical_evidence: format!("sudo/wheel members: {}", admin_users.join(", ")),
                potential_impact: "Compromise of any administrative user account enables full system privilege escalation.".to_string(),
                recommended_action: "Review administrative group membership and remove accounts that do not require sudo access.".to_string(),
                component: "sudo / groups".to_string(),
                requires_elevation: false,
                params: json!({ "users": admin_users }),
            });
        } else {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "PERMISSIONS_ADMIN_USERS_INVENTORY".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: format!(
                    "Administrative group membership: {}",
                    if admin_users.is_empty() {
                        "none".to_string()
                    } else {
                        admin_users.join(", ")
                    }
                ),
                description: "Reviewed members of `sudo` and `wheel` groups.".to_string(),
                technical_evidence: format!(
                    "sudo/wheel members: {}",
                    if admin_users.is_empty() {
                        "(none)".to_string()
                    } else {
                        admin_users.join(", ")
                    }
                ),
                potential_impact: "Administrative privilege scope is limited.".to_string(),
                recommended_action: "Keep administrative membership limited to accounts that actively need it.".to_string(),
                component: "sudo / groups".to_string(),
                requires_elevation: false,
                params: json!({ "users": admin_users }),
            });
        }

        // 3. Root-equivalent container/virtualization groups (`docker`, `lxd`)
        let mut root_equiv_entries = Vec::new();
        for grp in ["docker", "lxd"] {
            let members = query_group_members(grp);
            if !members.is_empty() {
                root_equiv_entries.push(format!("{grp}: {}", members.join(", ")));
            }
        }
        if !root_equiv_entries.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "PERMISSIONS_ROOT_EQUIV_GROUPS".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::Medium,
                status: FindingStatus::Warn,
                title: "User(s) belong to root-equivalent container groups (docker/lxd)".to_string(),
                description: "Membership in the `docker` or `lxd` group allows mounting the host filesystem into a privileged container, which is functionally equivalent to passwordless root access.".to_string(),
                technical_evidence: root_equiv_entries.join("\n"),
                potential_impact: "Any process running under a listed user account can escalate to host root without a sudo password prompt.".to_string(),
                recommended_action: "Only keep accounts in `docker`/`lxd` if actively required; consider rootless Docker/Podman or removing unused group memberships.".to_string(),
                component: "system-groups".to_string(),
                requires_elevation: false,
                params: json!({ "groups": root_equiv_entries }),
            });
        }

        // 4. Sensitive system file permission bits
        let mut perm_issues = Vec::new();
        let mut perm_evidence = Vec::new();

        for (path_str, max_other_bits, max_group_write) in [
            ("/etc/passwd", 0o005_u32, false), // no world-write
            ("/etc/shadow", 0o000_u32, false), // no world access at all
            ("/etc/sudoers", 0o000_u32, false), // no world access, no group write
        ] {
            if let Ok(meta) = fs::metadata(Path::new(path_str)) {
                let mode = meta.permissions().mode() & 0o777;
                perm_evidence.push(format!("{path_str}: mode {mode:04o}"));
                let other_bits = mode & 0o007;
                let group_write = (mode & 0o020) != 0;
                if (other_bits & !max_other_bits) != 0 || (group_write && !max_group_write) {
                    perm_issues.push(format!("{path_str} has overly permissive mode {mode:04o}"));
                }
            }
        }

        if !perm_issues.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "PERMISSIONS_SENSITIVE_FILE_MODE".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: "Overly permissive permissions on sensitive security file(s)".to_string(),
                description: "One or more critical authentication or privilege files grant broader group or world permissions than recommended.".to_string(),
                technical_evidence: format!(
                    "Issues:\n{}\n\nChecked files:\n{}",
                    perm_issues.join("\n"),
                    perm_evidence.join("\n")
                ),
                potential_impact: "Unauthorized local users may be able to read private keys or tamper with authentication configuration.".to_string(),
                recommended_action: "Tighten file modes (e.g., `chmod 640 /etc/shadow`, `chmod 440 /etc/sudoers`).".to_string(),
                component: "filesystem-permissions".to_string(),
                requires_elevation: false,
                params: json!({ "issues": perm_issues }),
            });
        } else if !perm_evidence.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "PERMISSIONS_SENSITIVE_FILES_OK".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "Sensitive system file permissions are properly restricted".to_string(),
                description: "Inspected authentication and privilege files have safe mode bits.".to_string(),
                technical_evidence: perm_evidence.join("\n"),
                potential_impact: "Protects credentials and privilege configuration from unauthorized local access.".to_string(),
                recommended_action: "No action required.".to_string(),
                component: "filesystem-permissions".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        // 4b. SSH & GPG private key hygiene (~/.ssh and ~/.gnupg)
        if let Ok(home) = env::var("HOME") {
            let key_entries = collect_ssh_gpg_permission_entries(Path::new(&home));
            if !key_entries.is_empty() {
                let (broad_paths, checked_lines) = evaluate_ssh_gpg_permissions(&key_entries);
                if !broad_paths.is_empty() {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "LINUX_SSH_GPG_KEY_PERMISSIONS_BROAD".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::High,
                        status: FindingStatus::Fail,
                        title: format!(
                            "Overly broad permissions on {} SSH/GPG key path(s)",
                            broad_paths.len()
                        ),
                        description: "One or more SSH or GPG directories or private key files grant group or world permissions (mode bits in 0077 are set).".to_string(),
                        technical_evidence: format!(
                            "Overly broad paths:\n{}\n\nAll inspected SSH/GPG paths:\n{}",
                            broad_paths.join("\n"),
                            checked_lines.join("\n")
                        ),
                        potential_impact: "Other local users or compromised processes may be able to read or tamper with SSH/GPG private keys, and OpenSSH may refuse to use keys with loose permissions.".to_string(),
                        recommended_action: "Restrict directory and private key modes: `chmod 700 ~/.ssh ~/.gnupg` (for directories that exist) and `chmod 600 ~/.ssh/id_* ~/.ssh/*.pem` (excluding `.pub` files).".to_string(),
                        component: "ssh-gpg-keys".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "paths": broad_paths,
                            "count": broad_paths.len()
                        }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "LINUX_SSH_GPG_KEY_PERMISSIONS_OK".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "SSH and GPG key permissions are properly restricted".to_string(),
                        description: "All inspected SSH/GPG directories and private key files restrict group and world access (0700/0600 or stricter).".to_string(),
                        technical_evidence: checked_lines.join("\n"),
                        potential_impact: "Private SSH and GPG key material is protected from other local users.".to_string(),
                        recommended_action: "No action required.".to_string(),
                        component: "ssh-gpg-keys".to_string(),
                        requires_elevation: false,
                        params: json!({ "checkedCount": checked_lines.len() }),
                    });
                }
            }
        }

        // 5. Inspect /etc/sudoers and /etc/sudoers.d/* when privileged, or disclose limitation
        let mut status = ModuleExecutionStatus::Completed;
        if is_root {
            let (nopasswd_lines, files_checked) = inspect_sudoers_for_nopasswd();
            if !nopasswd_lines.is_empty() {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "PERMISSIONS_SUDOERS_NOPASSWD_FOUND".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: format!(
                        "{} passwordless sudo (NOPASSWD) rule(s) detected",
                        nopasswd_lines.len()
                    ),
                    description: "One or more rules in /etc/sudoers or /etc/sudoers.d/ allow executing elevated commands without a password prompt.".to_string(),
                    technical_evidence: format!(
                        "Inspected {} file(s).\nMatching NOPASSWD directives:\n{}",
                        files_checked,
                        nopasswd_lines.join("\n")
                    ),
                    potential_impact: "Any compromise of a covered user session can run the permitted commands as root without re-authentication.".to_string(),
                    recommended_action: "Review each NOPASSWD entry with `sudo visudo` and remove any rule that is no longer strictly necessary.".to_string(),
                    component: "/etc/sudoers".to_string(),
                    requires_elevation: false,
                    params: json!({ "count": nopasswd_lines.len() }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "PERMISSIONS_SUDOERS_OK".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "No passwordless sudo (NOPASSWD) rules detected".to_string(),
                    description: format!(
                        "Inspected {files_checked} sudoers configuration file(s) with elevated privileges; no active NOPASSWD rules were found."
                    ),
                    technical_evidence: format!(
                        "Inspected {files_checked} sudoers file(s) (/etc/sudoers and /etc/sudoers.d/*): 0 active NOPASSWD lines."
                    ),
                    potential_impact: "Sudo elevation requires password verification.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "/etc/sudoers".to_string(),
                    requires_elevation: false,
                    params: json!({ "filesChecked": files_checked }),
                });
            }
        } else {
            status = ModuleExecutionStatus::Partial;
            limitations.push(
                "Contents of /etc/sudoers and /etc/sudoers.d/ (e.g., NOPASSWD rules) cannot be audited without root privileges.".to_string(),
            );
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "PERMISSIONS_SUDOERS_CONTENT_UNREADABLE".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: "Sudoers rule contents not inspected without root privileges".to_string(),
                description: "/etc/sudoers is protected with 0440 root:root permissions, so checking for NOPASSWD or wildcard sudo rules requires elevated privileges.".to_string(),
                technical_evidence: "Running as standard user; mode of /etc/sudoers was verified, but rule content was not read.".to_string(),
                potential_impact: "Custom passwordless sudo rules cannot be verified automatically in unprivileged mode.".to_string(),
                recommended_action: "Review sudo rules manually with `sudo visudo -c` and `sudo grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d/`.".to_string(),
                component: "/etc/sudoers".to_string(),
                requires_elevation: true,
                params: json!({}),
            });
        }

        ModuleResult {
            module: ModuleId::Permissions,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: "Audited UID 0 accounts, privileged groups, and sensitive file permissions."
                .to_string(),
            limitations,
            findings,
        }
    }
}

fn query_group_members(group_name: &str) -> Vec<String> {
    let Ok(out) = run_readonly_command(AllowedBinary::Getent, &["group", group_name]) else {
        return Vec::new();
    };
    if !out.success() {
        return Vec::new();
    }
    parse_getent_group_members(&out.stdout)
}

pub(crate) fn parse_getent_group_members(line: &str) -> Vec<String> {
    let Some(first_line) = line.lines().next() else {
        return Vec::new();
    };
    let parts: Vec<&str> = first_line.trim().split(':').collect();
    if parts.len() < 4 || parts[3].trim().is_empty() {
        return Vec::new();
    }
    parts[3]
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn parse_uid_zero_accounts(passwd_content: &str) -> Vec<String> {
    let mut accounts = Vec::new();
    for line in passwd_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() >= 3 && cols[2] == "0" {
            accounts.push(cols[0].to_string());
        }
    }
    accounts
}

fn inspect_sudoers_for_nopasswd() -> (Vec<String>, usize) {
    let mut matches = Vec::new();
    let mut files_checked = 0_usize;

    let mut files: Vec<PathBuf> = vec![PathBuf::from("/etc/sudoers")];
    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        let mut extras: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.ends_with('~') || n.contains('.'))
                        .unwrap_or(true)
            })
            .collect();
        extras.sort();
        files.extend(extras);
    }

    for path in files {
        if let Ok(content) = fs::read_to_string(&path) {
            files_checked += 1;
            let label = path.display().to_string();
            matches.extend(find_nopasswd_lines(&content, &label));
        }
    }

    (matches, files_checked)
}

pub(crate) fn find_nopasswd_lines(content: &str, source: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains("NOPASSWD:") || line.contains("NOPASSWD ") {
            found.push(format!("{source}:{}: {line}", idx + 1));
        }
    }
    found
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyPermissionEntry {
    pub path: String,
    pub mode: u32,
    pub is_dir: bool,
}

pub(crate) fn is_ssh_private_key_filename(name: &str) -> bool {
    if name.ends_with(".pub")
        || name == "config"
        || name.starts_with("known_hosts")
        || name.starts_with("authorized_keys")
    {
        return false;
    }
    name.starts_with("id_") || name.ends_with(".pem")
}

fn collect_ssh_gpg_permission_entries(home: &Path) -> Vec<KeyPermissionEntry> {
    let mut entries = Vec::new();

    let ssh_dir = home.join(".ssh");
    if ssh_dir.is_dir() {
        if let Ok(meta) = fs::metadata(&ssh_dir) {
            entries.push(KeyPermissionEntry {
                path: ssh_dir.display().to_string(),
                mode: meta.permissions().mode() & 0o777,
                is_dir: true,
            });
        }
        if let Ok(read_dir) = fs::read_dir(&ssh_dir) {
            let mut key_paths: Vec<PathBuf> = read_dir
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .map(is_ssh_private_key_filename)
                            .unwrap_or(false)
                })
                .collect();
            key_paths.sort();

            for path in key_paths {
                if let Ok(meta) = fs::metadata(&path) {
                    entries.push(KeyPermissionEntry {
                        path: path.display().to_string(),
                        mode: meta.permissions().mode() & 0o777,
                        is_dir: false,
                    });
                }
            }
        }
    }

    let gnupg_dir = home.join(".gnupg");
    if gnupg_dir.is_dir() {
        if let Ok(meta) = fs::metadata(&gnupg_dir) {
            entries.push(KeyPermissionEntry {
                path: gnupg_dir.display().to_string(),
                mode: meta.permissions().mode() & 0o777,
                is_dir: true,
            });
        }
    }

    entries
}

pub(crate) fn evaluate_ssh_gpg_permissions(
    entries: &[KeyPermissionEntry],
) -> (Vec<String>, Vec<String>) {
    let mut broad = Vec::new();
    let mut checked = Vec::new();

    for entry in entries {
        let mode = entry.mode & 0o777;
        checked.push(format!("{}: mode {mode:04o}", entry.path));
        if (mode & 0o077) != 0 {
            let expected = if entry.is_dir { "0700" } else { "0600" };
            broad.push(format!(
                "{} (mode {mode:04o}, expected {expected})",
                entry.path
            ));
        }
    }

    (broad, checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_getent_group_members() {
        assert_eq!(
            parse_getent_group_members("sudo:x:27:alice,bob\n"),
            vec!["alice", "bob"]
        );
        assert!(parse_getent_group_members("docker:x:998:\n").is_empty());
    }

    #[test]
    fn detects_extra_uid_zero_accounts() {
        let sample = "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/sh\nuser:x:1000:1000::/home/user:/bin/bash\n";
        assert_eq!(parse_uid_zero_accounts(sample), vec!["root", "backdoor"]);
    }

    #[test]
    fn detects_nopasswd_rules_and_ignores_comments() {
        let sample = "# %sudo ALL=(ALL) NOPASSWD: ALL\nalice ALL=(ALL) NOPASSWD: /usr/bin/systemctl\nbob ALL=(ALL) ALL\n";
        let hits = find_nopasswd_lines(sample, "/etc/sudoers.d/custom");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("alice"));
    }

    #[test]
    fn classifies_ssh_private_key_filenames_accurately() {
        assert!(is_ssh_private_key_filename("id_ed25519"));
        assert!(is_ssh_private_key_filename("id_rsa"));
        assert!(is_ssh_private_key_filename("prod.pem"));
        assert!(!is_ssh_private_key_filename("id_ed25519.pub"));
        assert!(!is_ssh_private_key_filename("config"));
        assert!(!is_ssh_private_key_filename("known_hosts"));
        assert!(!is_ssh_private_key_filename("known_hosts.old"));
        assert!(!is_ssh_private_key_filename("authorized_keys"));
        assert!(!is_ssh_private_key_filename("authorized_keys2"));
    }

    #[test]
    fn flags_broad_ssh_and_gpg_key_permissions() {
        let entries = vec![
            KeyPermissionEntry {
                path: "/home/alice/.ssh".to_string(),
                mode: 0o755,
                is_dir: true,
            },
            KeyPermissionEntry {
                path: "/home/alice/.ssh/id_ed25519".to_string(),
                mode: 0o600,
                is_dir: false,
            },
            KeyPermissionEntry {
                path: "/home/alice/.ssh/deploy.pem".to_string(),
                mode: 0o644,
                is_dir: false,
            },
            KeyPermissionEntry {
                path: "/home/alice/.gnupg".to_string(),
                mode: 0o700,
                is_dir: true,
            },
        ];

        let (broad, checked) = evaluate_ssh_gpg_permissions(&entries);
        assert_eq!(checked.len(), 4);
        assert_eq!(broad.len(), 2);
        assert!(broad[0].contains("/home/alice/.ssh") && broad[0].contains("0755"));
        assert!(broad[1].contains("/home/alice/.ssh/deploy.pem") && broad[1].contains("0644"));
    }

    #[test]
    fn accepts_strict_ssh_and_gpg_key_permissions() {
        let entries = vec![
            KeyPermissionEntry {
                path: "/home/alice/.ssh".to_string(),
                mode: 0o700,
                is_dir: true,
            },
            KeyPermissionEntry {
                path: "/home/alice/.ssh/id_rsa".to_string(),
                mode: 0o600,
                is_dir: false,
            },
            KeyPermissionEntry {
                path: "/home/alice/.gnupg".to_string(),
                mode: 0o700,
                is_dir: true,
            },
        ];

        let (broad, checked) = evaluate_ssh_gpg_permissions(&entries);
        assert!(broad.is_empty());
        assert_eq!(checked.len(), 3);
    }
}
