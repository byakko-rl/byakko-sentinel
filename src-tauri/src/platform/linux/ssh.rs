use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

pub struct SshAudit;

impl AuditCheck for SshAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Ssh
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        let sshd_installed = AllowedBinary::Sshd.is_available();
        let service_state = detect_ssh_service_state();
        let main_config_path = Path::new("/etc/ssh/sshd_config");

        if !sshd_installed && !service_state.active && !main_config_path.exists() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SSH_NOT_INSTALLED".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "OpenSSH server is not installed".to_string(),
                description: "No SSH server binary (/usr/sbin/sshd), active SSH service, or /etc/ssh/sshd_config was found on this host.".to_string(),
                technical_evidence: format!(
                    "sshd binary: absent\nssh/sshd service: active={}, enabled={}\n/etc/ssh/sshd_config: absent",
                    service_state.active, service_state.enabled
                ),
                potential_impact: "Remote SSH login attack surface is not present on this machine.".to_string(),
                recommended_action: "No action required unless you intentionally need remote SSH access.".to_string(),
                component: "openssh-server".to_string(),
                requires_elevation: false,
                params: json!({}),
            });

            return ModuleResult {
                module: ModuleId::Ssh,
                status: ModuleExecutionStatus::Completed,
                duration_ms: timer.elapsed().as_millis() as u64,
                summary: "OpenSSH server is not installed.".to_string(),
                limitations,
                findings,
            };
        }

        // Parse /etc/ssh/sshd_config and any /etc/ssh/sshd_config.d/*.conf using OpenSSH first-match-wins.
        let mut config_map: HashMap<String, (String, String)> = HashMap::new();
        let mut unreadable_files: Vec<String> = Vec::new();
        let mut read_files: Vec<String> = Vec::new();

        let mut files_to_read: Vec<PathBuf> = Vec::new();
        // Ubuntu default sshd_config includes /etc/ssh/sshd_config.d/*.conf at the top, so we read
        // main config and expand Include directives in order.
        if main_config_path.exists() {
            files_to_read.push(main_config_path.to_path_buf());
        }

        match load_sshd_config_with_includes(&files_to_read) {
            Ok((parsed, loaded, failed)) => {
                config_map = parsed;
                read_files = loaded;
                unreadable_files = failed;
            }
            Err(err) => {
                unreadable_files.push(format!("/etc/ssh/sshd_config ({err})"));
            }
        }

        let mut status = ModuleExecutionStatus::Completed;

        if !unreadable_files.is_empty() {
            status = ModuleExecutionStatus::Partial;
            limitations.push(format!(
                "Some SSH configuration files could not be read with current permissions: {}",
                unreadable_files.join(", ")
            ));
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SSH_CONFIG_PARTIALLY_UNREADABLE".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: "One or more SSH configuration files were unreadable".to_string(),
                description: "Restricted permissions prevented inspecting all SSH configuration files.".to_string(),
                technical_evidence: format!(
                    "Readable files: {}\nUnreadable files: {}",
                    if read_files.is_empty() { "none".to_string() } else { read_files.join(", ") },
                    unreadable_files.join(", ")
                ),
                potential_impact: "Overrides in unreadable configuration files could alter effective SSH security settings.".to_string(),
                recommended_action: "Verify effective SSH settings manually with `sudo sshd -T`.".to_string(),
                component: "openssh-server".to_string(),
                requires_elevation: true,
                params: json!({ "unreadable": unreadable_files }),
            });
        }

        if read_files.is_empty() {
            return ModuleResult {
                module: ModuleId::Ssh,
                status: ModuleExecutionStatus::Partial,
                duration_ms: timer.elapsed().as_millis() as u64,
                summary: "SSH server detected, but configuration could not be read.".to_string(),
                limitations,
                findings,
            };
        }

        let service_evidence = format!(
            "sshd installed: {}\nservice ({}): active={}, enabled={}\nInspected files: {}",
            sshd_installed,
            service_state.unit_name,
            service_state.active,
            service_state.enabled,
            read_files.join(", ")
        );

        // 1. PermitRootLogin (OpenSSH default on modern Ubuntu is prohibit-password)
        let (root_val, root_src) = config_map
            .get("permitrootlogin")
            .map(|(v, s)| (v.to_lowercase(), s.clone()))
            .unwrap_or_else(|| ("prohibit-password (OpenSSH default)".to_string(), "default".to_string()));

        if root_val == "yes" {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SSH_PERMIT_ROOT_LOGIN_YES".to_string(),
                module: ModuleId::Ssh,
                severity: if service_state.active { Severity::Critical } else { Severity::High },
                status: FindingStatus::Fail,
                title: "SSH permits direct root login with passwords".to_string(),
                description: "PermitRootLogin is explicitly set to `yes`, allowing direct authentication as root over SSH.".to_string(),
                technical_evidence: format!("{service_evidence}\nPermitRootLogin = {root_val} (from {root_src})"),
                potential_impact: "Greatly increases risk of brute-force or credential-stuffing compromise directly into the root account.".to_string(),
                recommended_action: "Set `PermitRootLogin no` in /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd after verifying non-root sudo access.".to_string(),
                component: "openssh-server".to_string(),
                requires_elevation: false,
                params: json!({ "value": root_val, "source": root_src, "active": service_state.active }),
            });
        } else {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SSH_PERMIT_ROOT_LOGIN_RESTRICTED".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "Direct root password login over SSH is disabled".to_string(),
                description: format!("Effective PermitRootLogin setting is `{root_val}`."),
                technical_evidence: format!("{service_evidence}\nPermitRootLogin = {root_val} (from {root_src})"),
                potential_impact: "Direct password-based login as root over SSH is blocked.".to_string(),
                recommended_action: "Keep PermitRootLogin set to `no` or `prohibit-password`.".to_string(),
                component: "openssh-server".to_string(),
                requires_elevation: false,
                params: json!({ "value": root_val, "source": root_src }),
            });
        }

        // 2. PasswordAuthentication (OpenSSH default is yes)
        let (pw_val, pw_src) = config_map
            .get("passwordauthentication")
            .map(|(v, s)| (v.to_lowercase(), s.clone()))
            .unwrap_or_else(|| ("yes".to_string(), "OpenSSH default".to_string()));

        if pw_val == "yes" {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SSH_PASSWORD_AUTH_ENABLED".to_string(),
                module: ModuleId::Ssh,
                severity: if service_state.active { Severity::Medium } else { Severity::Low },
                status: FindingStatus::Warn,
                title: "SSH password authentication is enabled".to_string(),
                description: "PasswordAuthentication is enabled, allowing login via account passwords rather than strictly SSH keys.".to_string(),
                technical_evidence: format!("{service_evidence}\nPasswordAuthentication = {pw_val} (from {pw_src})"),
                potential_impact: "Exposes the SSH service to automated password-guessing attacks if reachable over a network.".to_string(),
                recommended_action: "Configure SSH key-based authentication, verify key login works, then set `PasswordAuthentication no`.".to_string(),
                component: "openssh-server".to_string(),
                requires_elevation: false,
                params: json!({ "value": pw_val, "source": pw_src, "active": service_state.active }),
            });
        } else {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SSH_PASSWORD_AUTH_DISABLED".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "SSH password authentication is disabled".to_string(),
                description: "SSH is configured to reject password authentication in favor of stronger methods (e.g., public key).".to_string(),
                technical_evidence: format!("{service_evidence}\nPasswordAuthentication = {pw_val} (from {pw_src})"),
                potential_impact: "Eliminates password brute-force attacks against SSH.".to_string(),
                recommended_action: "No action required.".to_string(),
                component: "openssh-server".to_string(),
                requires_elevation: false,
                params: json!({ "value": pw_val, "source": pw_src }),
            });
        }

        // 3. PermitEmptyPasswords
        if let Some((val, src)) = config_map.get("permitemptypasswords") {
            if val.eq_ignore_ascii_case("yes") {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "SSH_PERMIT_EMPTY_PASSWORDS".to_string(),
                    module: ModuleId::Ssh,
                    severity: Severity::Critical,
                    status: FindingStatus::Fail,
                    title: "SSH permits empty passwords".to_string(),
                    description: "PermitEmptyPasswords is set to `yes`.".to_string(),
                    technical_evidence: format!("{service_evidence}\nPermitEmptyPasswords = {val} (from {src})"),
                    potential_impact: "Accounts without a password could be accessed remotely without credentials.".to_string(),
                    recommended_action: "Set `PermitEmptyPasswords no` immediately and reload sshd.".to_string(),
                    component: "openssh-server".to_string(),
                    requires_elevation: false,
                    params: json!({ "source": src }),
                });
            }
        }

        // 4. X11Forwarding
        if let Some((val, src)) = config_map.get("x11forwarding") {
            if val.eq_ignore_ascii_case("yes") && service_state.active {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "SSH_X11_FORWARDING_ENABLED".to_string(),
                    module: ModuleId::Ssh,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "SSH X11 forwarding is enabled".to_string(),
                    description: "X11Forwarding is enabled on an active SSH server.".to_string(),
                    technical_evidence: format!("{service_evidence}\nX11Forwarding = {val} (from {src})"),
                    potential_impact: "Slightly increases local graphical session attack surface when forwarding untrusted X11 apps.".to_string(),
                    recommended_action: "Set `X11Forwarding no` if remote GUI forwarding is not needed.".to_string(),
                    component: "openssh-server".to_string(),
                    requires_elevation: false,
                    params: json!({ "source": src }),
                });
            }
        }

        ModuleResult {
            module: ModuleId::Ssh,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!(
                "SSH service active={}, inspected {} config file(s).",
                service_state.active,
                read_files.len()
            ),
            limitations,
            findings,
        }
    }
}

struct SshServiceState {
    unit_name: String,
    active: bool,
    enabled: String,
}

fn detect_ssh_service_state() -> SshServiceState {
    for unit in ["ssh.service", "sshd.service"] {
        let active_out = run_readonly_command(AllowedBinary::Systemctl, &["is-active", unit]).ok();
        let enabled_out = run_readonly_command(AllowedBinary::Systemctl, &["is-enabled", unit]).ok();

        let active_str = active_out
            .as_ref()
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_default();
        let enabled_str = enabled_out
            .as_ref()
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_default();

        if active_str == "active" || enabled_str == "enabled" || enabled_str == "disabled" {
            return SshServiceState {
                unit_name: unit.to_string(),
                active: active_str == "active",
                enabled: if enabled_str.is_empty() {
                    "unknown".to_string()
                } else {
                    enabled_str
                },
            };
        }
    }

    SshServiceState {
        unit_name: "ssh.service".to_string(),
        active: false,
        enabled: "not-found".to_string(),
    }
}

type SshConfigMap = HashMap<String, (String, String)>;
type LoadedSshConfig = (SshConfigMap, Vec<String>, Vec<String>);

fn load_sshd_config_with_includes(paths: &[PathBuf]) -> Result<LoadedSshConfig, std::io::Error> {
    let mut map: HashMap<String, (String, String)> = HashMap::new();
    let mut loaded = Vec::new();
    let mut unreadable = Vec::new();

    for path in paths {
        let content = fs::read_to_string(path)?;
        let label = path.display().to_string();
        loaded.push(label.clone());
        parse_sshd_config_text(&content, &label, &mut map, &mut loaded, &mut unreadable, 0);
    }

    Ok((map, loaded, unreadable))
}

pub(crate) fn parse_sshd_config_text(
    content: &str,
    source: &str,
    map: &mut HashMap<String, (String, String)>,
    loaded: &mut Vec<String>,
    unreadable: &mut Vec<String>,
    depth: u8,
) {
    if depth > 4 {
        return;
    }

    let mut in_match_block = false;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Strip inline comments only outside quotes (simple split for standard directives)
        let effective = line.split('#').next().unwrap_or("").trim();
        if effective.is_empty() {
            continue;
        }

        let mut parts = effective.split_whitespace();
        let Some(raw_key) = parts.next() else {
            continue;
        };
        let key = raw_key.to_lowercase();
        let value = parts.collect::<Vec<_>>().join(" ");
        if value.is_empty() {
            continue;
        }

        if key == "match" {
            // Conditional Match blocks only apply to specific users/hosts; stop global parsing.
            in_match_block = true;
            continue;
        }
        if in_match_block {
            continue;
        }

        if key == "include" {
            for pattern in value.split_whitespace() {
                expand_sshd_include(pattern, map, loaded, unreadable, depth + 1);
            }
            continue;
        }

        // OpenSSH semantics: first occurrence wins!
        map.entry(key).or_insert_with(|| (value, source.to_string()));
    }
}

fn expand_sshd_include(
    pattern: &str,
    map: &mut HashMap<String, (String, String)>,
    loaded: &mut Vec<String>,
    unreadable: &mut Vec<String>,
    depth: u8,
) {
    let full_pattern = if pattern.starts_with('/') {
        pattern.to_string()
    } else {
        format!("/etc/ssh/{pattern}")
    };

    // Safely support standard `dir/*.conf` pattern without external glob crate.
    if let Some((dir_part, suffix)) = full_pattern.split_once('*') {
        let dir_path = Path::new(dir_part);
        if let Ok(entries) = fs::read_dir(dir_path) {
            let mut matched: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.ends_with(suffix))
                            .unwrap_or(false)
                })
                .collect();
            matched.sort();

            for file_path in matched {
                let label = file_path.display().to_string();
                match fs::read_to_string(&file_path) {
                    Ok(text) => {
                        loaded.push(label.clone());
                        parse_sshd_config_text(&text, &label, map, loaded, unreadable, depth);
                    }
                    Err(e) => {
                        unreadable.push(format!("{label} ({e})"));
                    }
                }
            }
        }
    } else {
        let file_path = Path::new(&full_pattern);
        if file_path.is_file() {
            match fs::read_to_string(file_path) {
                Ok(text) => {
                    loaded.push(full_pattern.clone());
                    parse_sshd_config_text(&text, &full_pattern, map, loaded, unreadable, depth);
                }
                Err(e) => {
                    unreadable.push(format!("{full_pattern} ({e})"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_openssh_first_match_wins_and_ignores_match_blocks() {
        let sample = "\
# Comment
PermitRootLogin no
PasswordAuthentication no
PermitRootLogin yes

Match User admin
    PasswordAuthentication yes
";
        let mut map = HashMap::new();
        let mut loaded = Vec::new();
        let mut unreadable = Vec::new();
        parse_sshd_config_text(sample, "test_sshd_config", &mut map, &mut loaded, &mut unreadable, 0);

        assert_eq!(map.get("permitrootlogin").map(|v| v.0.as_str()), Some("no"));
        assert_eq!(map.get("passwordauthentication").map(|v| v.0.as_str()), Some("no"));
    }
}
