use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::{parse_reg_dword, parse_reg_query_line};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use uuid::Uuid;

pub struct RemoteAccessAudit;

impl AuditCheck for RemoteAccessAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Ssh
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        // 1. Inspect Windows Remote Desktop (RDP) & Network Level Authentication (NLA)
        let rdp_deny = query_reg_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections",
        );
        let nla_required = query_reg_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication",
        );

        match rdp_deny {
            Some(0) => {
                // RDP is enabled
                if nla_required == Some(0) {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_RDP_ENABLED_NO_NLA".to_string(),
                        module: ModuleId::Ssh,
                        severity: Severity::High,
                        status: FindingStatus::Fail,
                        title: "Remote Desktop (RDP) is enabled without Network Level Authentication (NLA)".to_string(),
                        description: "RDP connections are permitted (`fDenyTSConnections=0`) and Network Level Authentication is disabled (`UserAuthentication=0`).".to_string(),
                        technical_evidence: "fDenyTSConnections = 0 (RDP Enabled)\nRDP-Tcp\\UserAuthentication = 0 (NLA Disabled)".to_string(),
                        potential_impact: "Pre-authentication RDP exposure significantly increases the risk of credential brute-forcing and remote protocol exploits.".to_string(),
                        recommended_action: "Enable Network Level Authentication in System Properties -> Remote Desktop, or disable RDP if remote desktop access is not needed.".to_string(),
                        component: "rdp".to_string(),
                        requires_elevation: false,
                        params: json!({ "nlaEnabled": false }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_RDP_ENABLED_WITH_NLA".to_string(),
                        module: ModuleId::Ssh,
                        severity: Severity::Low,
                        status: FindingStatus::Warn,
                        title: "Remote Desktop (RDP) is enabled (NLA enforced)".to_string(),
                        description: "Remote Desktop is active on this host with Network Level Authentication enabled.".to_string(),
                        technical_evidence: format!(
                            "fDenyTSConnections = 0 (RDP Enabled)\nRDP-Tcp\\UserAuthentication = {:?} (NLA Enabled)",
                            nla_required.unwrap_or(1)
                        ),
                        potential_impact: "Exposes remote login surface (TCP 3389) if reachable from untrusted networks.".to_string(),
                        recommended_action: "Disable Remote Desktop if unused, or restrict TCP 3389 via Windows Firewall / VPN.".to_string(),
                        component: "rdp".to_string(),
                        requires_elevation: false,
                        params: json!({ "nlaEnabled": true }),
                    });
                }
            }
            Some(_) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_RDP_DISABLED".to_string(),
                    module: ModuleId::Ssh,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Remote Desktop (RDP) is disabled".to_string(),
                    description: "Inbound Remote Desktop connections are disabled (`fDenyTSConnections=1`).".to_string(),
                    technical_evidence: "fDenyTSConnections = 1 (RDP Disabled)".to_string(),
                    potential_impact: "No RDP remote login attack surface is exposed.".to_string(),
                    recommended_action: "No action required unless you need Remote Desktop.".to_string(),
                    component: "rdp".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            None => {
                limitations.push("Could not read Terminal Server RDP registry state.".to_string());
            }
        }

        // 2. Inspect Windows OpenSSH Server (sshd)
        let sshd_bin_present = AllowedBinary::WinSshd.is_available();
        let sshd_service_start = query_reg_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Services\sshd",
            "Start",
        );
        let sshd_config_path = windows_sshd_config_path();
        let sshd_config_exists = sshd_config_path.as_ref().map(|p| p.is_file()).unwrap_or(false);

        if !sshd_bin_present && sshd_service_start.is_none() && !sshd_config_exists {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_SSH_NOT_INSTALLED".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "OpenSSH Server is not installed on Windows".to_string(),
                description: "Neither OpenSSH sshd binary, sshd service, nor ProgramData\\ssh\\sshd_config was detected.".to_string(),
                technical_evidence: r"Checked System32\OpenSSH\sshd.exe, Services\sshd, and %ProgramData%\ssh\sshd_config: not present.".to_string(),
                potential_impact: "No SSH server attack surface is exposed.".to_string(),
                recommended_action: "No action required unless SSH server access is needed.".to_string(),
                component: "openssh-server".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        } else if let Some(cfg_path) = sshd_config_path.filter(|p| p.is_file()) {
            match fs::read_to_string(&cfg_path) {
                Ok(content) => {
                    let directives = parse_sshd_directives(&content);
                    let empty_pw = directives
                        .get("permitemptypasswords")
                        .map(|v| v.eq_ignore_ascii_case("yes"))
                        .unwrap_or(false);
                    if empty_pw {
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_SSH_PERMIT_EMPTY_PASSWORDS".to_string(),
                            module: ModuleId::Ssh,
                            severity: Severity::Critical,
                            status: FindingStatus::Fail,
                            title: "Windows OpenSSH Server permits empty passwords".to_string(),
                            description: "Directive `PermitEmptyPasswords yes` is configured in sshd_config.".to_string(),
                            technical_evidence: format!(
                                "File: {}\nPermitEmptyPasswords yes",
                                cfg_path.display()
                            ),
                            potential_impact: "Accounts without passwords may be remotely accessible over SSH.".to_string(),
                            recommended_action: "Set `PermitEmptyPasswords no` in `%ProgramData%\\ssh\\sshd_config` and restart the `sshd` service.".to_string(),
                            component: "openssh-server".to_string(),
                            requires_elevation: false,
                            params: json!({}),
                        });
                    }

                    let password_auth = directives
                        .get("passwordauthentication")
                        .map(|v| !v.eq_ignore_ascii_case("no"))
                        .unwrap_or(true);
                    if password_auth {
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_SSH_PASSWORD_AUTH_ENABLED".to_string(),
                            module: ModuleId::Ssh,
                            severity: Severity::Medium,
                            status: FindingStatus::Warn,
                            title: "Windows OpenSSH Server allows password authentication".to_string(),
                            description: "PasswordAuthentication is enabled (or left at its default `yes`) in Windows sshd_config.".to_string(),
                            technical_evidence: format!(
                                "File: {}\nPasswordAuthentication = {}",
                                cfg_path.display(),
                                directives
                                    .get("passwordauthentication")
                                    .map(String::as_str)
                                    .unwrap_or("default (yes)")
                            ),
                            potential_impact: "If TCP port 22 is reachable, accounts are exposed to password brute-force attacks.".to_string(),
                            recommended_action: "Configure SSH public-key authentication and set `PasswordAuthentication no` in `%ProgramData%\\ssh\\sshd_config`.".to_string(),
                            component: "openssh-server".to_string(),
                            requires_elevation: false,
                            params: json!({}),
                        });
                    } else {
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_SSH_PASSWORD_AUTH_DISABLED".to_string(),
                            module: ModuleId::Ssh,
                            severity: Severity::Informational,
                            status: FindingStatus::Pass,
                            title: "Windows OpenSSH Server disables password authentication".to_string(),
                            description: "PasswordAuthentication is explicitly set to `no` in sshd_config.".to_string(),
                            technical_evidence: format!(
                                "File: {}\nPasswordAuthentication no",
                                cfg_path.display()
                            ),
                            potential_impact: "Eliminates password brute-forcing against OpenSSH Server.".to_string(),
                            recommended_action: "No action required.".to_string(),
                            component: "openssh-server".to_string(),
                            requires_elevation: false,
                            params: json!({}),
                        });
                    }
                }
                Err(e) => {
                    limitations.push(format!(
                        "Could not read {} (Administrator privileges may be required): {e}",
                        cfg_path.display()
                    ));
                }
            }
        }

        let summary = format!(
            "Remote access (RDP & OpenSSH Server) inspected. {} finding(s) recorded.",
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Ssh,
            status: if limitations.is_empty() {
                ModuleExecutionStatus::Completed
            } else {
                ModuleExecutionStatus::Partial
            },
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

fn query_reg_dword(key: &str, value_name: &str) -> Option<u32> {
    let out = run_readonly_command(AllowedBinary::WinReg, &["query", key, "/v", value_name]).ok()?;
    if !out.success() {
        return None;
    }
    for line in out.stdout.lines() {
        if let Some((name, _rtype, val)) = parse_reg_query_line(line) {
            if name.eq_ignore_ascii_case(value_name) {
                return parse_reg_dword(val);
            }
        }
    }
    None
}

fn windows_sshd_config_path() -> Option<PathBuf> {
    let program_data = std::env::var_os("ProgramData").map(PathBuf::from)?;
    Some(program_data.join("ssh").join("sshd_config"))
}

/// First-match-wins OpenSSH config parser (ignores comments and Match blocks).
pub(crate) fn parse_sshd_directives(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key_raw) = parts.next() else {
            continue;
        };
        let key = key_raw.to_lowercase();
        if key == "match" {
            break;
        }
        if let Some(val) = parts.next() {
            map.entry(key).or_insert_with(|| val.to_string());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_sshd_config_first_match_wins() {
        let sample = r#"
# Windows OpenSSH config
PasswordAuthentication no
PermitEmptyPasswords no
PasswordAuthentication yes
Match Group administrators
    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
"#;
        let directives = parse_sshd_directives(sample);
        assert_eq!(
            directives.get("passwordauthentication").map(String::as_str),
            Some("no")
        );
        assert_eq!(
            directives.get("permitemptypasswords").map(String::as_str),
            Some("no")
        );
    }
}
