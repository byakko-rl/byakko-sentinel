use crate::engine::command_runner::{
    run_readonly_command, run_readonly_powershell, AllowedBinary,
};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::{parse_reg_dword, parse_reg_query_line};
use serde::Deserialize;
use serde_json::json;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub struct FirewallAudit;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FirewallProfileState {
    pub name: String,
    pub enabled: bool,
    pub default_inbound_allow: bool,
}

impl AuditCheck for FirewallAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Firewall
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        let vpn_adapters = detect_windows_vpn_adapters();
        let profiles = query_firewall_profiles_powershell()
            .or_else(query_firewall_profiles_registry);

        let Some(profiles) = profiles else {
            limitations.push(
                "Could not query Windows Defender Firewall profiles via PowerShell or Registry."
                    .to_string(),
            );
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_FIREWALL_STATUS_UNAVAILABLE".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: "Windows Defender Firewall status could not be determined".to_string(),
                description: "Neither Get-NetFirewallProfile nor the FirewallPolicy registry keys returned readable profile states.".to_string(),
                technical_evidence: "Failed to query Domain/Private/Public firewall profiles.".to_string(),
                potential_impact: "Host firewall posture is unverified; do not assume inbound connections are blocked.".to_string(),
                recommended_action: "Verify Windows Defender Firewall status manually via `Get-NetFirewallProfile` or Windows Security -> Firewall & network protection.".to_string(),
                component: "windows-firewall".to_string(),
                requires_elevation: false,
                params: json!({}),
            });

            return ModuleResult {
                module: ModuleId::Firewall,
                status: ModuleExecutionStatus::Partial,
                duration_ms: timer.elapsed().as_millis() as u64,
                summary: "Windows Firewall status unavailable.".to_string(),
                limitations,
                findings,
            };
        };

        let mut evidence_lines: Vec<String> = profiles
            .iter()
            .map(|p| {
                format!(
                    "Profile {}: Enabled={}, DefaultInbound={}",
                    p.name,
                    p.enabled,
                    if p.default_inbound_allow {
                        "Allow"
                    } else {
                        "Block"
                    }
                )
            })
            .collect();

        if !vpn_adapters.is_empty() {
            evidence_lines.push(format!(
                "Active VPN/tunnel adapter(s) detected: {}",
                vpn_adapters.join(", ")
            ));
        }

        let evidence = evidence_lines.join("\n");

        let disabled_profiles: Vec<String> = profiles
            .iter()
            .filter(|p| !p.enabled)
            .map(|p| p.name.clone())
            .collect();

        let allow_inbound_profiles: Vec<String> = profiles
            .iter()
            .filter(|p| p.enabled && p.default_inbound_allow)
            .map(|p| p.name.clone())
            .collect();

        if !disabled_profiles.is_empty() {
            let vpn_note = format_windows_vpn_note_en(&vpn_adapters);
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_FIREWALL_PROFILE_DISABLED".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: format!(
                    "Windows Defender Firewall is disabled on profile(s): {}",
                    disabled_profiles.join(", ")
                ),
                description: "One or more Windows Defender Firewall network profiles are currently turned off.".to_string(),
                technical_evidence: evidence.clone(),
                potential_impact: "Services listening on non-loopback interfaces are directly exposed to network peers on disabled profiles without host packet filtering.".to_string(),
                recommended_action: format!(
                    "Enable Windows Defender Firewall for all profiles in Windows Security or via elevated PowerShell: `Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True`. {vpn_note}"
                ),
                component: "windows-firewall".to_string(),
                requires_elevation: false,
                params: json!({
                    "profiles": disabled_profiles,
                    "vpnAdapters": vpn_adapters
                }),
            });
        }

        if !allow_inbound_profiles.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_FIREWALL_DEFAULT_INBOUND_ALLOW".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: format!(
                    "Windows Firewall default inbound action is Allow on: {}",
                    allow_inbound_profiles.join(", ")
                ),
                description: "Windows Defender Firewall is enabled, but its default inbound policy permits unsolicited incoming connections unless explicitly blocked.".to_string(),
                technical_evidence: evidence.clone(),
                potential_impact: "Unsolicited inbound network connections are allowed by default.".to_string(),
                recommended_action: "Set default inbound action to Block via elevated PowerShell: `Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block`.".to_string(),
                component: "windows-firewall".to_string(),
                requires_elevation: false,
                params: json!({
                    "profiles": allow_inbound_profiles
                }),
            });
        }

        if disabled_profiles.is_empty() && allow_inbound_profiles.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_FIREWALL_ALL_PROFILES_ACTIVE".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "Windows Defender Firewall is active on all profiles (Domain, Private, Public)".to_string(),
                description: "All Windows Defender Firewall network profiles are enabled and block unsolicited inbound traffic by default.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Incoming network traffic is filtered according to active Windows Firewall rules.".to_string(),
                recommended_action: "Periodically review custom inbound allow rules in Windows Defender Firewall with Advanced Security (`wf.msc`).".to_string(),
                component: "windows-firewall".to_string(),
                requires_elevation: false,
                params: json!({
                    "profileCount": profiles.len()
                }),
            });
        }

        let summary = format!(
            "Checked {} Windows Firewall profile(s). {} finding(s) recorded.",
            profiles.len(),
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Firewall,
            status: ModuleExecutionStatus::Completed,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

fn format_windows_vpn_note_en(vpn_adapters: &[String]) -> String {
    if let Some(primary) = vpn_adapters.first() {
        format!(
            "NOTE FOR VPN USERS: Active VPN/tunnel adapter `{primary}` detected ({}). Confirm your VPN client is allowed through Windows Firewall if you use strict custom rules.",
            vpn_adapters.join(", ")
        )
    } else {
        "NOTE FOR VPN USERS: Standard Windows Firewall default inbound-block / outbound-allow settings are generally compatible with VPN clients (WireGuard, OpenVPN, sing-box).".to_string()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawPsFirewallProfile {
    name: String,
    enabled: serde_json::Value,
    default_inbound_action: serde_json::Value,
}

fn query_firewall_profiles_powershell() -> Option<Vec<FirewallProfileState>> {
    let out = run_readonly_powershell(
        "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction | ConvertTo-Json -Compress",
        Duration::from_secs(10),
    )
    .ok()?;
    if !out.success() || out.stdout.trim().is_empty() {
        return None;
    }
    parse_firewall_profiles_json(&out.stdout)
}

pub(crate) fn parse_firewall_profiles_json(json_str: &str) -> Option<Vec<FirewallProfileState>> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw_list: Vec<RawPsFirewallProfile> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).ok()?
    } else {
        let single: RawPsFirewallProfile = serde_json::from_str(trimmed).ok()?;
        vec![single]
    };

    let profiles: Vec<FirewallProfileState> = raw_list
        .into_iter()
        .map(|p| {
            let enabled = match &p.enabled {
                serde_json::Value::Bool(b) => *b,
                serde_json::Value::Number(n) => n.as_u64() == Some(1),
                serde_json::Value::String(s) => {
                    s.eq_ignore_ascii_case("true") || s == "1" || s.eq_ignore_ascii_case("on")
                }
                _ => false,
            };
            // NetSecurity DefaultInboundAction enum: 0=NotConfigured (blocks by default), 2=Allow, 4=Block
            let default_inbound_allow = match &p.default_inbound_action {
                serde_json::Value::Number(n) => n.as_u64() == Some(2),
                serde_json::Value::String(s) => s.eq_ignore_ascii_case("allow"),
                _ => false,
            };
            FirewallProfileState {
                name: p.name,
                enabled,
                default_inbound_allow,
            }
        })
        .collect();

    if profiles.is_empty() {
        None
    } else {
        Some(profiles)
    }
}

fn query_firewall_profiles_registry() -> Option<Vec<FirewallProfileState>> {
    let keys = [
        (
            "Domain",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        ),
        (
            "Private",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        ),
        (
            "Public",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
        ),
    ];

    let mut profiles = Vec::new();
    for (name, key) in keys {
        if let Ok(out) = run_readonly_command(AllowedBinary::WinReg, &["query", key]) {
            if out.success() {
                if let Some(state) = parse_firewall_profile_reg(name, &out.stdout) {
                    profiles.push(state);
                }
            }
        }
    }

    if profiles.is_empty() {
        None
    } else {
        Some(profiles)
    }
}

pub(crate) fn parse_firewall_profile_reg(name: &str, output: &str) -> Option<FirewallProfileState> {
    let mut enabled: Option<bool> = None;
    let mut default_inbound_allow = false;

    for line in output.lines() {
        let Some((val_name, _rtype, val_data)) = parse_reg_query_line(line) else {
            continue;
        };
        if val_name.eq_ignore_ascii_case("EnableFirewall") {
            if let Some(n) = parse_reg_dword(val_data) {
                enabled = Some(n != 0);
            }
        } else if val_name.eq_ignore_ascii_case("DefaultInboundAction") {
            if let Some(n) = parse_reg_dword(val_data) {
                // In FirewallPolicy registry: 0 = Allow, 1 = Block
                default_inbound_allow = n == 0;
            }
        }
    }

    enabled.map(|e| FirewallProfileState {
        name: name.to_string(),
        enabled: e,
        default_inbound_allow,
    })
}

fn detect_windows_vpn_adapters() -> Vec<String> {
    let Ok(out) = run_readonly_powershell(
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty InterfaceDescription",
        Duration::from_secs(6),
    ) else {
        return Vec::new();
    };
    if !out.success() {
        return Vec::new();
    }
    let names: Vec<String> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    filter_windows_vpn_adapters(&names)
}

pub(crate) fn filter_windows_vpn_adapters(descriptions: &[String]) -> Vec<String> {
    const KEYWORDS: &[&str] = &[
        "wintun",
        "wireguard",
        "tap-windows",
        "openvpn",
        "tailscale",
        "zerotier",
        "nordlynx",
        "proton",
        "mullvad",
        "sing-box",
        "singbox",
        "tun",
        "vpn",
    ];
    let mut matched: Vec<String> = descriptions
        .iter()
        .filter(|d| {
            let lower = d.to_lowercase();
            KEYWORDS.iter().any(|kw| lower.contains(kw))
        })
        .cloned()
        .collect();
    matched.sort();
    matched.dedup();
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_powershell_firewall_profiles_json() {
        let json = r#"[
            {"Name":"Domain","Enabled":true,"DefaultInboundAction":4},
            {"Name":"Private","Enabled":true,"DefaultInboundAction":0},
            {"Name":"Public","Enabled":false,"DefaultInboundAction":2}
        ]"#;
        let parsed = parse_firewall_profiles_json(json).expect("valid json");
        assert_eq!(parsed.len(), 3);
        assert!(parsed[0].enabled);
        assert!(!parsed[0].default_inbound_allow);
        assert!(parsed[1].enabled);
        assert!(!parsed[1].default_inbound_allow);
        assert!(!parsed[2].enabled);
        assert!(parsed[2].default_inbound_allow);
    }

    #[test]
    fn parses_registry_firewall_profile() {
        let sample = r#"
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile
    EnableFirewall    REG_DWORD    0x1
    DefaultInboundAction    REG_DWORD    0x1
"#;
        let parsed = parse_firewall_profile_reg("Public", sample).expect("parsed");
        assert!(parsed.enabled);
        assert!(!parsed.default_inbound_allow);
    }

    #[test]
    fn detects_windows_vpn_adapter_descriptions() {
        let adapters = vec![
            "Intel(R) Wi-Fi 6E AX211".to_string(),
            "Wintun Userspace Tunnel".to_string(),
            "WireGuard Tunnel".to_string(),
        ];
        assert_eq!(
            filter_windows_vpn_adapters(&adapters),
            vec!["Wintun Userspace Tunnel", "WireGuard Tunnel"]
        );
    }
}
