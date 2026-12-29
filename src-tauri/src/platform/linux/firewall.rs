use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::detect_linux_is_root;
use serde_json::json;
use std::fs;
use std::time::Instant;
use uuid::Uuid;

pub struct FirewallAudit;

impl AuditCheck for FirewallAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Firewall
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let is_root = detect_linux_is_root();

        let mut detected_tools: Vec<&'static str> = Vec::new();
        for (name, bin) in [
            ("ufw", AllowedBinary::Ufw),
            ("nftables (nft)", AllowedBinary::Nft),
            ("iptables", AllowedBinary::Iptables),
            ("firewalld", AllowedBinary::FirewallCmd),
        ] {
            if bin.is_available() {
                detected_tools.push(name);
            }
        }

        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let vpn_interfaces = detect_vpn_interfaces();

        if detected_tools.is_empty() {
            let vpn_note = format_vpn_recommendation_en(&vpn_interfaces);
            let vpn_ev = if vpn_interfaces.is_empty() {
                String::new()
            } else {
                format!("\nActive VPN/tunnel interface(s) detected: {}", vpn_interfaces.join(", "))
            };
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "FIREWALL_NO_TOOL_DETECTED".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: "No host firewall management tool detected".to_string(),
                description: "None of ufw, nftables, iptables, or firewalld binaries were found in standard system locations.".to_string(),
                technical_evidence: format!(
                    "Checked /usr/sbin/ufw, /usr/sbin/nft, /usr/sbin/iptables, /usr/bin/firewall-cmd: none present.{vpn_ev}"
                ),
                potential_impact: "Without host-level packet filtering, any listening service bound to non-loopback interfaces may be reachable from the local network or internet.".to_string(),
                recommended_action: format!(
                    "Install and enable UFW (e.g., `sudo apt install ufw && sudo ufw default deny incoming && sudo ufw enable`) after confirming remote access rules. {vpn_note}"
                ),
                component: "firewall".to_string(),
                requires_elevation: false,
                params: json!({ "vpnInterfaces": vpn_interfaces }),
            });

            return ModuleResult {
                module: ModuleId::Firewall,
                status: ModuleExecutionStatus::Completed,
                duration_ms: timer.elapsed().as_millis() as u64,
                summary: "No firewall management tools detected.".to_string(),
                limitations,
                findings,
            };
        }

        let ufw_available = AllowedBinary::Ufw.is_available();
        let firewalld_available = AllowedBinary::FirewallCmd.is_available();
        let mut status = ModuleExecutionStatus::Completed;

        if ufw_available {
            let service_enabled = run_readonly_command(
                AllowedBinary::Systemctl,
                &["is-enabled", "ufw"],
            )
            .ok()
            .map(|o| o.stdout.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

            let service_active = run_readonly_command(
                AllowedBinary::Systemctl,
                &["is-active", "ufw"],
            )
            .ok()
            .map(|o| o.stdout.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

            if is_root {
                match run_readonly_command(AllowedBinary::Ufw, &["status", "verbose"]) {
                    Ok(out) if out.success() => {
                        let parsed = parse_ufw_verbose_status(&out.stdout);
                        if parsed.active {
                            if parsed.default_incoming_allow {
                                findings.push(Finding {
                                    id: Uuid::new_v4().to_string(),
                                    rule_id: "FIREWALL_UFW_DEFAULT_ALLOW".to_string(),
                                    module: ModuleId::Firewall,
                                    severity: Severity::High,
                                    status: FindingStatus::Fail,
                                    title: "UFW is active, but default incoming policy is set to allow".to_string(),
                                    description: "UFW is running, however its default incoming policy permits unsolicited inbound traffic unless explicitly denied.".to_string(),
                                    technical_evidence: format!(
                                        "Detected tools: {}\nufw.service: enabled={}, active={}\n\n{}",
                                        detected_tools.join(", "),
                                        service_enabled,
                                        service_active,
                                        out.stdout.trim()
                                    ),
                                    potential_impact: "Incoming network traffic is not blocked by default.".to_string(),
                                    recommended_action: "Set default incoming policy to deny with `sudo ufw default deny incoming` after confirming required VPN/SSH allow rules.".to_string(),
                                    component: "ufw".to_string(),
                                    requires_elevation: false,
                                    params: json!({ "tools": detected_tools }),
                                });
                            } else {
                                findings.push(Finding {
                                    id: Uuid::new_v4().to_string(),
                                    rule_id: "FIREWALL_UFW_ACTIVE".to_string(),
                                    module: ModuleId::Firewall,
                                    severity: Severity::Informational,
                                    status: FindingStatus::Pass,
                                    title: "UFW host firewall is active and enforcing rules".to_string(),
                                    description: "Uncomplicated Firewall (UFW) is actively enforcing packet filtering rules in the kernel with a restrictive default incoming policy.".to_string(),
                                    technical_evidence: format!(
                                        "Detected tools: {}\nufw.service: enabled={}, active={}\n\n{}",
                                        detected_tools.join(", "),
                                        service_enabled,
                                        service_active,
                                        out.stdout.trim()
                                    ),
                                    potential_impact: "Incoming network traffic is filtered according to the active UFW policy.".to_string(),
                                    recommended_action: "Periodically review allowed rules with `sudo ufw status numbered`.".to_string(),
                                    component: "ufw".to_string(),
                                    requires_elevation: false,
                                    params: json!({ "tools": detected_tools }),
                                });
                            }
                        } else {
                            findings.push(ufw_disabled_finding(
                                &detected_tools,
                                &vpn_interfaces,
                                format!(
                                    "ufw status verbose returned inactive.\nufw.service: enabled={service_enabled}, active={service_active}\n{}",
                                    out.stdout.trim()
                                ),
                            ));
                        }
                    }
                    _ => {
                        status = ModuleExecutionStatus::Partial;
                        limitations.push("Failed to read live UFW status.".to_string());
                    }
                }
            } else {
                // Unprivileged mode: read /etc/ufw/ufw.conf directly.
                // Note: ufw.service is a oneshot unit and reports "active" even when ENABLED=no.
                match fs::read_to_string("/etc/ufw/ufw.conf") {
                    Ok(content) => {
                        let conf = parse_ufw_conf(&content);
                        match conf.enabled {
                            Some(false) => {
                                findings.push(ufw_disabled_finding(
                                    &detected_tools,
                                    &vpn_interfaces,
                                    format!(
                                        "Detected tools: {}\n/etc/ufw/ufw.conf: ENABLED=no, LOGLEVEL={}\nsystemd ufw.service: enabled={}, active={} (oneshot unit runs at boot even when UFW is disabled)",
                                        detected_tools.join(", "),
                                        conf.loglevel.as_deref().unwrap_or("unspecified"),
                                        service_enabled,
                                        service_active
                                    ),
                                ));
                            }
                            Some(true) => {
                                status = ModuleExecutionStatus::Partial;
                                limitations.push(
                                    "Live kernel firewall rules (/etc/ufw/user.rules, `ufw status`, `nft list ruleset`) require root privileges to verify.".to_string(),
                                );
                                findings.push(Finding {
                                    id: Uuid::new_v4().to_string(),
                                    rule_id: "FIREWALL_UFW_CONFIG_ENABLED".to_string(),
                                    module: ModuleId::Firewall,
                                    severity: Severity::Informational,
                                    status: FindingStatus::Pass,
                                    title: "UFW is enabled in configuration".to_string(),
                                    description: "UFW configuration (/etc/ufw/ufw.conf) specifies ENABLED=yes.".to_string(),
                                    technical_evidence: format!(
                                        "Detected tools: {}\n/etc/ufw/ufw.conf: ENABLED=yes, LOGLEVEL={}\nsystemd ufw.service: enabled={}, active={}",
                                        detected_tools.join(", "),
                                        conf.loglevel.as_deref().unwrap_or("unspecified"),
                                        service_enabled,
                                        service_active
                                    ),
                                    potential_impact: "UFW is configured to filter host network traffic.".to_string(),
                                    recommended_action: "Verify live rules and default incoming policy using `sudo ufw status verbose`.".to_string(),
                                    component: "ufw".to_string(),
                                    requires_elevation: false,
                                    params: json!({
                                        "loglevel": conf.loglevel.unwrap_or_else(|| "unspecified".to_string())
                                    }),
                                });
                                findings.push(Finding {
                                    id: Uuid::new_v4().to_string(),
                                    rule_id: "FIREWALL_LIVE_RULES_UNAVAILABLE".to_string(),
                                    module: ModuleId::Firewall,
                                    severity: Severity::Informational,
                                    status: FindingStatus::Inconclusive,
                                    title: "Live firewall rules could not be verified without root privileges".to_string(),
                                    description: "Running as an unprivileged user prevents inspecting live kernel packet filter rules and /etc/ufw/user.rules.".to_string(),
                                    technical_evidence: "`ufw status` requires root; /etc/ufw/user.rules is restricted to root (0640).".to_string(),
                                    potential_impact: "Overly permissive allow rules or a permissive default incoming policy cannot be ruled out without elevated inspection.".to_string(),
                                    recommended_action: "Run `sudo ufw status verbose` in a terminal to confirm default incoming policy is set to deny.".to_string(),
                                    component: "ufw".to_string(),
                                    requires_elevation: true,
                                    params: json!({}),
                                });
                            }
                            None => {
                                status = ModuleExecutionStatus::Partial;
                                limitations.push("Could not parse ENABLED directive in /etc/ufw/ufw.conf.".to_string());
                                findings.push(inconclusive_firewall_finding(
                                    &detected_tools,
                                    "ENABLED directive missing from /etc/ufw/ufw.conf and `ufw status` requires root.",
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        status = ModuleExecutionStatus::Partial;
                        limitations.push(format!("Cannot read /etc/ufw/ufw.conf: {e}"));
                        findings.push(inconclusive_firewall_finding(
                            &detected_tools,
                            &format!("Failed to read /etc/ufw/ufw.conf ({e}); elevated privileges required for `ufw status`."),
                        ));
                    }
                }
            }
        } else if firewalld_available {
            status = inspect_firewalld(
                &detected_tools,
                &vpn_interfaces,
                &mut findings,
                &mut limitations,
            );
        } else {
            status = ModuleExecutionStatus::Partial;
            limitations.push(
                "Neither UFW nor firewalld is installed; inspecting raw nftables/iptables rulesets requires root privileges.".to_string(),
            );
            findings.push(inconclusive_firewall_finding(
                &detected_tools,
                &format!(
                    "Detected firewall tools: {}. Live ruleset inspection requires elevated privileges.",
                    detected_tools.join(", ")
                ),
            ));
        }

        let summary = format!(
            "Detected tools: {}. {} finding(s) recorded.",
            detected_tools.join(", "),
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Firewall,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

fn inspect_firewalld(
    detected_tools: &[&str],
    vpn_interfaces: &[String],
    findings: &mut Vec<Finding>,
    limitations: &mut Vec<String>,
) -> ModuleExecutionStatus {
    let service_enabled = run_readonly_command(
        AllowedBinary::Systemctl,
        &["is-enabled", "firewalld"],
    )
    .ok()
    .map(|o| o.stdout.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "unknown".to_string());

    let service_active = run_readonly_command(
        AllowedBinary::Systemctl,
        &["is-active", "firewalld"],
    )
    .ok()
    .map(|o| o.stdout.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "unknown".to_string());

    let state_out = run_readonly_command(AllowedBinary::FirewallCmd, &["--state"]).ok();
    let cmd_state = state_out.as_ref().and_then(|o| {
        let combined = if !o.stdout.trim().is_empty() {
            o.stdout.trim()
        } else {
            o.stderr.trim()
        };
        parse_firewalld_state(combined)
    });

    let is_running = match cmd_state {
        Some(running) => Some(running),
        None => match service_active.as_str() {
            "active" => Some(true),
            "inactive" | "dead" | "failed" => Some(false),
            _ => None,
        },
    };

    match is_running {
        Some(true) => {
            let default_zone = run_readonly_command(
                AllowedBinary::FirewallCmd,
                &["--get-default-zone"],
            )
            .ok()
            .filter(|o| o.success())
            .map(|o| o.stdout.trim().to_string())
            .filter(|s| !s.is_empty());

            let services = run_readonly_command(
                AllowedBinary::FirewallCmd,
                &["--list-services"],
            )
            .ok()
            .filter(|o| o.success())
            .map(|o| parse_firewalld_services(&o.stdout))
            .unwrap_or_default();

            if default_zone.is_none() {
                limitations.push(
                    "firewalld is active, but reading zone details via `firewall-cmd --get-default-zone` required elevated privileges."
                        .to_string(),
                );
            }

            let zone_label = default_zone.as_deref().unwrap_or("unknown");
            let services_label = if services.is_empty() {
                "none / unavailable".to_string()
            } else {
                services.join(", ")
            };

            let evidence = format!(
                "Detected tools: {}\nfirewalld.service: enabled={}, active={}\nfirewall-cmd --state: {:?}\nDefault zone: {}\nAllowed services: {}",
                detected_tools.join(", "),
                service_enabled,
                service_active,
                cmd_state,
                zone_label,
                services_label
            );

            if zone_label.eq_ignore_ascii_case("trusted") {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "FIREWALL_FIREWALLD_TRUSTED_ZONE".to_string(),
                    module: ModuleId::Firewall,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "firewalld is active, but default zone is set to `trusted` (allows all traffic)".to_string(),
                    description: "firewalld is running, however its default zone `trusted` accepts all incoming network connections without filtering.".to_string(),
                    technical_evidence: evidence,
                    potential_impact: "Incoming network traffic is not restricted by default.".to_string(),
                    recommended_action: "Switch the default zone to a restrictive profile (e.g., `sudo firewall-cmd --set-default-zone=public`) after confirming required SSH/VPN rules.".to_string(),
                    component: "firewalld".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "tools": detected_tools,
                        "zone": zone_label,
                        "services": services
                    }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "FIREWALL_FIREWALLD_ACTIVE".to_string(),
                    module: ModuleId::Firewall,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: format!("firewalld host firewall is active (zone: {zone_label})"),
                    description: "firewalld is actively running and filtering incoming traffic according to its configured zone policy.".to_string(),
                    technical_evidence: evidence,
                    potential_impact: "Incoming network traffic is filtered according to the active firewalld zone.".to_string(),
                    recommended_action: "Periodically review allowed services and ports with `sudo firewall-cmd --list-all`.".to_string(),
                    component: "firewalld".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "tools": detected_tools,
                        "zone": zone_label,
                        "services": services
                    }),
                });
            }

            if limitations.is_empty() {
                ModuleExecutionStatus::Completed
            } else {
                ModuleExecutionStatus::Partial
            }
        }
        Some(false) => {
            let mut evidence = format!(
                "Detected tools: {}\nfirewalld.service: enabled={}, active={}\nfirewall-cmd --state: not running",
                detected_tools.join(", "),
                service_enabled,
                service_active
            );
            if !vpn_interfaces.is_empty() {
                evidence.push_str(&format!(
                    "\nActive VPN/tunnel interface(s) detected: {}",
                    vpn_interfaces.join(", ")
                ));
            }
            let vpn_warning = format_firewalld_vpn_recommendation_en(vpn_interfaces);
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "FIREWALL_FIREWALLD_DISABLED".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: "firewalld host firewall is disabled".to_string(),
                description: "firewalld is installed on this system, but the firewall daemon is not running.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Any service listening on non-loopback interfaces is directly exposed to network peers without host-level filtering.".to_string(),
                recommended_action: format!(
                    "Enable and start firewalld with `sudo systemctl enable --now firewalld`, then verify allowed services with `sudo firewall-cmd --list-all`. {vpn_warning}"
                ),
                component: "firewalld".to_string(),
                requires_elevation: false,
                params: json!({
                    "tools": detected_tools,
                    "vpnInterfaces": vpn_interfaces
                }),
            });
            ModuleExecutionStatus::Completed
        }
        None => {
            limitations.push(
                "Unable to determine firewalld status from `firewall-cmd --state` or `systemctl is-active firewalld`."
                    .to_string(),
            );
            findings.push(inconclusive_firewall_finding(
                detected_tools,
                &format!(
                    "Detected tools: {}. firewalld.service enabled={}, active={}.",
                    detected_tools.join(", "),
                    service_enabled,
                    service_active
                ),
            ));
            ModuleExecutionStatus::Partial
        }
    }
}

fn format_firewalld_vpn_recommendation_en(vpn_interfaces: &[String]) -> String {
    if let Some(primary) = vpn_interfaces.first() {
        format!(
            "IMPORTANT FOR VPN USERS: Active VPN tunnel interface `{primary}` detected ({}). Before or right after enabling firewalld, ensure your VPN interface is assigned to an appropriate zone or allowed (e.g., `sudo firewall-cmd --zone=trusted --add-interface={primary} --permanent && sudo firewall-cmd --reload`) so VPN traffic is not disrupted.",
            vpn_interfaces.join(", ")
        )
    } else {
        "IMPORTANT FOR VPN USERS: If you use a VPN (TUN / WireGuard / OpenVPN / sing-box), verify that your VPN interface or port is permitted in firewalld so enabling it does not disrupt VPN connectivity.".to_string()
    }
}

pub(crate) fn parse_firewalld_state(output: &str) -> Option<bool> {
    let lower = output.trim().to_lowercase();
    if lower == "running" {
        Some(true)
    } else if lower == "not running" || lower.contains("not running") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn parse_firewalld_services(output: &str) -> Vec<String> {
    output
        .split_whitespace()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn ufw_disabled_finding(
    detected_tools: &[&str],
    vpn_interfaces: &[String],
    mut evidence: String,
) -> Finding {
    if !vpn_interfaces.is_empty() {
        evidence.push_str(&format!(
            "\nActive VPN/tunnel interface(s) detected: {}",
            vpn_interfaces.join(", ")
        ));
    }

    let vpn_warning = format_vpn_recommendation_en(vpn_interfaces);

    Finding {
        id: Uuid::new_v4().to_string(),
        rule_id: "FIREWALL_UFW_DISABLED".to_string(),
        module: ModuleId::Firewall,
        severity: Severity::High,
        status: FindingStatus::Fail,
        title: "UFW host firewall is disabled".to_string(),
        description: "UFW is installed on this Ubuntu system, but packet filtering is currently disabled (ENABLED=no).".to_string(),
        technical_evidence: evidence,
        potential_impact: "Any service listening on non-loopback interfaces is directly exposed to network peers without host-level filtering.".to_string(),
        recommended_action: format!(
            "Review needed inbound ports, then enable UFW with `sudo ufw default deny incoming && sudo ufw enable`. {vpn_warning}"
        ),
        component: "ufw".to_string(),
        requires_elevation: false,
        params: json!({
            "tools": detected_tools,
            "vpnInterfaces": vpn_interfaces
        }),
    }
}

fn format_vpn_recommendation_en(vpn_interfaces: &[String]) -> String {
    if let Some(primary) = vpn_interfaces.first() {
        format!(
            "IMPORTANT FOR VPN USERS: Active VPN tunnel interface `{primary}` detected ({}). Enabling UFW with default rules will likely break your VPN connection unless configured. Allow tunnel traffic first (e.g., `sudo ufw allow in on {primary} && sudo ufw allow out on {primary}`) and ensure your VPN client/protocol rules are permitted.",
            vpn_interfaces.join(", ")
        )
    } else {
        "IMPORTANT FOR VPN USERS: If you use a VPN (TUN / WireGuard / OpenVPN / sing-box), enabling UFW with default rules may break VPN connectivity until you explicitly allow your VPN interface (e.g., `sudo ufw allow in on tun0 && sudo ufw allow out on tun0`).".to_string()
    }
}

fn detect_vpn_interfaces() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    filter_vpn_interface_names(&names)
}

pub(crate) fn filter_vpn_interface_names(names: &[String]) -> Vec<String> {
    const VPN_PREFIXES: &[&str] = &[
        "tun",
        "tap",
        "wg",
        "utun",
        "tailscale",
        "zt",
        "nordlynx",
        "proton",
        "singbox",
        "mullvad",
        "ppp",
        "vpn",
    ];

    let mut matched: Vec<String> = names
        .iter()
        .filter(|name| {
            let lower = name.to_lowercase();
            VPN_PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
        })
        .cloned()
        .collect();
    matched.sort();
    matched
}

fn inconclusive_firewall_finding(detected_tools: &[&str], evidence: &str) -> Finding {
    Finding {
        id: Uuid::new_v4().to_string(),
        rule_id: "FIREWALL_STATUS_INCONCLUSIVE".to_string(),
        module: ModuleId::Firewall,
        severity: Severity::Informational,
        status: FindingStatus::Inconclusive,
        title: "Firewall enforcement status could not be determined".to_string(),
        description: "Firewall management tools are present, but active packet filtering rules cannot be verified with current user privileges.".to_string(),
        technical_evidence: evidence.to_string(),
        potential_impact: "Host firewall posture is unverified; do not assume incoming connections are blocked.".to_string(),
        recommended_action: "Check active rules manually using `sudo ufw status verbose` or `sudo nft list ruleset`.".to_string(),
        component: "firewall".to_string(),
        requires_elevation: true,
        params: json!({ "tools": detected_tools }),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UfwConf {
    pub enabled: Option<bool>,
    pub loglevel: Option<String>,
}

pub(crate) fn parse_ufw_conf(content: &str) -> UfwConf {
    let mut conf = UfwConf::default();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match key {
                "ENABLED" => {
                    conf.enabled = match val.to_lowercase().as_str() {
                        "yes" | "true" | "1" => Some(true),
                        "no" | "false" | "0" => Some(false),
                        _ => None,
                    };
                }
                "LOGLEVEL" => {
                    conf.loglevel = Some(val.to_string());
                }
                _ => {}
            }
        }
    }
    conf
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UfwVerboseStatus {
    pub active: bool,
    pub default_incoming_allow: bool,
}

pub(crate) fn parse_ufw_verbose_status(output: &str) -> UfwVerboseStatus {
    let mut status = UfwVerboseStatus::default();
    for line in output.lines() {
        let trimmed = line.trim().to_lowercase();
        if trimmed.starts_with("status:") {
            status.active = trimmed.contains("active") && !trimmed.contains("inactive");
        } else if trimmed.starts_with("default:") {
            status.default_incoming_allow = trimmed.contains("allow (incoming)");
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ufw_conf_disabled() {
        let sample = "# /etc/ufw/ufw.conf\nENABLED=no\nLOGLEVEL=low\n";
        let parsed = parse_ufw_conf(sample);
        assert_eq!(parsed.enabled, Some(false));
        assert_eq!(parsed.loglevel.as_deref(), Some("low"));
    }

    #[test]
    fn parses_ufw_conf_enabled() {
        let sample = "ENABLED=yes\nLOGLEVEL=medium\n";
        let parsed = parse_ufw_conf(sample);
        assert_eq!(parsed.enabled, Some(true));
        assert_eq!(parsed.loglevel.as_deref(), Some("medium"));
    }

    #[test]
    fn parses_ufw_verbose_output() {
        assert!(parse_ufw_verbose_status("Status: active\nLogging: on (low)\n").active);
        assert!(!parse_ufw_verbose_status("Status: inactive\n").active);
    }

    #[test]
    fn detects_vpn_interface_names() {
        let ifaces = vec![
            "lo".to_string(),
            "eno2".to_string(),
            "wlo1".to_string(),
            "tun0".to_string(),
            "wg0".to_string(),
        ];
        assert_eq!(filter_vpn_interface_names(&ifaces), vec!["tun0", "wg0"]);
    }

    #[test]
    fn parses_firewalld_state_and_services() {
        assert_eq!(parse_firewalld_state("running\n"), Some(true));
        assert_eq!(parse_firewalld_state("not running\n"), Some(false));
        assert_eq!(parse_firewalld_state("Authorization failed"), None);

        assert_eq!(
            parse_firewalld_services("cockpit dhcpv6-client ssh\n"),
            vec!["cockpit", "dhcpv6-client", "ssh"]
        );
        assert!(parse_firewalld_services("   \n").is_empty());
    }
}
