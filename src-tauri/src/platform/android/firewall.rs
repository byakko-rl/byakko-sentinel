use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{read_android_setting, read_native_telemetry};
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
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let mut checked_any = false;
        let native = read_native_telemetry();

        // 1. Active VPN interface inspection (Android ConnectivityManager first, then /proc/net/dev)
        let vpn_state: Option<(bool, Vec<String>)> = if let Some(ref t) = native {
            t.vpn_active
                .map(|active| (active, t.vpn_interfaces.clone()))
        } else {
            detect_active_vpn_interfaces().map(|ifaces| (!ifaces.is_empty(), ifaces))
        };

        if let Some((active, vpn_ifaces)) = vpn_state {
            checked_any = true;
            if active || !vpn_ifaces.is_empty() {
                let label = if vpn_ifaces.is_empty() {
                    "VPN transport".to_string()
                } else {
                    vpn_ifaces.join(", ")
                };
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_VPN_ACTIVE".to_string(),
                    module: ModuleId::Firewall,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Active VPN tunnel detected".to_string(),
                    description: format!("Encrypted VPN tunnel active: {label}."),
                    technical_evidence: format!("vpn_active=true; interfaces={label}"),
                    potential_impact: "Traffic is routed through a VPN tunnel; verify the VPN provider is trusted.".to_string(),
                    recommended_action: "No action required if you intentionally enabled this VPN or local VPN firewall.".to_string(),
                    component: "VPN / Network Tunnel".to_string(),
                    requires_elevation: false,
                    params: json!({ "interfaces": label }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_VPN_NONE".to_string(),
                    module: ModuleId::Firewall,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "No active VPN tunnel detected".to_string(),
                    description: "No active VPN or local VPN-based firewall interface was found.".to_string(),
                    technical_evidence: "vpn_active=false".to_string(),
                    potential_impact: "Traffic on untrusted Wi-Fi networks relies on application-level TLS and Private DNS.".to_string(),
                    recommended_action: "Consider enabling Private DNS or a trusted VPN when connecting to public Wi-Fi.".to_string(),
                    component: "VPN / Network Tunnel".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        } else {
            limitations.push("Network interface list was not readable in this sandbox.".to_string());
        }

        // 2. Global / Active HTTP Proxy inspection (Private DNS is audited in Network module)
        let http_proxy = native
            .as_ref()
            .and_then(|t| t.http_proxy.clone())
            .or_else(|| read_android_setting("global", "http_proxy"))
            .or_else(|| read_android_setting("global", "global_http_proxy_host"));
        if let Some(proxy) = http_proxy.filter(|p| is_active_proxy_value(p)) {
            checked_any = true;
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_HTTP_PROXY_SET".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::High,
                status: FindingStatus::Warn,
                title: "Global HTTP proxy is configured".to_string(),
                description: format!("A system-wide HTTP proxy ({proxy}) is active on this device."),
                technical_evidence: format!("http_proxy={proxy}"),
                potential_impact: "An unintended or rogue HTTP proxy can intercept or manipulate network traffic.".to_string(),
                recommended_action: "Verify this proxy is intentional; otherwise clear it in Wi-Fi / Network settings.".to_string(),
                component: "System HTTP Proxy".to_string(),
                requires_elevation: false,
                params: json!({ "proxy": proxy }),
            });
        }

        if !checked_any {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_FIREWALL_UNAVAILABLE".to_string(),
                module: ModuleId::Firewall,
                severity: Severity::Low,
                status: FindingStatus::Inconclusive,
                title: "Network protection state could not be inspected".to_string(),
                description: "Android sandbox restrictions prevented reading VPN interfaces and Private DNS settings.".to_string(),
                technical_evidence: "connectivity_manager=unavailable; settings_global=unavailable".to_string(),
                potential_impact: "VPN, Private DNS, and proxy posture could not be verified automatically.".to_string(),
                recommended_action: "Manually review Settings → Network & Internet (VPN, Private DNS, Wi-Fi proxy).".to_string(),
                component: "Android Network Protection".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        let status = if !checked_any {
            ModuleExecutionStatus::Unavailable
        } else if limitations.is_empty() {
            ModuleExecutionStatus::Completed
        } else {
            ModuleExecutionStatus::Partial
        };

        ModuleResult {
            module: ModuleId::Firewall,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("{} проверок", findings.len()),
            limitations,
            findings,
        }
    }
}

fn detect_active_vpn_interfaces() -> Option<Vec<String>> {
    if let Ok(content) = fs::read_to_string("/proc/net/dev") {
        return Some(parse_vpn_interfaces_from_proc_net_dev(&content));
    }
    let out = run_readonly_command(AllowedBinary::AndroidIp, &["-o", "link", "show"]).ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_vpn_interfaces_from_ip_link(&out.stdout))
}

pub(crate) fn is_vpn_interface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with("tun")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.starts_with("ipsec")
        || lower.starts_with("tailscale")
        || lower.starts_with("nordlynx")
        || lower.starts_with("utun")
}

pub(crate) fn parse_vpn_interfaces_from_proc_net_dev(content: &str) -> Vec<String> {
    let mut vpns = Vec::new();
    for line in content.lines().skip(2) {
        if let Some((iface, _)) = line.split_once(':') {
            let clean = iface.trim();
            if is_vpn_interface_name(clean) {
                vpns.push(clean.to_string());
            }
        }
    }
    vpns
}

pub(crate) fn parse_vpn_interfaces_from_ip_link(output: &str) -> Vec<String> {
    let mut vpns = Vec::new();
    for line in output.lines() {
        let mut parts = line.split(':');
        let _idx = parts.next();
        if let Some(raw_name) = parts.next() {
            let name = raw_name.trim().split('@').next().unwrap_or("").trim();
            if is_vpn_interface_name(name) && line.contains("UP") {
                vpns.push(name.to_string());
            }
        }
    }
    vpns
}

pub(crate) fn is_active_proxy_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty() && trimmed != ":0" && !trimmed.eq_ignore_ascii_case("null")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vpn_interfaces_from_proc_net_dev_output() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 12345 100 0 0 0 0 0 0 12345 100 0 0 0 0 0 0
 wlan0: 99999 500 0 0 0 0 0 0 88888 400 0 0 0 0 0 0
  tun0: 44444 200 0 0 0 0 0 0 33333 150 0 0 0 0 0 0
";
        assert_eq!(
            parse_vpn_interfaces_from_proc_net_dev(sample),
            vec!["tun0".to_string()]
        );
    }

    #[test]
    fn filters_inactive_proxy_markers() {
        assert!(!is_active_proxy_value(":0"));
        assert!(!is_active_proxy_value("null"));
        assert!(is_active_proxy_value("192.168.1.50:8080"));
    }
}
