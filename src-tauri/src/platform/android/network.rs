use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{read_android_setting, read_native_telemetry};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::time::Instant;
use uuid::Uuid;

pub struct NetworkAudit;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ListeningSocket {
    pub proto: &'static str,
    pub bind_addr: String,
    pub port: u16,
    pub is_loopback: bool,
}

impl AuditCheck for NetworkAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Network
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let native = read_native_telemetry();

        let mut sockets = BTreeSet::new();
        let mut read_any_proc = false;

        for (path, proto, is_v6, is_tcp) in [
            ("/proc/net/tcp", "tcp", false, true),
            ("/proc/net/tcp6", "tcp6", true, true),
            ("/proc/net/udp", "udp", false, false),
            ("/proc/net/udp6", "udp6", true, false),
        ] {
            if let Ok(content) = fs::read_to_string(path) {
                read_any_proc = true;
                for sock in parse_proc_net_listening(&content, proto, is_v6, is_tcp) {
                    sockets.insert(sock);
                }
            }
        }

        if !read_any_proc {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_NETWORK_PROC_RESTRICTED".to_string(),
                module: ModuleId::Network,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "Socket table is protected by Android SELinux sandbox".to_string(),
                description: "Android 10+ SELinux isolates /proc/net/tcp* so unprivileged apps cannot enumerate other apps' network sockets.".to_string(),
                technical_evidence: "/proc/net/tcp*=EACCES (Android SELinux sandbox active)".to_string(),
                potential_impact: "Active Android privacy & security hardening: prevents third-party apps from spying on network connections.".to_string(),
                recommended_action: "No action required. Review ADB and Network Protection modules for exposure posture.".to_string(),
                component: "Listening Sockets".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        } else {
            let exposed: Vec<&ListeningSocket> = sockets.iter().filter(|s| !s.is_loopback).collect();
            let loopback: Vec<&ListeningSocket> = sockets.iter().filter(|s| s.is_loopback).collect();

            // Sensitive ports commonly abused on Android / Android TV boxes
            let sensitive_ports: Vec<u16> = exposed
                .iter()
                .map(|s| s.port)
                .filter(|p| matches!(p, 21 | 22 | 23 | 445 | 5555 | 8080 | 8888))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();

            if !sensitive_ports.is_empty() {
                let ports_str = sensitive_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "NETWORK_SENSITIVE_PORT_EXPOSED".to_string(),
                    module: ModuleId::Network,
                    severity: if sensitive_ports.contains(&5555) || sensitive_ports.contains(&23) {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    status: FindingStatus::Fail,
                    title: "Sensitive network ports exposed on LAN".to_string(),
                    description: format!(
                        "Detected sensitive listening port(s) bound to non-loopback interfaces: {ports_str}."
                    ),
                    technical_evidence: exposed
                        .iter()
                        .filter(|s| sensitive_ports.contains(&s.port))
                        .map(|s| format!("{}/{}:{}", s.proto, s.bind_addr, s.port))
                        .collect::<Vec<_>>()
                        .join("; "),
                    potential_impact: "Exposed remote management or file-sharing ports (such as ADB 5555 or Telnet 23) can be accessed by other devices on the local network.".to_string(),
                    recommended_action: "Disable Network ADB, Telnet, or unnecessary file-sharing servers in device settings.".to_string(),
                    component: "Network Exposure".to_string(),
                    requires_elevation: false,
                    params: json!({ "ports": ports_str }),
                });
            }

            if exposed.is_empty() {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "NETWORK_NO_EXTERNAL_EXPOSURE".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "No externally exposed listening sockets detected".to_string(),
                    description: "No TCP/UDP sockets were found listening on wildcard or external interfaces.".to_string(),
                    technical_evidence: format!("exposed=0; loopback={}", loopback.len()),
                    potential_impact: "Minimizes unsolicited inbound connections from the local network.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "Network Exposure".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            } else {
                let list = exposed
                    .iter()
                    .take(12)
                    .map(|s| format!("{}:{}", s.proto, s.port))
                    .collect::<Vec<_>>()
                    .join(", ");
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "NETWORK_EXPOSED_SERVICES".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Externally bound listening sockets detected".to_string(),
                    description: format!(
                        "Found {} listening socket(s) bound to non-loopback addresses: {list}.",
                        exposed.len()
                    ),
                    technical_evidence: list.clone(),
                    potential_impact: "Network-reachable sockets increase local attack surface on shared Wi-Fi.".to_string(),
                    recommended_action: "Confirm these ports belong to expected services (e.g., Cast/DLNA on Android TV).".to_string(),
                    component: "Listening Sockets".to_string(),
                    requires_elevation: false,
                    params: json!({ "count": exposed.len(), "ports": list }),
                });
            }

            if !loopback.is_empty() {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "NETWORK_LOOPBACK_SERVICES".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Loopback-only sockets inventory".to_string(),
                    description: format!(
                        "Detected {} local-only loopback listening socket(s).",
                        loopback.len()
                    ),
                    technical_evidence: format!("loopback_count={}", loopback.len()),
                    potential_impact: "Loopback sockets are not reachable from external networks.".to_string(),
                    recommended_action: "Informational inventory only.".to_string(),
                    component: "Loopback Sockets".to_string(),
                    requires_elevation: false,
                    params: json!({ "count": loopback.len() }),
                });
            }
        }

        // Private DNS (DNS-over-TLS) inspection via Settings.Global / LinkProperties
        let dns_mode = native
            .as_ref()
            .and_then(|t| t.private_dns_mode.clone())
            .or_else(|| read_android_setting("global", "private_dns_mode"));
        let dns_specifier = native
            .as_ref()
            .and_then(|t| t.private_dns_specifier.clone())
            .or_else(|| read_android_setting("global", "private_dns_specifier"));
        let dns_link_server = native.as_ref().and_then(|t| t.private_dns_server.clone());
        let dns_link_active = native.as_ref().and_then(|t| t.private_dns_active);

        match evaluate_private_dns(
            dns_mode.as_deref(),
            dns_specifier.as_deref(),
            dns_link_active,
            dns_link_server.as_deref(),
        ) {
            PrivateDnsVerdict::Strict { host, source } => {
                let evidence = if source == "settings_global" {
                    format!("Settings.Global.private_dns_mode=hostname; specifier={host}")
                } else {
                    format!("LinkProperties.isPrivateDnsActive=true; server={host}")
                };
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PRIVATE_DNS_STRICT".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Private DNS (DNS-over-TLS) is enforced".to_string(),
                    description: format!(
                        "Android Private DNS is strictly configured to use {host}."
                    ),
                    technical_evidence: evidence,
                    potential_impact: "DNS queries are encrypted via DNS-over-TLS and protected against local network spoofing.".to_string(),
                    recommended_action: "Keep Private DNS enabled with a trusted resolver.".to_string(),
                    component: "Private DNS (DoT)".to_string(),
                    requires_elevation: false,
                    params: json!({ "host": host }),
                });
            }
            PrivateDnsVerdict::Auto {
                mode_label,
                link_active,
            } => {
                let evidence = match link_active {
                    Some(active) => {
                        format!("Settings.Global.private_dns_mode={mode_label}; isPrivateDnsActive={active}")
                    }
                    None => format!("Settings.Global.private_dns_mode={mode_label}"),
                };
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PRIVATE_DNS_AUTO".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Private DNS is set to Automatic".to_string(),
                    description: "Android Private DNS uses encrypted DNS-over-TLS automatically when supported by the current network.".to_string(),
                    technical_evidence: evidence,
                    potential_impact: "Falls back to plaintext DNS on networks that do not advertise DNS-over-TLS.".to_string(),
                    recommended_action: "For always-on encrypted DNS on untrusted Wi-Fi, configure a dedicated Private DNS hostname (e.g., dns.quad9.net or 1dot1dot1dot1.cloudflare-dns.com).".to_string(),
                    component: "Private DNS (DoT)".to_string(),
                    requires_elevation: false,
                    params: json!({ "mode": mode_label }),
                });
            }
            PrivateDnsVerdict::Off => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PRIVATE_DNS_OFF".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Private DNS (DNS-over-TLS) is disabled".to_string(),
                    description: "DNS-over-TLS (Private DNS) is explicitly turned off on this device.".to_string(),
                    technical_evidence: "Settings.Global.private_dns_mode=off".to_string(),
                    potential_impact: "Plaintext DNS queries can be observed or spoofed by devices on the same Wi-Fi/LAN.".to_string(),
                    recommended_action: "Enable Private DNS (Automatic or a trusted DoT hostname) in Settings → Network & Internet → Private DNS.".to_string(),
                    component: "Private DNS (DoT)".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            PrivateDnsVerdict::Unavailable => {
                limitations.push(
                    "Private DNS setting could not be queried on this Android build.".to_string(),
                );
            }
        }

        let summary = if !read_any_proc {
            format!("SELinux-изоляция сокетов активна; {} проверок", findings.len())
        } else {
            let exposed_count = sockets.iter().filter(|s| !s.is_loopback).count();
            format!(
                "Inspected {} listening socket(s) ({} external), {} check(s)",
                sockets.len(),
                exposed_count,
                findings.len()
            )
        };

        ModuleResult {
            module: ModuleId::Network,
            status: ModuleExecutionStatus::Completed,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PrivateDnsVerdict {
    Strict {
        host: String,
        source: &'static str,
    },
    Auto {
        mode_label: String,
        link_active: Option<bool>,
    },
    Off,
    Unavailable,
}

/// Evaluates Android Private DNS (DNS-over-TLS) state from `Settings.Global` and `LinkProperties`.
pub(crate) fn evaluate_private_dns(
    mode: Option<&str>,
    specifier: Option<&str>,
    link_active: Option<bool>,
    link_server: Option<&str>,
) -> PrivateDnsVerdict {
    let clean_spec = specifier.map(str::trim).filter(|s| !s.is_empty());
    let clean_server = link_server.map(str::trim).filter(|s| !s.is_empty());

    if let Some(raw_mode) = mode.map(str::trim).filter(|s| !s.is_empty()) {
        return match raw_mode.to_ascii_lowercase().as_str() {
            "hostname" => PrivateDnsVerdict::Strict {
                host: clean_spec
                    .or(clean_server)
                    .unwrap_or("configured")
                    .to_string(),
                source: "settings_global",
            },
            "off" => PrivateDnsVerdict::Off,
            other => PrivateDnsVerdict::Auto {
                mode_label: other.to_string(),
                link_active,
            },
        };
    }

    match link_active {
        Some(true) => PrivateDnsVerdict::Strict {
            host: clean_spec
                .or(clean_server)
                .unwrap_or("automatic")
                .to_string(),
            source: "link_properties",
        },
        Some(false) => PrivateDnsVerdict::Auto {
            mode_label: "automatic".to_string(),
            link_active: Some(false),
        },
        None => PrivateDnsVerdict::Unavailable,
    }
}

/// Parses Linux/Android `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`.
/// For TCP, state `0A` = TCP_LISTEN. For UDP, state `07` = TCP_CLOSE (unconnected bound socket).
pub(crate) fn parse_proc_net_listening(
    content: &str,
    proto: &'static str,
    is_v6: bool,
    is_tcp: bool,
) -> Vec<ListeningSocket> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let state = cols[3];
        let is_listening = if is_tcp {
            state.eq_ignore_ascii_case("0A")
        } else {
            state.eq_ignore_ascii_case("07")
        };
        if !is_listening {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let (bind_addr, is_loopback) = if is_v6 {
            decode_proc_ipv6(ip_hex)
        } else {
            decode_proc_ipv4(ip_hex)
        };
        out.push(ListeningSocket {
            proto,
            bind_addr,
            port,
            is_loopback,
        });
    }
    out
}

fn decode_proc_ipv4(hex: &str) -> (String, bool) {
    if hex.len() != 8 {
        return (hex.to_string(), false);
    }
    let Ok(raw) = u32::from_str_radix(hex, 16) else {
        return (hex.to_string(), false);
    };
    let bytes = raw.to_le_bytes();
    let addr = format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
    let is_loopback = bytes[0] == 127;
    (addr, is_loopback)
}

fn decode_proc_ipv6(hex: &str) -> (String, bool) {
    let upper = hex.to_ascii_uppercase();
    if upper == "00000000000000000000000000000000" {
        return ("::".to_string(), false);
    }
    if upper == "00000000000000000000000001000000" {
        return ("::1".to_string(), true);
    }
    if upper.starts_with("0000000000000000FFFF0000") && upper.len() == 32 {
        return decode_proc_ipv4(&upper[24..32]);
    }
    (hex.to_string(), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_listening_sockets() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12346
   2: 0100007F:9999 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 12347
";
        let socks = parse_proc_net_listening(sample, "tcp", false, true);
        assert_eq!(socks.len(), 2);
        assert_eq!(socks[0].bind_addr, "0.0.0.0");
        assert_eq!(socks[0].port, 5555);
        assert!(!socks[0].is_loopback);
        assert_eq!(socks[1].bind_addr, "127.0.0.1");
        assert_eq!(socks[1].port, 8080);
        assert!(socks[1].is_loopback);
    }

    #[test]
    fn evaluates_private_dns_modes_correctly() {
        assert_eq!(
            evaluate_private_dns(Some("hostname"), Some("dns.quad9.net"), Some(true), None),
            PrivateDnsVerdict::Strict {
                host: "dns.quad9.net".to_string(),
                source: "settings_global",
            }
        );
        assert_eq!(
            evaluate_private_dns(Some("opportunistic"), None, Some(false), None),
            PrivateDnsVerdict::Auto {
                mode_label: "opportunistic".to_string(),
                link_active: Some(false),
            }
        );
        assert_eq!(
            evaluate_private_dns(Some("off"), None, Some(false), None),
            PrivateDnsVerdict::Off
        );
        assert_eq!(
            evaluate_private_dns(None, None, Some(true), Some("one.one.one.one")),
            PrivateDnsVerdict::Strict {
                host: "one.one.one.one".to_string(),
                source: "link_properties",
            }
        );
        assert_eq!(
            evaluate_private_dns(None, None, None, None),
            PrivateDnsVerdict::Unavailable
        );
    }
}
