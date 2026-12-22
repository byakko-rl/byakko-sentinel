use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::time::Instant;
use uuid::Uuid;

pub struct NetworkAudit;

impl AuditCheck for NetworkAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Network
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        let out = match run_readonly_command(AllowedBinary::Ss, &["-tulnp"]) {
            Ok(o) if o.success() => o,
            Ok(o) => {
                limitations.push(format!("`ss -tulnp` exited unsuccessfully: {}", o.stderr.trim()));
                return ModuleResult {
                    module: ModuleId::Network,
                    status: ModuleExecutionStatus::Error,
                    duration_ms: timer.elapsed().as_millis() as u64,
                    summary: "Failed to enumerate listening sockets with `ss`.".to_string(),
                    limitations,
                    findings,
                };
            }
            Err(e) => {
                limitations.push(format!("Unable to execute `ss`: {e}"));
                return ModuleResult {
                    module: ModuleId::Network,
                    status: ModuleExecutionStatus::Unavailable,
                    duration_ms: timer.elapsed().as_millis() as u64,
                    summary: "`ss` command is unavailable.".to_string(),
                    limitations,
                    findings,
                };
            }
        };

        let sockets = parse_ss_tulnp(&out.stdout);
        let mut loopback_sockets = Vec::new();
        let mut exposed_sockets = Vec::new();
        let mut multicast_sockets = Vec::new();
        let mut hidden_process_count = 0_usize;

        for s in sockets {
            if s.process.is_none() {
                hidden_process_count += 1;
            }
            match classify_bind_address(&s.address) {
                BindScope::Loopback => loopback_sockets.push(s),
                BindScope::Multicast => multicast_sockets.push(s),
                BindScope::NetworkExposed => exposed_sockets.push(s),
            }
        }

        let mut status = ModuleExecutionStatus::Completed;
        if hidden_process_count > 0 {
            status = ModuleExecutionStatus::Partial;
            limitations.push(format!(
                "Process names for {hidden_process_count} listening socket(s) are hidden by the Linux kernel without elevated privileges."
            ));
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_PROCESS_VISIBILITY_LIMITED".to_string(),
                module: ModuleId::Network,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: format!(
                    "Process ownership hidden for {hidden_process_count} listening socket(s)"
                ),
                description: "The Linux kernel hides owning process names for sockets belonging to other users (such as root) when queried without elevated privileges.".to_string(),
                technical_evidence: format!(
                    "Total listening sockets: {} (exposed: {}, loopback: {}, multicast: {}). Sockets without visible process: {}.",
                    exposed_sockets.len() + loopback_sockets.len() + multicast_sockets.len(),
                    exposed_sockets.len(),
                    loopback_sockets.len(),
                    multicast_sockets.len(),
                    hidden_process_count
                ),
                potential_impact: "Socket addresses and ports are accurate, but identifying root-owned services requires elevated inspection.".to_string(),
                recommended_action: "Run `sudo ss -tulnp` in a terminal to view full process ownership.".to_string(),
                component: "network-stack".to_string(),
                requires_elevation: true,
                params: json!({ "hiddenCount": hidden_process_count }),
            });
        }

        // Partition sensitive exposed ports vs general exposed ports
        let mut sensitive_exposed = Vec::new();
        let mut general_exposed = Vec::new();
        for s in &exposed_sockets {
            if is_sensitive_port(s.port) {
                sensitive_exposed.push(s);
            } else {
                general_exposed.push(s);
            }
        }

        if !sensitive_exposed.is_empty() {
            let evidence = format_socket_list(&sensitive_exposed);
            let ports: BTreeSet<u16> = sensitive_exposed.iter().map(|s| s.port).collect();
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_SENSITIVE_PORT_EXPOSED".to_string(),
                module: ModuleId::Network,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: format!(
                    "{} sensitive service port(s) exposed on non-loopback interfaces",
                    sensitive_exposed.len()
                ),
                description: "Services commonly intended for local or trusted internal access (databases, caches, unencrypted remote admin, or Docker APIs) are bound to network-reachable addresses.".to_string(),
                technical_evidence: evidence,
                potential_impact: "If not strictly firewalled, sensitive services may be reachable from other machines on your network.".to_string(),
                recommended_action: "Bind internal services to 127.0.0.1 / ::1 whenever remote access is unnecessary, and enforce host firewall rules.".to_string(),
                component: "network-sockets".to_string(),
                requires_elevation: false,
                params: json!({ "ports": ports.into_iter().collect::<Vec<_>>() }),
            });
        }

        if !general_exposed.is_empty() {
            let evidence = format_socket_list(&general_exposed);
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_EXPOSED_SERVICES".to_string(),
                module: ModuleId::Network,
                severity: Severity::Low,
                status: FindingStatus::Warn,
                title: format!(
                    "{} service socket(s) listening on network-accessible interfaces",
                    general_exposed.len()
                ),
                description: "One or more TCP/UDP sockets are bound to wildcard (0.0.0.0 / ::) or LAN interface addresses rather than loopback-only.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Network-bound services expand the host's reachable attack surface, especially on untrusted Wi-Fi or shared networks.".to_string(),
                recommended_action: "Verify that every listed service is expected and restrict unnecessary listeners to loopback or block them with your firewall.".to_string(),
                component: "network-sockets".to_string(),
                requires_elevation: false,
                params: json!({ "count": general_exposed.len() }),
            });
        }

        if exposed_sockets.is_empty() {
            let evidence = if loopback_sockets.is_empty() {
                "No listening TCP/UDP sockets detected.".to_string()
            } else {
                format!(
                    "Only loopback-bound sockets detected ({}):\n{}",
                    loopback_sockets.len(),
                    format_socket_list(&loopback_sockets.iter().collect::<Vec<_>>())
                )
            };
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_NO_EXTERNAL_EXPOSURE".to_string(),
                module: ModuleId::Network,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "No network-exposed listening ports detected".to_string(),
                description: "All detected listening services are restricted to loopback interfaces.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Minimal unsolicited network attack surface.".to_string(),
                recommended_action: "No action required.".to_string(),
                component: "network-sockets".to_string(),
                requires_elevation: false,
                params: json!({ "loopbackCount": loopback_sockets.len() }),
            });
        } else if !loopback_sockets.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_LOOPBACK_SERVICES".to_string(),
                module: ModuleId::Network,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: format!(
                    "{} local-only service(s) bound to loopback",
                    loopback_sockets.len()
                ),
                description: "These services listen exclusively on loopback addresses (127.0.0.0/8 or ::1) and are not directly reachable from external networks.".to_string(),
                technical_evidence: format_socket_list(&loopback_sockets.iter().collect::<Vec<_>>()),
                potential_impact: "Isolated from external network access.".to_string(),
                recommended_action: "Informational inventory; no action required.".to_string(),
                component: "network-sockets".to_string(),
                requires_elevation: false,
                params: json!({ "count": loopback_sockets.len() }),
            });
        }

        ModuleResult {
            module: ModuleId::Network,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!(
                "{} exposed, {} loopback, {} multicast listening socket(s).",
                exposed_sockets.len(),
                loopback_sockets.len(),
                multicast_sockets.len()
            ),
            limitations,
            findings,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListeningSocket {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindScope {
    Loopback,
    Multicast,
    NetworkExposed,
}

pub(crate) fn parse_ss_tulnp(stdout: &str) -> Vec<ListeningSocket> {
    let mut results = Vec::new();
    let mut seen = BTreeSet::new();

    for (idx, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (idx == 0 && trimmed.starts_with("Netid")) {
            continue;
        }

        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }

        let proto = cols[0].to_lowercase();
        if !matches!(proto.as_str(), "tcp" | "udp" | "tcp6" | "udp6") {
            continue;
        }

        let state = cols[1];
        if (proto.starts_with("tcp") && state != "LISTEN")
            || (proto.starts_with("udp") && state != "UNCONN")
        {
            continue;
        }

        let local_addr_port = cols[4];
        let Some((address, port)) = split_addr_port(local_addr_port) else {
            continue;
        };

        let process = if cols.len() >= 7 {
            extract_process_name(&cols[6..].join(" "))
        } else {
            None
        };

        let dedup_key = (proto.clone(), address.clone(), port, process.clone());
        if seen.insert(dedup_key) {
            results.push(ListeningSocket {
                protocol: proto,
                address,
                port,
                process,
            });
        }
    }

    results
}

fn split_addr_port(token: &str) -> Option<(String, u16)> {
    // Handles: 127.0.0.1:323, 0.0.0.0:5353, [::1]:631, [::]:22, *:80, 127.0.0.53%lo:53
    let (raw_addr, port_str) = token.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let addr = raw_addr
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split('%')
        .next()
        .unwrap_or(raw_addr)
        .to_string();
    Some((addr, port))
}

fn extract_process_name(raw: &str) -> Option<String> {
    // Example: users:(("chrome",pid=11684,fd=116))
    let start = raw.find("((\"")?;
    let rest = &raw[start + 3..];
    let end = rest.find('"')?;
    let name = &rest[..end];
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

pub(crate) fn classify_bind_address(addr: &str) -> BindScope {
    let lower = addr.to_lowercase();
    if lower == "::1" || lower == "localhost" || lower.starts_with("127.") {
        return BindScope::Loopback;
    }
    if lower.starts_with("224.")
        || lower.starts_with("239.")
        || lower.starts_with("ff0")
        || lower.starts_with("ff1")
    {
        return BindScope::Multicast;
    }
    BindScope::NetworkExposed
}

fn is_sensitive_port(port: u16) -> bool {
    matches!(
        port,
        21 | 23 | 111 | 445 | 2375 | 3306 | 5432 | 5900 | 6379 | 9200 | 11211 | 27017
    )
}

fn format_socket_list(sockets: &[&ListeningSocket]) -> String {
    sockets
        .iter()
        .map(|s| {
            let proc_label = s
                .process
                .as_deref()
                .unwrap_or("hidden (requires elevated privileges)");
            let service_hint = well_known_port_hint(s.port)
                .map(|h| format!(" [{h}]"))
                .unwrap_or_default();
            format!(
                "{:<4} {}:{}  ->  {}{}",
                s.protocol.to_uppercase(),
                s.address,
                s.port,
                proc_label,
                service_hint
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn well_known_port_hint(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        53 => Some("DNS"),
        80 => Some("HTTP"),
        111 => Some("RPCbind"),
        443 => Some("HTTPS"),
        445 => Some("SMB"),
        631 => Some("CUPS Printing"),
        2375 => Some("Docker API - unencrypted"),
        3306 => Some("MySQL"),
        5353 => Some("mDNS"),
        5432 => Some("PostgreSQL"),
        5900 => Some("VNC"),
        6379 => Some("Redis"),
        9200 => Some("Elasticsearch"),
        11211 => Some("Memcached"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ss_tulnp_and_classifies_scopes() {
        let sample = "\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    127.0.0.1:631      0.0.0.0:*
tcp   LISTEN 0      128    0.0.0.0:5432       0.0.0.0:*         users:((\"postgres\",pid=900,fd=5))
udp   UNCONN 0      0      224.0.0.251:5353   0.0.0.0:*         users:((\"chrome\",pid=11684,fd=116))
tcp   LISTEN 0      4096   [::]:22            [::]:*
";
        let parsed = parse_ss_tulnp(sample);
        assert_eq!(parsed.len(), 4);

        assert_eq!(classify_bind_address(&parsed[0].address), BindScope::Loopback);
        assert_eq!(parsed[0].process, None);

        assert_eq!(classify_bind_address(&parsed[1].address), BindScope::NetworkExposed);
        assert_eq!(parsed[1].port, 5432);
        assert!(is_sensitive_port(parsed[1].port));
        assert_eq!(parsed[1].process.as_deref(), Some("postgres"));

        assert_eq!(classify_bind_address(&parsed[2].address), BindScope::Multicast);
        assert_eq!(classify_bind_address(&parsed[3].address), BindScope::NetworkExposed);
    }
}
