use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::{parse_reg_dword, parse_reg_query_line};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;
use uuid::Uuid;

pub struct NetworkAudit;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListeningSocket {
    pub protocol: String,
    pub local_addr: String,
    pub port: u16,
    pub pid: u32,
    pub process_name: Option<String>,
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

        // 1. Check SMBv1 protocol status (legacy critical risk)
        if check_smbv1_enabled() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_NETWORK_SMBV1_ENABLED".to_string(),
                module: ModuleId::Network,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: "Legacy SMBv1 protocol appears enabled".to_string(),
                description: "Registry settings indicate that the deprecated SMBv1 server or client driver (`mrxsmb10` / `SMB1`) is active.".to_string(),
                technical_evidence: r"Checked LanmanServer\Parameters\SMB1 and Services\mrxsmb10\Start: SMBv1 is enabled.".to_string(),
                potential_impact: "SMBv1 lacks modern encryption/signing and is a primary vector for ransomware and lateral movement (e.g., EternalBlue-class attacks).".to_string(),
                recommended_action: "Disable SMBv1 via elevated PowerShell: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`.".to_string(),
                component: "smb".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        // 2. Enumerate listening sockets via `netstat -ano` and map PIDs via `tasklist /FO CSV /NH`
        let pid_map = build_pid_process_map();
        let netstat_out = run_readonly_command(AllowedBinary::WinNetstat, &["-ano"]);

        let Ok(out) = netstat_out else {
            limitations.push("Failed to execute netstat.exe.".to_string());
            return ModuleResult {
                module: ModuleId::Network,
                status: ModuleExecutionStatus::Partial,
                duration_ms: timer.elapsed().as_millis() as u64,
                summary: "Could not enumerate listening sockets.".to_string(),
                limitations,
                findings,
            };
        };

        if !out.success() {
            limitations.push("netstat.exe exited with an error.".to_string());
            return ModuleResult {
                module: ModuleId::Network,
                status: ModuleExecutionStatus::Partial,
                duration_ms: timer.elapsed().as_millis() as u64,
                summary: "Could not enumerate listening sockets.".to_string(),
                limitations,
                findings,
            };
        }

        let sockets = parse_netstat_ano(&out.stdout, &pid_map);
        let exposed: Vec<&ListeningSocket> = sockets.iter().filter(|s| !s.is_loopback).collect();
        let loopback: Vec<&ListeningSocket> = sockets.iter().filter(|s| s.is_loopback).collect();

        const SENSITIVE_PORTS: &[u16] = &[
            21, 23, 139, 445, 2375, 3306, 3389, 5432, 5900, 5985, 6379, 27017,
        ];

        let sensitive_exposed: Vec<&ListeningSocket> = exposed
            .iter()
            .copied()
            .filter(|s| SENSITIVE_PORTS.contains(&s.port))
            .collect();

        if !sensitive_exposed.is_empty() {
            let unique_ports: BTreeSet<String> = sensitive_exposed
                .iter()
                .map(|s| format!("{}/{}", s.port, s.protocol))
                .collect();
            let port_list: Vec<String> = unique_ports.into_iter().collect();
            let evidence = sensitive_exposed
                .iter()
                .map(|s| format_socket_line(s))
                .collect::<Vec<_>>()
                .join("\n");

            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_SENSITIVE_PORT_EXPOSED".to_string(),
                module: ModuleId::Network,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: format!(
                    "Sensitive ports listening on network interfaces ({})",
                    port_list.join(", ")
                ),
                description: "Services commonly intended for local or trusted-network access (SMB, RDP, WinRM, databases, unencrypted protocols) are listening on non-loopback addresses.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Unless strictly blocked by Windows Defender Firewall, these services may be reachable from other hosts on the network.".to_string(),
                recommended_action: "Bind internal services to `127.0.0.1` / `::1` when remote access is unnecessary, and verify inbound rules in Windows Defender Firewall.".to_string(),
                component: "network".to_string(),
                requires_elevation: false,
                params: json!({ "ports": port_list }),
            });
        }

        if !exposed.is_empty() {
            let evidence = exposed
                .iter()
                .take(40)
                .map(|s| format_socket_line(s))
                .collect::<Vec<_>>()
                .join("\n");

            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_EXPOSED_SERVICES".to_string(),
                module: ModuleId::Network,
                severity: Severity::Medium,
                status: FindingStatus::Warn,
                title: format!(
                    "{} listening socket(s) bound to non-loopback interfaces",
                    exposed.len()
                ),
                description: "One or more TCP/UDP sockets are bound to wildcard (`0.0.0.0` / `[::]`) or LAN addresses rather than loopback.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Network-bound services expand the reachable attack surface, especially on public Wi-Fi networks.".to_string(),
                recommended_action: "Review the technical evidence list and restrict unneeded services to localhost or block them in Windows Firewall.".to_string(),
                component: "network".to_string(),
                requires_elevation: false,
                params: json!({ "count": exposed.len() }),
            });
        } else {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_NO_EXTERNAL_EXPOSURE".to_string(),
                module: ModuleId::Network,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "No network-exposed listening ports detected".to_string(),
                description: "All detected listening sockets are restricted exclusively to loopback addresses.".to_string(),
                technical_evidence: format!("Loopback sockets: {}", loopback.len()),
                potential_impact: "Minimal inbound network attack surface.".to_string(),
                recommended_action: "No action required.".to_string(),
                component: "network".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        if !loopback.is_empty() {
            let evidence = loopback
                .iter()
                .take(30)
                .map(|s| format_socket_line(s))
                .collect::<Vec<_>>()
                .join("\n");

            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "NETWORK_LOOPBACK_SERVICES".to_string(),
                module: ModuleId::Network,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: format!("{} local-only (loopback) listening service(s) detected", loopback.len()),
                description: "These services listen only on `127.0.0.1` or `[::1]` and are not directly reachable from external networks.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Isolated from direct external network connections.".to_string(),
                recommended_action: "Informational inventory; no action required.".to_string(),
                component: "network".to_string(),
                requires_elevation: false,
                params: json!({ "count": loopback.len() }),
            });
        }

        let summary = format!(
            "Enumerated {} listening socket(s): {} network-exposed, {} loopback.",
            sockets.len(),
            exposed.len(),
            loopback.len()
        );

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

fn format_socket_line(s: &ListeningSocket) -> String {
    let proc_label = s.process_name.as_deref().unwrap_or("unknown");
    format!(
        "{:<4} {:<24} pid={:<6} process={}",
        s.protocol,
        format!("{}:{}", s.local_addr, s.port),
        s.pid,
        proc_label
    )
}

fn check_smbv1_enabled() -> bool {
    // Check LanmanServer\Parameters\SMB1 (explicitly 1 = enabled)
    if let Ok(out) = run_readonly_command(
        AllowedBinary::WinReg,
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "/v",
            "SMB1",
        ],
    ) {
        if out.success() {
            for line in out.stdout.lines() {
                if let Some((name, _rt, val)) = parse_reg_query_line(line) {
                    if name.eq_ignore_ascii_case("SMB1") && parse_reg_dword(val) == Some(1) {
                        return true;
                    }
                }
            }
        }
    }

    // Check mrxsmb10 driver Start value (2 = Auto, 3 = Manual; 4 = Disabled; absent = not installed)
    if let Ok(out) = run_readonly_command(
        AllowedBinary::WinReg,
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10",
            "/v",
            "Start",
        ],
    ) {
        if out.success() {
            for line in out.stdout.lines() {
                if let Some((name, _rt, val)) = parse_reg_query_line(line) {
                    if name.eq_ignore_ascii_case("Start") {
                        if let Some(start) = parse_reg_dword(val) {
                            if start != 4 {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }

    false
}

fn build_pid_process_map() -> HashMap<u32, String> {
    let Ok(out) = run_readonly_command(AllowedBinary::WinTasklist, &["/FO", "CSV", "/NH"]) else {
        return HashMap::new();
    };
    if !out.success() {
        return HashMap::new();
    }
    parse_tasklist_csv(&out.stdout)
}

pub(crate) fn parse_tasklist_csv(output: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        // Format: "Image Name","PID","Session Name","Session#","Mem Usage"
        let mut fields = line.split("\",\"");
        let Some(first) = fields.next() else {
            continue;
        };
        let Some(second) = fields.next() else {
            continue;
        };
        let name = first.trim_start_matches('"').trim();
        let pid_str = second.trim_matches('"').trim();
        if let Ok(pid) = pid_str.parse::<u32>() {
            map.insert(pid, name.to_string());
        }
    }
    map
}

pub(crate) fn parse_netstat_ano(
    output: &str,
    pid_map: &HashMap<u32, String>,
) -> Vec<ListeningSocket> {
    let mut sockets = Vec::new();
    let mut seen = BTreeSet::new();

    for raw in output.lines() {
        let line = raw.trim();
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let proto = parts[0].to_uppercase();
        if proto != "TCP" && proto != "UDP" {
            continue;
        }

        let (local_raw, pid_str) = if proto == "TCP" {
            // TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    912
            if parts.len() < 5 {
                continue;
            }
            let state = parts[3].to_uppercase();
            // Accept English "LISTENING" and localized equivalents when foreign is 0.0.0.0:0 / [::]:0
            let is_listen = state == "LISTENING"
                || (parts[2] == "0.0.0.0:0" || parts[2] == "[::]:0")
                    && !state.contains("ESTAB")
                    && !state.contains("WAIT");
            if !is_listen {
                continue;
            }
            (parts[1], parts[4])
        } else {
            // UDP    0.0.0.0:5353    *:*    1420
            (parts[1], parts[3])
        };

        let Some((addr, port)) = split_addr_port(local_raw) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let dedup_key = (proto.clone(), addr.clone(), port, pid);
        if !seen.insert(dedup_key) {
            continue;
        }

        let is_loopback = is_loopback_addr(&addr);
        let process_name = pid_map.get(&pid).cloned();

        sockets.push(ListeningSocket {
            protocol: proto,
            local_addr: addr,
            port,
            pid,
            process_name,
            is_loopback,
        });
    }

    sockets
}

fn split_addr_port(raw: &str) -> Option<(String, u16)> {
    let idx = raw.rfind(':')?;
    let addr = raw[..idx].to_string();
    let port = raw[idx + 1..].parse::<u16>().ok()?;
    Some((addr, port))
}

fn is_loopback_addr(addr: &str) -> bool {
    addr.starts_with("127.") || addr == "[::1]" || addr == "::1"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tasklist_and_netstat_ano() {
        let tasklist = r#""System","4","Services","0","144 K"
"svchost.exe","912","Services","0","18,000 K"
"postgres.exe","4120","Services","0","32,000 K"
"#;
        let pid_map = parse_tasklist_csv(tasklist);
        assert_eq!(pid_map.get(&4).map(String::as_str), Some("System"));
        assert_eq!(pid_map.get(&4120).map(String::as_str), Some("postgres.exe"));

        let netstat = r#"
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       4120
  TCP    [::]:135               [::]:0                 LISTENING       912
  TCP    192.168.1.50:55120     1.1.1.1:443            ESTABLISHED     912
  UDP    0.0.0.0:5353           *:*                                    912
"#;
        let sockets = parse_netstat_ano(netstat, &pid_map);
        assert_eq!(sockets.len(), 4);
        assert_eq!(sockets[0].port, 445);
        assert!(!sockets[0].is_loopback);
        assert_eq!(sockets[0].process_name.as_deref(), Some("System"));
        assert_eq!(sockets[1].port, 5432);
        assert!(sockets[1].is_loopback);
    }
}
