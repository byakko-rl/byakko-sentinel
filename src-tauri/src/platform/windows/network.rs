use crate::engine::command_runner::{
    run_readonly_command, run_readonly_powershell, AllowedBinary,
};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::{parse_reg_dword, parse_reg_query_line};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};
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

        // 1. Check SMBv1 protocol status (legacy critical risk: WannaCry / EternalBlue)
        match query_smbv1_status() {
            SmbV1State::Enabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_NETWORK_SMBV1_ENABLED".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "Legacy SMBv1 protocol is enabled".to_string(),
                    description: "Windows SMB server configuration or registry settings indicate that the deprecated SMBv1 protocol (`SMB1` / `EnableSMB1Protocol` / `mrxsmb10`) is enabled.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "SMBv1 lacks modern encryption/signing and is a primary vector for ransomware and lateral movement (e.g., WannaCry / EternalBlue-class attacks).".to_string(),
                    recommended_action: "Disable SMBv1 via elevated PowerShell: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` and `Set-SmbServerConfiguration -EnableSMB1Protocol $false`.".to_string(),
                    component: "smb".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            SmbV1State::Disabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_NETWORK_SMBV1_DISABLED".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Legacy SMBv1 protocol is disabled".to_string(),
                    description: "The deprecated SMBv1 protocol is disabled or not installed on this Windows system.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Eliminates exposure to legacy SMBv1 vulnerabilities such as EternalBlue / WannaCry.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "smb".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 2. DNS-over-HTTPS (DoH) configuration check
        match query_doh_status() {
            DohState::Enabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_NETWORK_DOH_ENABLED".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "DNS-over-HTTPS (DoH) is enabled".to_string(),
                    description: "Windows DNS client configuration indicates that encrypted DNS-over-HTTPS (DoH) is enabled globally or on at least one network interface.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Protects DNS queries against eavesdropping and tampering on local or public networks.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "dns-doh".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            DohState::NotEnabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_NETWORK_DOH_NOT_ENABLED".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "DNS-over-HTTPS (DoH) is not enabled".to_string(),
                    description: "Windows DNS client settings do not show automatic DoH (`EnableAutoDoh=2`) or interface-specific `DohFlags` enabled.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Plaintext DNS queries can be observed or spoofed by observers on untrusted Wi-Fi or ISP networks.".to_string(),
                    recommended_action: "Configure encrypted DNS in Settings -> Network & Internet -> DNS server assignment -> Encrypted preferred / DNS over HTTPS.".to_string(),
                    component: "dns-doh".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 3. Enumerate listening sockets via `netstat -ano` and map PIDs via `tasklist /FO CSV /NH`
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

        // 4. WinRM / PowerShell Remoting check (service startup type + ports 5985/5986)
        let winrm_start = query_reg_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Services\WinRM",
            "Start",
        );
        match evaluate_winrm_state(&sockets, winrm_start) {
            WinRmState::Listening {
                ports,
                has_http,
                evidence,
            } => {
                let severity = if has_http {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_NETWORK_WINRM_LISTENING".to_string(),
                    module: ModuleId::Network,
                    severity,
                    status: FindingStatus::Warn,
                    title: format!(
                        "WinRM / PowerShell Remoting is listening ({})",
                        ports.join(", ")
                    ),
                    description: "Windows Remote Management (WinRM) is actively listening for remote administration connections on port 5985 (HTTP) and/or 5986 (HTTPS).".to_string(),
                    technical_evidence: evidence,
                    potential_impact: if has_http {
                        "Unencrypted WinRM over HTTP (5985) and exposed remote management endpoints increase lateral movement risk if not strictly firewalled."
                    } else {
                        "Active WinRM remote management endpoints expand the administrative attack surface if remote PowerShell access is not needed."
                    }
                    .to_string(),
                    recommended_action: "If PowerShell Remoting is not required, disable it via elevated PowerShell (`Disable-PSRemoting -Force`) or restrict WinRM firewall rules to trusted management subnets.".to_string(),
                    component: "winrm".to_string(),
                    requires_elevation: false,
                    params: json!({ "ports": ports, "hasHttp": has_http }),
                });
            }
            WinRmState::Disabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_NETWORK_WINRM_DISABLED".to_string(),
                    module: ModuleId::Network,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "WinRM / PowerShell Remoting is not listening".to_string(),
                    description: "No listening WinRM sockets (5985/5986) were detected and the WinRM service is not configured for automatic startup.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Reduces remote administration attack surface on this workstation.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "winrm".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            WinRmState::ConfiguredAutoNotListening => {}
        }

        let exposed: Vec<&ListeningSocket> = sockets.iter().filter(|s| !s.is_loopback).collect();
        let loopback: Vec<&ListeningSocket> = sockets.iter().filter(|s| s.is_loopback).collect();

        let (sensitive_exposed, system_smb_exposed) = partition_sensitive_sockets(&exposed);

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
                description: "Services commonly intended for local or trusted-network access (RDP, WinRM, databases, unencrypted protocols, Docker API) are listening on non-loopback addresses.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Unless strictly blocked by Windows Defender Firewall, these services may be reachable from other hosts on the network.".to_string(),
                recommended_action: "Bind internal services to `127.0.0.1` / `::1` when remote access is unnecessary, and verify inbound rules in Windows Defender Firewall (`wf.msc`).".to_string(),
                component: "network".to_string(),
                requires_elevation: false,
                params: json!({ "ports": port_list }),
            });
        }

        if !system_smb_exposed.is_empty() {
            let unique_ports: BTreeSet<String> = system_smb_exposed
                .iter()
                .map(|s| format!("{}/{}", s.port, s.protocol))
                .collect();
            let port_list: Vec<String> = unique_ports.into_iter().collect();
            let evidence = system_smb_exposed
                .iter()
                .map(|s| format_socket_line(s))
                .collect::<Vec<_>>()
                .join("\n");

            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_NETWORK_SMB_PORTS_LISTENING".to_string(),
                module: ModuleId::Network,
                severity: Severity::Low,
                status: FindingStatus::Warn,
                title: format!(
                    "Windows System SMB/NetBIOS ports listening ({})",
                    port_list.join(", ")
                ),
                description: "The built-in Windows `System` process (PID 4) is listening on standard SMB/NetBIOS ports (`139`/`445`). This is normal by default on Windows, but inbound access should remain blocked on untrusted networks.".to_string(),
                technical_evidence: evidence,
                potential_impact: "If File and Printer Sharing inbound rules are allowed on Public networks or virtual LAN/VPN adapters (such as Radmin VPN or Hamachi), shared folders may be exposed to other peers.".to_string(),
                recommended_action: "Open Windows Defender Firewall with Advanced Security (`wf.msc`) and verify that inbound \"File and Printer Sharing\" rules are disabled for the Public profile and any untrusted VPN/LAN adapters.".to_string(),
                component: "windows-smb".to_string(),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SmbV1State {
    Enabled(String),
    Disabled(String),
}

fn query_smbv1_status() -> SmbV1State {
    // 1. Registry checks (fast, no elevation needed)
    let smb1_reg = query_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    );
    let mrxsmb10_start = query_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10",
        "Start",
    );

    // 2. PowerShell Get-SmbServerConfiguration (may require elevation on some systems; best-effort)
    let ps_script = "Get-SmbServerConfiguration -ErrorAction SilentlyContinue | Select-Object EnableSMB1Protocol | ConvertTo-Json -Compress";
    let ps_enabled = run_readonly_powershell(ps_script, Duration::from_secs(8))
        .ok()
        .filter(|o| o.success() && !o.stdout.trim().is_empty())
        .and_then(|o| parse_smb_server_config_json(&o.stdout));

    evaluate_smbv1_state(smb1_reg, mrxsmb10_start, ps_enabled)
}

fn query_reg_dword(key: &str, value_name: &str) -> Option<u32> {
    let out = run_readonly_command(AllowedBinary::WinReg, &["query", key, "/v", value_name]).ok()?;
    if !out.success() {
        return None;
    }
    for line in out.stdout.lines() {
        if let Some((name, _rt, val)) = parse_reg_query_line(line) {
            if name.eq_ignore_ascii_case(value_name) {
                return parse_reg_dword(val);
            }
        }
    }
    None
}

pub(crate) fn parse_smb_server_config_json(json_str: &str) -> Option<bool> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return None;
    }
    let val = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;
    let obj = match &val {
        serde_json::Value::Array(arr) => arr.first()?,
        serde_json::Value::Object(_) => &val,
        _ => return None,
    };
    obj.get("EnableSMB1Protocol").and_then(|v| v.as_bool())
}

pub(crate) fn evaluate_smbv1_state(
    smb1_reg: Option<u32>,
    mrxsmb10_start: Option<u32>,
    ps_enable_smb1: Option<bool>,
) -> SmbV1State {
    let ev = format!(
        "LanmanServer\\Parameters\\SMB1={:?}\nServices\\mrxsmb10\\Start={:?}\nGet-SmbServerConfiguration.EnableSMB1Protocol={:?}",
        smb1_reg, mrxsmb10_start, ps_enable_smb1
    );

    if smb1_reg == Some(1)
        || ps_enable_smb1 == Some(true)
        || mrxsmb10_start.is_some_and(|start| start != 4)
    {
        SmbV1State::Enabled(ev)
    } else {
        SmbV1State::Disabled(ev)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WinRmState {
    Listening {
        ports: Vec<String>,
        has_http: bool,
        evidence: String,
    },
    Disabled(String),
    ConfiguredAutoNotListening,
}

pub(crate) fn evaluate_winrm_state(
    sockets: &[ListeningSocket],
    winrm_start: Option<u32>,
) -> WinRmState {
    let winrm_sockets: Vec<&ListeningSocket> = sockets
        .iter()
        .filter(|s| s.port == 5985 || s.port == 5986)
        .collect();

    if !winrm_sockets.is_empty() {
        let unique_ports: BTreeSet<String> = winrm_sockets
            .iter()
            .map(|s| format!("{}/{}", s.port, s.protocol))
            .collect();
        let ports: Vec<String> = unique_ports.into_iter().collect();
        let has_http = winrm_sockets.iter().any(|s| s.port == 5985);
        let socket_lines = winrm_sockets
            .iter()
            .map(|s| format_socket_line(s))
            .collect::<Vec<_>>()
            .join("\n");
        let evidence = format!(
            "Services\\WinRM\\Start={:?}\nListening WinRM sockets:\n{}",
            winrm_start, socket_lines
        );
        return WinRmState::Listening {
            ports,
            has_http,
            evidence,
        };
    }

    if winrm_start == Some(2) {
        WinRmState::ConfiguredAutoNotListening
    } else {
        WinRmState::Disabled(format!(
            "Services\\WinRM\\Start={:?}\nNo listening sockets on ports 5985/5986.",
            winrm_start
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DohState {
    Enabled(String),
    NotEnabled(String),
}

fn query_doh_status() -> DohState {
    let enable_auto_doh = query_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableAutoDoh",
    );

    let interface_entries = run_readonly_command(
        AllowedBinary::WinReg,
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters",
            "/s",
            "/v",
            "DohFlags",
        ],
    )
    .ok()
    .filter(|o| o.success())
    .map(|o| parse_doh_interface_flags(&o.stdout))
    .unwrap_or_default();

    evaluate_doh_state(enable_auto_doh, &interface_entries)
}

fn parse_reg_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

pub(crate) fn parse_doh_interface_flags(output: &str) -> Vec<(String, u64)> {
    let mut results = Vec::new();
    let mut current_key = String::new();

    for raw in output.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("HKEY_") || trimmed.starts_with("HKLM\\") {
            current_key = trimmed.to_string();
            continue;
        }
        if let Some((name, _rtype, val)) = parse_reg_query_line(raw) {
            if name.eq_ignore_ascii_case("DohFlags") {
                if let Some(flags) = parse_reg_u64(val) {
                    results.push((current_key.clone(), flags));
                }
            }
        }
    }

    results
}

pub(crate) fn evaluate_doh_state(
    enable_auto_doh: Option<u32>,
    interface_entries: &[(String, u64)],
) -> DohState {
    let active_interfaces: Vec<String> = interface_entries
        .iter()
        .filter(|(_, flags)| *flags > 0)
        .map(|(key, flags)| format!("{key} (DohFlags=0x{flags:x})"))
        .collect();

    let ev = format!(
        "Dnscache\\Parameters\\EnableAutoDoh={:?}\nInterfaceSpecificParameters active DohFlags entries: {}",
        enable_auto_doh,
        if active_interfaces.is_empty() {
            "none".to_string()
        } else {
            active_interfaces.join("; ")
        }
    );

    if enable_auto_doh == Some(2) || !active_interfaces.is_empty() {
        DohState::Enabled(ev)
    } else {
        DohState::NotEnabled(ev)
    }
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

const SENSITIVE_PORTS: &[u16] = &[
    21, 23, 139, 445, 2375, 3306, 3389, 5432, 5900, 5985, 6379, 27017,
];

fn is_system_smb_socket(s: &ListeningSocket) -> bool {
    (s.port == 139 || s.port == 445)
        && (s.pid == 4
            || s.process_name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case("System")))
}

/// Splits non-loopback sensitive sockets into:
/// - `other_sensitive`: third-party/non-System sensitive services (DBs, Redis, RDP, Docker API, etc.)
/// - `system_smb`: built-in Windows `System` (PID 4) listening on SMB/NetBIOS ports `139`/`445`.
fn partition_sensitive_sockets<'a>(
    exposed: &[&'a ListeningSocket],
) -> (Vec<&'a ListeningSocket>, Vec<&'a ListeningSocket>) {
    let mut other_sensitive = Vec::new();
    let mut system_smb = Vec::new();
    for &sock in exposed {
        if !SENSITIVE_PORTS.contains(&sock.port) {
            continue;
        }
        if is_system_smb_socket(sock) {
            system_smb.push(sock);
        } else {
            other_sensitive.push(sock);
        }
    }
    (other_sensitive, system_smb)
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

    #[test]
    fn parses_smbv1_config_and_evaluates_states() {
        assert_eq!(
            parse_smb_server_config_json(r#"{"EnableSMB1Protocol":true}"#),
            Some(true)
        );
        assert_eq!(
            parse_smb_server_config_json(r#"{"EnableSMB1Protocol":false}"#),
            Some(false)
        );
        assert_eq!(parse_smb_server_config_json(""), None);

        // Enabled via registry SMB1=1
        assert!(matches!(
            evaluate_smbv1_state(Some(1), None, None),
            SmbV1State::Enabled(_)
        ));
        // Enabled via PowerShell EnableSMB1Protocol=true
        assert!(matches!(
            evaluate_smbv1_state(None, None, Some(true)),
            SmbV1State::Enabled(_)
        ));
        // Enabled via mrxsmb10 Start=3 (Manual)
        assert!(matches!(
            evaluate_smbv1_state(Some(0), Some(3), Some(false)),
            SmbV1State::Enabled(_)
        ));
        // Disabled cleanly (SMB1=0, mrxsmb10 Start=4, PS=false)
        assert!(matches!(
            evaluate_smbv1_state(Some(0), Some(4), Some(false)),
            SmbV1State::Disabled(_)
        ));
        // Default modern Windows (keys absent, PS=false)
        assert!(matches!(
            evaluate_smbv1_state(None, None, Some(false)),
            SmbV1State::Disabled(_)
        ));
    }

    #[test]
    fn partitions_system_smb_ports_separately_from_third_party_sensitive_ports() {
        let mut pid_map = HashMap::new();
        pid_map.insert(4, "System".to_string());
        pid_map.insert(2200, "mysqld.exe".to_string());
        pid_map.insert(3300, "redis-server.exe".to_string());

        // Case 1: Only built-in System (PID 4) on 139/445 -> NOT flagged as High/Fail third-party sensitive
        let netstat_smb_only = r#"
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    192.168.1.10:139       0.0.0.0:0              LISTENING       4
"#;
        let sockets1 = parse_netstat_ano(netstat_smb_only, &pid_map);
        let exposed1: Vec<&ListeningSocket> = sockets1.iter().filter(|s| !s.is_loopback).collect();
        let (other1, smb1) = partition_sensitive_sockets(&exposed1);
        assert!(other1.is_empty());
        assert_eq!(smb1.len(), 2);

        // Case 2: Third-party DB/Redis ports (3306, 6379) alongside System 445 -> properly separated
        let netstat_mixed = r#"
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    0.0.0.0:3306           0.0.0.0:0              LISTENING       2200
  TCP    0.0.0.0:6379           0.0.0.0:0              LISTENING       3300
"#;
        let sockets2 = parse_netstat_ano(netstat_mixed, &pid_map);
        let exposed2: Vec<&ListeningSocket> = sockets2.iter().filter(|s| !s.is_loopback).collect();
        let (other2, smb2) = partition_sensitive_sockets(&exposed2);
        assert_eq!(smb2.len(), 1);
        assert_eq!(smb2[0].port, 445);
        assert_eq!(other2.len(), 2);
        assert!(other2.iter().any(|s| s.port == 3306));
        assert!(other2.iter().any(|s| s.port == 6379));
    }

    #[test]
    fn evaluates_winrm_listening_and_disabled_states() {
        let mut pid_map = HashMap::new();
        pid_map.insert(4, "System".to_string());

        let netstat_http = "  TCP    0.0.0.0:5985           0.0.0.0:0              LISTENING       4\n";
        let sockets_http = parse_netstat_ano(netstat_http, &pid_map);
        match evaluate_winrm_state(&sockets_http, Some(2)) {
            WinRmState::Listening {
                ports, has_http, ..
            } => {
                assert_eq!(ports, vec!["5985/TCP"]);
                assert!(has_http);
            }
            other => panic!("expected WinRmState::Listening, got {other:?}"),
        }

        let netstat_https = "  TCP    0.0.0.0:5986           0.0.0.0:0              LISTENING       4\n";
        let sockets_https = parse_netstat_ano(netstat_https, &pid_map);
        match evaluate_winrm_state(&sockets_https, Some(3)) {
            WinRmState::Listening {
                ports, has_http, ..
            } => {
                assert_eq!(ports, vec!["5986/TCP"]);
                assert!(!has_http);
            }
            other => panic!("expected WinRmState::Listening (HTTPS), got {other:?}"),
        }

        // Not listening and Start=3 (Manual) or Start=4 (Disabled) -> Disabled
        assert!(matches!(
            evaluate_winrm_state(&[], Some(3)),
            WinRmState::Disabled(_)
        ));
        assert!(matches!(
            evaluate_winrm_state(&[], Some(4)),
            WinRmState::Disabled(_)
        ));
        assert!(matches!(
            evaluate_winrm_state(&[], None),
            WinRmState::Disabled(_)
        ));
        // Start=2 (Auto) but currently not listening
        assert_eq!(
            evaluate_winrm_state(&[], Some(2)),
            WinRmState::ConfiguredAutoNotListening
        );
    }

    #[test]
    fn parses_doh_interface_flags_and_evaluates_state() {
        let reg_output = r#"
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{1111-2222}\DohInterfaceSettings\Doh\1.1.1.1
    DohFlags    REG_QWORD    0x1

HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{1111-2222}\DohInterfaceSettings\Doh\8.8.8.8
    DohFlags    REG_QWORD    0x0

End of search: 2 match(es) found.
"#;
        let parsed = parse_doh_interface_flags(reg_output);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].1, 1);
        assert_eq!(parsed[1].1, 0);

        // Enabled via interface DohFlags
        assert!(matches!(
            evaluate_doh_state(Some(0), &parsed),
            DohState::Enabled(_)
        ));
        // Enabled via global EnableAutoDoh=2
        assert!(matches!(
            evaluate_doh_state(Some(2), &[]),
            DohState::Enabled(_)
        ));
        // Disabled when EnableAutoDoh != 2 and no active DohFlags
        assert!(matches!(
            evaluate_doh_state(Some(0), &[("iface".to_string(), 0)]),
            DohState::NotEnabled(_)
        ));
        assert!(matches!(
            evaluate_doh_state(None, &[]),
            DohState::NotEnabled(_)
        ));
    }
}
