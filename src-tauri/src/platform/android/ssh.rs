use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{read_android_prop, read_android_setting, read_native_telemetry};
use serde_json::json;
use std::time::Instant;
use uuid::Uuid;

/// Audits Android remote debugging & ADB exposure (mapped to the Remote Access / SSH slot).
pub struct RemoteDebugAudit;

impl AuditCheck for RemoteDebugAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Ssh
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let mut any_risk = false;
        let mut checked_any = false;
        let native = read_native_telemetry();

        // 1. Network ADB over TCP (`service.adb.tcp.port` / `persist.adb.tcp.port`)
        let tcp_port = read_android_prop("service.adb.tcp.port")
            .and_then(|v| parse_active_adb_tcp_port(&v))
            .or_else(|| {
                read_android_prop("persist.adb.tcp.port")
                    .and_then(|v| parse_active_adb_tcp_port(&v))
            });

        if let Some(port) = tcp_port {
            checked_any = true;
            any_risk = true;
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_ADB_TCP_ENABLED".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Critical,
                status: FindingStatus::Fail,
                title: "Network ADB (TCP) is enabled".to_string(),
                description: format!(
                    "Android Debug Bridge is listening over TCP port {port}, allowing remote shell access over the local network."
                ),
                technical_evidence: format!("adb_tcp_port={port}"),
                potential_impact: "Any device on the same Wi-Fi/LAN may install apps or execute commands over ADB.".to_string(),
                recommended_action: "Disable Network Debugging / ADB over TCP in Developer Options immediately unless actively debugging.".to_string(),
                component: "ADB over TCP".to_string(),
                requires_elevation: false,
                params: json!({ "port": port }),
            });
        }

        // 2. USB Debugging (`adb_enabled` — native Settings.Global first)
        let adb_val = native
            .as_ref()
            .and_then(|t| t.adb_enabled.filter(|&v| v >= 0))
            .or_else(|| {
                read_android_setting("global", "adb_enabled")
                    .and_then(|s| s.parse::<i32>().ok())
            });

        if let Some(adb) = adb_val {
            checked_any = true;
            if adb == 1 {
                any_risk = true;
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_ADB_USB_ENABLED".to_string(),
                    module: ModuleId::Ssh,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: "USB Debugging (ADB) is enabled".to_string(),
                    description: "ADB over USB is turned on in Developer Options.".to_string(),
                    technical_evidence: "Settings.Global.ADB_ENABLED=1".to_string(),
                    potential_impact: "Increases attack surface if the device is connected to untrusted computers or charging stations.".to_string(),
                    recommended_action: "Disable USB debugging in Settings → Developer Options when not actively developing.".to_string(),
                    component: "USB Debugging".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        } else {
            limitations.push("ADB USB setting was not readable on this device.".to_string());
        }

        // 3. Wireless Debugging (`adb_wifi_enabled`)
        let wifi_adb_val = native
            .as_ref()
            .and_then(|t| t.adb_wifi_enabled.filter(|&v| v >= 0))
            .or_else(|| {
                read_android_setting("global", "adb_wifi_enabled")
                    .and_then(|s| s.parse::<i32>().ok())
            });

        if let Some(wifi_adb) = wifi_adb_val {
            checked_any = true;
            if wifi_adb == 1 {
                any_risk = true;
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_ADB_WIFI_ENABLED".to_string(),
                    module: ModuleId::Ssh,
                    severity: Severity::High,
                    status: FindingStatus::Warn,
                    title: "Wireless Debugging (ADB over Wi-Fi) is enabled".to_string(),
                    description: "ADB Wireless Debugging is currently active.".to_string(),
                    technical_evidence: "Settings.Global.adb_wifi_enabled=1".to_string(),
                    potential_impact: "Exposes a local network debugging endpoint to paired hosts on the Wi-Fi network.".to_string(),
                    recommended_action: "Turn off Wireless Debugging in Developer Options when finished.".to_string(),
                    component: "Wireless Debugging".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 4. Developer Options (`development_settings_enabled`)
        let dev_val = native
            .as_ref()
            .and_then(|t| t.dev_options_enabled.filter(|&v| v >= 0))
            .or_else(|| {
                read_android_setting("global", "development_settings_enabled")
                    .and_then(|s| s.parse::<i32>().ok())
            });

        if let Some(dev) = dev_val {
            checked_any = true;
            if dev == 1 {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_DEV_OPTIONS_ENABLED".to_string(),
                    module: ModuleId::Ssh,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Developer Options are enabled".to_string(),
                    description: "Android Developer Options menu is unlocked on this device.".to_string(),
                    technical_evidence: "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED=1".to_string(),
                    potential_impact: "Makes debugging and mock-location toggles readily accessible if someone gains physical access.".to_string(),
                    recommended_action: "Disable Developer Options if you do not actively use them.".to_string(),
                    component: "Developer Options".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        if checked_any && !any_risk {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_REMOTE_DEBUG_DISABLED".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "ADB remote and USB debugging are disabled".to_string(),
                description: "No active USB ADB, Wireless ADB, or TCP ADB debugging services were detected.".to_string(),
                technical_evidence: "adb_enabled=0; adb_wifi_enabled=0; adb_tcp_port=off".to_string(),
                potential_impact: "Remote debugging attack surface is minimized.".to_string(),
                recommended_action: "Keep ADB debugging disabled during normal use.".to_string(),
                component: "Android Remote Debugging".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        } else if !checked_any {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_REMOTE_DEBUG_UNAVAILABLE".to_string(),
                module: ModuleId::Ssh,
                severity: Severity::Low,
                status: FindingStatus::Inconclusive,
                title: "ADB debugging settings could not be queried".to_string(),
                description: "Android sandbox restrictions prevented querying ADB debug settings.".to_string(),
                technical_evidence: "settings_global=unavailable; adb_tcp_port=none".to_string(),
                potential_impact: "Cannot confirm whether USB or Wireless debugging is turned off.".to_string(),
                recommended_action: "Manually verify in Settings → System → Developer Options.".to_string(),
                component: "Android Remote Debugging".to_string(),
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
            module: ModuleId::Ssh,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("{} проверок", findings.len()),
            limitations,
            findings,
        }
    }
}

pub(crate) fn parse_active_adb_tcp_port(raw: &str) -> Option<u16> {
    let val: i32 = raw.trim().parse().ok()?;
    if val > 0 && val <= 65535 {
        Some(val as u16)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adb_tcp_port_correctly() {
        assert_eq!(parse_active_adb_tcp_port("5555"), Some(5555));
        assert_eq!(parse_active_adb_tcp_port("-1"), None);
        assert_eq!(parse_active_adb_tcp_port("0"), None);
        assert_eq!(parse_active_adb_tcp_port(""), None);
    }
}
