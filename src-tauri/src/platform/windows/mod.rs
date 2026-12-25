pub mod applications;
pub mod firewall;
pub mod network;
pub mod permissions;
pub mod security_config;
pub mod ssh;
pub mod startup;
pub mod updates;

use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::{AuditCheck, PlatformProvider};
use crate::models::SystemInfo;
use std::env;

pub struct WindowsPlatformProvider;

impl PlatformProvider for WindowsPlatformProvider {
    fn detect_system_info(&self) -> SystemInfo {
        detect_windows_system_info()
    }

    fn audit_checks(&self) -> Vec<Box<dyn AuditCheck>> {
        vec![
            Box::new(firewall::FirewallAudit),
            Box::new(updates::UpdatesAudit),
            Box::new(ssh::RemoteAccessAudit),
            Box::new(network::NetworkAudit),
            Box::new(startup::StartupAudit),
            Box::new(permissions::PermissionsAudit),
            Box::new(security_config::SecurityConfigAudit),
            Box::new(applications::ApplicationsAudit),
        ]
    }
}

/// Detects Windows 10/11 host metadata strictly in read-only mode.
pub fn detect_windows_system_info() -> SystemInfo {
    let os_family = "windows".to_string();
    let architecture = env::consts::ARCH.to_string();
    let hostname = env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    let current_user = env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string());

    let (os_name, os_version, kernel_version, supported) = query_windows_version_from_registry()
        .unwrap_or_else(|| {
            (
                "Windows".to_string(),
                "unknown".to_string(),
                "unknown".to_string(),
                true,
            )
        });

    let is_privileged = detect_windows_is_admin();

    SystemInfo {
        os_family,
        os_name,
        os_version,
        kernel_version,
        architecture,
        hostname,
        current_user,
        is_privileged,
        supported_for_audit: supported,
    }
}

/// Locale-independent check whether the current process token is elevated (High/System integrity).
pub(crate) fn detect_windows_is_admin() -> bool {
    let Ok(out) = run_readonly_command(AllowedBinary::WinWhoami, &["/groups"]) else {
        return false;
    };
    if !out.success() {
        return false;
    }
    parse_whoami_is_elevated(&out.stdout)
}

pub(crate) fn parse_whoami_is_elevated(output: &str) -> bool {
    // S-1-16-12288 = High Mandatory Level (UAC elevated admin)
    // S-1-16-16384 = System Mandatory Level
    output.contains("S-1-16-12288") || output.contains("S-1-16-16384")
}

fn query_windows_version_from_registry() -> Option<(String, String, String, bool)> {
    let out = run_readonly_command(
        AllowedBinary::WinReg,
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        ],
    )
    .ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_windows_current_version_reg(&out.stdout))
}

/// Parses `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"` output.
pub(crate) fn parse_windows_current_version_reg(output: &str) -> (String, String, String, bool) {
    let mut product_name: Option<String> = None;
    let mut display_version: Option<String> = None;
    let mut release_id: Option<String> = None;
    let mut current_build: Option<u32> = None;
    let mut ubr: Option<u32> = None;

    for raw in output.lines() {
        let line = raw.trim();
        let Some((name, _reg_type, val)) = parse_reg_query_line(line) else {
            continue;
        };
        match name {
            "ProductName" => product_name = Some(val.to_string()),
            "DisplayVersion" => display_version = Some(val.to_string()),
            "ReleaseId" => release_id = Some(val.to_string()),
            "CurrentBuildNumber" | "CurrentBuild" => {
                if let Ok(b) = val.parse::<u32>() {
                    current_build = Some(b);
                }
            }
            "UBR" => {
                ubr = parse_reg_dword(val);
            }
            _ => {}
        }
    }

    let build = current_build.unwrap_or(0);
    // Windows 11 keeps "Windows 10 ..." in ProductName in registry for compatibility; build >= 22000 is Windows 11.
    let mut os_name = product_name.unwrap_or_else(|| "Windows".to_string());
    if build >= 22000 && os_name.contains("Windows 10") {
        os_name = os_name.replace("Windows 10", "Windows 11");
    }

    let os_version = display_version
        .or(release_id)
        .unwrap_or_else(|| {
            if build > 0 {
                format!("Build {build}")
            } else {
                "unknown".to_string()
            }
        });

    let kernel_version = match (build, ubr) {
        (b, Some(u)) if b > 0 => format!("10.0.{b}.{u}"),
        (b, None) if b > 0 => format!("10.0.{b}"),
        _ => "unknown".to_string(),
    };

    // Windows 10 (build >= 10240) and Windows 11 (build >= 22000) are supported.
    let supported = build == 0 || build >= 10240;

    (os_name, os_version, kernel_version, supported)
}

/// Parses a single `reg query` value line of the form `ValueName    REG_TYPE    ValueData`.
pub(crate) fn parse_reg_query_line(line: &str) -> Option<(&str, &str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("HKEY_") || trimmed.starts_with("End of search") {
        return None;
    }
    let reg_types = [
        "REG_SZ",
        "REG_EXPAND_SZ",
        "REG_DWORD",
        "REG_QWORD",
        "REG_MULTI_SZ",
        "REG_BINARY",
    ];
    for rtype in reg_types {
        if let Some(idx) = trimmed.find(rtype) {
            let name = trimmed[..idx].trim();
            let rest = trimmed[idx + rtype.len()..].trim();
            if !name.is_empty() {
                return Some((name, rtype, rest));
            }
        }
    }
    None
}

/// Parses a `REG_DWORD` value string like `0x1`, `0x0`, or decimal `1`.
pub(crate) fn parse_reg_dword(val: &str) -> Option<u32> {
    let s = val.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_11_registry_version() {
        let sample = r#"
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
    ProductName    REG_SZ    Windows 10 Pro
    DisplayVersion    REG_SZ    24H2
    CurrentBuildNumber    REG_SZ    26100
    UBR    REG_DWORD    0x00000994
"#;
        let (name, version, kernel, supported) = parse_windows_current_version_reg(sample);
        assert_eq!(name, "Windows 11 Pro");
        assert_eq!(version, "24H2");
        assert_eq!(kernel, "10.0.26100.2452");
        assert!(supported);
    }

    #[test]
    fn parses_windows_10_registry_version() {
        let sample = r#"
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
    ProductName    REG_SZ    Windows 10 Home
    DisplayVersion    REG_SZ    22H2
    CurrentBuildNumber    REG_SZ    19045
    UBR    REG_DWORD    0x1324
"#;
        let (name, version, kernel, supported) = parse_windows_current_version_reg(sample);
        assert_eq!(name, "Windows 10 Home");
        assert_eq!(version, "22H2");
        assert_eq!(kernel, "10.0.19045.4900");
        assert!(supported);
    }

    #[test]
    fn detects_elevated_token_from_whoami_groups() {
        let elevated = "Mandatory Label\\High Mandatory Level  Label  S-1-16-12288";
        let standard = "Mandatory Label\\Medium Mandatory Level  Label  S-1-16-8192";
        assert!(parse_whoami_is_elevated(elevated));
        assert!(!parse_whoami_is_elevated(standard));
    }
}
