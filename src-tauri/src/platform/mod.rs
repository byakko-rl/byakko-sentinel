#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(any(target_os = "windows", test))]
pub mod windows;

#[cfg(any(target_os = "android", test))]
pub mod android;

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
use crate::engine::traits::AuditCheck;
use crate::engine::traits::PlatformProvider;
use crate::models::SystemInfo;
#[cfg(not(any(target_os = "windows", target_os = "android")))]
use std::env;
#[cfg(target_os = "linux")]
use std::fs;

/// Returns the active platform provider for the current operating system.
/// Supports Ubuntu/Debian Linux, Windows 10/11, and Android (Phones & Android TV).
pub fn default_platform_provider() -> Box<dyn PlatformProvider> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxPlatformProvider)
    }

    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsPlatformProvider)
    }

    #[cfg(target_os = "android")]
    {
        Box::new(android::AndroidPlatformProvider)
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
    {
        Box::new(UnsupportedPlatformProvider)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
struct UnsupportedPlatformProvider;

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
impl PlatformProvider for UnsupportedPlatformProvider {
    fn detect_system_info(&self) -> SystemInfo {
        detect_basic_system_info()
    }

    fn audit_checks(&self) -> Vec<Box<dyn AuditCheck>> {
        Vec::new()
    }
}

/// Collects basic read-only host identification without executing external shells.
pub fn detect_basic_system_info() -> SystemInfo {
    #[cfg(target_os = "linux")]
    {
        let os_family = env::consts::OS.to_string();
        let architecture = env::consts::ARCH.to_string();
        let (os_name, os_version, is_ubuntu_or_debian) = parse_linux_os_release();
        let kernel_version = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let hostname = fs::read_to_string("/etc/hostname")
            .or_else(|_| fs::read_to_string("/proc/sys/kernel/hostname"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        let current_user = env::var("USER")
            .or_else(|_| env::var("LOGNAME"))
            .unwrap_or_else(|_| "unknown".to_string());
        let is_privileged = detect_linux_is_root();

        SystemInfo {
            os_family,
            os_name,
            os_version,
            kernel_version,
            architecture,
            hostname,
            current_user,
            is_privileged,
            supported_for_audit: is_ubuntu_or_debian,
        }
    }

    #[cfg(target_os = "windows")]
    {
        windows::detect_windows_system_info()
    }

    #[cfg(target_os = "android")]
    {
        android::detect_android_system_info()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
    {
        let os_family = env::consts::OS.to_string();
        let architecture = env::consts::ARCH.to_string();
        SystemInfo {
            os_family,
            os_name: env::consts::OS.to_string(),
            os_version: "unknown".to_string(),
            kernel_version: "unknown".to_string(),
            architecture,
            hostname: env::var("COMPUTERNAME")
                .or_else(|_| env::var("HOSTNAME"))
                .unwrap_or_else(|_| "unknown".to_string()),
            current_user: env::var("USERNAME")
                .or_else(|_| env::var("USER"))
                .unwrap_or_else(|_| "unknown".to_string()),
            is_privileged: false,
            supported_for_audit: false,
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_linux_os_release() -> (String, String, bool) {
    let Ok(content) = fs::read_to_string("/etc/os-release") else {
        return ("Linux".to_string(), "unknown".to_string(), false);
    };
    parse_os_release_str(&content)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_os_release_str(content: &str) -> (String, String, bool) {
    let mut pretty_name: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version_id: Option<String> = None;
    let mut id: Option<String> = None;
    let mut id_like: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let clean = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "PRETTY_NAME" => pretty_name = Some(clean),
                "NAME" => name = Some(clean),
                "VERSION_ID" => version_id = Some(clean),
                "ID" => id = Some(clean.to_lowercase()),
                "ID_LIKE" => id_like = Some(clean.to_lowercase()),
                _ => {}
            }
        }
    }

    let os_name = pretty_name
        .or(name)
        .unwrap_or_else(|| "Linux".to_string());
    let os_version = version_id.unwrap_or_else(|| "unknown".to_string());
    let supported = matches!(id.as_deref(), Some("ubuntu" | "debian"))
        || id_like
            .as_deref()
            .map(|s| s.split_whitespace().any(|tok| tok == "ubuntu" || tok == "debian"))
            .unwrap_or(false);

    (os_name, os_version, supported)
}

#[cfg(target_os = "linux")]
pub(crate) fn detect_linux_is_root() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next();
            if let Some(effective) = parts.next() {
                return effective == "0";
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::parse_os_release_str;

    #[test]
    fn parses_ubuntu_os_release() {
        let sample = r#"
PRETTY_NAME="Ubuntu 26.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="26.04"
ID=ubuntu
ID_LIKE=debian
"#;
        let (name, version, supported) = parse_os_release_str(sample);
        assert_eq!(name, "Ubuntu 26.04.1 LTS");
        assert_eq!(version, "26.04");
        assert!(supported);
    }

    #[test]
    fn marks_non_debian_linux_as_not_yet_supported_for_mvp() {
        let sample = r#"
PRETTY_NAME="Fedora Linux 42"
ID=fedora
VERSION_ID=42
"#;
        let (name, version, supported) = parse_os_release_str(sample);
        assert_eq!(name, "Fedora Linux 42");
        assert_eq!(version, "42");
        assert!(!supported);
    }
}
