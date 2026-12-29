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
        let (os_name, os_version, supported_for_audit) = parse_linux_os_release();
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
            supported_for_audit,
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
    let supported = id
        .as_deref()
        .map(is_supported_linux_distro_token)
        .unwrap_or(false)
        || id_like
            .as_deref()
            .map(|s| s.split_whitespace().any(is_supported_linux_distro_token))
            .unwrap_or(false);

    (os_name, os_version, supported)
}

#[cfg(any(target_os = "linux", test))]
fn is_supported_linux_distro_token(tok: &str) -> bool {
    matches!(
        tok,
        // Debian / Ubuntu family
        "ubuntu"
            | "debian"
            | "linuxmint"
            | "pop"
            | "elementary"
            | "zorin"
            | "kali"
            | "raspbian"
            // Fedora / RHEL family
            | "fedora"
            | "rhel"
            | "rocky"
            | "almalinux"
            | "centos"
            | "ol"
            | "nobara"
            | "bazzite"
            | "scientific"
            | "eurolinux"
            // Arch family
            | "arch"
            | "archlinux"
            | "manjaro"
            | "endeavouros"
            | "cachyos"
            | "garuda"
            | "artix"
            | "steamos"
            // openSUSE / SLES family
            | "opensuse"
            | "suse"
            | "sles"
    ) || tok.starts_with("opensuse-")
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
    fn supports_fedora_and_rhel_derivatives() {
        let fedora = r#"
PRETTY_NAME="Fedora Linux 42"
ID=fedora
VERSION_ID=42
"#;
        let (name, version, supported) = parse_os_release_str(fedora);
        assert_eq!(name, "Fedora Linux 42");
        assert_eq!(version, "42");
        assert!(supported);

        let rocky = r#"
PRETTY_NAME="Rocky Linux 9.5 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.5"
"#;
        let (r_name, r_ver, r_sup) = parse_os_release_str(rocky);
        assert_eq!(r_name, "Rocky Linux 9.5 (Blue Onyx)");
        assert_eq!(r_ver, "9.5");
        assert!(r_sup);

        let alma = r#"
PRETTY_NAME="AlmaLinux 9.4 (Seafoam Ocelot)"
ID="almalinux"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.4"
"#;
        assert!(parse_os_release_str(alma).2);
    }

    #[test]
    fn supports_arch_and_derivatives() {
        let arch = r#"
NAME="Arch Linux"
PRETTY_NAME="Arch Linux"
ID=arch
BUILD_ID=rolling
"#;
        let (name, version, supported) = parse_os_release_str(arch);
        assert_eq!(name, "Arch Linux");
        assert_eq!(version, "unknown");
        assert!(supported);

        let cachy = r#"
PRETTY_NAME="CachyOS Linux"
ID=cachyos
ID_LIKE=arch
"#;
        assert!(parse_os_release_str(cachy).2);

        let manjaro = r#"
PRETTY_NAME="Manjaro Linux"
ID=manjaro
ID_LIKE=arch
"#;
        assert!(parse_os_release_str(manjaro).2);

        let endeavour = r#"
PRETTY_NAME="EndeavourOS"
ID=endeavouros
ID_LIKE=arch
"#;
        assert!(parse_os_release_str(endeavour).2);
    }

    #[test]
    fn supports_opensuse_and_sles() {
        let tumbleweed = r#"
NAME="openSUSE Tumbleweed"
PRETTY_NAME="openSUSE Tumbleweed"
ID="opensuse-tumbleweed"
ID_LIKE="opensuse suse"
VERSION_ID="20261220"
"#;
        let (name, version, supported) = parse_os_release_str(tumbleweed);
        assert_eq!(name, "openSUSE Tumbleweed");
        assert_eq!(version, "20261220");
        assert!(supported);

        let leap = r#"
PRETTY_NAME="openSUSE Leap 15.6"
ID="opensuse-leap"
ID_LIKE="suse opensuse"
VERSION_ID="15.6"
"#;
        assert!(parse_os_release_str(leap).2);

        let sles = r#"
PRETTY_NAME="SUSE Linux Enterprise Server 15 SP6"
ID="sles"
VERSION_ID="15.6"
"#;
        assert!(parse_os_release_str(sles).2);
    }

    #[test]
    fn marks_unknown_distro_family_as_unsupported() {
        let alpine = r#"
NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.21.0
PRETTY_NAME="Alpine Linux v3.21"
"#;
        let (name, version, supported) = parse_os_release_str(alpine);
        assert_eq!(name, "Alpine Linux v3.21");
        assert_eq!(version, "3.21.0");
        assert!(!supported);
    }
}
