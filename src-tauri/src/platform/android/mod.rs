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
use serde::Deserialize;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static APP_FILES_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn set_app_files_dir(dir: PathBuf) {
    let _ = APP_FILES_DIR.set(dir);
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidInstalledAppSource {
    pub package_name: String,
    #[serde(default)]
    pub installer: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(crate) struct AndroidNativeTelemetry {
    #[serde(default)]
    pub android_release: Option<String>,
    #[serde(default)]
    pub sdk_int: Option<u32>,
    #[serde(default)]
    pub security_patch: Option<String>,
    #[serde(default)]
    pub manufacturer: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub build_type: Option<String>,
    #[serde(default)]
    pub build_tags: Option<String>,
    #[serde(default)]
    pub is_tv: Option<bool>,
    #[serde(default)]
    pub vpn_active: Option<bool>,
    #[serde(default)]
    pub vpn_interfaces: Vec<String>,
    #[serde(default)]
    pub private_dns_active: Option<bool>,
    #[serde(default)]
    pub private_dns_server: Option<String>,
    #[serde(default)]
    pub private_dns_mode: Option<String>,
    #[serde(default)]
    pub private_dns_specifier: Option<String>,
    #[serde(default)]
    pub http_proxy: Option<String>,
    #[serde(default)]
    pub adb_enabled: Option<i32>,
    #[serde(default)]
    pub adb_wifi_enabled: Option<i32>,
    #[serde(default)]
    pub dev_options_enabled: Option<i32>,
    #[serde(default)]
    pub accessibility_checked: Option<bool>,
    #[serde(default)]
    pub accessibility_services: Vec<String>,
    #[serde(default)]
    pub notification_listeners_checked: Option<bool>,
    #[serde(default)]
    pub notification_listeners: Vec<String>,
    #[serde(default)]
    pub device_secure: Option<bool>,
    #[serde(default)]
    pub dpm_encryption_status: Option<String>,
    #[serde(default)]
    pub package_verifier_enabled: Option<i32>,
    #[serde(default)]
    pub adb_verify_enabled: Option<i32>,
    #[serde(default)]
    pub unknown_sources_legacy: Option<i32>,
    #[serde(default)]
    pub has_gms: Option<bool>,
    #[serde(default)]
    pub user_apps_count: Option<usize>,
    #[serde(default)]
    pub user_apps_sample: Vec<String>,
    #[serde(default)]
    pub sideload_checked: Option<bool>,
    #[serde(default)]
    pub user_app_installers: Vec<AndroidInstalledAppSource>,
    #[serde(default)]
    pub sideloaded_packages: Vec<AndroidInstalledAppSource>,
    #[serde(default)]
    pub device_admins_checked: Option<bool>,
    #[serde(default)]
    pub device_admins: Vec<String>,
    #[serde(rename = "enabledNotificationListeners", default)]
    pub enabled_notification_listeners: Option<String>,
    #[serde(rename = "unknownSourceInstallers", default)]
    pub unknown_source_installers: Vec<String>,
    #[serde(rename = "overlayPackages", default)]
    pub overlay_packages: Vec<String>,
}

/// Reads the live JSON telemetry snapshot written by `AndroidAuditBridge.kt` inside the app's dataDir
/// (with fallback to `dataDir/files` for backwards compatibility with older bridge builds).
pub(crate) fn read_native_telemetry() -> Option<AndroidNativeTelemetry> {
    let dir = APP_FILES_DIR.get()?;
    read_native_telemetry_from_dir(dir)
}

pub(crate) fn read_native_telemetry_from_dir(dir: &Path) -> Option<AndroidNativeTelemetry> {
    let primary = dir.join("android_telemetry.json");
    let fallback = dir.join("files").join("android_telemetry.json");
    let path = if primary.exists() {
        primary.clone()
    } else if fallback.exists() {
        fallback.clone()
    } else {
        primary.clone()
    };

    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) => {
            crate::diagnostics::log_warn(
                "android-telemetry",
                &format!(
                    "Failed to read android_telemetry.json (checked {} and {}): {err}",
                    primary.display(),
                    fallback.display()
                ),
            );
            return None;
        }
    };
    match serde_json::from_str::<AndroidNativeTelemetry>(&raw) {
        Ok(telemetry) => Some(telemetry),
        Err(err) => {
            crate::diagnostics::log_error(
                "android-telemetry",
                &format!("Failed to parse {}: {err}", path.display()),
            );
            None
        }
    }
}

pub struct AndroidPlatformProvider;

impl PlatformProvider for AndroidPlatformProvider {
    fn detect_system_info(&self) -> SystemInfo {
        detect_android_system_info()
    }

    fn audit_checks(&self) -> Vec<Box<dyn AuditCheck>> {
        vec![
            Box::new(firewall::FirewallAudit),
            Box::new(updates::UpdatesAudit),
            Box::new(ssh::RemoteDebugAudit),
            Box::new(network::NetworkAudit),
            Box::new(startup::StartupAudit),
            Box::new(permissions::PermissionsAudit),
            Box::new(security_config::SecurityConfigAudit),
            Box::new(applications::ApplicationsAudit),
        ]
    }
}

/// Strictly read-only wrapper around `/system/bin/getprop <key>`.
pub(crate) fn read_android_prop(key: &str) -> Option<String> {
    let out = run_readonly_command(AllowedBinary::AndroidGetprop, &[key]).ok()?;
    if !out.success() {
        return None;
    }
    let val = out.stdout.trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Strictly read-only wrapper around `/system/bin/settings get <namespace> <key>`.
pub(crate) fn read_android_setting(namespace: &str, key: &str) -> Option<String> {
    let out = run_readonly_command(AllowedBinary::AndroidSettings, &["get", namespace, key]).ok()?;
    if !out.success() {
        return None;
    }
    parse_settings_value(&out.stdout)
}

pub(crate) fn parse_settings_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(crate) fn is_android_tv_characteristics(characteristics: Option<&str>) -> bool {
    let Some(raw) = characteristics else {
        return false;
    };
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .any(|tok| tok == "tv" || tok == "television" || tok == "leanback")
}

pub(crate) fn detect_android_is_root() -> bool {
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

/// Collects read-only Android device metadata (supports both Smartphones and Android TV).
pub fn detect_android_system_info() -> SystemInfo {
    let native = read_native_telemetry();

    let release = native
        .as_ref()
        .and_then(|t| t.android_release.clone())
        .filter(|s| !s.is_empty() && s != "unknown")
        .or_else(|| read_android_prop("ro.build.version.release"))
        .unwrap_or_else(|| "unknown".to_string());

    let sdk = native
        .as_ref()
        .and_then(|t| t.sdk_int.map(|v| v.to_string()))
        .or_else(|| read_android_prop("ro.build.version.sdk"));

    let is_tv = native
        .as_ref()
        .and_then(|t| t.is_tv)
        .unwrap_or_else(|| {
            let characteristics = read_android_prop("ro.build.characteristics");
            is_android_tv_characteristics(characteristics.as_deref())
        });

    let os_name = match (release.as_str(), is_tv) {
        ("unknown", true) => "Android TV".to_string(),
        ("unknown", false) => "Android".to_string(),
        (ver, true) => format!("Android TV {ver}"),
        (ver, false) => format!("Android {ver}"),
    };

    let os_version = match sdk {
        Some(api) if release != "unknown" => format!("{release} (API {api})"),
        Some(api) => format!("API {api}"),
        None => release,
    };

    let kernel_version = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let manufacturer = native
        .as_ref()
        .and_then(|t| t.manufacturer.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| read_android_prop("ro.product.manufacturer"))
        .unwrap_or_default();
    let model = native
        .as_ref()
        .and_then(|t| t.model.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| read_android_prop("ro.product.model"))
        .unwrap_or_default();

    let hostname = format_android_device_name(&manufacturer, &model)
        .or_else(|| read_android_prop("net.hostname"))
        .unwrap_or_else(|| "android-device".to_string());

    let current_user = env::var("USER")
        .or_else(|_| {
            run_readonly_command(AllowedBinary::AndroidId, &["-un"])
                .ok()
                .filter(|o| o.success())
                .map(|o| o.stdout.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or(env::VarError::NotPresent)
        })
        .unwrap_or_else(|_| "app".to_string());

    SystemInfo {
        os_family: "android".to_string(),
        os_name,
        os_version,
        kernel_version,
        architecture: env::consts::ARCH.to_string(),
        hostname,
        current_user,
        is_privileged: detect_android_is_root(),
        supported_for_audit: true,
    }
}

pub(crate) fn format_android_device_name(manufacturer: &str, model: &str) -> Option<String> {
    let mfg = manufacturer.trim();
    let mdl = model.trim();
    match (mfg.is_empty(), mdl.is_empty()) {
        (true, true) => None,
        (true, false) => Some(mdl.to_string()),
        (false, true) => Some(mfg.to_string()),
        (false, false) => {
            if mdl.to_ascii_lowercase().starts_with(&mfg.to_ascii_lowercase()) {
                Some(mdl.to_string())
            } else {
                Some(format!("{mfg} {mdl}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_android_tv_characteristics() {
        assert!(is_android_tv_characteristics(Some("tv,nosdcard")));
        assert!(is_android_tv_characteristics(Some("default,television")));
        assert!(!is_android_tv_characteristics(Some("phone,nosdcard")));
        assert!(!is_android_tv_characteristics(None));
    }

    #[test]
    fn formats_android_device_name_without_duplicate_brand() {
        assert_eq!(
            format_android_device_name("Google", "Pixel 8"),
            Some("Google Pixel 8".to_string())
        );
        assert_eq!(
            format_android_device_name("Xiaomi", "Xiaomi Mi Box S"),
            Some("Xiaomi Mi Box S".to_string())
        );
        assert_eq!(format_android_device_name("", ""), None);
    }

    #[test]
    fn parses_android_settings_null_as_none() {
        assert_eq!(parse_settings_value("null\n"), None);
        assert_eq!(parse_settings_value("  "), None);
        assert_eq!(parse_settings_value("1\n"), Some("1".to_string()));
    }

    #[test]
    fn reads_native_telemetry_from_data_dir_and_files_fallback() {
        let base = std::env::temp_dir().join(format!(
            "byakko-android-telemetry-test-{}",
            uuid::Uuid::new_v4()
        ));
        let files_dir = base.join("files");
        fs::create_dir_all(&files_dir).expect("create temp dirs");

        // Fallback path (`dataDir/files/android_telemetry.json`) works when root file is absent
        fs::write(
            files_dir.join("android_telemetry.json"),
            r#"{"androidRelease":"16","sdkInt":36,"manufacturer":"realme","model":"RMX3930"}"#,
        )
        .expect("write fallback telemetry");
        let from_fallback =
            read_native_telemetry_from_dir(&base).expect("fallback telemetry should load");
        assert_eq!(from_fallback.sdk_int, Some(36));
        assert_eq!(from_fallback.model.as_deref(), Some("RMX3930"));

        // Primary path (`dataDir/android_telemetry.json`) takes precedence over fallback
        fs::write(
            base.join("android_telemetry.json"),
            r#"{"androidRelease":"16","sdkInt":36,"manufacturer":"realme","model":"RMX3930-root"}"#,
        )
        .expect("write primary telemetry");
        let from_primary =
            read_native_telemetry_from_dir(&base).expect("primary telemetry should load");
        assert_eq!(from_primary.model.as_deref(), Some("RMX3930-root"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn deserializes_android_native_telemetry_json() {
        let json = r#"{
            "androidRelease": "14",
            "sdkInt": 34,
            "vpnActive": true,
            "vpnInterfaces": ["tun0"],
            "adbEnabled": 0,
            "accessibilityChecked": true,
            "accessibilityServices": [],
            "deviceSecure": true
        }"#;
        let parsed: AndroidNativeTelemetry = serde_json::from_str(json).expect("valid json");
        assert_eq!(parsed.sdk_int, Some(34));
        assert_eq!(parsed.vpn_active, Some(true));
        assert_eq!(parsed.adb_enabled, Some(0));
        assert_eq!(parsed.device_secure, Some(true));
        assert_eq!(parsed.enabled_notification_listeners, None);
        assert!(parsed.unknown_source_installers.is_empty());
        assert!(parsed.overlay_packages.is_empty());

        let v7_json = r#"{
            "enabledNotificationListeners": "com.android.systemui/.Notif:com.example.reader/.Listener",
            "unknownSourceInstallers": ["com.example.browser"],
            "overlayPackages": ["com.example.overlay"]
        }"#;
        let v7: AndroidNativeTelemetry = serde_json::from_str(v7_json).expect("valid v0.7 json");
        assert_eq!(
            v7.enabled_notification_listeners.as_deref(),
            Some("com.android.systemui/.Notif:com.example.reader/.Listener")
        );
        assert_eq!(v7.unknown_source_installers, vec!["com.example.browser"]);
        assert_eq!(v7.overlay_packages, vec!["com.example.overlay"]);
    }
}
