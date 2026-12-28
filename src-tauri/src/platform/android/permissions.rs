use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{read_android_prop, read_android_setting, read_native_telemetry};
use serde_json::json;
use std::path::Path;
use std::time::Instant;
use uuid::Uuid;

const SU_INDICATOR_PATHS: &[&str] = &[
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/su/bin/su",
    "/data/local/su",
    "/data/local/xbin/su",
    "/data/local/bin/su",
    "/system/app/Superuser.apk",
    "/sbin/.magisk",
];

pub struct PermissionsAudit;

impl AuditCheck for PermissionsAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Permissions
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let limitations = Vec::new();
        let native = read_native_telemetry();

        // 1. Device screen lock (PIN / Pattern / Password / Biometrics via KeyguardManager)
        if let Some(secure) = native.as_ref().and_then(|t| t.device_secure) {
            let is_tv = native.as_ref().and_then(|t| t.is_tv).unwrap_or(false);
            if secure {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_LOCKSCREEN_SECURE".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Device screen lock is configured".to_string(),
                    description: "Keyguard reports that a PIN, pattern, password, or biometric screen lock is active.".to_string(),
                    technical_evidence: "KeyguardManager.isDeviceSecure=true".to_string(),
                    potential_impact: "Protects apps, tokens, and stored data against casual physical access.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "Screen Lock".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            } else if !is_tv {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_LOCKSCREEN_NONE".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "No secure screen lock configured".to_string(),
                    description: "Device does not have a PIN, password, or biometric screen lock enabled.".to_string(),
                    technical_evidence: "KeyguardManager.isDeviceSecure=false".to_string(),
                    potential_impact: "Anyone who picks up the phone has immediate access to apps, messages, and banking/2FA.".to_string(),
                    recommended_action: "Set a PIN, password, or biometric lock in Settings → Security → Screen lock.".to_string(),
                    component: "Screen Lock".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 2. Root / su / Magisk binary indicators
        let found_su: Vec<&str> = SU_INDICATOR_PATHS
            .iter()
            .copied()
            .filter(|p| Path::new(p).exists())
            .collect();

        if !found_su.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_ROOT_DETECTED".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::High,
                status: FindingStatus::Warn,
                title: "Root / su binaries detected on device".to_string(),
                description: format!(
                    "Detected {} superuser/root indicator path(s) on the filesystem.",
                    found_su.len()
                ),
                technical_evidence: found_su.join(", "),
                potential_impact: "Root access bypasses Android's per-app privilege isolation; a compromised app granted root gains full control of the device.".to_string(),
                recommended_action: "Confirm root is intentional and strictly manage superuser grants; avoid rooted firmware on untrusted TV boxes.".to_string(),
                component: "Root & Privilege Isolation".to_string(),
                requires_elevation: false,
                params: json!({ "paths": found_su.join(", ") }),
            });
        } else {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_NO_ROOT_DETECTED".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "No standard root (su) binaries detected".to_string(),
                description: "No common su or Magisk paths were detected in standard system locations.".to_string(),
                technical_evidence: "su_indicators=0".to_string(),
                potential_impact: "Standard Android application privilege isolation appears intact.".to_string(),
                recommended_action: "No action required.".to_string(),
                component: "Root & Privilege Isolation".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        // 3. ro.debuggable (should be 0 on production devices)
        if let Some(debuggable) = read_android_prop("ro.debuggable") {
            if debuggable == "1" {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_RO_DEBUGGABLE_ENABLED".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "System property ro.debuggable is enabled".to_string(),
                    description: "Firmware has ro.debuggable=1, allowing debuggers to attach to processes and relaxing ADB security.".to_string(),
                    technical_evidence: "ro.debuggable=1".to_string(),
                    potential_impact: "Significantly weakens runtime app isolation and makes memory/credential extraction easier.".to_string(),
                    recommended_action: "Use production firmware with ro.debuggable=0.".to_string(),
                    component: "System Debug Policy".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 4. ro.secure (should be 1 on production devices; 0 means adbd runs as root!)
        if let Some(ro_secure) = read_android_prop("ro.secure") {
            if ro_secure == "0" {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_RO_SECURE_DISABLED".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Critical,
                    status: FindingStatus::Fail,
                    title: "System property ro.secure is disabled (adbd runs as root)".to_string(),
                    description: "Firmware sets ro.secure=0, meaning ADB sessions can obtain root privileges without authentication.".to_string(),
                    technical_evidence: "ro.secure=0".to_string(),
                    potential_impact: "Any ADB connection immediately grants full root control over the device.".to_string(),
                    recommended_action: "Replace insecure firmware (common on uncertified TV boxes) or disable ADB and isolate the device from untrusted networks.".to_string(),
                    component: "ADB Privilege Policy".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 5. Legacy global unknown sources (`install_non_market_apps`)
        let unknown_val = native
            .as_ref()
            .and_then(|t| t.unknown_sources_legacy.filter(|&v| v >= 0))
            .or_else(|| {
                read_android_setting("secure", "install_non_market_apps")
                    .and_then(|s| s.parse::<i32>().ok())
            });
        if unknown_val == Some(1) {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_UNKNOWN_SOURCES_LEGACY".to_string(),
                module: ModuleId::Permissions,
                severity: Severity::Medium,
                status: FindingStatus::Warn,
                title: "Global installation from unknown sources is enabled".to_string(),
                description: "Legacy setting install_non_market_apps=1 allows sideloading APKs outside official stores.".to_string(),
                technical_evidence: "secure/install_non_market_apps=1".to_string(),
                potential_impact: "Increases the risk of installing trojanized APKs.".to_string(),
                recommended_action: "Disable Unknown Sources when not actively sideloading trusted APKs.".to_string(),
                component: "App Install Policy".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        ModuleResult {
            module: ModuleId::Permissions,
            status: ModuleExecutionStatus::Completed,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("{} проверок", findings.len()),
            limitations,
            findings,
        }
    }
}
