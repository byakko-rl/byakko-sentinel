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

        // 6. Active Device Admin applications via DevicePolicyManager
        if let Some(ref telemetry) = native {
            if telemetry.device_admins_checked == Some(true) {
                let (system_admins, third_party_admins) =
                    partition_device_admins(&telemetry.device_admins);

                if !third_party_admins.is_empty() {
                    let third_party_str = third_party_admins.join(", ");
                    let mut evidence = format!(
                        "third_party ({}): {third_party_str}",
                        third_party_admins.len()
                    );
                    if !system_admins.is_empty() {
                        evidence.push_str(&format!(
                            "; system ({}): {}",
                            system_admins.len(),
                            system_admins.join(", ")
                        ));
                    }
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_DEVICE_ADMIN_THIRD_PARTY".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: format!(
                            "Third-party Device Admin application(s) active ({})",
                            third_party_admins.len()
                        ),
                        description: format!(
                            "Detected {} non-system active Device Administrator component(s): {third_party_str}.",
                            third_party_admins.len()
                        ),
                        technical_evidence: evidence,
                        potential_impact: "Apps with Device Admin privileges can enforce lock policies, lock or wipe the device, and resist uninstallation until deactivated.".to_string(),
                        recommended_action: "Review Settings → Security → Device admin apps and revoke Device Admin privileges from any app you do not explicitly trust or use for corporate MDM.".to_string(),
                        component: "Device Admin Apps".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "count": third_party_admins.len(),
                            "packages": third_party_str,
                            "systemCount": system_admins.len()
                        }),
                    });
                } else {
                    let evidence = if system_admins.is_empty() {
                        "active_admins=0".to_string()
                    } else {
                        format!(
                            "third_party=0; system_only ({}): {}",
                            system_admins.len(),
                            system_admins.join(", ")
                        )
                    };
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_DEVICE_ADMIN_NONE_OR_SYSTEM".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "No third-party Device Admin applications active".to_string(),
                        description: if system_admins.is_empty() {
                            "No active Device Administrator applications were detected on this device.".to_string()
                        } else {
                            format!(
                                "Only {} built-in system/GMS Device Administrator component(s) are active; no third-party Device Admin apps detected.",
                                system_admins.len()
                            )
                        },
                        technical_evidence: evidence,
                        potential_impact: "No third-party app holds elevated Device Administrator control over device lock or wipe policies.".to_string(),
                        recommended_action: "No action required.".to_string(),
                        component: "Device Admin Apps".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "systemCount": system_admins.len(),
                            "systemPackages": system_admins.join(", ")
                        }),
                    });
                }
            }
        }

        // 7. Notification Listeners (`enabled_notification_listeners`)
        let raw_notif_listeners = native
            .as_ref()
            .and_then(|t| {
                t.enabled_notification_listeners.clone().or_else(|| {
                    if t.notification_listeners_checked == Some(true) {
                        Some(t.notification_listeners.join(":"))
                    } else {
                        None
                    }
                })
            })
            .or_else(|| read_android_setting("secure", "enabled_notification_listeners"));

        if let Some(raw_listeners) = raw_notif_listeners {
            let (system_listeners, third_party_listeners) =
                parse_notification_listeners(&raw_listeners);
            if !third_party_listeners.is_empty() {
                let third_party_str = third_party_listeners.join(", ");
                let mut evidence = format!(
                    "third_party ({}): {third_party_str}",
                    third_party_listeners.len()
                );
                if !system_listeners.is_empty() {
                    evidence.push_str(&format!(
                        "; system ({}): {}",
                        system_listeners.len(),
                        system_listeners.join(", ")
                    ));
                }
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PERMISSIONS_NOTIFICATION_LISTENERS".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: format!(
                        "Third-party notification listeners active ({})",
                        third_party_listeners.len()
                    ),
                    description: format!(
                        "Detected {} third-party notification listener service(s) with access to incoming notifications: {third_party_str}.",
                        third_party_listeners.len()
                    ),
                    technical_evidence: evidence,
                    potential_impact: "Apps with Notification Access can read incoming SMS, 2FA/OTP codes, banking alerts, and private messages.".to_string(),
                    recommended_action: "Review Settings -> Notifications -> Notification access and revoke access from any app that does not strictly need it.".to_string(),
                    component: "notification-listeners".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "count": third_party_listeners.len(),
                        "packages": third_party_str,
                        "systemCount": system_listeners.len()
                    }),
                });
            } else {
                let evidence = if system_listeners.is_empty() {
                    "enabled_notification_listeners=empty".to_string()
                } else {
                    format!(
                        "third_party=0; system_only ({}): {}",
                        system_listeners.len(),
                        system_listeners.join(", ")
                    )
                };
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PERMISSIONS_NOTIFICATION_LISTENERS_OK".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "No third-party notification listeners active".to_string(),
                    description: if system_listeners.is_empty() {
                        "No enabled notification listener services were detected on this device.".to_string()
                    } else {
                        format!(
                            "Only {} built-in system notification listener component(s) are active; no third-party notification listeners detected.",
                            system_listeners.len()
                        )
                    },
                    technical_evidence: evidence,
                    potential_impact: "No third-party app has broad read access to incoming notifications or 2FA codes.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "notification-listeners".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "systemCount": system_listeners.len()
                    }),
                });
            }
        }

        // 8. Screen Overlay apps (`SYSTEM_ALERT_WINDOW` via AppOpsManager)
        if let Some(ref telemetry) = native {
            let overlays_checked = telemetry.sideload_checked == Some(true)
                || telemetry.user_apps_count.is_some()
                || !telemetry.overlay_packages.is_empty();
            if overlays_checked {
                let overlays = normalize_overlay_packages(&telemetry.overlay_packages);
                if !overlays.is_empty() {
                    let packages_str = overlays.join(", ");
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_PERMISSIONS_OVERLAY_APPS".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: format!(
                            "Third-party apps allowed to draw over other apps ({})",
                            overlays.len()
                        ),
                        description: format!(
                            "Detected {} third-party app(s) with SYSTEM_ALERT_WINDOW (Display over other apps) enabled: {packages_str}.",
                            overlays.len()
                        ),
                        technical_evidence: format!(
                            "SYSTEM_ALERT_WINDOW=MODE_ALLOWED ({}): {packages_str}",
                            overlays.len()
                        ),
                        potential_impact: "Screen overlay privileges can be abused for tapjacking, invisible click interception, or fake login/phishing overlays over banking and system dialogs.".to_string(),
                        recommended_action: "Review Settings -> Apps -> Special app access -> Display over other apps and revoke overlay permission from apps that do not require it.".to_string(),
                        component: "overlay-apps".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "count": overlays.len(),
                            "packages": packages_str
                        }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_PERMISSIONS_OVERLAY_APPS_OK".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "No third-party screen overlay apps detected".to_string(),
                        description: "No visible third-party apps currently hold active Display over other apps (SYSTEM_ALERT_WINDOW) permission.".to_string(),
                        technical_evidence: "SYSTEM_ALERT_WINDOW=0".to_string(),
                        potential_impact: "Reduces exposure to tapjacking and credential-harvesting overlay attacks.".to_string(),
                        recommended_action: "No action required.".to_string(),
                        component: "overlay-apps".to_string(),
                        requires_elevation: false,
                        params: json!({}),
                    });
                }
            }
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

const SYSTEM_DEVICE_ADMIN_PREFIXES: &[&str] = &[
    "com.android.",
    "com.google.android.",
    "com.samsung.",
    "com.sec.android.",
    "com.miui.",
    "com.xiaomi.",
    "com.coloros.",
    "com.oplus.",
    "com.heytap.",
    "com.hihonor.",
    "com.huawei.",
    "com.motorola.",
    "com.oneplus.",
    "com.sonyericsson.",
    "com.lge.",
];

pub(crate) fn is_system_device_admin(component: &str) -> bool {
    let pkg = component.split('/').next().unwrap_or(component).trim();
    let lower = pkg.to_ascii_lowercase();
    SYSTEM_DEVICE_ADMIN_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

pub(crate) fn partition_device_admins(admins: &[String]) -> (Vec<String>, Vec<String>) {
    let mut system = Vec::new();
    let mut third_party = Vec::new();
    for admin in admins {
        let trimmed = admin.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_system_device_admin(trimmed) {
            system.push(trimmed.to_string());
        } else {
            third_party.push(trimmed.to_string());
        }
    }
    (system, third_party)
}

pub(crate) fn parse_notification_listeners(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut system = Vec::new();
    let mut third_party = Vec::new();
    for entry in raw.split(':') {
        let trimmed = entry.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            continue;
        }
        if is_system_device_admin(trimmed) {
            system.push(trimmed.to_string());
        } else {
            third_party.push(trimmed.to_string());
        }
    }
    (system, third_party)
}

pub(crate) fn normalize_overlay_packages(packages: &[String]) -> Vec<String> {
    let mut normalized = Vec::new();
    for pkg in packages {
        let trimmed = pkg.trim();
        if trimmed.is_empty() || normalized.iter().any(|existing: &String| existing.eq_ignore_ascii_case(trimmed)) {
            continue;
        }
        normalized.push(trimmed.to_string());
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitions_system_and_third_party_device_admins() {
        let admins = vec![
            "com.google.android.gms/com.google.android.gms.mdm.receivers.MdmDeviceAdminReceiver"
                .to_string(),
            "com.samsung.android.fmm/.AdminReceiver".to_string(),
            "com.unknown.locker/.DeviceAdmin".to_string(),
            "org.mdm.corp/.CorpAdminReceiver".to_string(),
        ];
        let (system, third_party) = partition_device_admins(&admins);
        assert_eq!(system.len(), 2);
        assert_eq!(third_party.len(), 2);
        assert_eq!(third_party[0], "com.unknown.locker/.DeviceAdmin");
        assert_eq!(third_party[1], "org.mdm.corp/.CorpAdminReceiver");
    }

    #[test]
    fn parses_and_partitions_notification_listeners() {
        let (sys_empty, tp_empty) = parse_notification_listeners("");
        assert!(sys_empty.is_empty());
        assert!(tp_empty.is_empty());

        let (sys_null, tp_null) = parse_notification_listeners("null");
        assert!(sys_null.is_empty());
        assert!(tp_null.is_empty());

        let raw = "com.android.launcher3/com.android.launcher3.notification.NotificationListener:com.google.android.projection.gearhead/.NotifService:com.example.watch/.WatchNotifListener: :org.thirdparty.reader/.Service";
        let (system, third_party) = parse_notification_listeners(raw);
        assert_eq!(system.len(), 2);
        assert_eq!(third_party.len(), 2);
        assert_eq!(third_party[0], "com.example.watch/.WatchNotifListener");
        assert_eq!(third_party[1], "org.thirdparty.reader/.Service");
    }

    #[test]
    fn normalizes_overlay_packages_and_deduplicates() {
        let raw = vec![
            "  com.example.float  ".to_string(),
            "".to_string(),
            "com.example.float".to_string(),
            "org.chat.bubbles".to_string(),
        ];
        let normalized = normalize_overlay_packages(&raw);
        assert_eq!(normalized, vec!["com.example.float", "org.chat.bubbles"]);
        assert!(normalize_overlay_packages(&[]).is_empty());
    }
}
