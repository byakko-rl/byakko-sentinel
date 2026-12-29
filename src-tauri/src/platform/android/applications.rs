use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{read_android_setting, read_native_telemetry};
use serde_json::json;
use std::time::Instant;
use uuid::Uuid;

pub struct ApplicationsAudit;

impl AuditCheck for ApplicationsAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Applications
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let mut checked_any = false;
        let native = read_native_telemetry();

        // 1. Play Protect / Package Verifier (`package_verifier_enable` + `hasGms` check)
        let verifier_val = native
            .as_ref()
            .and_then(|t| t.package_verifier_enabled.filter(|&v| v >= 0))
            .or_else(|| {
                read_android_setting("global", "package_verifier_enable")
                    .and_then(|s| s.parse::<i32>().ok())
            });
        let has_gms = native.as_ref().and_then(|t| t.has_gms);

        match evaluate_play_protect(verifier_val, has_gms) {
            PlayProtectVerdict::NoGms => {
                checked_any = true;
                let ver_display = verifier_val
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unavailable".to_string());
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PLAY_PROTECT_NO_GMS".to_string(),
                    module: ModuleId::Applications,
                    severity: Severity::Informational,
                    status: FindingStatus::Inconclusive,
                    title: "Google Play Protect is unavailable (no Google Play Services)".to_string(),
                    description: "This device does not have Google Play Services (com.google.android.gms) installed, so Google Play Protect cannot be verified.".to_string(),
                    technical_evidence: format!(
                        "hasGms=false; Settings.Global.package_verifier_enable={ver_display}"
                    ),
                    potential_impact: "App installation screening depends on your device vendor's store or manual verification instead of Google Play Protect.".to_string(),
                    recommended_action: "Install apps only from trusted official stores or verified open-source repositories (e.g. F-Droid / GitHub Releases with SHA-256 checks).".to_string(),
                    component: "Package Verifier".to_string(),
                    requires_elevation: false,
                    params: json!({ "hasGms": false }),
                });
            }
            PlayProtectVerdict::Disabled => {
                checked_any = true;
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PLAY_PROTECT_DISABLED".to_string(),
                    module: ModuleId::Applications,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "App package verification (Play Protect) is disabled".to_string(),
                    description: "package_verifier_enable is set to 0, disabling automatic scanning of installed apps.".to_string(),
                    technical_evidence: format!(
                        "Settings.Global.package_verifier_enable=0; hasGms={}",
                        has_gms.map(|b| b.to_string()).unwrap_or_else(|| "unknown".to_string())
                    ),
                    potential_impact: "Potentially harmful applications will not be scanned before or after installation.".to_string(),
                    recommended_action: "Re-enable Google Play Protect in Play Store → Profile → Play Protect → Settings.".to_string(),
                    component: "Package Verifier".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            PlayProtectVerdict::Enabled => {
                checked_any = true;
                let verifier = verifier_val.unwrap_or(1);
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_PLAY_PROTECT_ENABLED".to_string(),
                    module: ModuleId::Applications,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "App package verification (Play Protect) is enabled".to_string(),
                    description: "Android package verification is active for app installations.".to_string(),
                    technical_evidence: format!(
                        "Settings.Global.package_verifier_enable={verifier}; hasGms={}",
                        has_gms.map(|b| b.to_string()).unwrap_or_else(|| "unknown".to_string())
                    ),
                    potential_impact: "Provides baseline malware screening during app installation.".to_string(),
                    recommended_action: "Keep Play Protect enabled.".to_string(),
                    component: "Package Verifier".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            PlayProtectVerdict::Unavailable => {
                limitations.push("Package verifier status was not exposed by this firmware.".to_string());
            }
        }

        // 2. Verify apps over ADB (`verifier_verify_adb_installs`)
        let adb_verify_val = native
            .as_ref()
            .and_then(|t| t.adb_verify_enabled.filter(|&v| v >= 0))
            .or_else(|| {
                read_android_setting("global", "verifier_verify_adb_installs")
                    .and_then(|s| s.parse::<i32>().ok())
            });
        if adb_verify_val == Some(0) {
            checked_any = true;
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_ADB_VERIFY_DISABLED".to_string(),
                module: ModuleId::Applications,
                severity: Severity::Medium,
                status: FindingStatus::Warn,
                title: "Verification of apps installed via ADB is disabled".to_string(),
                description: "verifier_verify_adb_installs is set to 0.".to_string(),
                technical_evidence: "Settings.Global.verifier_verify_adb_installs=0".to_string(),
                potential_impact: "APKs pushed via ADB bypass system package verification.".to_string(),
                recommended_action: "Enable 'Verify apps over USB' in Developer Options.".to_string(),
                component: "ADB Install Verification".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        // 3. Visible user-installed packages (native PackageManager first, then `pm`)
        let pkg_info: Option<(usize, Vec<String>)> = native
            .as_ref()
            .and_then(|t| t.user_apps_count.map(|c| (c, t.user_apps_sample.clone())))
            .or_else(|| {
                run_readonly_command(AllowedBinary::AndroidPm, &["list", "packages", "-3"])
                    .ok()
                    .filter(|o| o.success())
                    .map(|o| {
                        let pkgs = parse_pm_list_packages(&o.stdout);
                        let len = pkgs.len();
                        (len, pkgs.into_iter().take(15).collect())
                    })
            });

        if let Some((count, sample)) = pkg_info {
            checked_any = true;
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_APPS_INVENTORY".to_string(),
                module: ModuleId::Applications,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "Installed third-party applications inventory".to_string(),
                description: format!(
                    "Detected {count} visible user-installed package(s) on this device."
                ),
                technical_evidence: sample.join(", "),
                potential_impact: "Periodically reviewing installed apps helps remove unused or sideloaded software.".to_string(),
                recommended_action: "Uninstall apps you no longer use or do not recognize.".to_string(),
                component: "Installed Applications".to_string(),
                requires_elevation: false,
                params: json!({ "count": count }),
            });
        }

        if !checked_any {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_APPS_UNAVAILABLE".to_string(),
                module: ModuleId::Applications,
                severity: Severity::Low,
                status: FindingStatus::Inconclusive,
                title: "Application verification settings could not be inspected".to_string(),
                description: "Android sandbox restrictions prevented querying Play Protect and installed package inventory.".to_string(),
                technical_evidence: "package_verifier=unavailable; pm=restricted".to_string(),
                potential_impact: "App verification posture could not be confirmed automatically.".to_string(),
                recommended_action: "Manually verify Play Protect and installed apps in Settings → Apps.".to_string(),
                component: "Applications Hygiene".to_string(),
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
            module: ModuleId::Applications,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("{} проверок", findings.len()),
            limitations,
            findings,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlayProtectVerdict {
    Enabled,
    Disabled,
    NoGms,
    Unavailable,
}

/// Evaluates Play Protect status while avoiding false High/Fail on de-Googled / Huawei / AOSP TV devices
/// that do not ship `com.google.android.gms`.
pub(crate) fn evaluate_play_protect(
    verifier_val: Option<i32>,
    has_gms: Option<bool>,
) -> PlayProtectVerdict {
    if has_gms == Some(false) {
        return PlayProtectVerdict::NoGms;
    }
    match verifier_val {
        Some(0) => PlayProtectVerdict::Disabled,
        Some(_) => PlayProtectVerdict::Enabled,
        None => PlayProtectVerdict::Unavailable,
    }
}

pub(crate) fn parse_pm_list_packages(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("package:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pm_list_packages_output() {
        let sample = "package:com.byakko.sentinel\npackage:org.mozilla.firefox\n\n";
        let pkgs = parse_pm_list_packages(sample);
        assert_eq!(pkgs, vec!["com.byakko.sentinel", "org.mozilla.firefox"]);
    }

    #[test]
    fn treats_missing_gms_as_inconclusive_instead_of_play_protect_disabled() {
        assert_eq!(
            evaluate_play_protect(Some(0), Some(false)),
            PlayProtectVerdict::NoGms
        );
        assert_eq!(
            evaluate_play_protect(None, Some(false)),
            PlayProtectVerdict::NoGms
        );
        assert_eq!(
            evaluate_play_protect(Some(0), Some(true)),
            PlayProtectVerdict::Disabled
        );
        assert_eq!(
            evaluate_play_protect(Some(0), None),
            PlayProtectVerdict::Disabled
        );
        assert_eq!(
            evaluate_play_protect(Some(1), Some(true)),
            PlayProtectVerdict::Enabled
        );
        assert_eq!(
            evaluate_play_protect(None, Some(true)),
            PlayProtectVerdict::Unavailable
        );
    }
}
