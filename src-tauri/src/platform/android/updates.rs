use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{read_android_prop, read_native_telemetry};
use chrono::{NaiveDate, Utc};
use serde_json::json;
use std::time::Instant;
use uuid::Uuid;

pub struct UpdatesAudit;

impl AuditCheck for UpdatesAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Updates
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let native = read_native_telemetry();

        let release = native
            .as_ref()
            .and_then(|t| t.android_release.clone())
            .filter(|s| !s.is_empty() && s != "unknown")
            .or_else(|| read_android_prop("ro.build.version.release"));
        let sdk_raw = native
            .as_ref()
            .and_then(|t| t.sdk_int.map(|v| v.to_string()))
            .or_else(|| read_android_prop("ro.build.version.sdk"));
        let patch = native
            .as_ref()
            .and_then(|t| t.security_patch.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| read_android_prop("ro.build.version.security_patch"));
        let build_type = native
            .as_ref()
            .and_then(|t| t.build_type.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| read_android_prop("ro.build.type"));
        let build_tags = native
            .as_ref()
            .and_then(|t| t.build_tags.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| read_android_prop("ro.build.tags"));

        let today = Utc::now().date_naive();

        // 1. Security Patch Level age
        if let Some(patch_str) = patch {
            match compute_patch_age_days(&patch_str, today) {
                Some(age_days) if age_days > 180 => {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_PATCH_STALE".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::High,
                        status: FindingStatus::Fail,
                        title: "Android security patch is significantly outdated".to_string(),
                        description: format!(
                            "Security patch level {patch_str} is approximately {age_days} days old."
                        ),
                        technical_evidence: format!(
                            "ro.build.version.security_patch={patch_str}; age_days={age_days}"
                        ),
                        potential_impact: "Known Android framework, media, and kernel vulnerabilities patched in recent bulletins may remain exploitable.".to_string(),
                        recommended_action: "Install available OS updates in Settings → System → System update, or evaluate device replacement if vendor support ended.".to_string(),
                        component: "Android Security Patch".to_string(),
                        requires_elevation: false,
                        params: json!({ "patch": patch_str, "days": age_days }),
                    });
                }
                Some(age_days) if age_days > 90 => {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_PATCH_AGING".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: "Android security patch is aging".to_string(),
                        description: format!(
                            "Security patch level {patch_str} is {age_days} days old (over 90 days)."
                        ),
                        technical_evidence: format!(
                            "ro.build.version.security_patch={patch_str}; age_days={age_days}"
                        ),
                        potential_impact: "Recent monthly security fixes may not yet be applied.".to_string(),
                        recommended_action: "Check Settings → System → System update and Google Play system updates.".to_string(),
                        component: "Android Security Patch".to_string(),
                        requires_elevation: false,
                        params: json!({ "patch": patch_str, "days": age_days }),
                    });
                }
                Some(age_days) => {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_PATCH_CURRENT".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "Android security patch is up to date".to_string(),
                        description: format!(
                            "Security patch level is {patch_str} ({age_days} days old)."
                        ),
                        technical_evidence: format!(
                            "ro.build.version.security_patch={patch_str}; age_days={age_days}"
                        ),
                        potential_impact: "Recent Android security bulletins are applied.".to_string(),
                        recommended_action: "Continue installing monthly OS and Play system updates.".to_string(),
                        component: "Android Security Patch".to_string(),
                        requires_elevation: false,
                        params: json!({ "patch": patch_str, "days": age_days }),
                    });
                }
                None => {
                    limitations.push(format!(
                        "Could not parse security patch date '{patch_str}'."
                    ));
                }
            }
        } else {
            limitations.push("ro.build.version.security_patch property was not available.".to_string());
        }

        // 2. Android API Level / End-of-Life check (API < 30 = Android 10 or older)
        if let Some(sdk_str) = sdk_raw {
            if let Ok(sdk) = sdk_str.parse::<u32>() {
                let rel = release.clone().unwrap_or_else(|| "unknown".to_string());
                if sdk < 30 {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "AND_OS_EOL".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::High,
                        status: FindingStatus::Fail,
                        title: "Android OS version is past standard security support".to_string(),
                        description: format!(
                            "Device runs Android {rel} (API {sdk}), which no longer receives AOSP security backports."
                        ),
                        technical_evidence: format!("ro.build.version.release={rel}; ro.build.version.sdk={sdk}"),
                        potential_impact: "Unpatched platform vulnerabilities accumulate over time, especially on internet-connected TV boxes and phones.".to_string(),
                        recommended_action: "Upgrade to a supported Android release or isolate legacy TV boxes on a segmented guest VLAN.".to_string(),
                        component: "Android OS Version".to_string(),
                        requires_elevation: false,
                        params: json!({ "release": rel, "sdk": sdk }),
                    });
                }
            }
        }

        // 3. Build type & signing keys integrity (common weakness on cheap TV boxes)
        if let Some(bt) = build_type {
            if bt != "user" {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_BUILD_NON_USER".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "Non-production Android build type detected".to_string(),
                    description: format!(
                        "Device firmware reports ro.build.type={bt} instead of production 'user'."
                    ),
                    technical_evidence: format!("ro.build.type={bt}"),
                    potential_impact: "userdebug/eng firmware relaxes debugging restrictions and weakens privilege boundaries.".to_string(),
                    recommended_action: "Use official production ('user') firmware from a trusted vendor.".to_string(),
                    component: "Firmware Build Type".to_string(),
                    requires_elevation: false,
                    params: json!({ "buildType": bt }),
                });
            }
        }

        if let Some(tags) = build_tags {
            if tags.contains("test-keys") {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_BUILD_TEST_KEYS".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: "Firmware signed with AOSP test-keys".to_string(),
                    description: format!(
                        "Device reports ro.build.tags={tags}, indicating publicly known test signing keys."
                    ),
                    technical_evidence: format!("ro.build.tags={tags}"),
                    potential_impact: "Firmware signed with public test-keys lacks vendor cryptographic authenticity guarantees.".to_string(),
                    recommended_action: "Verify the ROM/firmware origin; prefer release-keys signed builds.".to_string(),
                    component: "Firmware Signing Keys".to_string(),
                    requires_elevation: false,
                    params: json!({ "tags": tags }),
                });
            }
        }

        let status = if findings.is_empty() {
            ModuleExecutionStatus::Unavailable
        } else if limitations.is_empty() {
            ModuleExecutionStatus::Completed
        } else {
            ModuleExecutionStatus::Partial
        };

        ModuleResult {
            module: ModuleId::Updates,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("{} проверок", findings.len()),
            limitations,
            findings,
        }
    }
}

pub(crate) fn compute_patch_age_days(patch_str: &str, today: NaiveDate) -> Option<i64> {
    let parsed = NaiveDate::parse_from_str(patch_str.trim(), "%Y-%m-%d").ok()?;
    let delta = today.signed_duration_since(parsed).num_days();
    Some(delta.max(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_security_patch_age_days() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 26).unwrap();
        assert_eq!(compute_patch_age_days("2026-12-05", today), Some(21));
        assert_eq!(compute_patch_age_days("2025-06-05", today), Some(569));
        assert_eq!(compute_patch_age_days("invalid", today), None);
    }
}
