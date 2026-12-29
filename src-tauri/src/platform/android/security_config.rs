use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{detect_android_system_info, read_android_prop, read_native_telemetry};
use serde_json::json;
use std::fs;
use std::time::Instant;
use uuid::Uuid;

pub struct SecurityConfigAudit;

impl AuditCheck for SecurityConfigAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::SecurityConfig
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        let sys = detect_android_system_info();
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "SEC_OS_IDENTIFIED".to_string(),
            module: ModuleId::SecurityConfig,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: "Operating system identified".to_string(),
            description: format!(
                "{} ({}) on {} kernel {}",
                sys.os_name, sys.os_version, sys.architecture, sys.kernel_version
            ),
            technical_evidence: format!(
                "os={}; version={}; arch={}; kernel={}",
                sys.os_name, sys.os_version, sys.architecture, sys.kernel_version
            ),
            potential_impact: "Baseline platform identification for Android security checks.".to_string(),
            recommended_action: "Informational inventory only.".to_string(),
            component: "Android Platform".to_string(),
            requires_elevation: false,
            params: json!({
                "osName": sys.os_name,
                "osVersion": sys.os_version,
                "arch": sys.architecture,
                "kernel": sys.kernel_version,
            }),
        });

        // 1. SELinux status
        match detect_selinux_mode() {
            Some(SeLinuxMode::Enforcing) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_SELINUX_ENFORCING".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "SELinux is in Enforcing mode".to_string(),
                    description: "Mandatory Access Control (SELinux) is actively enforcing sandbox policies.".to_string(),
                    technical_evidence: "selinux=Enforcing".to_string(),
                    potential_impact: "Contains compromised apps and system daemons within strict security domains.".to_string(),
                    recommended_action: "Keep SELinux in Enforcing mode.".to_string(),
                    component: "SELinux".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            Some(SeLinuxMode::Permissive) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_SELINUX_PERMISSIVE".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Critical,
                    status: FindingStatus::Fail,
                    title: "SELinux is in Permissive or Disabled mode".to_string(),
                    description: "SELinux policy violations are not being blocked on this device.".to_string(),
                    technical_evidence: "selinux=Permissive".to_string(),
                    potential_impact: "Dramatically weakens Android's app sandbox and kernel exploit containment.".to_string(),
                    recommended_action: "Restore stock production firmware with SELinux Enforcing enabled.".to_string(),
                    component: "SELinux".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            None => {
                limitations.push("SELinux enforce state was not readable from sandbox (expected on hardened Android builds).".to_string());
            }
        }

        // 2. Android Verified Boot (AVB)
        if let Some(vb) = read_android_prop("ro.boot.verifiedbootstate") {
            let lower = vb.to_ascii_lowercase();
            if lower == "green" {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_VERIFIED_BOOT_GREEN".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Android Verified Boot state is Green".to_string(),
                    description: "Device booted a cryptographically verified vendor OS image with a locked bootloader.".to_string(),
                    technical_evidence: format!("ro.boot.verifiedbootstate={vb}"),
                    potential_impact: "Protects system partitions against persistent tampering.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "Verified Boot (AVB)".to_string(),
                    requires_elevation: false,
                    params: json!({ "state": vb }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_VERIFIED_BOOT_COMPROMISED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "Android Verified Boot is not Green".to_string(),
                    description: format!(
                        "Verified Boot reports state '{vb}' (expected 'green' on locked stock firmware)."
                    ),
                    technical_evidence: format!("ro.boot.verifiedbootstate={vb}"),
                    potential_impact: "System partitions may be modified, unsigned, or running with an unlocked bootloader.".to_string(),
                    recommended_action: "Verify whether you intentionally unlocked the bootloader or flashed a custom ROM.".to_string(),
                    component: "Verified Boot (AVB)".to_string(),
                    requires_elevation: false,
                    params: json!({ "state": vb }),
                });
            }
        }

        // 3. Bootloader Lock state
        if let Some(locked) = read_android_prop("ro.boot.flash.locked") {
            if locked == "1" {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_BOOTLOADER_LOCKED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Bootloader is locked".to_string(),
                    description: "Device reports ro.boot.flash.locked=1.".to_string(),
                    technical_evidence: "ro.boot.flash.locked=1".to_string(),
                    potential_impact: "Prevents unauthorized flashing of recovery or system images.".to_string(),
                    recommended_action: "Keep bootloader locked for daily use.".to_string(),
                    component: "Bootloader".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            } else if locked == "0" {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_BOOTLOADER_UNLOCKED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::High,
                    status: FindingStatus::Warn,
                    title: "Bootloader is unlocked".to_string(),
                    description: "Device reports ro.boot.flash.locked=0 (bootloader unlocked).".to_string(),
                    technical_evidence: "ro.boot.flash.locked=0".to_string(),
                    potential_impact: "An attacker with physical access can flash unauthorized boot or recovery images.".to_string(),
                    recommended_action: "Relock the bootloader if you are running official signed firmware.".to_string(),
                    component: "Bootloader".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 4. Storage Encryption (`ro.crypto.state` + DevicePolicyManager cross-check)
        let prop_crypto_state = read_android_prop("ro.crypto.state");
        let dpm_status = read_native_telemetry().and_then(|t| t.dpm_encryption_status);
        let crypto_type = read_android_prop("ro.crypto.type").unwrap_or_else(|| "unknown".to_string());
        let prop_display = prop_crypto_state.as_deref().unwrap_or("unavailable");
        let dpm_display = dpm_status.as_deref().unwrap_or("unavailable");
        let enc_evidence = format!(
            "ro.crypto.state={prop_display}; ro.crypto.type={crypto_type}; dpm.storageEncryptionStatus={dpm_display}"
        );

        match evaluate_storage_encryption(prop_crypto_state.as_deref(), dpm_status.as_deref()) {
            StorageEncryptionVerdict::Encrypted => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_ENCRYPTION_ENABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Device storage encryption is enabled".to_string(),
                    description: format!(
                        "User data storage is encrypted (ro.crypto.state={prop_display}, type={crypto_type})."
                    ),
                    technical_evidence: enc_evidence,
                    potential_impact: "Protects stored data if the device is lost or stolen.".to_string(),
                    recommended_action: "Ensure a strong screen lock PIN/passphrase is set on smartphones.".to_string(),
                    component: "Storage Encryption".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "type": crypto_type,
                        "roCryptoState": prop_display,
                        "dpmStatus": dpm_display,
                    }),
                });
            }
            StorageEncryptionVerdict::Disabled => {
                let reported_state = prop_crypto_state
                    .as_deref()
                    .or(dpm_status.as_deref())
                    .unwrap_or("unencrypted");
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_ENCRYPTION_DISABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "Device storage encryption is disabled".to_string(),
                    description: format!(
                        "Device reports storage encryption state '{reported_state}', indicating unencrypted user data."
                    ),
                    technical_evidence: enc_evidence,
                    potential_impact: "Stored credentials, tokens, and personal data can be read directly from flash storage.".to_string(),
                    recommended_action: "Enable device encryption in Settings → Security (or avoid storing sensitive accounts on unencrypted TV boxes).".to_string(),
                    component: "Storage Encryption".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "state": reported_state,
                        "roCryptoState": prop_display,
                        "dpmStatus": dpm_display,
                    }),
                });
            }
            StorageEncryptionVerdict::Unknown => {}
        }

        // 5. Kernel ASLR (`/proc/sys/kernel/randomize_va_space`) if readable
        if let Ok(aslr) = fs::read_to_string("/proc/sys/kernel/randomize_va_space") {
            let val = aslr.trim();
            if val != "2" {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "KERNEL_ASLR_WEAK".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "Kernel ASLR is not fully enabled".to_string(),
                    description: format!(
                        "randomize_va_space is set to '{val}' instead of full randomization (2)."
                    ),
                    technical_evidence: format!("/proc/sys/kernel/randomize_va_space={val}"),
                    potential_impact: "Weakens exploit mitigation against memory corruption attacks.".to_string(),
                    recommended_action: "Use standard production Android kernel with ASLR set to 2.".to_string(),
                    component: "Kernel ASLR".to_string(),
                    requires_elevation: false,
                    params: json!({ "value": val }),
                });
            }
        }

        let status = if limitations.is_empty() {
            ModuleExecutionStatus::Completed
        } else {
            ModuleExecutionStatus::Partial
        };

        ModuleResult {
            module: ModuleId::SecurityConfig,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("{} проверок", findings.len()),
            limitations,
            findings,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeLinuxMode {
    Enforcing,
    Permissive,
}

fn detect_selinux_mode() -> Option<SeLinuxMode> {
    if let Ok(content) = fs::read_to_string("/sys/fs/selinux/enforce") {
        return parse_selinux_value(&content);
    }
    let out = run_readonly_command(AllowedBinary::AndroidGetenforce, &[]).ok()?;
    if !out.success() {
        return None;
    }
    parse_selinux_value(&out.stdout)
}

pub(crate) fn parse_selinux_value(raw: &str) -> Option<SeLinuxMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "enforcing" => Some(SeLinuxMode::Enforcing),
        "0" | "permissive" | "disabled" => Some(SeLinuxMode::Permissive),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageEncryptionVerdict {
    Encrypted,
    Disabled,
    Unknown,
}

/// Evaluates Android storage encryption across `ro.crypto.state` and `DevicePolicyManager`.
/// `ro.crypto.state=encrypted` takes precedence over DPM `unsupported`/`unencrypted`, which
/// commonly occurs on Android TV boxes and certain OEM ROMs.
pub(crate) fn evaluate_storage_encryption(
    ro_crypto_state: Option<&str>,
    dpm_status: Option<&str>,
) -> StorageEncryptionVerdict {
    let prop = ro_crypto_state.map(str::trim).filter(|s| !s.is_empty());
    let dpm = dpm_status.map(str::trim).filter(|s| !s.is_empty());

    if prop.is_some_and(|s| s.eq_ignore_ascii_case("encrypted")) {
        return StorageEncryptionVerdict::Encrypted;
    }
    if dpm.is_some_and(|s| s.eq_ignore_ascii_case("encrypted")) {
        return StorageEncryptionVerdict::Encrypted;
    }
    if prop.is_some_and(|s| {
        s.eq_ignore_ascii_case("unencrypted") || s.eq_ignore_ascii_case("unsupported")
    }) {
        return StorageEncryptionVerdict::Disabled;
    }
    if dpm.is_some_and(|s| {
        s.eq_ignore_ascii_case("unencrypted") || s.eq_ignore_ascii_case("unsupported")
    }) {
        return StorageEncryptionVerdict::Disabled;
    }
    StorageEncryptionVerdict::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_selinux_enforce_values() {
        assert_eq!(parse_selinux_value("1\n"), Some(SeLinuxMode::Enforcing));
        assert_eq!(parse_selinux_value("Enforcing"), Some(SeLinuxMode::Enforcing));
        assert_eq!(parse_selinux_value("0"), Some(SeLinuxMode::Permissive));
        assert_eq!(parse_selinux_value("Permissive\n"), Some(SeLinuxMode::Permissive));
        assert_eq!(parse_selinux_value(""), None);
    }

    #[test]
    fn prioritizes_ro_crypto_state_encrypted_over_dpm_unsupported_or_inactive() {
        assert_eq!(
            evaluate_storage_encryption(Some("encrypted"), Some("unsupported")),
            StorageEncryptionVerdict::Encrypted
        );
        assert_eq!(
            evaluate_storage_encryption(Some("encrypted"), Some("unencrypted")),
            StorageEncryptionVerdict::Encrypted
        );
        assert_eq!(
            evaluate_storage_encryption(None, Some("encrypted")),
            StorageEncryptionVerdict::Encrypted
        );
        assert_eq!(
            evaluate_storage_encryption(Some("unencrypted"), Some("unencrypted")),
            StorageEncryptionVerdict::Disabled
        );
        assert_eq!(
            evaluate_storage_encryption(None, Some("unsupported")),
            StorageEncryptionVerdict::Disabled
        );
        assert_eq!(
            evaluate_storage_encryption(None, Some("unknown")),
            StorageEncryptionVerdict::Unknown
        );
        assert_eq!(
            evaluate_storage_encryption(None, None),
            StorageEncryptionVerdict::Unknown
        );
    }
}
