use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::detect_basic_system_info;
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

        let sys_info = detect_basic_system_info();

        // 1. OS & Kernel identification
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "SEC_OS_IDENTIFIED".to_string(),
            module: ModuleId::SecurityConfig,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!("{} (Kernel {})", sys_info.os_name, sys_info.kernel_version),
            description: "Operating system release and kernel version detected from system metadata.".to_string(),
            technical_evidence: format!(
                "OS: {} ({})\nKernel: {}\nArchitecture: {}",
                sys_info.os_name, sys_info.os_version, sys_info.kernel_version, sys_info.architecture
            ),
            potential_impact: "Accurate OS identification ensures security checks match host capabilities.".to_string(),
            recommended_action: "Keep the OS on a supported release with active security maintenance.".to_string(),
            component: "operating-system".to_string(),
            requires_elevation: false,
            params: json!({
                "osName": sys_info.os_name,
                "kernel": sys_info.kernel_version
            }),
        });

        // 2. AppArmor & SELinux / Linux Security Modules (LSM)
        let lsm_list = fs::read_to_string("/sys/kernel/security/lsm")
            .ok()
            .map(|s| s.trim().to_string());
        let apparmor_param = fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .ok()
            .map(|s| s.trim().to_string());
        let aa_status_enabled = run_readonly_command(AllowedBinary::AaStatus, &["--enabled"])
            .map(|o| o.success())
            .ok();

        let apparmor_active = apparmor_param.as_deref() == Some("Y")
            || aa_status_enabled == Some(true)
            || lsm_list
                .as_deref()
                .map(|s| s.split(',').any(|m| m.trim() == "apparmor"))
                .unwrap_or(false);

        let selinux_info = detect_selinux_info(lsm_list.as_deref());

        if apparmor_active {
            let aa_detail = if sys_info.is_privileged {
                run_readonly_command(AllowedBinary::AaStatus, &[])
                    .ok()
                    .filter(|o| o.success())
                    .map(|o| {
                        let summary_lines: Vec<&str> = o
                            .stdout
                            .lines()
                            .filter(|l| {
                                l.contains("profiles are loaded")
                                    || l.contains("enforce mode")
                                    || l.contains("complain mode")
                                    || l.contains("processes have profiles")
                            })
                            .collect();
                        if summary_lines.is_empty() {
                            String::new()
                        } else {
                            format!("\naa-status summary:\n{}", summary_lines.join("\n"))
                        }
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };

            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SEC_APPARMOR_ENABLED".to_string(),
                module: ModuleId::SecurityConfig,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "AppArmor Mandatory Access Control is enabled".to_string(),
                description: "AppArmor is active in the Linux kernel to confine applications using security profiles.".to_string(),
                technical_evidence: format!(
                    "/sys/kernel/security/lsm: {}\n/sys/module/apparmor/parameters/enabled: {}\naa-status --enabled: {:?}{}",
                    lsm_list.as_deref().unwrap_or("unreadable"),
                    apparmor_param.as_deref().unwrap_or("unreadable"),
                    aa_status_enabled,
                    aa_detail
                ),
                potential_impact: "Limits damage if a confined desktop or system application is compromised.".to_string(),
                recommended_action: "Keep AppArmor enabled; inspect loaded profiles with `sudo aa-status`.".to_string(),
                component: "apparmor".to_string(),
                requires_elevation: false,
                params: json!({ "lsm": lsm_list }),
            });
        } else if selinux_info.state != SelinuxState::NotPresent {
            match selinux_info.state {
                SelinuxState::Enforcing => {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "SEC_SELINUX_ENFORCING".to_string(),
                        module: ModuleId::SecurityConfig,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "SELinux Mandatory Access Control is Enforcing".to_string(),
                        description: "SELinux is active in Enforcing mode, confining system services and applications according to security policy.".to_string(),
                        technical_evidence: selinux_info.evidence,
                        potential_impact: "Enforced SELinux policy limits blast radius if a service or application is compromised.".to_string(),
                        recommended_action: "Keep SELinux in Enforcing mode; inspect status with `sestatus`.".to_string(),
                        component: "selinux".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "mode": "enforcing",
                            "policy": selinux_info.policy.unwrap_or_else(|| "unknown".to_string())
                        }),
                    });
                }
                SelinuxState::Permissive => {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "SEC_SELINUX_PERMISSIVE".to_string(),
                        module: ModuleId::SecurityConfig,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: "SELinux is in Permissive mode (logging only, not enforcing)".to_string(),
                        description: "SELinux is loaded in Permissive mode: policy violations are logged but not blocked.".to_string(),
                        technical_evidence: selinux_info.evidence,
                        potential_impact: "Confined services are not actively blocked from performing unauthorized actions while in Permissive mode.".to_string(),
                        recommended_action: "Switch SELinux back to Enforcing (`sudo setenforce 1` and `SELINUX=enforcing` in `/etc/selinux/config`) after resolving any policy denials.".to_string(),
                        component: "selinux".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "mode": "permissive",
                            "policy": selinux_info.policy.unwrap_or_else(|| "unknown".to_string())
                        }),
                    });
                }
                SelinuxState::Disabled => {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "SEC_SELINUX_DISABLED".to_string(),
                        module: ModuleId::SecurityConfig,
                        severity: Severity::High,
                        status: FindingStatus::Fail,
                        title: "SELinux Mandatory Access Control is disabled".to_string(),
                        description: "SELinux is disabled and AppArmor is not active, leaving the host without active MAC confinement.".to_string(),
                        technical_evidence: selinux_info.evidence,
                        potential_impact: "Applications and daemons run without Mandatory Access Control isolation.".to_string(),
                        recommended_action: "Re-enable SELinux in `/etc/selinux/config` (`SELINUX=enforcing`) and reboot so filesystem labels are restored.".to_string(),
                        component: "selinux".to_string(),
                        requires_elevation: false,
                        params: json!({ "mode": "disabled" }),
                    });
                }
                SelinuxState::NotPresent => {}
            }
        } else if lsm_list.is_none() && apparmor_param.is_none() && aa_status_enabled.is_none() {
            limitations.push("Unable to determine AppArmor/SELinux LSM state from /sys, aa-status, or getenforce.".to_string());
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SEC_APPARMOR_UNAVAILABLE".to_string(),
                module: ModuleId::SecurityConfig,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: "Mandatory Access Control (AppArmor/SELinux) status could not be verified".to_string(),
                description: "Kernel LSM indicators, `aa-status`, and `getenforce` were not accessible.".to_string(),
                technical_evidence: "Could not read /sys/kernel/security/lsm, /sys/module/apparmor/parameters/enabled, or /sys/fs/selinux/enforce.".to_string(),
                potential_impact: "Application confinement posture is unknown.".to_string(),
                recommended_action: "Verify MAC state with `sudo aa-status` or `sestatus`.".to_string(),
                component: "apparmor".to_string(),
                requires_elevation: true,
                params: json!({}),
            });
        } else {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SEC_APPARMOR_DISABLED".to_string(),
                module: ModuleId::SecurityConfig,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: "Mandatory Access Control (AppArmor/SELinux) is disabled".to_string(),
                description: "Neither AppArmor nor SELinux appears to be enabled in the running kernel.".to_string(),
                technical_evidence: format!(
                    "/sys/kernel/security/lsm: {}\n/sys/module/apparmor/parameters/enabled: {}\n/sys/fs/selinux/enforce: absent",
                    lsm_list.as_deref().unwrap_or("none"),
                    apparmor_param.as_deref().unwrap_or("absent")
                ),
                potential_impact: "Applications run without mandatory profile confinement.".to_string(),
                recommended_action: "Enable AppArmor or SELinux according to your distribution's security guide.".to_string(),
                component: "apparmor".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        // 3. Kernel hardening sysctl parameters (read directly from /proc/sys)
        let sysctl_checks = inspect_kernel_hardening();
        let mut weakened: Vec<String> = Vec::new();
        let mut verified_lines: Vec<String> = Vec::new();
        let mut unreadable_keys: Vec<String> = Vec::new();

        for item in &sysctl_checks {
            match &item.actual {
                Some(val) => {
                    verified_lines.push(format!(
                        "{} = {} ({})",
                        item.key,
                        val,
                        if item.passed { "ok" } else { "weakened" }
                    ));
                    if !item.passed {
                        weakened.push(format!("{}={} (recommended: {})", item.key, val, item.expected_desc));
                    }
                }
                None => {
                    unreadable_keys.push(item.key.to_string());
                }
            }
        }

        if !weakened.is_empty() {
            let aslr_off = sysctl_checks
                .iter()
                .any(|c| c.key == "kernel.randomize_va_space" && c.actual.as_deref() == Some("0"));

            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SEC_KERNEL_HARDENING_WEAKENED".to_string(),
                module: ModuleId::SecurityConfig,
                severity: if aslr_off { Severity::High } else { Severity::Medium },
                status: if aslr_off { FindingStatus::Fail } else { FindingStatus::Warn },
                title: format!(
                    "{} kernel hardening sysctl parameter(s) are below recommended values",
                    weakened.len()
                ),
                description: "One or more Linux kernel exploit-mitigation sysctl parameters are disabled or relaxed.".to_string(),
                technical_evidence: format!(
                    "Weakened parameters:\n{}\n\nAll inspected sysctl values:\n{}",
                    weakened.join("\n"),
                    verified_lines.join("\n")
                ),
                potential_impact: "Relaxed kernel hardening can make memory corruption or local privilege escalation exploits easier.".to_string(),
                recommended_action: "Review custom /etc/sysctl.d/*.conf files and restore recommended values (e.g., kernel.randomize_va_space=2, fs.protected_symlinks=1).".to_string(),
                component: "linux-kernel-sysctl".to_string(),
                requires_elevation: false,
                params: json!({ "weakened": weakened }),
            });
        } else if !verified_lines.is_empty() {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "SEC_KERNEL_HARDENING_OK".to_string(),
                module: ModuleId::SecurityConfig,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: format!(
                    "All {} inspected kernel hardening parameters are properly configured",
                    verified_lines.len()
                ),
                description: "ASLR, kernel pointer/dmesg restrictions, symlink/hardlink protections, and TCP SYN cookies are active.".to_string(),
                technical_evidence: verified_lines.join("\n"),
                potential_impact: "Core kernel exploit mitigations are active.".to_string(),
                recommended_action: "No action required.".to_string(),
                component: "linux-kernel-sysctl".to_string(),
                requires_elevation: false,
                params: json!({ "verifiedCount": verified_lines.len() }),
            });
        }

        if !unreadable_keys.is_empty() {
            limitations.push(format!(
                "Unsupported or unreadable sysctl keys on this kernel: {}",
                unreadable_keys.join(", ")
            ));
        }

        // 4. Disk encryption detection (LUKS / dm-crypt)
        check_disk_encryption(&mut findings, &mut limitations);

        let status = if limitations.is_empty() {
            ModuleExecutionStatus::Completed
        } else {
            ModuleExecutionStatus::Partial
        };

        ModuleResult {
            module: ModuleId::SecurityConfig,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!(
                "Checked OS release, AppArmor/SELinux LSM, {} kernel sysctl parameters, and disk encryption.",
                verified_lines.len()
            ),
            limitations,
            findings,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelinuxState {
    Enforcing,
    Permissive,
    Disabled,
    NotPresent,
}

struct SelinuxInfo {
    state: SelinuxState,
    policy: Option<String>,
    evidence: String,
}

fn detect_selinux_info(lsm_list: Option<&str>) -> SelinuxInfo {
    let enforce_file = fs::read_to_string("/sys/fs/selinux/enforce")
        .ok()
        .map(|s| s.trim().to_string());
    let getenforce_out = run_readonly_command(AllowedBinary::Getenforce, &[])
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout.trim().to_string());
    let sestatus_out = run_readonly_command(AllowedBinary::Sestatus, &[])
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout.trim().to_string());
    let config_present = std::path::Path::new("/etc/selinux/config").is_file();

    let (sestatus_state, policy) = sestatus_out
        .as_deref()
        .map(parse_sestatus_output)
        .unwrap_or((None, None));

    let state = getenforce_out
        .as_deref()
        .and_then(parse_getenforce_output)
        .or_else(|| enforce_file.as_deref().and_then(parse_selinux_enforce_file))
        .or(sestatus_state)
        .unwrap_or_else(|| {
            let lsm_has_selinux = lsm_list
                .map(|s| s.split(',').any(|m| m.trim() == "selinux"))
                .unwrap_or(false);
            if lsm_has_selinux || config_present {
                SelinuxState::Disabled
            } else {
                SelinuxState::NotPresent
            }
        });

    let mut evidence_lines = vec![
        format!("/sys/kernel/security/lsm: {}", lsm_list.unwrap_or("unreadable")),
        format!(
            "/sys/fs/selinux/enforce: {}",
            enforce_file.as_deref().unwrap_or("absent")
        ),
        format!(
            "getenforce: {}",
            getenforce_out.as_deref().unwrap_or("unavailable")
        ),
    ];
    if let Some(sestatus) = sestatus_out {
        if !sestatus.is_empty() {
            evidence_lines.push(format!("\nsestatus:\n{sestatus}"));
        }
    }

    SelinuxInfo {
        state,
        policy,
        evidence: evidence_lines.join("\n"),
    }
}

pub(crate) fn parse_selinux_enforce_file(content: &str) -> Option<SelinuxState> {
    match content.trim() {
        "1" => Some(SelinuxState::Enforcing),
        "0" => Some(SelinuxState::Permissive),
        _ => None,
    }
}

pub(crate) fn parse_getenforce_output(stdout: &str) -> Option<SelinuxState> {
    match stdout.trim().to_lowercase().as_str() {
        "enforcing" => Some(SelinuxState::Enforcing),
        "permissive" => Some(SelinuxState::Permissive),
        "disabled" => Some(SelinuxState::Disabled),
        _ => None,
    }
}

pub(crate) fn parse_sestatus_output(stdout: &str) -> (Option<SelinuxState>, Option<String>) {
    let mut status_enabled: Option<bool> = None;
    let mut current_mode: Option<SelinuxState> = None;
    let mut policy: Option<String> = None;

    for raw in stdout.lines() {
        let Some((k, v)) = raw.split_once(':') else {
            continue;
        };
        let key = k.trim().to_lowercase();
        let val = v.trim();
        match key.as_str() {
            "selinux status" => {
                status_enabled = Some(val.eq_ignore_ascii_case("enabled"));
            }
            "current mode" => {
                current_mode = parse_getenforce_output(val);
            }
            "loaded policy name" if !val.is_empty() => {
                policy = Some(val.to_string());
            }
            _ => {}
        }
    }

    let state = match status_enabled {
        Some(false) => Some(SelinuxState::Disabled),
        Some(true) => current_mode,
        None => current_mode,
    };

    (state, policy)
}

struct SysctlCheckResult {
    key: &'static str,
    expected_desc: &'static str,
    actual: Option<String>,
    passed: bool,
}

type SysctlSpec = (&'static str, &'static str, &'static str, fn(&str) -> bool);

fn inspect_kernel_hardening() -> Vec<SysctlCheckResult> {
    let specs: &[SysctlSpec] = &[
        (
            "kernel.randomize_va_space",
            "/proc/sys/kernel/randomize_va_space",
            "2 (full ASLR)",
            |v| v == "2",
        ),
        (
            "kernel.kptr_restrict",
            "/proc/sys/kernel/kptr_restrict",
            ">= 1",
            |v| v.parse::<u32>().map(|n| n >= 1).unwrap_or(false),
        ),
        (
            "kernel.dmesg_restrict",
            "/proc/sys/kernel/dmesg_restrict",
            "1",
            |v| v == "1",
        ),
        (
            "fs.protected_symlinks",
            "/proc/sys/fs/protected_symlinks",
            "1",
            |v| v == "1",
        ),
        (
            "fs.protected_hardlinks",
            "/proc/sys/fs/protected_hardlinks",
            "1",
            |v| v == "1",
        ),
        (
            "net.ipv4.tcp_syncookies",
            "/proc/sys/net/ipv4/tcp_syncookies",
            "1",
            |v| v == "1",
        ),
        (
            "kernel.yama.ptrace_scope",
            "/proc/sys/kernel/yama/ptrace_scope",
            ">= 1",
            |v| v.parse::<u32>().map(|n| n >= 1).unwrap_or(false),
        ),
    ];

    specs
        .iter()
        .map(|(key, path, expected_desc, predicate)| {
            let actual = fs::read_to_string(path).ok().map(|s| s.trim().to_string());
            let passed = actual.as_deref().map(predicate).unwrap_or(false);
            SysctlCheckResult {
                key,
                expected_desc,
                actual,
                passed,
            }
        })
        .collect()
}

fn check_disk_encryption(findings: &mut Vec<Finding>, limitations: &mut Vec<String>) {
    let crypttab_has_entries = fs::read_to_string("/etc/crypttab")
        .ok()
        .map(|c| {
            c.lines()
                .map(str::trim)
                .any(|l| !l.is_empty() && !l.starts_with('#'))
        })
        .unwrap_or(false);

    let lsblk_out = run_readonly_command(AllowedBinary::Lsblk, &["-rn", "-o", "TYPE,FSTYPE"]).ok();

    let lsblk_detected_crypt = lsblk_out
        .as_ref()
        .filter(|o| o.success())
        .map(|o| parse_lsblk_has_encryption(&o.stdout));

    if crypttab_has_entries || lsblk_detected_crypt == Some(true) {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "SEC_DISK_ENCRYPTION_DETECTED".to_string(),
            module: ModuleId::SecurityConfig,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: "LUKS / dm-crypt disk encryption detected".to_string(),
            description: "Encrypted block device mapping was detected on this host.".to_string(),
            technical_evidence: format!(
                "/etc/crypttab active entries: {crypttab_has_entries}\nlsblk crypt/LUKS detected: {:?}",
                lsblk_detected_crypt
            ),
            potential_impact: "Protects data at rest if the computer or drive is lost or stolen.".to_string(),
            recommended_action: "Keep recovery passphrases backed up safely offline.".to_string(),
            component: "disk-encryption".to_string(),
            requires_elevation: false,
            params: json!({}),
        });
    } else if lsblk_detected_crypt == Some(false) {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "SEC_DISK_ENCRYPTION_NOT_DETECTED".to_string(),
            module: ModuleId::SecurityConfig,
            severity: Severity::Low,
            status: FindingStatus::Warn,
            title: "OS-level LUKS disk encryption not detected".to_string(),
            description: "No dm-crypt or crypto_LUKS volumes were observed via lsblk or /etc/crypttab. Hardware self-encrypting drives (SED) or encrypted home directories may not appear here.".to_string(),
            technical_evidence: "/etc/crypttab active entries: false\nlsblk TYPE/FSTYPE: no crypt or crypto_LUKS devices found.".to_string(),
            potential_impact: "Without disk encryption, physical access to the storage drive allows offline reading of unencrypted files.".to_string(),
            recommended_action: "Consider enabling full-disk encryption (LUKS) on portable machines or encrypting sensitive directories.".to_string(),
            component: "disk-encryption".to_string(),
            requires_elevation: false,
            params: json!({}),
        });
    } else {
        limitations.push("Disk encryption check could not execute `lsblk`.".to_string());
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "SEC_DISK_ENCRYPTION_UNAVAILABLE".to_string(),
            module: ModuleId::SecurityConfig,
            severity: Severity::Informational,
            status: FindingStatus::Inconclusive,
            title: "Disk encryption status could not be determined".to_string(),
            description: "Neither /etc/crypttab nor `lsblk` provided conclusive block device encryption data.".to_string(),
            technical_evidence: "`lsblk` unavailable or failed.".to_string(),
            potential_impact: "Data-at-rest protection status is unknown.".to_string(),
            recommended_action: "Verify disk encryption manually with `lsblk -f`.".to_string(),
            component: "disk-encryption".to_string(),
            requires_elevation: false,
            params: json!({}),
        });
    }
}

pub(crate) fn parse_lsblk_has_encryption(stdout: &str) -> bool {
    for line in stdout.lines() {
        let lower = line.to_lowercase();
        let tokens: Vec<&str> = lower.split_whitespace().collect();
        if tokens.iter().any(|t| *t == "crypt" || *t == "crypto_luks") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_luks_from_lsblk_output() {
        let encrypted = "disk\npart crypto_LUKS\ncrypt ext4\n";
        let plain = "disk\npart ext4\npart vfat\n";
        assert!(parse_lsblk_has_encryption(encrypted));
        assert!(!parse_lsblk_has_encryption(plain));
    }

    #[test]
    fn parses_selinux_getenforce_enforce_file_and_sestatus() {
        assert_eq!(parse_getenforce_output("Enforcing\n"), Some(SelinuxState::Enforcing));
        assert_eq!(parse_getenforce_output("Permissive\n"), Some(SelinuxState::Permissive));
        assert_eq!(parse_getenforce_output("Disabled\n"), Some(SelinuxState::Disabled));
        assert_eq!(parse_getenforce_output("unknown"), None);

        assert_eq!(parse_selinux_enforce_file("1\n"), Some(SelinuxState::Enforcing));
        assert_eq!(parse_selinux_enforce_file("0"), Some(SelinuxState::Permissive));
        assert_eq!(parse_selinux_enforce_file(""), None);

        let sestatus_enforcing = "\
SELinux status:                 enabled
SELinuxfs mount:                /sys/fs/selinux
Loaded policy name:             targeted
Current mode:                   enforcing
Mode from config file:          enforcing
";
        assert_eq!(
            parse_sestatus_output(sestatus_enforcing),
            (Some(SelinuxState::Enforcing), Some("targeted".to_string()))
        );

        let sestatus_disabled = "SELinux status:                 disabled\n";
        assert_eq!(
            parse_sestatus_output(sestatus_disabled),
            (Some(SelinuxState::Disabled), None)
        );
    }
}
