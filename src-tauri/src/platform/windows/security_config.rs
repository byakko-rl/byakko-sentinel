use crate::engine::command_runner::{
    run_readonly_command, run_readonly_powershell, AllowedBinary,
};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::{
    detect_windows_is_admin, detect_windows_system_info, parse_reg_dword, parse_reg_query_line,
};
use serde::Deserialize;
use serde_json::json;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub struct SecurityConfigAudit;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct DefenderStatus {
    #[serde(default)]
    pub antivirus_enabled: Option<bool>,
    #[serde(default)]
    pub real_time_protection_enabled: Option<bool>,
    #[serde(default)]
    pub is_tamper_protected: Option<bool>,
    #[serde(default)]
    pub antivirus_signature_age: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ThirdPartyAntivirus {
    pub display_name: String,
    pub product_state: u32,
    pub real_time_enabled: bool,
    pub signatures_up_to_date: bool,
}

impl AuditCheck for SecurityConfigAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::SecurityConfig
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let mut status = ModuleExecutionStatus::Completed;

        // 1. OS & Kernel Release Identification
        let sys = detect_windows_system_info();
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "SEC_OS_IDENTIFIED".to_string(),
            module: ModuleId::SecurityConfig,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!("{} {} (Build {})", sys.os_name, sys.os_version, sys.kernel_version),
            description: "Operating system edition, feature release, and NT build were identified from Windows registry metadata.".to_string(),
            technical_evidence: format!(
                "OS: {} {}\nKernel/Build: {}\nArch: {}",
                sys.os_name, sys.os_version, sys.kernel_version, sys.architecture
            ),
            potential_impact: "Accurate OS detection ensures security checks match platform capabilities.".to_string(),
            recommended_action: "Keep Windows on a supported feature release with active security updates.".to_string(),
            component: "os-release".to_string(),
            requires_elevation: false,
            params: json!({
                "osName": format!("{} {}", sys.os_name, sys.os_version),
                "kernel": sys.kernel_version
            }),
        });

        // 2. Microsoft Defender Antivirus (Real-Time Protection, Tamper Protection, Signatures)
        //    + Third-party AV fallback via SecurityCenter2 (prevents false Critical when Kaspersky/ESET/Bitdefender etc. is active)
        match query_defender_status() {
            Some(def) => {
                let rtp_on = def.real_time_protection_enabled.unwrap_or(false);
                let av_on = def.antivirus_enabled.unwrap_or(false);
                let tamper_on = def.is_tamper_protected.unwrap_or(false);
                let sig_age = def.antivirus_signature_age.unwrap_or(0);

                let ev = format!(
                    "AntivirusEnabled={:?}\nRealTimeProtectionEnabled={:?}\nIsTamperProtected={:?}\nAntivirusSignatureAge={} day(s)",
                    def.antivirus_enabled, def.real_time_protection_enabled, def.is_tamper_protected, sig_age
                );

                if !av_on || !rtp_on {
                    let third_party = query_third_party_antivirus();
                    let active_third_party: Vec<&ThirdPartyAntivirus> = third_party
                        .iter()
                        .filter(|av| av.real_time_enabled)
                        .collect();

                    if !active_third_party.is_empty() {
                        let names: Vec<String> = active_third_party
                            .iter()
                            .map(|av| av.display_name.clone())
                            .collect();
                        let av_lines: Vec<String> = active_third_party
                            .iter()
                            .map(|av| {
                                format!(
                                    "{} (productState=0x{:06X}, realTime=On, upToDate={})",
                                    av.display_name, av.product_state, av.signatures_up_to_date
                                )
                            })
                            .collect();
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_SEC_THIRD_PARTY_AV_ACTIVE".to_string(),
                            module: ModuleId::SecurityConfig,
                            severity: Severity::Informational,
                            status: FindingStatus::Pass,
                            title: format!(
                                "Third-party antivirus real-time protection is active ({})",
                                names.join(", ")
                            ),
                            description: "Microsoft Defender real-time protection is yielded to an active third-party antivirus registered in Windows Security Center (root/SecurityCenter2).".to_string(),
                            technical_evidence: format!(
                                "SecurityCenter2 AntiVirusProduct:\n{}\n\nMicrosoft Defender:\n{}",
                                av_lines.join("\n"),
                                ev
                            ),
                            potential_impact: "Active third-party real-time scanning protects the system against malware while Defender stays in passive/disabled mode.".to_string(),
                            recommended_action: "Keep your third-party antivirus product and its threat definitions up to date.".to_string(),
                            component: "windows-defender".to_string(),
                            requires_elevation: false,
                            params: json!({ "products": names }),
                        });
                    } else {
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_SEC_DEFENDER_DISABLED".to_string(),
                            module: ModuleId::SecurityConfig,
                            severity: Severity::Critical,
                            status: FindingStatus::Fail,
                            title: "Microsoft Defender real-time protection is disabled".to_string(),
                            description: "Windows Defender antivirus or real-time protection is currently turned off and no active third-party antivirus was reported by Windows Security Center.".to_string(),
                            technical_evidence: ev.clone(),
                            potential_impact: "Without active real-time malware protection, malicious executables and scripts can run unchecked.".to_string(),
                            recommended_action: "Enable Real-time protection in Windows Security -> Virus & threat protection (or verify your third-party antivirus is active).".to_string(),
                            component: "windows-defender".to_string(),
                            requires_elevation: false,
                            params: json!({ "antivirusEnabled": av_on, "realTimeEnabled": rtp_on }),
                        });
                    }
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_SEC_DEFENDER_ACTIVE".to_string(),
                        module: ModuleId::SecurityConfig,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "Microsoft Defender real-time protection is active".to_string(),
                        description: "Windows Defender antivirus and real-time scanning are enabled.".to_string(),
                        technical_evidence: ev.clone(),
                        potential_impact: "Active real-time scanning protects against known malware and suspicious behavior.".to_string(),
                        recommended_action: "Keep Windows Defender and security intelligence signatures up to date.".to_string(),
                        component: "windows-defender".to_string(),
                        requires_elevation: false,
                        params: json!({ "signatureAgeDays": sig_age }),
                    });

                    if !tamper_on {
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_SEC_DEFENDER_TAMPER_OFF".to_string(),
                            module: ModuleId::SecurityConfig,
                            severity: Severity::Medium,
                            status: FindingStatus::Warn,
                            title: "Microsoft Defender Tamper Protection is disabled".to_string(),
                            description: "Tamper Protection is off, allowing security settings to be altered outside the Windows Security app.".to_string(),
                            technical_evidence: ev.clone(),
                            potential_impact: "Malware or unauthorized scripts could more easily disable Defender protections.".to_string(),
                            recommended_action: "Enable Tamper Protection in Windows Security -> Virus & threat protection -> Manage settings.".to_string(),
                            component: "windows-defender".to_string(),
                            requires_elevation: false,
                            params: json!({}),
                        });
                    }

                    if sig_age > 7 {
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_SEC_DEFENDER_SIGNATURES_STALE".to_string(),
                            module: ModuleId::SecurityConfig,
                            severity: Severity::Medium,
                            status: FindingStatus::Warn,
                            title: format!("Microsoft Defender virus signatures are {sig_age} days old"),
                            description: "Security intelligence definitions have not been updated in over 7 days.".to_string(),
                            technical_evidence: ev,
                            potential_impact: "Recently discovered malware threats may not be detected by outdated signatures.".to_string(),
                            recommended_action: "Update definitions via Windows Security -> Virus & threat protection updates or `Update-MpSignature`.".to_string(),
                            component: "windows-defender".to_string(),
                            requires_elevation: false,
                            params: json!({ "ageDays": sig_age }),
                        });
                    }
                }
            }
            None => {
                crate::diagnostics::log_warn(
                    "win-sec",
                    "Get-MpComputerStatus returned no data; checking SecurityCenter2 fallback",
                );
                let third_party = query_third_party_antivirus();
                let active_third_party: Vec<&ThirdPartyAntivirus> = third_party
                    .iter()
                    .filter(|av| av.real_time_enabled)
                    .collect();

                if !active_third_party.is_empty() {
                    let names: Vec<String> = active_third_party
                        .iter()
                        .map(|av| av.display_name.clone())
                        .collect();
                    let av_lines: Vec<String> = active_third_party
                        .iter()
                        .map(|av| {
                            format!(
                                "{} (productState=0x{:06X}, realTime=On, upToDate={})",
                                av.display_name, av.product_state, av.signatures_up_to_date
                            )
                        })
                        .collect();
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_SEC_THIRD_PARTY_AV_ACTIVE".to_string(),
                        module: ModuleId::SecurityConfig,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: format!(
                            "Third-party antivirus real-time protection is active ({})",
                            names.join(", ")
                        ),
                        description: "An active third-party antivirus product is registered in Windows Security Center (root/SecurityCenter2).".to_string(),
                        technical_evidence: format!(
                            "SecurityCenter2 AntiVirusProduct:\n{}",
                            av_lines.join("\n")
                        ),
                        potential_impact: "Active third-party real-time scanning protects the system against malware.".to_string(),
                        recommended_action: "Keep your third-party antivirus product and its threat definitions up to date.".to_string(),
                        component: "windows-defender".to_string(),
                        requires_elevation: false,
                        params: json!({ "products": names }),
                    });
                } else {
                    limitations.push(
                        "Could not read Microsoft Defender status via Get-MpComputerStatus."
                            .to_string(),
                    );
                }
            }
        }

        // 3. BitLocker / Device Encryption on System Drive (often requires Administrator)
        let is_admin = detect_windows_is_admin();
        match query_bitlocker_status() {
            BitLockerState::Protected(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_BITLOCKER_ENABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "BitLocker / Device Encryption is enabled on the system drive".to_string(),
                    description: "The Windows system volume is protected with BitLocker disk encryption.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Data at rest is protected if the device or drive is lost or stolen.".to_string(),
                    recommended_action: "Ensure your BitLocker recovery key is safely backed up offline or in your Microsoft account.".to_string(),
                    component: "bitlocker".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            BitLockerState::NotProtected(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_BITLOCKER_DISABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: "BitLocker / Device Encryption is not enabled on the system drive".to_string(),
                    description: "The system volume does not appear to have BitLocker protection active.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Without disk encryption, physical access to the drive allows reading files offline.".to_string(),
                    recommended_action: "Consider enabling Device Encryption / BitLocker in Windows Settings -> Privacy & security -> Device encryption.".to_string(),
                    component: "bitlocker".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            BitLockerState::ElevationRequired => {
                status = ModuleExecutionStatus::Partial;
                limitations.push(
                    "BitLocker volume protection status (`manage-bde -status`) requires Administrator privileges."
                        .to_string(),
                );
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_BITLOCKER_ELEVATION_REQUIRED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Inconclusive,
                    title: "BitLocker status requires Administrator privileges to verify".to_string(),
                    description: "Standard user tokens cannot query `manage-bde -status` or `Get-BitLockerVolume`.".to_string(),
                    technical_evidence: format!(
                        "Process elevated: {is_admin}. `Get-BitLockerVolume` / `manage-bde -status` returned access denied."
                    ),
                    potential_impact: "Disk encryption posture cannot be confirmed without elevated inspection.".to_string(),
                    recommended_action: "Run Deep Audit (Administrator) or execute `manage-bde -status` in an elevated terminal.".to_string(),
                    component: "bitlocker".to_string(),
                    requires_elevation: true,
                    params: json!({}),
                });
            }
            BitLockerState::Unavailable => {
                limitations.push("BitLocker tools (manage-bde) were unavailable on this edition of Windows.".to_string());
            }
        }

        // 4. UEFI Secure Boot
        if let Some(sb) = query_reg_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "UEFISecureBootEnabled",
        ) {
            if sb == 1 {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_SECURE_BOOT_ENABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "UEFI Secure Boot is enabled".to_string(),
                    description: "Firmware Secure Boot is active (`UEFISecureBootEnabled=1`).".to_string(),
                    technical_evidence: r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled = 1".to_string(),
                    potential_impact: "Helps prevent unauthorized bootloaders and bootkits from loading before Windows.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "secure-boot".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_SECURE_BOOT_DISABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: "UEFI Secure Boot is disabled".to_string(),
                    description: "UEFI Secure Boot is turned off (`UEFISecureBootEnabled=0`).".to_string(),
                    technical_evidence: r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled = 0".to_string(),
                    potential_impact: "Unsigned bootloaders or kernel-level rootkits are not blocked at firmware startup.".to_string(),
                    recommended_action: "Enable Secure Boot in UEFI/BIOS firmware settings if compatible with your OS setup.".to_string(),
                    component: "secure-boot".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 5. SmartScreen & LSA Protection (RunAsPPL)
        if let Some(smartscreen) = query_reg_string(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
            "SmartScreenEnabled",
        ) {
            if smartscreen.eq_ignore_ascii_case("off") {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_SMARTSCREEN_DISABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: "Microsoft Defender SmartScreen is disabled".to_string(),
                    description: "SmartScreen reputation checking for unrecognized apps and files is turned off (`SmartScreenEnabled=Off`).".to_string(),
                    technical_evidence: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SmartScreenEnabled = Off".to_string(),
                    potential_impact: "Users are not warned before launching unrecognized or malicious downloaded binaries.".to_string(),
                    recommended_action: "Enable SmartScreen in Windows Security -> App & browser control -> Reputation-based protection.".to_string(),
                    component: "smartscreen".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        if let Some(run_as_ppl) = query_reg_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "RunAsPPL",
        ) {
            if run_as_ppl == 1 || run_as_ppl == 2 {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_LSA_PROTECTION_ENABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Local Security Authority (LSA) Protection is enabled".to_string(),
                    description: "LSASS runs as a Protected Process Light (`RunAsPPL` enabled), defending credentials in memory.".to_string(),
                    technical_evidence: format!(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = {run_as_ppl}"),
                    potential_impact: "Mitigates credential-dumping attacks against LSASS memory.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "lsa".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_LSA_PROTECTION_OFF".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Local Security Authority (LSA) Protection is not enabled".to_string(),
                    description: "`RunAsPPL` is set to `0`, so LSASS is not running as a Protected Process Light.".to_string(),
                    technical_evidence: r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = 0".to_string(),
                    potential_impact: "Raises exposure to in-memory credential dumping if an attacker gains local admin access.".to_string(),
                    recommended_action: "Enable Local Security Authority protection in Windows Security -> Device security -> Core isolation.".to_string(),
                    component: "lsa".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        let summary = format!(
            "Windows Defender, BitLocker, Secure Boot, SmartScreen, and LSA inspected. {} finding(s) recorded.",
            findings.len()
        );

        ModuleResult {
            module: ModuleId::SecurityConfig,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

fn query_defender_status() -> Option<DefenderStatus> {
    let script = "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureAge | ConvertTo-Json -Compress";
    let out = run_readonly_powershell(script, Duration::from_secs(10)).ok()?;
    if !out.success() || out.stdout.trim().is_empty() {
        return None;
    }
    parse_defender_status_json(&out.stdout)
}

pub(crate) fn parse_defender_status_json(json_str: &str) -> Option<DefenderStatus> {
    serde_json::from_str(json_str.trim()).ok()
}

fn query_third_party_antivirus() -> Vec<ThirdPartyAntivirus> {
    let script = "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object displayName,productState | ConvertTo-Json -Compress";
    let Ok(out) = run_readonly_powershell(script, Duration::from_secs(10)) else {
        return Vec::new();
    };
    if !out.success() || out.stdout.trim().is_empty() {
        return Vec::new();
    }
    parse_third_party_antivirus_json(&out.stdout)
}

/// Parses `AntiVirusProduct` JSON from `root/SecurityCenter2` (either single object or array).
/// Filters out Windows/Microsoft Defender itself so only third-party AV products are returned.
/// Bitmask decoding (Windows Security Center standard):
/// - `(productState >> 12) & 0xF == 0x1` -> real-time protection ON
/// - `(productState >> 4) & 0xF == 0x0`  -> virus definitions up to date
pub(crate) fn parse_third_party_antivirus_json(json_str: &str) -> Vec<ThirdPartyAntivirus> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    let mut out = Vec::new();
    for item in items {
        let Some(name) = item
            .get("displayName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let lower_name = name.to_lowercase();
        if lower_name.contains("windows defender") || lower_name.contains("microsoft defender") {
            continue;
        }
        let Some(raw_state) = item.get("productState").and_then(|v| v.as_u64()) else {
            continue;
        };
        let state = raw_state as u32;
        let scanner_nibble = (state >> 12) & 0xF;
        let defs_nibble = (state >> 4) & 0xF;
        out.push(ThirdPartyAntivirus {
            display_name: name.to_string(),
            product_state: state,
            real_time_enabled: scanner_nibble == 0x1,
            signatures_up_to_date: defs_nibble == 0x0,
        });
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BitLockerState {
    Protected(String),
    NotProtected(String),
    ElevationRequired,
    Unavailable,
}

fn query_bitlocker_status() -> BitLockerState {
    // Primary (locale-independent): Get-BitLockerVolume returns numeric/enum fields regardless of Windows UI language.
    let ps_script = "Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop | Select-Object MountPoint,ProtectionStatus,VolumeStatus,EncryptionPercentage | ConvertTo-Json -Compress";
    if let Ok(ps_out) = run_readonly_powershell(ps_script, Duration::from_secs(10)) {
        let state = parse_bitlocker_powershell_output(&ps_out.stdout, &ps_out.stderr, ps_out.exit_code);
        if state != BitLockerState::Unavailable {
            return state;
        }
    }

    // Fallback: manage-bde -status (works on editions where BitLocker PowerShell cmdlets are absent).
    crate::diagnostics::log_info(
        "win-sec",
        "Get-BitLockerVolume unavailable; falling back to manage-bde -status",
    );
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let Ok(out) = run_readonly_command(AllowedBinary::WinManageBde, &["-status", &sys_drive]) else {
        crate::diagnostics::log_warn("win-sec", "manage-bde binary unavailable on this Windows host");
        return BitLockerState::Unavailable;
    };
    parse_manage_bde_output(&out.stdout, &out.stderr, out.exit_code)
}

pub(crate) fn parse_bitlocker_powershell_output(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> BitLockerState {
    let err_lower = stderr.to_lowercase();
    if err_lower.contains("access is denied")
        || err_lower.contains("0x80070005")
        || err_lower.contains("unauthorizedaccess")
        || err_lower.contains("permissiondenied")
        || err_lower.contains("administrator")
        || err_lower.contains("отказано в доступе")
    {
        return BitLockerState::ElevationRequired;
    }

    if exit_code != Some(0) || stdout.trim().is_empty() {
        return BitLockerState::Unavailable;
    }

    parse_bitlocker_volume_json(stdout)
}

pub(crate) fn parse_bitlocker_volume_json(json_str: &str) -> BitLockerState {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str.trim()) else {
        return BitLockerState::Unavailable;
    };
    let obj = match &val {
        serde_json::Value::Array(arr) => match arr.first() {
            Some(first) => first,
            None => return BitLockerState::Unavailable,
        },
        serde_json::Value::Object(_) => &val,
        _ => return BitLockerState::Unavailable,
    };

    let mount = obj
        .get("MountPoint")
        .and_then(|v| v.as_str())
        .unwrap_or("C:");
    let pct = obj
        .get("EncryptionPercentage")
        .and_then(|v| v.as_u64());

    let protection_on = match obj.get("ProtectionStatus") {
        Some(serde_json::Value::Number(n)) => n.as_u64().map(|x| x == 1),
        Some(serde_json::Value::String(s)) => {
            if s.eq_ignore_ascii_case("on") {
                Some(true)
            } else if s.eq_ignore_ascii_case("off") {
                Some(false)
            } else {
                None
            }
        }
        _ => None,
    };

    let volume_encrypted = match obj.get("VolumeStatus") {
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(1) => Some(true),  // FullyEncrypted
            Some(0) => Some(false), // FullyDecrypted
            _ => None,
        },
        Some(serde_json::Value::String(s)) => {
            let l = s.to_lowercase();
            if l.contains("fullyencrypted") || l.contains("encrypted") {
                Some(true)
            } else if l.contains("fullydecrypted") || l.contains("decrypted") {
                Some(false)
            } else {
                None
            }
        }
        _ => None,
    };

    let evidence = format!(
        "Source: Get-BitLockerVolume\nMountPoint: {mount}\nProtectionStatus: {}\nVolumeStatus: {}{}",
        obj.get("ProtectionStatus").map(|v| v.to_string()).unwrap_or_else(|| "unknown".to_string()),
        obj.get("VolumeStatus").map(|v| v.to_string()).unwrap_or_else(|| "unknown".to_string()),
        pct.map(|p| format!("\nEncryptionPercentage: {p}%")).unwrap_or_default()
    );

    // ProtectionStatus is authoritative: if protection is explicitly Off (e.g. suspended with clear key),
    // treat as NotProtected even if VolumeStatus still reports FullyEncrypted.
    match protection_on {
        Some(true) => BitLockerState::Protected(evidence),
        Some(false) => BitLockerState::NotProtected(evidence),
        None => match volume_encrypted {
            Some(true) => BitLockerState::Protected(evidence),
            Some(false) => BitLockerState::NotProtected(evidence),
            None => BitLockerState::Unavailable,
        },
    }
}

pub(crate) fn parse_manage_bde_output(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> BitLockerState {
    let combined = format!("{stdout}\n{stderr}");
    let lower = combined.to_lowercase();

    if lower.contains("access is denied")
        || lower.contains("0x80070005")
        || lower.contains("administrative privileges")
        || lower.contains("отказано в доступе")
        || lower.contains("правами администратора")
    {
        return BitLockerState::ElevationRequired;
    }

    if exit_code != Some(0) && stdout.trim().is_empty() {
        return BitLockerState::Unavailable;
    }

    // Check Protection On / Encrypted (English & Russian output)
    if lower.contains("protection on")
        || lower.contains("fully encrypted")
        || lower.contains("used space only encrypted")
        || lower.contains("защита включена")
        || lower.contains("полностью зашифрован")
    {
        return BitLockerState::Protected(stdout.trim().to_string());
    }

    if lower.contains("protection off")
        || lower.contains("fully decrypted")
        || lower.contains("защита отключена")
        || lower.contains("полностью расшифрован")
    {
        return BitLockerState::NotProtected(stdout.trim().to_string());
    }

    BitLockerState::Unavailable
}

fn query_reg_dword(key: &str, value_name: &str) -> Option<u32> {
    let out = run_readonly_command(AllowedBinary::WinReg, &["query", key, "/v", value_name]).ok()?;
    if !out.success() {
        return None;
    }
    for line in out.stdout.lines() {
        if let Some((name, _rtype, val)) = parse_reg_query_line(line) {
            if name.eq_ignore_ascii_case(value_name) {
                return parse_reg_dword(val);
            }
        }
    }
    None
}

fn query_reg_string(key: &str, value_name: &str) -> Option<String> {
    let out = run_readonly_command(AllowedBinary::WinReg, &["query", key, "/v", value_name]).ok()?;
    if !out.success() {
        return None;
    }
    for line in out.stdout.lines() {
        if let Some((name, _rtype, val)) = parse_reg_query_line(line) {
            if name.eq_ignore_ascii_case(value_name) {
                return Some(val.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defender_json() {
        let sample = r#"{"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"IsTamperProtected":true,"AntivirusSignatureAge":1}"#;
        let parsed = parse_defender_status_json(sample).expect("parsed");
        assert_eq!(parsed.antivirus_enabled, Some(true));
        assert_eq!(parsed.real_time_protection_enabled, Some(true));
        assert_eq!(parsed.is_tamper_protected, Some(true));
        assert_eq!(parsed.antivirus_signature_age, Some(1));
    }

    #[test]
    fn parses_third_party_antivirus_from_security_center2() {
        // Defender (ignored) + active Kaspersky (0x41000 -> scanner=1, defs=0) + disabled Avast (0x40000 -> scanner=0)
        let sample = r#"[
            {"displayName":"Windows Defender","productState":393472},
            {"displayName":"Kaspersky Standard","productState":266240},
            {"displayName":"Avast Antivirus","productState":262144}
        ]"#;
        let parsed = parse_third_party_antivirus_json(sample);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].display_name, "Kaspersky Standard");
        assert!(parsed[0].real_time_enabled);
        assert!(parsed[0].signatures_up_to_date);
        assert_eq!(parsed[1].display_name, "Avast Antivirus");
        assert!(!parsed[1].real_time_enabled);

        // Single JSON object (PowerShell ConvertTo-Json without array wrapper)
        let single = r#"{"displayName":"ESET Security","productState":266240}"#;
        let single_parsed = parse_third_party_antivirus_json(single);
        assert_eq!(single_parsed.len(), 1);
        assert!(single_parsed[0].real_time_enabled);
    }

    #[test]
    fn parses_bitlocker_powershell_json_locale_independently() {
        let protected = r#"{"MountPoint":"C:","ProtectionStatus":1,"VolumeStatus":1,"EncryptionPercentage":100}"#;
        assert!(matches!(
            parse_bitlocker_powershell_output(protected, "", Some(0)),
            BitLockerState::Protected(_)
        ));

        let unprotected = r#"{"MountPoint":"C:","ProtectionStatus":0,"VolumeStatus":0,"EncryptionPercentage":0}"#;
        assert!(matches!(
            parse_bitlocker_powershell_output(unprotected, "", Some(0)),
            BitLockerState::NotProtected(_)
        ));

        // Suspended BitLocker (ProtectionStatus=0 while VolumeStatus=1 FullyEncrypted) must report NotProtected
        let suspended = r#"{"MountPoint":"C:","ProtectionStatus":0,"VolumeStatus":1,"EncryptionPercentage":100}"#;
        assert!(matches!(
            parse_bitlocker_powershell_output(suspended, "", Some(0)),
            BitLockerState::NotProtected(_)
        ));

        let denied = parse_bitlocker_powershell_output(
            "",
            "Get-BitLockerVolume : Access is denied. (Exception from HRESULT: 0x80070005)",
            Some(1),
        );
        assert_eq!(denied, BitLockerState::ElevationRequired);
    }

    #[test]
    fn parses_manage_bde_states() {
        assert_eq!(
            parse_manage_bde_output("ERROR: An error occurred (code 0x80070005): Access is denied.", "", Some(-1)),
            BitLockerState::ElevationRequired
        );
        assert!(matches!(
            parse_manage_bde_output("Volume C:\n  Conversion Status: Fully Encrypted\n  Protection Status: Protection On", "", Some(0)),
            BitLockerState::Protected(_)
        ));
        assert!(matches!(
            parse_manage_bde_output("Volume C:\n  Conversion Status: Fully Decrypted\n  Protection Status: Protection Off", "", Some(0)),
            BitLockerState::NotProtected(_)
        ));
    }
}
