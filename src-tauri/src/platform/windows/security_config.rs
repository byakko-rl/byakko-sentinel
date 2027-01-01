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
        let mut third_party_av_active = false;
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
                        third_party_av_active = true;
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
                    third_party_av_active = true;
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

        // 2b. Ransomware Protection (Controlled Folder Access)
        let cfa_reg = query_reg_dword(
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "EnableControlledFolderAccess",
        );
        match evaluate_controlled_folder_access_state(cfa_reg, third_party_av_active) {
            ControlledFolderAccessState::Enabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_CONTROLLED_FOLDER_ACCESS_ENABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Ransomware protection (Controlled Folder Access) is enabled".to_string(),
                    description: "Windows Defender Controlled Folder Access is active (`EnableControlledFolderAccess=1`), blocking unauthorized apps from modifying protected user folders.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Helps prevent ransomware and untrusted binaries from encrypting documents, photos, and other protected directories.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "defender-cfa".to_string(),
                    requires_elevation: false,
                    params: json!({ "mode": 1 }),
                });
            }
            ControlledFolderAccessState::Audit(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_CONTROLLED_FOLDER_ACCESS_AUDIT".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Ransomware protection (Controlled Folder Access) is in audit-only mode".to_string(),
                    description: "Controlled Folder Access is set to audit mode (`EnableControlledFolderAccess=2`), logging suspicious file modifications without blocking them.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Ransomware attempts against protected folders will only be logged and not actively blocked.".to_string(),
                    recommended_action: "Switch Controlled Folder Access from audit mode to enabled in Windows Security -> Virus & threat protection -> Ransomware protection.".to_string(),
                    component: "defender-cfa".to_string(),
                    requires_elevation: false,
                    params: json!({ "mode": 2 }),
                });
            }
            ControlledFolderAccessState::Off(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_CONTROLLED_FOLDER_ACCESS_OFF".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Ransomware protection (Controlled Folder Access) is not enabled".to_string(),
                    description: "Windows Defender Controlled Folder Access is disabled or not configured (`EnableControlledFolderAccess=0` or absent).".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Untrusted applications and ransomware can modify files in standard user folders without folder-level blocking.".to_string(),
                    recommended_action: "Enable Controlled Folder Access in Windows Security -> Virus & threat protection -> Ransomware protection.".to_string(),
                    component: "defender-cfa".to_string(),
                    requires_elevation: false,
                    params: json!({ "mode": cfa_reg.unwrap_or(0) }),
                });
            }
            ControlledFolderAccessState::SkippedThirdPartyAv => {}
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

        // 6. HVCI (Memory Integrity / Core Isolation)
        match query_hvci_status() {
            HvciState::Enabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_HVCI_ENABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Memory Integrity (HVCI / Core Isolation) is enabled".to_string(),
                    description: "Hypervisor-protected Code Integrity (HVCI) is active, isolating kernel code integrity checks inside virtualization-based security.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Significantly hardens the Windows kernel against unsigned or malicious kernel-mode drivers and memory-injection exploits.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "hvci".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            HvciState::Disabled(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_HVCI_DISABLED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: "Memory Integrity (HVCI / Core Isolation) is disabled".to_string(),
                    description: "Hypervisor-protected Code Integrity (HVCI) is not running on this system.".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Without HVCI, vulnerable or malicious kernel-mode drivers have a broader attack surface to inject code into the Windows kernel.".to_string(),
                    recommended_action: "Enable Memory integrity in Windows Security -> Device security -> Core isolation details (after resolving any incompatible legacy drivers).".to_string(),
                    component: "hvci".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            HvciState::Unknown => {
                limitations.push(
                    "Could not determine HVCI (Memory Integrity) state from Win32_DeviceGuard or registry."
                        .to_string(),
                );
            }
        }

        // 7. TPM 2.0 (Trusted Platform Module)
        match query_tpm_status() {
            TpmState::Ready {
                spec_version,
                evidence,
            } => {
                let ver_label = spec_version.as_deref().unwrap_or("2.0");
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_TPM_READY".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: format!("TPM security module is present and ready ({ver_label})"),
                    description: "A Trusted Platform Module (TPM) is present, enabled, and ready for hardware-backed key storage and BitLocker protection.".to_string(),
                    technical_evidence: evidence,
                    potential_impact: "Provides hardware root of trust for BitLocker keys, Windows Hello, and measured boot.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "tpm".to_string(),
                    requires_elevation: false,
                    params: json!({ "specVersion": ver_label }),
                });
            }
            TpmState::LegacyOrNotReady {
                spec_version,
                reason,
                evidence,
            } => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_TPM_NOT_READY".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "TPM is present but not ready or below version 2.0".to_string(),
                    description: reason.clone(),
                    technical_evidence: evidence,
                    potential_impact: "Hardware-backed disk encryption (BitLocker) and modern credential isolation may be degraded or unavailable.".to_string(),
                    recommended_action: "Verify TPM 2.0 (fTPM / PTT) status in UEFI/BIOS settings and Windows Security -> Device security -> Security processor details.".to_string(),
                    component: "tpm".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "specVersion": spec_version.unwrap_or_else(|| "unknown".to_string()),
                        "reason": reason
                    }),
                });
            }
            TpmState::NotPresent(ev) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_TPM_NOT_PRESENT".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "TPM 2.0 hardware module was not detected".to_string(),
                    description: "Windows reported `TpmPresent=False` (no active TPM hardware or firmware fTPM/PTT detected).".to_string(),
                    technical_evidence: ev,
                    potential_impact: "Hardware-backed BitLocker keys, Windows Hello PIN protection, and measured boot are unavailable without TPM.".to_string(),
                    recommended_action: "Check whether firmware TPM (AMD fTPM / Intel PTT) can be enabled in UEFI/BIOS settings.".to_string(),
                    component: "tpm".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            TpmState::ElevationRequired(ev) => {
                status = ModuleExecutionStatus::Partial;
                limitations.push(
                    "TPM status (`Get-Tpm` / `Win32_Tpm`) requires Administrator privileges."
                        .to_string(),
                );
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SEC_TPM_ELEVATION_REQUIRED".to_string(),
                    module: ModuleId::SecurityConfig,
                    severity: Severity::Informational,
                    status: FindingStatus::Inconclusive,
                    title: "TPM 2.0 status requires Administrator privileges to verify".to_string(),
                    description: "Standard user tokens cannot query `Get-Tpm` or `Win32_Tpm`.".to_string(),
                    technical_evidence: format!("Process elevated: {is_admin}. {ev}"),
                    potential_impact: "TPM 2.0 readiness cannot be confirmed without elevated inspection.".to_string(),
                    recommended_action: "Run Deep Audit (Administrator) or run `Get-Tpm` in an elevated PowerShell window.".to_string(),
                    component: "tpm".to_string(),
                    requires_elevation: true,
                    params: json!({}),
                });
            }
            TpmState::Unavailable => {
                limitations.push(
                    "Could not query TPM status via `Get-Tpm` or `Win32_Tpm`.".to_string(),
                );
            }
        }

        let summary = format!(
            "Windows Defender, Controlled Folder Access, BitLocker, Secure Boot, SmartScreen, LSA, HVCI, and TPM inspected. {} finding(s) recorded.",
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ControlledFolderAccessState {
    Enabled(String),
    Audit(String),
    Off(String),
    SkippedThirdPartyAv,
}

pub(crate) fn evaluate_controlled_folder_access_state(
    reg_value: Option<u32>,
    third_party_av_active: bool,
) -> ControlledFolderAccessState {
    let key_path = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access\EnableControlledFolderAccess";
    match reg_value {
        Some(1) => ControlledFolderAccessState::Enabled(format!("{key_path} = 1 (Enabled)")),
        Some(2) => ControlledFolderAccessState::Audit(format!("{key_path} = 2 (Audit mode)")),
        other => {
            if third_party_av_active {
                ControlledFolderAccessState::SkippedThirdPartyAv
            } else {
                let label = match other {
                    Some(v) => format!("{key_path} = {v}"),
                    None => format!("{key_path} = <absent>"),
                };
                ControlledFolderAccessState::Off(label)
            }
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HvciState {
    Enabled(String),
    Disabled(String),
    Unknown,
}

fn query_hvci_status() -> HvciState {
    let reg_enabled = query_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    );

    let ps_script = "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard -ErrorAction SilentlyContinue | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning,SecurityServicesConfigured | ConvertTo-Json -Compress";
    let wmi_json = run_readonly_powershell(ps_script, Duration::from_secs(10))
        .ok()
        .filter(|o| o.success() && !o.stdout.trim().is_empty())
        .map(|o| o.stdout);

    if wmi_json.is_none() {
        crate::diagnostics::log_info(
            "win-sec",
            "Win32_DeviceGuard returned no data; using HVCI registry fallback",
        );
    }

    parse_hvci_state(wmi_json.as_deref(), reg_enabled)
}

/// Evaluates HVCI (Memory Integrity / Core Isolation) from `Win32_DeviceGuard` JSON
/// and/or `HypervisorEnforcedCodeIntegrity\Enabled` registry DWORD.
/// In `Win32_DeviceGuard`, service ID `2` represents Hypervisor-enforced Code Integrity (HVCI),
/// and `VirtualizationBasedSecurityStatus == 2` means VBS is running.
pub(crate) fn parse_hvci_state(
    device_guard_json: Option<&str>,
    reg_enabled: Option<u32>,
) -> HvciState {
    if let Some(raw) = device_guard_json.map(str::trim).filter(|s| !s.is_empty() && *s != "null") {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            let obj = match &val {
                serde_json::Value::Array(arr) => arr.first(),
                serde_json::Value::Object(_) => Some(&val),
                _ => None,
            };
            if let Some(obj) = obj {
                let vbs_status = obj
                    .get("VirtualizationBasedSecurityStatus")
                    .and_then(|v| v.as_u64());
                let running = extract_u64_list(obj.get("SecurityServicesRunning"));
                let configured = extract_u64_list(obj.get("SecurityServicesConfigured"));
                let hvci_running = running.contains(&2);
                let hvci_configured = configured.contains(&2);

                let ev = format!(
                    "Source: Win32_DeviceGuard\nVirtualizationBasedSecurityStatus={:?}\nSecurityServicesRunning={:?}\nSecurityServicesConfigured={:?}\nRegistry Enabled={:?}",
                    vbs_status, running, configured, reg_enabled
                );

                if hvci_running && vbs_status != Some(0) {
                    return HvciState::Enabled(ev);
                }
                if vbs_status.is_some() || !running.is_empty() || !configured.is_empty() {
                    let note = if hvci_configured || reg_enabled == Some(1) {
                        format!("{ev}\nNote: HVCI is configured but not currently running.")
                    } else {
                        ev
                    };
                    return HvciState::Disabled(note);
                }
            }
        }
    }

    match reg_enabled {
        Some(1) => HvciState::Enabled(
            r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled = 1"
                .to_string(),
        ),
        Some(0) => HvciState::Disabled(
            r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled = 0"
                .to_string(),
        ),
        _ => HvciState::Unknown,
    }
}

fn extract_u64_list(val: Option<&serde_json::Value>) -> Vec<u64> {
    match val {
        Some(serde_json::Value::Array(arr)) => arr.iter().filter_map(|v| v.as_u64()).collect(),
        Some(serde_json::Value::Number(n)) => n.as_u64().into_iter().collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TpmState {
    Ready {
        spec_version: Option<String>,
        evidence: String,
    },
    LegacyOrNotReady {
        spec_version: Option<String>,
        reason: String,
        evidence: String,
    },
    NotPresent(String),
    ElevationRequired(String),
    Unavailable,
}

fn query_tpm_status() -> TpmState {
    let ps_script = "$t = Get-Tpm -ErrorAction Stop; $w = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue; [PSCustomObject]@{ TpmPresent=$t.TpmPresent; TpmReady=$t.TpmReady; TpmEnabled=$t.TpmEnabled; TpmActivated=$t.TpmActivated; SpecVersion=$w.SpecVersion } | ConvertTo-Json -Compress";
    let Ok(out) = run_readonly_powershell(ps_script, Duration::from_secs(10)) else {
        crate::diagnostics::log_warn("win-sec", "PowerShell Get-Tpm failed to execute");
        return TpmState::Unavailable;
    };
    parse_tpm_powershell_output(&out.stdout, &out.stderr, out.exit_code)
}

pub(crate) fn parse_tpm_powershell_output(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> TpmState {
    let err_lower = stderr.to_lowercase();
    if err_lower.contains("access is denied")
        || err_lower.contains("0x80070005")
        || err_lower.contains("unauthorizedaccess")
        || err_lower.contains("permissiondenied")
        || err_lower.contains("administrator")
        || err_lower.contains("отказано в доступе")
        || err_lower.contains("правами администратора")
    {
        return TpmState::ElevationRequired(
            "Get-Tpm / Win32_Tpm returned access denied.".to_string(),
        );
    }

    if exit_code != Some(0) || stdout.trim().is_empty() {
        return TpmState::Unavailable;
    }

    parse_tpm_json(stdout)
}

pub(crate) fn parse_tpm_json(json_str: &str) -> TpmState {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return TpmState::Unavailable;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return TpmState::Unavailable;
    };
    let obj = match &val {
        serde_json::Value::Array(arr) => match arr.first() {
            Some(first) => first,
            None => return TpmState::Unavailable,
        },
        serde_json::Value::Object(_) => &val,
        _ => return TpmState::Unavailable,
    };

    let present = obj.get("TpmPresent").and_then(|v| v.as_bool());
    let ready = obj.get("TpmReady").and_then(|v| v.as_bool());
    let enabled = obj.get("TpmEnabled").and_then(|v| v.as_bool());
    let activated = obj.get("TpmActivated").and_then(|v| v.as_bool());
    let spec_raw = obj
        .get("SpecVersion")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let spec_major = spec_raw.map(|s| s.split(',').next().unwrap_or(s).trim().to_string());

    let ev = format!(
        "Source: Get-Tpm / Win32_Tpm\nTpmPresent={:?}\nTpmReady={:?}\nTpmEnabled={:?}\nTpmActivated={:?}\nSpecVersion={}",
        present,
        ready,
        enabled,
        activated,
        spec_raw.unwrap_or("unknown")
    );

    match present {
        Some(false) => TpmState::NotPresent(ev),
        Some(true) => {
            if let Some(ref ver) = spec_major {
                if ver.starts_with("1.") {
                    return TpmState::LegacyOrNotReady {
                        spec_version: Some(ver.clone()),
                        reason: format!(
                            "Legacy TPM version ({ver}) detected instead of TPM 2.0."
                        ),
                        evidence: ev,
                    };
                }
            }
            if ready == Some(true) && enabled != Some(false) {
                TpmState::Ready {
                    spec_version: spec_major,
                    evidence: ev,
                }
            } else {
                TpmState::LegacyOrNotReady {
                    spec_version: spec_major,
                    reason: "TPM hardware is present, but not enabled or not ready for use."
                        .to_string(),
                    evidence: ev,
                }
            }
        }
        None => TpmState::Unavailable,
    }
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

    #[test]
    fn parses_hvci_from_device_guard_and_registry() {
        let running = r#"{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":[1,2],"SecurityServicesConfigured":[1,2]}"#;
        assert!(matches!(
            parse_hvci_state(Some(running), Some(1)),
            HvciState::Enabled(_)
        ));

        // Configured in registry but not actually running in Win32_DeviceGuard -> Disabled
        let not_running = r#"{"VirtualizationBasedSecurityStatus":0,"SecurityServicesRunning":[],"SecurityServicesConfigured":[2]}"#;
        assert!(matches!(
            parse_hvci_state(Some(not_running), Some(1)),
            HvciState::Disabled(_)
        ));

        // Fallback to registry when WMI is unavailable
        assert!(matches!(parse_hvci_state(None, Some(1)), HvciState::Enabled(_)));
        assert!(matches!(parse_hvci_state(None, Some(0)), HvciState::Disabled(_)));
        assert_eq!(parse_hvci_state(None, None), HvciState::Unknown);
    }

    #[test]
    fn parses_tpm_states_including_elevation_required() {
        let tpm2_ready = r#"{"TpmPresent":true,"TpmReady":true,"TpmEnabled":true,"TpmActivated":true,"SpecVersion":"2.0, 0, 1.38"}"#;
        match parse_tpm_powershell_output(tpm2_ready, "", Some(0)) {
            TpmState::Ready { spec_version, .. } => {
                assert_eq!(spec_version.as_deref(), Some("2.0"));
            }
            other => panic!("expected TpmState::Ready, got {other:?}"),
        }

        let tpm12 = r#"{"TpmPresent":true,"TpmReady":true,"TpmEnabled":true,"TpmActivated":true,"SpecVersion":"1.2, 2, 3"}"#;
        assert!(matches!(
            parse_tpm_powershell_output(tpm12, "", Some(0)),
            TpmState::LegacyOrNotReady { .. }
        ));

        let not_present = r#"{"TpmPresent":false,"TpmReady":false,"TpmEnabled":false,"TpmActivated":false,"SpecVersion":null}"#;
        assert!(matches!(
            parse_tpm_powershell_output(not_present, "", Some(0)),
            TpmState::NotPresent(_)
        ));

        let denied = parse_tpm_powershell_output(
            "",
            "Get-Tpm : You need Administrator privileges to run this command. (0x80070005)",
            Some(1),
        );
        assert!(matches!(denied, TpmState::ElevationRequired(_)));
    }

    #[test]
    fn evaluates_controlled_folder_access_states() {
        assert!(matches!(
            evaluate_controlled_folder_access_state(Some(1), false),
            ControlledFolderAccessState::Enabled(_)
        ));
        assert!(matches!(
            evaluate_controlled_folder_access_state(Some(1), true),
            ControlledFolderAccessState::Enabled(_)
        ));
        assert!(matches!(
            evaluate_controlled_folder_access_state(Some(2), false),
            ControlledFolderAccessState::Audit(_)
        ));
        assert!(matches!(
            evaluate_controlled_folder_access_state(Some(0), false),
            ControlledFolderAccessState::Off(_)
        ));
        assert!(matches!(
            evaluate_controlled_folder_access_state(None, false),
            ControlledFolderAccessState::Off(_)
        ));
        assert_eq!(
            evaluate_controlled_folder_access_state(Some(0), true),
            ControlledFolderAccessState::SkippedThirdPartyAv
        );
        assert_eq!(
            evaluate_controlled_folder_access_state(None, true),
            ControlledFolderAccessState::SkippedThirdPartyAv
        );
    }
}
