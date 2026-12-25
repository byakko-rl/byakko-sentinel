use crate::engine::command_runner::{
    run_readonly_command, run_readonly_powershell, AllowedBinary,
};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::{parse_reg_dword, parse_reg_query_line};
use serde_json::json;
use std::time::{Duration, Instant};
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
        let mut status = ModuleExecutionStatus::Completed;

        // 1. Check Windows Update service (wuauserv) Start type via Registry (locale-independent)
        // 2 = Auto, 3 = Manual (default on Windows 10/11), 4 = Disabled
        let wuauserv_start = query_reg_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Services\wuauserv",
            "Start",
        );

        let service_disabled = wuauserv_start == Some(4);
        if service_disabled {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_UPDATES_SERVICE_DISABLED".to_string(),
                module: ModuleId::Updates,
                severity: Severity::High,
                status: FindingStatus::Fail,
                title: "Windows Update service (wuauserv) is disabled".to_string(),
                description: "The Windows Update service startup type is set to Disabled (Start=4), preventing OS security patches from being downloaded or installed.".to_string(),
                technical_evidence: r"HKLM\SYSTEM\CurrentControlSet\Services\wuauserv\Start = 4 (Disabled)".to_string(),
                potential_impact: "Critical OS and kernel vulnerabilities remain unpatched.".to_string(),
                recommended_action: "Re-enable the Windows Update service (`Set-Service -Name wuauserv -StartupType Manual`) and check for updates in Windows Settings -> Windows Update.".to_string(),
                component: "wuauserv".to_string(),
                requires_elevation: false,
                params: json!({ "startType": 4 }),
            });
        }

        // 2. Check Group Policy NoAutoUpdate flag
        let no_auto_update = query_reg_dword(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoUpdate",
        );
        if no_auto_update == Some(1) {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_UPDATES_AUTO_DISABLED_BY_POLICY".to_string(),
                module: ModuleId::Updates,
                severity: Severity::Medium,
                status: FindingStatus::Warn,
                title: "Automatic Windows Updates are disabled by Group Policy".to_string(),
                description: "Registry policy `NoAutoUpdate` is set to `1`, disabling automatic update downloads and installation.".to_string(),
                technical_evidence: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate = 1".to_string(),
                potential_impact: "Security patches will not be installed automatically until manually triggered.".to_string(),
                recommended_action: "Review Windows Update Group Policy (`gpedit.msc`) or remove `NoAutoUpdate` if automatic security updates are desired.".to_string(),
                component: "windows-update".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        // 3. Check pending reboot indicators for installed updates
        let reboot_pending = check_pending_update_reboot();
        if reboot_pending {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_UPDATES_REBOOT_PENDING".to_string(),
                module: ModuleId::Updates,
                severity: Severity::Medium,
                status: FindingStatus::Warn,
                title: "A system restart is pending to finish installing Windows updates".to_string(),
                description: "Windows Update or Component-Based Servicing reports a pending reboot to complete update installation.".to_string(),
                technical_evidence: "Detected RebootRequired / RebootPending registry marker under WindowsUpdate or Component Based Servicing.".to_string(),
                potential_impact: "Security fixes staged by Windows Update do not take full effect until the system restarts.".to_string(),
                recommended_action: "Save your work and restart Windows to complete pending security updates.".to_string(),
                component: "windows-update".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        // 4. Check age of most recent installed HotFix (read-only WMI/CIM via PowerShell)
        let last_hotfix = query_last_hotfix_age_days();
        match last_hotfix {
            Some((kb_id, installed_on, age_days)) => {
                if age_days > 45 {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_UPDATES_STALE".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: format!(
                            "Most recent Windows security update ({kb_id}) is {age_days} days old"
                        ),
                        description: "No cumulative or security HotFix has been recorded in the last 45 days.".to_string(),
                        technical_evidence: format!(
                            "Latest HotFix: {kb_id} installed on {installed_on} ({age_days} days ago)\nwuauserv Start={:?}",
                            wuauserv_start
                        ),
                        potential_impact: "Monthly Patch Tuesday security fixes may be missing from this host.".to_string(),
                        recommended_action: "Open Settings -> Windows Update and check for the latest cumulative security updates.".to_string(),
                        component: "windows-update".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "kbId": kb_id,
                            "installedOn": installed_on,
                            "ageDays": age_days
                        }),
                    });
                } else if !service_disabled && no_auto_update != Some(1) && !reboot_pending {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_UPDATES_HEALTHY".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: format!(
                            "Windows Update is active and recently patched ({kb_id}, {age_days}d ago)"
                        ),
                        description: "The Windows Update service is enabled, no reboot is pending, and a recent HotFix is installed.".to_string(),
                        technical_evidence: format!(
                            "Latest HotFix: {kb_id} installed on {installed_on} ({age_days} days ago)\nwuauserv Start={:?}, NoAutoUpdate={:?}",
                            wuauserv_start, no_auto_update
                        ),
                        potential_impact: "OS update pipeline is healthy and up to date.".to_string(),
                        recommended_action: "Continue installing monthly Windows security updates.".to_string(),
                        component: "windows-update".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "kbId": kb_id,
                            "ageDays": age_days
                        }),
                    });
                }
            }
            None => {
                limitations.push(
                    "Could not read installed HotFix dates via Get-HotFix (offline history unavailable)."
                        .to_string(),
                );
                if findings.is_empty() {
                    if wuauserv_start.is_some() {
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_UPDATES_HEALTHY".to_string(),
                            module: ModuleId::Updates,
                            severity: Severity::Informational,
                            status: FindingStatus::Pass,
                            title: "Windows Update service is enabled".to_string(),
                            description: "The Windows Update service is enabled and no pending reboot or policy block was detected.".to_string(),
                            technical_evidence: format!(
                                "wuauserv Start={:?}, NoAutoUpdate={:?}",
                                wuauserv_start, no_auto_update
                            ),
                            potential_impact: "Windows Update is configured to receive updates.".to_string(),
                            recommended_action: "Verify latest patches in Settings -> Windows Update.".to_string(),
                            component: "windows-update".to_string(),
                            requires_elevation: false,
                            params: json!({ "kbId": "unknown", "ageDays": 0 }),
                        });
                    } else {
                        status = ModuleExecutionStatus::Partial;
                        findings.push(Finding {
                            id: Uuid::new_v4().to_string(),
                            rule_id: "WIN_UPDATES_STATUS_UNAVAILABLE".to_string(),
                            module: ModuleId::Updates,
                            severity: Severity::Informational,
                            status: FindingStatus::Inconclusive,
                            title: "Windows Update status could not be verified".to_string(),
                            description: "Registry and PowerShell queries for Windows Update metadata did not return usable results.".to_string(),
                            technical_evidence: "Failed to query wuauserv registry key and Get-HotFix.".to_string(),
                            potential_impact: "Patch level cannot be confirmed automatically.".to_string(),
                            recommended_action: "Check Windows Update status manually in Settings -> Windows Update.".to_string(),
                            component: "windows-update".to_string(),
                            requires_elevation: false,
                            params: json!({}),
                        });
                    }
                }
            }
        }

        let summary = format!(
            "Windows Update service and patch history inspected. {} finding(s) recorded.",
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Updates,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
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

fn check_pending_update_reboot() -> bool {
    let keys = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    ];
    keys.iter().any(|k| {
        run_readonly_command(AllowedBinary::WinReg, &["query", k])
            .map(|o| o.success())
            .unwrap_or(false)
    })
}

fn query_last_hotfix_age_days() -> Option<(String, String, u64)> {
    let script = concat!(
        "$hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1; ",
        "if ($hf) { ",
        "$days = [int]((Get-Date) - $hf.InstalledOn).TotalDays; ",
        "Write-Output \"$($hf.HotFixID)|$($hf.InstalledOn.ToString('yyyy-MM-dd'))|$days\" ",
        "}"
    );
    let out = run_readonly_powershell(script, Duration::from_secs(12)).ok()?;
    if !out.success() {
        return None;
    }
    parse_hotfix_line(&out.stdout)
}

pub(crate) fn parse_hotfix_line(output: &str) -> Option<(String, String, u64)> {
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() == 3 {
            let kb = parts[0].trim().to_string();
            let date = parts[1].trim().to_string();
            let days = parts[2].trim().parse::<i64>().ok()?.max(0) as u64;
            if !kb.is_empty() {
                return Some((kb, date, days));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hotfix_output_line() {
        let parsed = parse_hotfix_line("KB5048667|2026-12-10|16\r\n").expect("parsed");
        assert_eq!(parsed.0, "KB5048667");
        assert_eq!(parsed.1, "2026-12-10");
        assert_eq!(parsed.2, 16);
    }

    #[test]
    fn handles_empty_hotfix_output() {
        assert!(parse_hotfix_line("").is_none());
        assert!(parse_hotfix_line("malformed").is_none());
    }
}
