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

pub struct PermissionsAudit;

impl AuditCheck for PermissionsAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Permissions
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        // 1. User Account Control (UAC) policy checks
        let enable_lua = query_reg_dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA",
        );
        let consent_admin = query_reg_dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "ConsentPromptBehaviorAdmin",
        );

        match enable_lua {
            Some(0) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_PERMISSIONS_UAC_DISABLED".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "User Account Control (UAC) is disabled".to_string(),
                    description: "Registry policy `EnableLUA` is set to `0`, disabling UAC privilege separation on Windows.".to_string(),
                    technical_evidence: format!(
                        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA = 0, ConsentPromptBehaviorAdmin = {:?}",
                        consent_admin
                    ),
                    potential_impact: "Applications launched by administrators run with full elevated privileges silently without confirmation prompts.".to_string(),
                    recommended_action: "Re-enable UAC in Control Panel -> User Account Control settings (or set `EnableLUA=1` and reboot).".to_string(),
                    component: "uac".to_string(),
                    requires_elevation: false,
                    params: json!({ "enableLua": 0 }),
                });
            }
            Some(_) => {
                if consent_admin == Some(0) {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_UAC_NO_PROMPT".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: "UAC is configured to elevate administrators without prompting".to_string(),
                        description: "`ConsentPromptBehaviorAdmin` is set to `0` (Never notify), allowing silent elevation for administrator accounts.".to_string(),
                        technical_evidence: r"EnableLUA = 1, ConsentPromptBehaviorAdmin = 0 (Elevate without prompting)".to_string(),
                        potential_impact: "Background processes or untrusted apps can request elevation without an interactive UAC consent dialog.".to_string(),
                        recommended_action: "Set UAC slider to at least the default level ('Notify me only when apps try to make changes', `ConsentPromptBehaviorAdmin=5`).".to_string(),
                        component: "uac".to_string(),
                        requires_elevation: false,
                        params: json!({ "consentPromptBehaviorAdmin": 0 }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_UAC_ENABLED".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "User Account Control (UAC) is enabled with consent prompts".to_string(),
                        description: "UAC privilege separation (`EnableLUA=1`) and interactive elevation prompts are active.".to_string(),
                        technical_evidence: format!(
                            "EnableLUA = 1, ConsentPromptBehaviorAdmin = {:?}",
                            consent_admin.unwrap_or(5)
                        ),
                        potential_impact: "Administrative elevation requires explicit user consent.".to_string(),
                        recommended_action: "No action required.".to_string(),
                        component: "uac".to_string(),
                        requires_elevation: false,
                        params: json!({ "consentPromptBehaviorAdmin": consent_admin.unwrap_or(5) }),
                    });
                }
            }
            None => {
                limitations.push("Could not read UAC registry policy (EnableLUA).".to_string());
            }
        }

        // 2. Check built-in Guest account (SID ending in -501, locale-independent)
        match check_guest_account_enabled() {
            Some(true) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_PERMISSIONS_GUEST_ENABLED".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "Built-in Windows Guest account is enabled".to_string(),
                    description: "The local Guest account (SID *-501) is currently enabled.".to_string(),
                    technical_evidence: "Local account with SID ending in -501 has Enabled=True.".to_string(),
                    potential_impact: "Permits unauthenticated or low-trust local/network guest sign-ins.".to_string(),
                    recommended_action: "Disable the Guest account via elevated PowerShell (locale-independent by SID): `Get-LocalUser | Where-Object {$_.SID -like '*-501'} | Disable-LocalUser` (or Computer Management -> Local Users).".to_string(),
                    component: "local-users".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            Some(false) => {}
            None => {
                limitations.push("Could not verify built-in Guest account state.".to_string());
            }
        }

        // 3. Check Local Administrators group members (SID S-1-5-32-544, locale-independent)
        match query_local_administrators() {
            Some(admins) => {
                if admins.len() > 3 {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_MANY_ADMINS".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: format!(
                            "{} accounts are members of the local Administrators group",
                            admins.len()
                        ),
                        description: "Multiple accounts hold local Administrator privileges on this host.".to_string(),
                        technical_evidence: format!(
                            "Administrators (S-1-5-32-544):\n{}",
                            admins.join("\n")
                        ),
                        potential_impact: "Compromise of any local Administrator account grants full control over the system.".to_string(),
                        recommended_action: "Audit members of the local Administrators group and demote accounts that do not require administrative privileges.".to_string(),
                        component: "administrators-group".to_string(),
                        requires_elevation: false,
                        params: json!({ "users": admins }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_ADMINS_INVENTORY".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: format!(
                            "Local Administrators group members: {}",
                            if admins.is_empty() {
                                "none".to_string()
                            } else {
                                admins.join(", ")
                            }
                        ),
                        description: "Reviewed membership of the local Administrators group (S-1-5-32-544).".to_string(),
                        technical_evidence: format!(
                            "Administrators (S-1-5-32-544):\n{}",
                            admins.join("\n")
                        ),
                        potential_impact: "Administrative group membership is concise.".to_string(),
                        recommended_action: "Keep local Administrator membership restricted to necessary accounts.".to_string(),
                        component: "administrators-group".to_string(),
                        requires_elevation: false,
                        params: json!({ "users": admins }),
                    });
                }
            }
            None => {
                limitations.push("Could not enumerate local Administrators group members.".to_string());
            }
        }

        let summary = format!(
            "UAC, Guest account, and local Administrators group inspected. {} finding(s) recorded.",
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Permissions,
            status: if limitations.is_empty() {
                ModuleExecutionStatus::Completed
            } else {
                ModuleExecutionStatus::Partial
            },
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

fn check_guest_account_enabled() -> Option<bool> {
    let script = "Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1 -ExpandProperty Enabled";
    let out = run_readonly_powershell(script, Duration::from_secs(8)).ok()?;
    if !out.success() {
        return None;
    }
    let val = out.stdout.trim().to_lowercase();
    match val.as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn query_local_administrators() -> Option<Vec<String>> {
    let script = "Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object -ExpandProperty Name";
    let out = run_readonly_powershell(script, Duration::from_secs(8)).ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_admin_members(&out.stdout))
}

pub(crate) fn parse_admin_members(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_admin_member_list() {
        let sample = "DESKTOP-01\\Administrator\r\nDESKTOP-01\\byakko\r\n";
        let members = parse_admin_members(sample);
        assert_eq!(members, vec!["DESKTOP-01\\Administrator", "DESKTOP-01\\byakko"]);
    }
}
