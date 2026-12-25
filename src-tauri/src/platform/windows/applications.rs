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

pub struct ApplicationsAudit;

impl AuditCheck for ApplicationsAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Applications
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        // 1. PowerShell Execution Policy audit
        match query_powershell_execution_policies() {
            Some(policies) => {
                let permissive: Vec<String> = policies
                    .iter()
                    .filter(|(scope, policy)| {
                        !scope.eq_ignore_ascii_case("Process")
                            && (policy.eq_ignore_ascii_case("Bypass")
                                || policy.eq_ignore_ascii_case("Unrestricted"))
                    })
                    .map(|(s, p)| format!("{s}={p}"))
                    .collect();

                let ev = policies
                    .iter()
                    .map(|(s, p)| format!("{s}: {p}"))
                    .collect::<Vec<_>>()
                    .join("\n");

                if !permissive.is_empty() {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_APPS_PS_EXEC_POLICY_PERMISSIVE".to_string(),
                        module: ModuleId::Applications,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: format!(
                            "Permissive PowerShell ExecutionPolicy configured ({})",
                            permissive.join(", ")
                        ),
                        description: "A persistent PowerShell ExecutionPolicy scope is set to `Bypass` or `Unrestricted`, allowing unsigned downloaded scripts to run without warning.".to_string(),
                        technical_evidence: ev,
                        potential_impact: "Increases accidental execution risk for downloaded or untrusted PowerShell scripts.".to_string(),
                        recommended_action: "Set a stricter policy such as `RemoteSigned`: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.".to_string(),
                        component: "powershell".to_string(),
                        requires_elevation: false,
                        params: json!({ "policies": permissive }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_APPS_PS_EXEC_POLICY_OK".to_string(),
                        module: ModuleId::Applications,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "PowerShell ExecutionPolicy is appropriately restricted".to_string(),
                        description: "No persistent `Bypass` or `Unrestricted` PowerShell execution policies were found.".to_string(),
                        technical_evidence: ev,
                        potential_impact: "Default PowerShell script safety guardrails remain intact.".to_string(),
                        recommended_action: "No action required.".to_string(),
                        component: "powershell".to_string(),
                        requires_elevation: false,
                        params: json!({}),
                    });
                }
            }
            None => {
                limitations.push("Could not read PowerShell ExecutionPolicy list.".to_string());
            }
        }

        // 2. Windows Developer Mode (allows sideloading unsigned MSIX/UWP packages)
        if let Some(dev_mode) = query_reg_dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
            "AllowDevelopmentWithoutDevLicense",
        ) {
            if dev_mode == 1 {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_APPS_DEVELOPER_MODE_ENABLED".to_string(),
                    module: ModuleId::Applications,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Windows Developer Mode is enabled".to_string(),
                    description: "`AllowDevelopmentWithoutDevLicense` is enabled, permitting sideloading of unsigned app packages and developer diagnostics.".to_string(),
                    technical_evidence: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock\AllowDevelopmentWithoutDevLicense = 1".to_string(),
                    potential_impact: "Slightly broadens local app sideloading surface compared to standard consumer mode.".to_string(),
                    recommended_action: "Disable Developer Mode in Settings -> System -> For developers if you are not developing Windows apps.".to_string(),
                    component: "windows-apps".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }

        // 3. Installed desktop applications inventory from Uninstall registry hives
        match query_installed_apps_summary() {
            Some((total_count, sample_names)) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_APPS_INVENTORY".to_string(),
                    module: ModuleId::Applications,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: format!("{total_count} installed Windows desktop application(s) inventoried"),
                    description: "Read-only inventory of applications registered in HKLM/HKCU Uninstall hives.".to_string(),
                    technical_evidence: if sample_names.is_empty() {
                        format!("Total registered applications: {total_count}")
                    } else {
                        format!(
                            "Total registered applications: {total_count}\nSample:\n{}",
                            sample_names.join("\n")
                        )
                    },
                    potential_impact: "Provides baseline visibility into installed software on this host.".to_string(),
                    recommended_action: "Periodically uninstall unused software and keep third-party apps updated (e.g., via `winget upgrade`).".to_string(),
                    component: "installed-apps".to_string(),
                    requires_elevation: false,
                    params: json!({ "count": total_count }),
                });
            }
            None => {
                limitations.push("Could not enumerate installed applications from Uninstall registry hives.".to_string());
            }
        }

        let summary = format!(
            "PowerShell policy, Developer Mode, and installed applications inspected. {} finding(s) recorded.",
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Applications,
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

fn query_powershell_execution_policies() -> Option<Vec<(String, String)>> {
    let script = "Get-ExecutionPolicy -List | ForEach-Object { \"$($_.Scope)|$($_.ExecutionPolicy)\" }";
    let out = run_readonly_powershell(script, Duration::from_secs(8)).ok()?;
    if !out.success() {
        return None;
    }
    let parsed = parse_execution_policy_lines(&out.stdout);
    if parsed.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

pub(crate) fn parse_execution_policy_lines(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|raw| {
            let line = raw.trim();
            let (scope, policy) = line.split_once('|')?;
            let s = scope.trim();
            let p = policy.trim();
            if s.is_empty() || p.is_empty() {
                None
            } else {
                Some((s.to_string(), p.to_string()))
            }
        })
        .collect()
}

fn query_installed_apps_summary() -> Option<(usize, Vec<String>)> {
    let script = concat!(
        "$paths = @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', ",
        "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', ",
        "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'); ",
        "$apps = Get-ItemProperty $paths -ErrorAction SilentlyContinue | ",
        "Where-Object { $_.DisplayName } | ",
        "Select-Object -ExpandProperty DisplayName -Unique | Sort-Object; ",
        "Write-Output \"COUNT=$($apps.Count)\"; ",
        "$apps | Select-Object -First 25"
    );
    let out = run_readonly_powershell(script, Duration::from_secs(12)).ok()?;
    if !out.success() {
        return None;
    }
    parse_installed_apps_output(&out.stdout)
}

pub(crate) fn parse_installed_apps_output(output: &str) -> Option<(usize, Vec<String>)> {
    let mut count: Option<usize> = None;
    let mut sample = Vec::new();
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("COUNT=") {
            count = rest.trim().parse::<usize>().ok();
        } else {
            sample.push(line.to_string());
        }
    }
    count.map(|c| (c, sample))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_execution_policy_list() {
        let sample = "MachinePolicy|Undefined\nUserPolicy|Undefined\nProcess|Bypass\nCurrentUser|RemoteSigned\nLocalMachine|Unrestricted\n";
        let policies = parse_execution_policy_lines(sample);
        assert_eq!(policies.len(), 5);
        assert_eq!(policies[3], ("CurrentUser".to_string(), "RemoteSigned".to_string()));
        assert_eq!(policies[4], ("LocalMachine".to_string(), "Unrestricted".to_string()));
    }

    #[test]
    fn parses_installed_apps_summary() {
        let sample = "COUNT=42\n7-Zip 24.08\nGit\nMozilla Firefox\n";
        let (count, sample_list) = parse_installed_apps_output(sample).expect("parsed");
        assert_eq!(count, 42);
        assert_eq!(sample_list.len(), 3);
    }
}
