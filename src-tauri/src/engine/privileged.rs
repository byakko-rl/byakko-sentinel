#[cfg(not(target_os = "android"))]
use crate::engine::command_runner::AllowedBinary;
use crate::engine::scoring::calculate_score;
use crate::error::{AppError, AppResult};
use crate::models::{AuditRun, ModuleId, ModuleResult};
use crate::platform::{default_platform_provider, detect_basic_system_info};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
#[cfg(not(target_os = "android"))]
use std::time::Duration;
use std::time::Instant;
use uuid::Uuid;

#[cfg(target_os = "linux")]
use crate::engine::command_runner::run_self_privileged_probe;

#[cfg(target_os = "windows")]
use crate::engine::command_runner::run_self_windows_elevated_probe;

#[cfg(any(target_os = "linux", target_os = "windows"))]
const ELEVATION_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegedProbeSpec {
    pub module: ModuleId,
    pub default_selected: bool,
    pub shell_preview: String,
    pub reason_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegedAuditPlan {
    pub pkexec_available: bool,
    pub pkexec_path: Option<String>,
    pub already_privileged: bool,
    pub elevation_method: String,
    pub probes: Vec<PrivilegedProbeSpec>,
}

pub fn build_privileged_audit_plan() -> PrivilegedAuditPlan {
    let sys = detect_basic_system_info();

    #[cfg(target_os = "windows")]
    {
        let ps_path = AllowedBinary::WinPowerShell
            .resolve()
            .map(|p| p.display().to_string());
        let ssh_installed = AllowedBinary::WinSshd.is_available();

        let probes = vec![
            PrivilegedProbeSpec {
                module: ModuleId::SecurityConfig,
                default_selected: true,
                shell_preview: "Get-BitLockerVolume -MountPoint $env:SystemDrive".to_string(),
                reason_key: "privileged.winReasons.security_config".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::Firewall,
                default_selected: true,
                shell_preview: "Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction".to_string(),
                reason_key: "privileged.winReasons.firewall".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::Network,
                default_selected: true,
                shell_preview: "netstat -ano".to_string(),
                reason_key: "privileged.winReasons.network".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::Permissions,
                default_selected: true,
                shell_preview: "Get-LocalGroupMember -SID S-1-5-32-544".to_string(),
                reason_key: "privileged.winReasons.permissions".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::Ssh,
                default_selected: ssh_installed,
                shell_preview: "Get-Content \"$env:ProgramData\\ssh\\sshd_config\"".to_string(),
                reason_key: "privileged.winReasons.ssh".to_string(),
            },
        ];

        PrivilegedAuditPlan {
            pkexec_available: ps_path.is_some(),
            pkexec_path: ps_path,
            already_privileged: sys.is_privileged,
            elevation_method: "uac".to_string(),
            probes,
        }
    }

    #[cfg(target_os = "android")]
    {
        PrivilegedAuditPlan {
            pkexec_available: false,
            pkexec_path: None,
            already_privileged: sys.is_privileged,
            elevation_method: "none".to_string(),
            probes: Vec::new(),
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "android")))]
    {
        let pkexec_path = AllowedBinary::Pkexec
            .resolve()
            .map(|p| p.display().to_string());
        let ssh_installed = AllowedBinary::Sshd.is_available();

        let probes = vec![
            PrivilegedProbeSpec {
                module: ModuleId::Firewall,
                default_selected: true,
                shell_preview: "sudo ufw status verbose".to_string(),
                reason_key: "privileged.reasons.firewall".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::Network,
                default_selected: true,
                shell_preview: "sudo ss -tulnp".to_string(),
                reason_key: "privileged.reasons.network".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::Permissions,
                default_selected: true,
                shell_preview: "sudo grep -rn \"NOPASSWD\" /etc/sudoers /etc/sudoers.d/ 2>/dev/null || echo \"No NOPASSWD rules\"".to_string(),
                reason_key: "privileged.reasons.permissions".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::SecurityConfig,
                default_selected: true,
                shell_preview: "sudo aa-status".to_string(),
                reason_key: "privileged.reasons.security_config".to_string(),
            },
            PrivilegedProbeSpec {
                module: ModuleId::Ssh,
                default_selected: ssh_installed,
                shell_preview: "sudo sshd -T 2>/dev/null | grep -E \"^(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding) \"".to_string(),
                reason_key: "privileged.reasons.ssh".to_string(),
            },
        ];

        PrivilegedAuditPlan {
            pkexec_available: pkexec_path.is_some(),
            pkexec_path,
            already_privileged: sys.is_privileged,
            elevation_method: "pkexec".to_string(),
            probes,
        }
    }
}

pub fn parse_module_csv(csv: &str) -> Result<Vec<ModuleId>, AppError> {
    let mut modules = Vec::new();
    let mut seen = HashSet::new();

    for raw in csv.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let m = match token {
            "firewall" => ModuleId::Firewall,
            "network" => ModuleId::Network,
            "permissions" => ModuleId::Permissions,
            "security_config" => ModuleId::SecurityConfig,
            "ssh" => ModuleId::Ssh,
            other => {
                return Err(AppError::Validation(format!(
                    "Module '{other}' is not allowed in privileged probe mode"
                )));
            }
        };
        if seen.insert(m) {
            modules.push(m);
        }
    }

    if modules.is_empty() {
        return Err(AppError::Validation(
            "At least one privileged module must be specified".to_string(),
        ));
    }

    Ok(modules)
}

/// Entrypoint invoked by `main.rs` when spawned as `byakko-sentinel --privileged-probe <csv>`.
/// Strictly read-only: executes only the requested allowlisted audit modules and writes JSON to stdout.
pub fn run_privileged_probe_cli(modules_csv: &str) -> Result<String, AppError> {
    let selected = parse_module_csv(modules_csv)?;
    let provider = default_platform_provider();
    let checks = provider.audit_checks();

    let mut results = Vec::new();
    for check in checks {
        if selected.contains(&check.module_id()) {
            results.push(check.run());
        }
    }

    let payload = serde_json::to_string(&results)?;
    Ok(payload)
}

/// Runs a complete 7-module audit where `privileged_modules` execute via one-shot `pkexec`
/// and the remaining modules execute unprivileged, merging all results into one AuditRun.
pub fn run_combined_privileged_audit(privileged_modules: &[ModuleId]) -> AppResult<AuditRun> {
    if privileged_modules.is_empty() {
        return Err(AppError::Validation(
            "At least one privileged module must be selected".to_string(),
        ));
    }

    // Validate only allowlisted privileged modules are requested
    let mut allowed_set = HashSet::new();
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(unused_mut, unused_variables))]
    let mut csv_parts = Vec::new();
    for &m in privileged_modules {
        match m {
            ModuleId::Firewall
            | ModuleId::Network
            | ModuleId::Permissions
            | ModuleId::SecurityConfig
            | ModuleId::Ssh => {
                if allowed_set.insert(m) {
                    csv_parts.push(m.as_str());
                }
            }
            _ => {
                return Err(AppError::Validation(format!(
                    "Module '{}' does not require elevated privileges",
                    m.as_str()
                )));
            }
        }
    }

    let started_at = chrono::Utc::now().to_rfc3339();
    let total_timer = Instant::now();
    let provider = default_platform_provider();
    let mut system_info = provider.detect_system_info();

    let requested_csv = csv_parts.join(",");
    crate::diagnostics::log_info(
        "privileged",
        &format!(
            "starting combined privileged audit: os={}, already_privileged={}, modules=[{}]",
            system_info.os_family, system_info.is_privileged, requested_csv
        ),
    );

    // 1. Run privileged subset via one-shot pkexec/UAC (or directly if already elevated)
    let privileged_results: Vec<ModuleResult> = if system_info.is_privileged {
        provider
            .audit_checks()
            .into_iter()
            .filter(|c| allowed_set.contains(&c.module_id()))
            .map(|c| c.run())
            .collect()
    } else {
        #[cfg(target_os = "linux")]
        {
            let exe = std::env::current_exe().and_then(std::fs::canonicalize)?;
            let out = run_self_privileged_probe(&exe, &requested_csv, ELEVATION_TIMEOUT)
                .map_err(|e| {
                    let msg = format!("pkexec execution failed: {e}");
                    crate::diagnostics::log_error("privileged", &msg);
                    AppError::Internal(msg)
                })?;

            if out.timed_out {
                let msg =
                    "Privileged audit timed out waiting for authentication or completion"
                        .to_string();
                crate::diagnostics::log_warn("privileged", &msg);
                return Err(AppError::Internal(msg));
            }
            // pkexec exits with 126 when the user dismisses the Polkit auth dialog, 127 when unauthorized
            if matches!(out.exit_code, Some(126) | Some(127)) {
                crate::diagnostics::log_warn(
                    "privileged",
                    "Linux pkexec authentication was cancelled by user",
                );
                return Err(AppError::Cancelled(
                    "Administrator authentication was cancelled".to_string(),
                ));
            }
            if !out.success() {
                let err_detail = out.stderr.trim();
                let msg = format!(
                    "Privileged probe exited with status {:?}: {}",
                    out.exit_code,
                    if err_detail.is_empty() {
                        "unknown error"
                    } else {
                        err_detail
                    }
                );
                crate::diagnostics::log_error("privileged", &msg);
                return Err(AppError::Internal(msg));
            }

            serde_json::from_str::<Vec<ModuleResult>>(out.stdout.trim()).map_err(|e| {
                let msg = format!("Failed to parse privileged probe output: {e}");
                crate::diagnostics::log_error("privileged", &msg);
                AppError::Internal(msg)
            })?
        }

        #[cfg(target_os = "windows")]
        {
            let exe = std::env::current_exe()?;
            let probe_dir = std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(|v| std::path::PathBuf::from(v).join("ByakkoSentinel").join("probes"))
                .and_then(|dir| std::fs::create_dir_all(&dir).ok().map(|()| dir))
                .unwrap_or_else(std::env::temp_dir);
            let temp_file = probe_dir.join(format!(
                "byakko-sentinel-probe-{}.json",
                Uuid::new_v4()
            ));
            let out = run_self_windows_elevated_probe(
                &exe,
                &requested_csv,
                &temp_file,
                ELEVATION_TIMEOUT,
            )
            .map_err(|e| {
                let msg = format!("UAC elevation failed: {e}");
                crate::diagnostics::log_error("privileged", &msg);
                AppError::Internal(msg)
            })?;

            if out.timed_out {
                let _ = std::fs::remove_file(&temp_file);
                let msg = "Privileged audit timed out waiting for UAC approval or completion"
                    .to_string();
                crate::diagnostics::log_warn("privileged", &msg);
                return Err(AppError::Internal(msg));
            }

            if out.exit_code == Some(1223) || out.stderr.contains("UAC_CANCELLED") {
                let _ = std::fs::remove_file(&temp_file);
                crate::diagnostics::log_warn(
                    "privileged",
                    "Windows UAC authentication was cancelled by user",
                );
                return Err(AppError::Cancelled(
                    "Administrator authentication was cancelled".to_string(),
                ));
            }

            if !out.success() {
                let _ = std::fs::remove_file(&temp_file);
                let err_detail = if !out.stderr.trim().is_empty() {
                    out.stderr.trim()
                } else if !out.stdout.trim().is_empty() {
                    out.stdout.trim()
                } else {
                    "unknown error (no diagnostic output from UAC launcher)"
                };
                let msg = format!(
                    "Privileged probe exited with status {:?}: {}",
                    out.exit_code, err_detail
                );
                crate::diagnostics::log_error("privileged", &msg);
                return Err(AppError::Internal(msg));
            }

            let meta = std::fs::symlink_metadata(&temp_file).map_err(|e| {
                let _ = std::fs::remove_file(&temp_file);
                let msg = format!("Failed to stat privileged probe output file: {e}");
                crate::diagnostics::log_error("privileged", &msg);
                AppError::Internal(msg)
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                let _ = std::fs::remove_file(&temp_file);
                let msg = "Refused to read non-regular or symlinked privileged probe output file"
                    .to_string();
                crate::diagnostics::log_error("privileged", &msg);
                return Err(AppError::Internal(msg));
            }

            let raw_json = std::fs::read_to_string(&temp_file).map_err(|e| {
                let _ = std::fs::remove_file(&temp_file);
                let msg = format!("Failed to read privileged probe output file: {e}");
                crate::diagnostics::log_error("privileged", &msg);
                AppError::Internal(msg)
            })?;
            let _ = std::fs::remove_file(&temp_file);

            serde_json::from_str::<Vec<ModuleResult>>(raw_json.trim()).map_err(|e| {
                let msg = format!("Failed to parse privileged probe output: {e}");
                crate::diagnostics::log_error("privileged", &msg);
                AppError::Internal(msg)
            })?
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            crate::diagnostics::log_warn(
                "privileged",
                &format!(
                    "one-shot elevation requested on unsupported os={}",
                    system_info.os_family
                ),
            );
            return Err(AppError::Validation(
                "One-shot elevation is currently supported on Linux and Windows only".to_string(),
            ));
        }
    };

    // 2. Run remaining non-privileged modules locally and merge in canonical module order
    let mut priv_map: HashMap<ModuleId, ModuleResult> = privileged_results
        .into_iter()
        .map(|r| (r.module, r))
        .collect();

    let mut final_modules = Vec::new();
    for check in provider.audit_checks() {
        if let Some(priv_res) = priv_map.remove(&check.module_id()) {
            final_modules.push(priv_res);
        } else {
            final_modules.push(check.run());
        }
    }

    // Mark that this audit snapshot used on-demand elevated inspection
    system_info.is_privileged = true;

    let score = calculate_score(&final_modules);
    let duration_ms = total_timer.elapsed().as_millis() as u64;
    let completed_at = chrono::Utc::now().to_rfc3339();

    crate::diagnostics::log_info(
        "privileged",
        &format!(
            "combined privileged audit completed in {}ms (modules={}, score={:?}, coverage={}%)",
            duration_ms,
            final_modules.len(),
            score.score,
            score.coverage_percent
        ),
    );

    Ok(AuditRun {
        id: Uuid::new_v4().to_string(),
        started_at,
        completed_at,
        duration_ms,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        system_info,
        score,
        modules: final_modules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_allowlisted_privileged_module_csv() {
        let parsed = parse_module_csv("firewall,network,permissions").expect("valid csv");
        assert_eq!(
            parsed,
            vec![ModuleId::Firewall, ModuleId::Network, ModuleId::Permissions]
        );
    }

    #[test]
    fn rejects_non_privileged_or_unknown_modules_in_csv() {
        assert!(parse_module_csv("updates").is_err());
        assert!(parse_module_csv("firewall;rm -rf /").is_err());
        assert!(parse_module_csv("").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn builds_linux_pkexec_privileged_plan_with_five_probes() {
        let plan = build_privileged_audit_plan();
        assert_eq!(plan.elevation_method, "pkexec");
        assert_eq!(plan.probes.len(), 5);
        assert_eq!(
            plan.probes.iter().map(|p| p.module).collect::<Vec<_>>(),
            vec![
                ModuleId::Firewall,
                ModuleId::Network,
                ModuleId::Permissions,
                ModuleId::SecurityConfig,
                ModuleId::Ssh,
            ]
        );
    }
}
