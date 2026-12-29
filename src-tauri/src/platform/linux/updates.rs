use crate::engine::command_runner::{
    run_readonly_command, run_readonly_command_with_timeout, AllowedBinary,
};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

pub struct UpdatesAudit;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageManager {
    Apt,
    Dnf,
    Arch,
    Zypper,
    Unknown,
}

fn detect_package_manager() -> PackageManager {
    if AllowedBinary::AptGet.is_available() || AllowedBinary::AptCheck.is_available() {
        PackageManager::Apt
    } else if AllowedBinary::Dnf.is_available() {
        PackageManager::Dnf
    } else if AllowedBinary::Pacman.is_available() || AllowedBinary::Checkupdates.is_available() {
        PackageManager::Arch
    } else if AllowedBinary::Zypper.is_available() {
        PackageManager::Zypper
    } else {
        PackageManager::Unknown
    }
}

impl AuditCheck for UpdatesAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Updates
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        match detect_package_manager() {
            PackageManager::Apt => run_apt_updates(timer),
            PackageManager::Dnf => run_dnf_updates(timer),
            PackageManager::Arch => run_arch_updates(timer),
            PackageManager::Zypper => run_zypper_updates(timer),
            PackageManager::Unknown => ModuleResult {
                module: ModuleId::Updates,
                status: ModuleExecutionStatus::Unavailable,
                duration_ms: timer.elapsed().as_millis() as u64,
                summary: "No supported Linux package manager (apt, dnf, pacman, zypper) detected."
                    .to_string(),
                limitations: vec![
                    "Neither apt, dnf, pacman/checkupdates, nor zypper was found in standard system paths.".to_string(),
                ],
                findings: vec![Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_CHECK_UNAVAILABLE".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Informational,
                    status: FindingStatus::Inconclusive,
                    title: "Unable to query pending OS package updates".to_string(),
                    description:
                        "No supported package manager binary (apt, dnf, pacman, zypper) was detected on this host."
                            .to_string(),
                    technical_evidence:
                        "Checked standard paths for apt-get, apt-check, dnf/dnf5, pacman, checkupdates, zypper: none available."
                            .to_string(),
                    potential_impact: "Patch level cannot be verified automatically.".to_string(),
                    recommended_action:
                        "Check pending OS updates using your distribution's package manager."
                            .to_string(),
                    component: "package-manager".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                }],
            },
        }
    }
}

fn run_apt_updates(timer: Instant) -> ModuleResult {
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        let cache_stamp = detect_apt_cache_timestamp();
        let cache_timestamp_str = cache_stamp
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| "unknown".to_string());

        limitations.push(format!(
            "Package update checks read the local APT cache without running `apt update` (last cache refresh: {cache_timestamp_str})."
        ));

        // 1. Check cache freshness (> 7 days old)
        if let Some(dt) = cache_stamp {
            let age_days = (Utc::now() - dt).num_days();
            if age_days > 7 {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_CACHE_STALE".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: format!("Local APT package index is {age_days} days old"),
                    description: "The local APT package metadata has not been refreshed recently, so pending update counts may be outdated.".to_string(),
                    technical_evidence: format!("Last APT index timestamp: {cache_timestamp_str} ({age_days} days ago)."),
                    potential_impact: "Newly released security advisories may not appear in local update checks until package lists are refreshed.".to_string(),
                    recommended_action: "Refresh package metadata with `sudo apt update` before checking for security patches.".to_string(),
                    component: "apt".to_string(),
                    requires_elevation: false,
                    params: json!({ "ageDays": age_days, "lastRefresh": cache_timestamp_str }),
                });
            }
        }

        // 2. Determine pending package and security updates (strictly read-only)
        let counts = query_apt_check().or_else(query_apt_get_simulation);
        let status = match counts {
            Some(c) => {
                if c.security > 0 {
                    let severity = if c.security >= 10 {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    let f_status = if c.security >= 10 {
                        FindingStatus::Fail
                    } else {
                        FindingStatus::Warn
                    };
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "UPDATES_SECURITY_PENDING".to_string(),
                        module: ModuleId::Updates,
                        severity,
                        status: f_status,
                        title: format!(
                            "{} security update(s) available ({} total pending)",
                            c.security, c.total
                        ),
                        description: "The local APT cache reports pending security-tagged package updates that have not yet been installed.".to_string(),
                        technical_evidence: format!(
                            "Source: {}\nPending total updates: {}\nPending security updates: {}\nAPT index timestamp: {}",
                            c.source, c.total, c.security, cache_timestamp_str
                        ),
                        potential_impact: "Known vulnerabilities in installed packages remain unpatched until security updates are applied.".to_string(),
                        recommended_action: "Review and apply updates manually using `sudo apt update && sudo apt upgrade`.".to_string(),
                        component: "apt".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "total": c.total,
                            "security": c.security,
                            "lastRefresh": cache_timestamp_str
                        }),
                    });
                } else if c.total > 0 {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "UPDATES_REGULAR_PENDING".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::Low,
                        status: FindingStatus::Warn,
                        title: format!("{} package update(s) available (0 security)", c.total),
                        description: "Non-security package updates are available in the local APT cache; no security-tagged updates are currently listed.".to_string(),
                        technical_evidence: format!(
                            "Source: {}\nPending total updates: {}\nPending security updates: 0\nAPT index timestamp: {}",
                            c.source, c.total, cache_timestamp_str
                        ),
                        potential_impact: "Bug fixes and stability improvements are pending installation.".to_string(),
                        recommended_action: "Install updates at your convenience with `sudo apt update && sudo apt upgrade`.".to_string(),
                        component: "apt".to_string(),
                        requires_elevation: false,
                        params: json!({
                            "total": c.total,
                            "security": 0,
                            "lastRefresh": cache_timestamp_str
                        }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "UPDATES_UP_TO_DATE".to_string(),
                        module: ModuleId::Updates,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "No pending package updates in local APT cache".to_string(),
                        description: "All installed packages match the latest versions known to the local APT cache.".to_string(),
                        technical_evidence: format!(
                            "Source: {}\nPending total updates: 0\nPending security updates: 0\nAPT index timestamp: {}",
                            c.source, cache_timestamp_str
                        ),
                        potential_impact: "Installed packages are current as of the last APT metadata refresh.".to_string(),
                        recommended_action: "Continue keeping packages updated regularly.".to_string(),
                        component: "apt".to_string(),
                        requires_elevation: false,
                        params: json!({ "lastRefresh": cache_timestamp_str }),
                    });
                }
                ModuleExecutionStatus::Completed
            }
            None => {
                limitations.push("Neither apt-check nor apt-get simulation could determine pending updates.".to_string());
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_CHECK_UNAVAILABLE".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Informational,
                    status: FindingStatus::Inconclusive,
                    title: "Unable to query pending APT updates".to_string(),
                    description: "Neither /usr/lib/update-notifier/apt-check nor `apt-get -s upgrade` returned parseable output.".to_string(),
                    technical_evidence: format!("APT index timestamp: {cache_timestamp_str}"),
                    potential_impact: "Patch level cannot be verified automatically.".to_string(),
                    recommended_action: "Check updates manually via `apt list --upgradable`.".to_string(),
                    component: "apt".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
                ModuleExecutionStatus::Unavailable
            }
        };

        // 3. Check unattended-upgrades configuration
        check_auto_upgrades(&mut findings);

        ModuleResult {
            module: ModuleId::Updates,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("Checked local APT cache (last refresh: {cache_timestamp_str})."),
            limitations,
            findings,
        }
}

fn run_dnf_updates(timer: Instant) -> ModuleResult {
    let mut findings = Vec::new();
    let mut limitations = Vec::new();
    limitations.push(
        "DNF update checks run strictly read-only (`dnf check-update --quiet --cacheonly`) without refreshing or mutating package metadata."
            .to_string(),
    );

    let check_out = run_readonly_command_with_timeout(
        AllowedBinary::Dnf,
        &["check-update", "--quiet", "--cacheonly"],
        Duration::from_secs(15),
    );

    let status = match check_out {
        Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "UPDATES_DNF_UP_TO_DATE".to_string(),
                module: ModuleId::Updates,
                severity: Severity::Informational,
                status: FindingStatus::Pass,
                title: "No pending package updates in local DNF cache".to_string(),
                description:
                    "All installed RPM packages match the latest versions known to the local DNF cache."
                        .to_string(),
                technical_evidence: "Command: dnf check-update --quiet --cacheonly\nExit code: 0\nPending updates: 0".to_string(),
                potential_impact:
                    "Installed packages are current as of the last DNF metadata refresh."
                        .to_string(),
                recommended_action: "Continue keeping packages updated regularly.".to_string(),
                component: "dnf".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
            ModuleExecutionStatus::Completed
        }
        Ok(out) if !out.timed_out && out.exit_code == Some(100) => {
            let packages = parse_dnf_check_update_output(&out.stdout);
            let total = packages.len() as u32;
            let security_packages = query_dnf_security_updates();
            let security = security_packages.as_ref().map(|v| v.len() as u32).unwrap_or(0);
            let sample = packages
                .iter()
                .take(15)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");

            if security > 0 {
                let severity = if security >= 10 {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let f_status = if security >= 10 {
                    FindingStatus::Fail
                } else {
                    FindingStatus::Warn
                };
                let sec_sample = security_packages
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .take(15)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n");
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_DNF_SECURITY_PENDING".to_string(),
                    module: ModuleId::Updates,
                    severity,
                    status: f_status,
                    title: format!(
                        "{security} DNF security update(s) available ({total} total pending)"
                    ),
                    description: "The local DNF cache reports pending security advisories that have not yet been installed.".to_string(),
                    technical_evidence: format!(
                        "Command: dnf check-update --quiet --cacheonly (exit 100)\nPending total: {total}\nPending security: {security}\n\nSecurity advisories (first 15):\n{sec_sample}"
                    ),
                    potential_impact: "Known vulnerabilities in installed RPM packages remain unpatched until security updates are applied.".to_string(),
                    recommended_action: "Review and apply updates manually using `sudo dnf upgrade --refresh` (or `sudo dnf upgrade --security`).".to_string(),
                    component: "dnf".to_string(),
                    requires_elevation: false,
                    params: json!({ "total": total, "security": security }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_DNF_REGULAR_PENDING".to_string(),
                    module: ModuleId::Updates,
                    severity: if total >= 20 {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                    status: FindingStatus::Warn,
                    title: format!("{total} DNF package update(s) available"),
                    description: "Pending package updates are available in the local DNF cache."
                        .to_string(),
                    technical_evidence: format!(
                        "Command: dnf check-update --quiet --cacheonly (exit 100)\nPending total: {total}\n\nSample packages (first 15):\n{sample}"
                    ),
                    potential_impact:
                        "Bug fixes, stability improvements, or untagged security patches are pending installation."
                            .to_string(),
                    recommended_action:
                        "Review and install updates with `sudo dnf upgrade --refresh`.".to_string(),
                    component: "dnf".to_string(),
                    requires_elevation: false,
                    params: json!({ "total": total }),
                });
            }
            ModuleExecutionStatus::Completed
        }
        Ok(out) => {
            limitations.push(format!(
                "`dnf check-update --quiet --cacheonly` returned exit {:?} (local DNF cache may be empty or unreadable).",
                out.exit_code
            ));
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "UPDATES_CHECK_UNAVAILABLE".to_string(),
                module: ModuleId::Updates,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: "Unable to query pending DNF updates from local cache".to_string(),
                description:
                    "Read-only `dnf check-update --quiet --cacheonly` did not return a cached update list."
                        .to_string(),
                technical_evidence: format!(
                    "exit_code={:?}, timed_out={}, stderr={}",
                    out.exit_code,
                    out.timed_out,
                    out.stderr.trim()
                ),
                potential_impact: "Patch level cannot be verified automatically without a populated local DNF cache.".to_string(),
                recommended_action: "Refresh metadata and check updates manually via `dnf check-update`.".to_string(),
                component: "dnf".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
            ModuleExecutionStatus::Partial
        }
        Err(err) => {
            limitations.push(format!("Unable to execute dnf: {err}"));
            ModuleExecutionStatus::Unavailable
        }
    };

    check_dnf_automatic(&mut findings);

    ModuleResult {
        module: ModuleId::Updates,
        status,
        duration_ms: timer.elapsed().as_millis() as u64,
        summary: "Checked local DNF cache and dnf-automatic status.".to_string(),
        limitations,
        findings,
    }
}

fn query_dnf_security_updates() -> Option<Vec<String>> {
    let out = run_readonly_command_with_timeout(
        AllowedBinary::Dnf,
        &["updateinfo", "list", "--security", "--quiet", "--cacheonly"],
        Duration::from_secs(15),
    )
    .ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_dnf_security_updateinfo(&out.stdout))
}

fn check_dnf_automatic(findings: &mut Vec<Finding>) {
    let timers = [
        "dnf-automatic.timer",
        "dnf-automatic-install.timer",
        "dnf5-automatic.timer",
    ];

    let mut active_timer: Option<&str> = None;
    let mut timer_states = Vec::new();
    for unit in timers {
        let enabled = run_readonly_command(AllowedBinary::Systemctl, &["is-enabled", unit])
            .ok()
            .map(|o| o.stdout.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "not-found".to_string());
        let active = run_readonly_command(AllowedBinary::Systemctl, &["is-active", unit])
            .ok()
            .map(|o| o.stdout.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "inactive".to_string());
        timer_states.push(format!("{unit}: enabled={enabled}, active={active}"));
        if enabled == "enabled" || active == "active" {
            active_timer = Some(unit);
        }
    }

    let conf_snippet = fs::read_to_string("/etc/dnf/automatic.conf")
        .ok()
        .map(|c| {
            let apply = parse_dnf_automatic_apply_updates(&c);
            format!("/etc/dnf/automatic.conf apply_updates={apply:?}")
        })
        .unwrap_or_else(|| "/etc/dnf/automatic.conf not present".to_string());

    let evidence = format!("{}\n{}", timer_states.join("\n"), conf_snippet);

    if let Some(unit) = active_timer {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "UPDATES_DNF_AUTOMATIC_ENABLED".to_string(),
            module: ModuleId::Updates,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!("Automatic DNF updates ({unit}) are enabled"),
            description: "A systemd dnf-automatic timer is enabled to periodically check or apply RPM security updates.".to_string(),
            technical_evidence: evidence,
            potential_impact: "Security patches are monitored or applied automatically on a schedule.".to_string(),
            recommended_action: "No action required; review `/etc/dnf/automatic.conf` if you wish to tune `upgrade_type` or `apply_updates`.".to_string(),
            component: "dnf-automatic".to_string(),
            requires_elevation: false,
            params: json!({ "unit": unit }),
        });
    } else {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "UPDATES_DNF_AUTOMATIC_DISABLED".to_string(),
            module: ModuleId::Updates,
            severity: Severity::Low,
            status: FindingStatus::Warn,
            title: "Automatic DNF updates (dnf-automatic) are not enabled".to_string(),
            description: "No active or enabled dnf-automatic systemd timer was detected.".to_string(),
            technical_evidence: evidence,
            potential_impact: "Security updates will wait until you apply them manually with `dnf upgrade`.".to_string(),
            recommended_action: "Consider installing and enabling `dnf-automatic` (or `dnf5-plugin-automatic`) for periodic security updates.".to_string(),
            component: "dnf-automatic".to_string(),
            requires_elevation: false,
            params: json!({}),
        });
    }
}

fn run_arch_updates(timer: Instant) -> ModuleResult {
    let mut findings = Vec::new();
    let mut limitations = Vec::new();

    // Prefer `checkupdates` (from pacman-contrib): read-only without sudo, uses a temporary DB copy.
    let mut result: Option<(Vec<String>, &'static str, bool)> = None;

    if AllowedBinary::Checkupdates.is_available() {
        match run_readonly_command_with_timeout(
            AllowedBinary::Checkupdates,
            &[],
            Duration::from_secs(20),
        ) {
            Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
                result = Some((
                    parse_pacman_updates_output(&out.stdout),
                    "checkupdates",
                    false,
                ));
            }
            Ok(out) if !out.timed_out && out.exit_code == Some(2) => {
                // `checkupdates` exits with status 2 when no updates are available.
                result = Some((Vec::new(), "checkupdates", false));
            }
            Ok(out) => {
                limitations.push(format!(
                    "`checkupdates` exited with {:?} (network or mirror unavailable); falling back to local `pacman -Qu`.",
                    out.exit_code
                ));
            }
            Err(err) => {
                limitations.push(format!("`checkupdates` failed to run: {err}"));
            }
        }
    } else {
        limitations.push(
            "`checkupdates` (from `pacman-contrib`) is not installed; falling back to local `pacman -Qu` without syncing `/var/lib/pacman/sync`."
                .to_string(),
        );
    }

    if result.is_none() && AllowedBinary::Pacman.is_available() {
        match run_readonly_command(AllowedBinary::Pacman, &["-Qu"]) {
            Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
                result = Some((
                    parse_pacman_updates_output(&out.stdout),
                    "pacman -Qu (local sync DB)",
                    true,
                ));
            }
            Ok(out)
                if !out.timed_out
                    && out.exit_code == Some(1)
                    && out.stdout.trim().is_empty()
                    && out.stderr.trim().is_empty() =>
            {
                // `pacman -Qu` returns exit code 1 with empty output when 0 packages are upgradable in local DB.
                result = Some((Vec::new(), "pacman -Qu (local sync DB)", true));
            }
            Ok(out) => {
                limitations.push(format!(
                    "`pacman -Qu` returned exit {:?}: {}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            Err(err) => {
                limitations.push(format!("Unable to execute `pacman -Qu`: {err}"));
            }
        }
    }

    let status = match result {
        Some((packages, source, local_db_only)) => {
            let count = packages.len() as u32;
            let local_note = if local_db_only {
                "\nNote: Checked local pacman sync DB only (strictly read-only; without running `pacman -Sy`). Install `pacman-contrib` for live read-only `checkupdates`."
            } else {
                ""
            };
            if count > 0 {
                let sample = packages
                    .iter()
                    .take(15)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n");
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_ARCH_PENDING".to_string(),
                    module: ModuleId::Updates,
                    severity: if count >= 20 {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                    status: FindingStatus::Warn,
                    title: format!("{count} Arch package update(s) available"),
                    description: format!(
                        "Pending rolling-release package updates were reported by `{source}`."
                    ),
                    technical_evidence: format!(
                        "Source: {source}\nPending updates: {count}{local_note}\n\nSample packages (first 15):\n{sample}"
                    ),
                    potential_impact:
                        "On rolling-release distributions, delaying updates leaves security fixes unapplied and increases upgrade drift."
                            .to_string(),
                    recommended_action:
                        "Review Arch news if needed, then update your system with `sudo pacman -Syu`."
                            .to_string(),
                    component: "pacman".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "count": count,
                        "source": source,
                        "localDbOnly": local_db_only
                    }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_ARCH_UP_TO_DATE".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: if local_db_only {
                        "No pending updates in local pacman sync database".to_string()
                    } else {
                        "Arch Linux packages are up to date".to_string()
                    },
                    description: if local_db_only {
                        "No upgradable packages were found in the local pacman database. Because the audit is read-only and does not sync mirrors, install `pacman-contrib` (`checkupdates`) for fresh remote checks without root.".to_string()
                    } else {
                        "All installed packages match the latest repository versions reported by `checkupdates`.".to_string()
                    },
                    technical_evidence: format!("Source: {source}\nPending updates: 0{local_note}"),
                    potential_impact: "Installed packages are current.".to_string(),
                    recommended_action: if local_db_only {
                        "Install `pacman-contrib` so read-only `checkupdates` can verify remote mirrors without root, or run `sudo pacman -Syu` periodically.".to_string()
                    } else {
                        "Continue updating regularly with `sudo pacman -Syu`.".to_string()
                    },
                    component: "pacman".to_string(),
                    requires_elevation: false,
                    params: json!({
                        "source": source,
                        "localDbOnly": local_db_only
                    }),
                });
            }
            if limitations.is_empty() {
                ModuleExecutionStatus::Completed
            } else {
                ModuleExecutionStatus::Partial
            }
        }
        None => {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "UPDATES_CHECK_UNAVAILABLE".to_string(),
                module: ModuleId::Updates,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: "Unable to query pending Arch Linux updates".to_string(),
                description:
                    "Neither `checkupdates` nor `pacman -Qu` returned a conclusive update status."
                        .to_string(),
                technical_evidence: limitations.join("\n"),
                potential_impact: "Patch level cannot be verified automatically.".to_string(),
                recommended_action: "Check pending updates manually with `checkupdates` or `pacman -Qu`.".to_string(),
                component: "pacman".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
            ModuleExecutionStatus::Unavailable
        }
    };

    ModuleResult {
        module: ModuleId::Updates,
        status,
        duration_ms: timer.elapsed().as_millis() as u64,
        summary: "Checked Arch Linux package update status (read-only).".to_string(),
        limitations,
        findings,
    }
}

fn run_zypper_updates(timer: Instant) -> ModuleResult {
    let mut findings = Vec::new();
    let mut limitations = Vec::new();
    limitations.push(
        "openSUSE update checks run strictly read-only (`zypper --non-interactive --no-refresh list-updates`) without refreshing repositories."
            .to_string(),
    );

    let out = run_readonly_command_with_timeout(
        AllowedBinary::Zypper,
        &["--non-interactive", "--no-refresh", "list-updates"],
        Duration::from_secs(15),
    );

    let status = match out {
        Ok(res) if res.success() => {
            let updates = parse_zypper_list_updates(&res.stdout);
            let total = updates.len() as u32;
            let security_patches = query_zypper_security_patches().unwrap_or_default();
            let security = security_patches.len() as u32;
            let sample = updates
                .iter()
                .take(15)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");

            if security > 0 {
                let severity = if security >= 10 {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let f_status = if security >= 10 {
                    FindingStatus::Fail
                } else {
                    FindingStatus::Warn
                };
                let sec_sample = security_patches
                    .iter()
                    .take(15)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n");
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_ZYPPER_SECURITY_PENDING".to_string(),
                    module: ModuleId::Updates,
                    severity,
                    status: f_status,
                    title: format!(
                        "{security} openSUSE security patch(es) available ({total} package update(s) total)"
                    ),
                    description:
                        "Local Zypper repository metadata reports pending security patches that have not yet been installed."
                            .to_string(),
                    technical_evidence: format!(
                        "Command: zypper --non-interactive --no-refresh list-updates\nPending packages: {total}\nPending security patches: {security}\n\nSecurity patches (first 15):\n{sec_sample}"
                    ),
                    potential_impact:
                        "Known vulnerabilities remain unpatched until security patches are installed."
                            .to_string(),
                    recommended_action:
                        "Refresh and apply updates with `sudo zypper refresh && sudo zypper patch` (or `sudo zypper dup` on Tumbleweed)."
                            .to_string(),
                    component: "zypper".to_string(),
                    requires_elevation: false,
                    params: json!({ "total": total, "security": security }),
                });
            } else if total > 0 {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_ZYPPER_REGULAR_PENDING".to_string(),
                    module: ModuleId::Updates,
                    severity: if total >= 20 {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                    status: FindingStatus::Warn,
                    title: format!("{total} openSUSE package update(s) available"),
                    description:
                        "Pending package updates were found in the local Zypper repository cache."
                            .to_string(),
                    technical_evidence: format!(
                        "Command: zypper --non-interactive --no-refresh list-updates\nPending packages: {total}\n\nSample packages (first 15):\n{sample}"
                    ),
                    potential_impact: "Bug fixes and stability updates are pending installation."
                        .to_string(),
                    recommended_action:
                        "Install updates with `sudo zypper refresh && sudo zypper update` (or `sudo zypper dup` on Tumbleweed)."
                            .to_string(),
                    component: "zypper".to_string(),
                    requires_elevation: false,
                    params: json!({ "total": total }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_ZYPPER_UP_TO_DATE".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "No pending package updates in local Zypper cache".to_string(),
                    description:
                        "All installed packages match the latest versions known to the local Zypper cache."
                            .to_string(),
                    technical_evidence:
                        "Command: zypper --non-interactive --no-refresh list-updates\nPending updates: 0"
                            .to_string(),
                    potential_impact: "Installed packages are current as of the last Zypper refresh."
                        .to_string(),
                    recommended_action: "Continue keeping packages updated regularly.".to_string(),
                    component: "zypper".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            ModuleExecutionStatus::Completed
        }
        Ok(res) => {
            limitations.push(format!(
                "`zypper --no-refresh list-updates` exited with {:?}: {}",
                res.exit_code,
                res.stderr.trim()
            ));
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "UPDATES_CHECK_UNAVAILABLE".to_string(),
                module: ModuleId::Updates,
                severity: Severity::Informational,
                status: FindingStatus::Inconclusive,
                title: "Unable to query pending openSUSE updates".to_string(),
                description:
                    "`zypper --non-interactive --no-refresh list-updates` did not succeed."
                        .to_string(),
                technical_evidence: format!(
                    "exit_code={:?}, stderr={}",
                    res.exit_code,
                    res.stderr.trim()
                ),
                potential_impact: "Patch level cannot be verified automatically.".to_string(),
                recommended_action:
                    "Check updates manually via `zypper --no-refresh list-updates`.".to_string(),
                component: "zypper".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
            ModuleExecutionStatus::Partial
        }
        Err(err) => {
            limitations.push(format!("Unable to execute zypper: {err}"));
            ModuleExecutionStatus::Unavailable
        }
    };

    ModuleResult {
        module: ModuleId::Updates,
        status,
        duration_ms: timer.elapsed().as_millis() as u64,
        summary: "Checked local Zypper cache (strictly --no-refresh).".to_string(),
        limitations,
        findings,
    }
}

fn query_zypper_security_patches() -> Option<Vec<String>> {
    let out = run_readonly_command_with_timeout(
        AllowedBinary::Zypper,
        &[
            "--non-interactive",
            "--no-refresh",
            "list-patches",
            "--category",
            "security",
        ],
        Duration::from_secs(15),
    )
    .ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_zypper_security_patches(&out.stdout))
}

pub(crate) fn parse_dnf_check_update_output(stdout: &str) -> Vec<String> {
    let mut packages = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with("Last metadata")
            || line.starts_with("Obsoleting Packages")
            || line.starts_with("Security:")
            || line.starts_with("Updating Subscription")
        {
            continue;
        }
        // Standard dnf check-update line: "<name>.<arch>   <version>   <repo>"
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0].contains('.') && !cols[0].starts_with('-') {
            packages.push(format!("{} -> {}", cols[0], cols[1]));
        }
    }
    packages
}

pub(crate) fn parse_dnf_security_updateinfo(stdout: &str) -> Vec<String> {
    let mut items = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("Last metadata") {
            continue;
        }
        // Format: "FEDORA-2026-abcdef1234 Important/Sec. openssl-3.2.2-1.fc42.x86_64"
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            items.push(line.to_string());
        }
    }
    items
}

pub(crate) fn parse_dnf_automatic_apply_updates(content: &str) -> Option<bool> {
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case("apply_updates") {
                return match v.trim().to_lowercase().as_str() {
                    "yes" | "true" | "1" => Some(true),
                    "no" | "false" | "0" => Some(false),
                    _ => None,
                };
            }
        }
    }
    None
}

pub(crate) fn parse_pacman_updates_output(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && line.contains("->"))
        .map(ToString::to_string)
        .collect()
}

pub(crate) fn parse_zypper_list_updates(stdout: &str) -> Vec<String> {
    let mut updates = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if !line.contains('|') {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        // Table format: S | Repository | Name | Current Version | Available Version | Arch
        if cols.len() >= 5 && cols[0] == "v" && !cols[2].is_empty() && cols[2] != "Name" {
            updates.push(format!("{} ({} -> {})", cols[2], cols[3], cols[4]));
        }
    }
    updates
}

pub(crate) fn parse_zypper_security_patches(stdout: &str) -> Vec<String> {
    let mut patches = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if !line.contains('|') {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        // Format: Repository | Name | Category | Severity | Interactive | Status | Summary
        if cols.len() >= 6
            && cols[2].eq_ignore_ascii_case("security")
            && cols[5].eq_ignore_ascii_case("needed")
        {
            patches.push(format!("{} [{}]", cols[1], cols[3]));
        }
    }
    patches
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UpdateCounts {
    pub total: u32,
    pub security: u32,
    pub source: &'static str,
}

fn query_apt_check() -> Option<UpdateCounts> {
    let out = run_readonly_command(AllowedBinary::AptCheck, &[]).ok()?;
    // On Ubuntu, apt-check writes "<total>;<security>" to stderr (or stdout in some versions).
    let combined = if !out.stderr.trim().is_empty() {
        out.stderr.trim()
    } else {
        out.stdout.trim()
    };
    parse_apt_check_output(combined).map(|(total, security)| UpdateCounts {
        total,
        security,
        source: "/usr/lib/update-notifier/apt-check",
    })
}

fn query_apt_get_simulation() -> Option<UpdateCounts> {
    let out = run_readonly_command(
        AllowedBinary::AptGet,
        &["-s", "-o", "Debug::NoLocking=true", "upgrade"],
    )
    .ok()?;
    if !out.success() {
        return None;
    }
    let (total, security) = parse_apt_get_simulation(&out.stdout);
    Some(UpdateCounts {
        total,
        security,
        source: "apt-get -s upgrade",
    })
}

pub(crate) fn parse_apt_check_output(raw: &str) -> Option<(u32, u32)> {
    let token = raw.trim().lines().last()?.trim();
    let (a, b) = token.split_once(';')?;
    let total = a.trim().parse::<u32>().ok()?;
    let security = b.trim().parse::<u32>().ok()?;
    Some((total, security))
}

pub(crate) fn parse_apt_get_simulation(stdout: &str) -> (u32, u32) {
    let mut total = 0_u32;
    let mut security = 0_u32;
    for line in stdout.lines() {
        if line.starts_with("Inst ") {
            total += 1;
            if line.to_lowercase().contains("-security") {
                security += 1;
            }
        }
    }
    (total, security)
}

fn detect_apt_cache_timestamp() -> Option<DateTime<Utc>> {
    let candidates = [
        "/var/lib/apt/periodic/update-success-stamp",
        "/var/cache/apt/pkgcache.bin",
        "/var/lib/apt/lists",
    ];

    for path in candidates {
        if let Ok(meta) = fs::metadata(Path::new(path)) {
            if let Ok(modified) = meta.modified() {
                if modified > SystemTime::UNIX_EPOCH {
                    return Some(DateTime::<Utc>::from(modified));
                }
            }
        }
    }
    None
}

fn check_auto_upgrades(findings: &mut Vec<Finding>) {
    let path = "/etc/apt/apt.conf.d/20auto-upgrades";
    match fs::read_to_string(path) {
        Ok(content) => {
            let unattended_enabled = parse_auto_upgrades_enabled(&content);
            if unattended_enabled {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_UNATTENDED_ENABLED".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "Automatic security updates (unattended-upgrades) are enabled".to_string(),
                    description: "APT periodic unattended-upgrades is configured in /etc/apt/apt.conf.d/20auto-upgrades.".to_string(),
                    technical_evidence: content.trim().to_string(),
                    potential_impact: "Security patches are applied automatically on a periodic schedule.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "unattended-upgrades".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "UPDATES_UNATTENDED_DISABLED".to_string(),
                    module: ModuleId::Updates,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Automatic unattended security updates are disabled".to_string(),
                    description: "APT::Periodic::Unattended-Upgrade is disabled or not set to \"1\" in /etc/apt/apt.conf.d/20auto-upgrades.".to_string(),
                    technical_evidence: content.trim().to_string(),
                    potential_impact: "Security updates will wait until you apply them manually.".to_string(),
                    recommended_action: "Consider enabling automatic security updates via `sudo dpkg-reconfigure -plow unattended-upgrades`.".to_string(),
                    component: "unattended-upgrades".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        }
        Err(_) => {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "UPDATES_UNATTENDED_NOT_CONFIGURED".to_string(),
                module: ModuleId::Updates,
                severity: Severity::Low,
                status: FindingStatus::Warn,
                title: "Unattended security updates configuration not found".to_string(),
                description: "/etc/apt/apt.conf.d/20auto-upgrades is absent.".to_string(),
                technical_evidence: "File /etc/apt/apt.conf.d/20auto-upgrades does not exist or is unreadable.".to_string(),
                potential_impact: "Security patches may not be installed automatically.".to_string(),
                recommended_action: "Consider installing and configuring `unattended-upgrades`.".to_string(),
                component: "unattended-upgrades".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }
    }
}

pub(crate) fn parse_auto_upgrades_enabled(content: &str) -> bool {
    for raw in content.lines() {
        let line = raw.trim();
        if line.starts_with("//") || line.starts_with('#') {
            continue;
        }
        if line.contains("APT::Periodic::Unattended-Upgrade") {
            if let Some(rest) = line.split("APT::Periodic::Unattended-Upgrade").nth(1) {
                let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(val) = digits.parse::<u32>() {
                    return val >= 1;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apt_check_counts() {
        assert_eq!(parse_apt_check_output("59;0"), Some((59, 0)));
        assert_eq!(parse_apt_check_output("12;4\n"), Some((12, 4)));
        assert_eq!(parse_apt_check_output("invalid"), None);
    }

    #[test]
    fn parses_apt_get_simulation_lines() {
        let sample = "\
NOTE: This is only a simulation!
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10.1] (8.5.0-2ubuntu10.4 Ubuntu:24.04/noble-updates [amd64])
Conf openssl (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
";
        assert_eq!(parse_apt_get_simulation(sample), (2, 1));
    }

    #[test]
    fn parses_auto_upgrades_config() {
        let enabled = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        let disabled = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n";
        assert!(parse_auto_upgrades_enabled(enabled));
        assert!(!parse_auto_upgrades_enabled(disabled));
    }

    #[test]
    fn parses_dnf_check_update_and_security_info() {
        let sample = "\
Last metadata expiration check: 1:12:04 ago on Mon 29 Dec 2026.

openssl.x86_64                   1:3.2.2-3.fc42                  updates
curl.x86_64                      8.9.1-2.fc42                    updates
Obsoleting Packages
";
        let pkgs = parse_dnf_check_update_output(sample);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0], "openssl.x86_64 -> 1:3.2.2-3.fc42");

        let sec = "\
FEDORA-2026-1234567890 Important/Sec. openssl-1:3.2.2-3.fc42.x86_64
";
        assert_eq!(parse_dnf_security_updateinfo(sec).len(), 1);
        assert_eq!(
            parse_dnf_automatic_apply_updates("[commands]\napply_updates = yes\n"),
            Some(true)
        );
        assert_eq!(
            parse_dnf_automatic_apply_updates("[commands]\napply_updates = no\n"),
            Some(false)
        );
    }

    #[test]
    fn parses_arch_checkupdates_and_pacman_qu_output() {
        let sample = "\
linux 6.12.4.arch1-1 -> 6.12.6.arch1-1
openssl 3.4.0-1 -> 3.4.0-2
";
        let pkgs = parse_pacman_updates_output(sample);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs[0].starts_with("linux "));
        assert!(parse_pacman_updates_output("").is_empty());
    }

    #[test]
    fn parses_zypper_list_updates_and_security_patches() {
        let sample = "\
Loading repository data...
Reading installed packages...
S | Repository             | Name    | Current Version | Available Version | Arch
--+------------------------+---------+-----------------+-------------------+-------
v | Main Update Repository | openssl | 3.1.4-1.1       | 3.1.4-2.1         | x86_64
v | Main Update Repository | curl    | 8.6.0-1.1       | 8.6.0-2.1         | x86_64
";
        let updates = parse_zypper_list_updates(sample);
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0], "openssl (3.1.4-1.1 -> 3.1.4-2.1)");

        let patches = "\
Repository             | Name                     | Category | Severity  | Interactive | Status | Summary
-----------------------+--------------------------+----------+-----------+-------------+--------+--------
Main Update Repository | openSUSE-SLE-15.6-2026-1 | security | important | ---         | needed | Security update for openssl
Main Update Repository | openSUSE-SLE-15.6-2026-2 | security | moderate  | ---         | applied | Already applied
";
        let sec = parse_zypper_security_patches(patches);
        assert_eq!(sec.len(), 1);
        assert_eq!(sec[0], "openSUSE-SLE-15.6-2026-1 [important]");
    }
}
