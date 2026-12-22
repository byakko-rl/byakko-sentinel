use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime};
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
}
