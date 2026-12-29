use crate::models::{
    AcceptedRisk, Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult,
    ScoreBreakdown, Severity,
};
use serde_json::{json, Value};

const MAX_SCORE: u8 = 100;
const MAX_PENALTY_PER_MODULE: u32 = 35;

/// Non-critical rules commonly expected on developer/workstation devices.
const DEVELOPER_RELAXED_RULES: &[&str] = &[
    "LNX_APP_SNAP_CLASSIC",
    "LNX_SSH_RUNNING",
    "SSH_SERVICE_ACTIVE",
    "WIN_SSH_RUNNING",
    "WIN_SSH_SERVICE_RUNNING",
    "AND_DEV_OPTIONS_ENABLED",
    "AND_USB_DEBUGGING_ENABLED",
];

fn severity_penalty(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 25,
        Severity::High => 15,
        Severity::Medium => 7,
        Severity::Low => 3,
        Severity::Informational => 0,
    }
}

/// Returns true if a finding has an active `acceptedRisk` entry in `params`.
pub fn is_finding_accepted(finding: &Finding) -> bool {
    finding
        .params
        .get("acceptedRisk")
        .and_then(|v| v.get("accepted"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Applies locally persisted accepted risks to findings' `params` metadata
/// without ever mutating `technical_evidence`.
pub fn apply_accepted_risks(modules: &mut [ModuleResult], accepted_risks: &[AcceptedRisk]) {
    for module in modules.iter_mut() {
        for finding in &mut module.findings {
            let matched = accepted_risks
                .iter()
                .find(|r| r.rule_id == finding.rule_id && r.component == finding.component);

            if !finding.params.is_object() {
                finding.params = json!({});
            }
            if let Some(obj) = finding.params.as_object_mut() {
                if let Some(risk) = matched {
                    obj.insert(
                        "acceptedRisk".to_string(),
                        json!({
                            "accepted": true,
                            "reason": risk.reason,
                            "acceptedAt": risk.created_at,
                        }),
                    );
                } else {
                    obj.remove("acceptedRisk");
                }
            }
        }
    }
}

/// Transparent, deterministic security posture calculation using the default `"home"` profile.
pub fn calculate_score(modules: &[ModuleResult]) -> ScoreBreakdown {
    calculate_score_with_profile(modules, "home")
}

/// Transparent, deterministic security posture calculation with profile weighting
/// and local risk acceptance support.
///
/// Rules:
/// - Accepted findings (`params.acceptedRisk.accepted == true`) incur 0 penalty and
///   are counted transparently in `accepted_count`.
/// - Only active (non-accepted) `Fail` and `Warn` findings incur score penalties.
/// - Profile `"public_wifi"` applies a 1.5x penalty multiplier (rounded up, capped per module)
///   for network-exposed categories (`Firewall`, `Network`, `Ssh`).
/// - Profile `"developer"` halves `Low`/`Medium` penalties on known dev-expected rules
///   (never waiving `Critical` findings).
/// - Penalties are capped per module (`MAX_PENALTY_PER_MODULE = 35`).
/// - `Unavailable` / `Error` modules reduce `coverage_percent` rather than silently
///   counting as secure. If zero modules produce verifiable results, `score` is `None`.
pub fn calculate_score_with_profile(modules: &[ModuleResult], profile: &str) -> ScoreBreakdown {
    let mut critical_count = 0_u32;
    let mut high_count = 0_u32;
    let mut medium_count = 0_u32;
    let mut low_count = 0_u32;
    let mut info_count = 0_u32;
    let mut passed_count = 0_u32;
    let mut inconclusive_count = 0_u32;
    let mut accepted_count = 0_u32;

    let mut total_penalty = 0_u32;
    let mut coverage_weight_sum = 0.0_f64;
    let mut verifiable_modules = 0_u32;

    for module in modules {
        match module.status {
            ModuleExecutionStatus::Completed => {
                coverage_weight_sum += 1.0;
                verifiable_modules += 1;
            }
            ModuleExecutionStatus::Partial => {
                coverage_weight_sum += 0.6;
                verifiable_modules += 1;
            }
            ModuleExecutionStatus::Unavailable | ModuleExecutionStatus::Error => {}
        }

        let mut module_penalty = 0_u32;
        for finding in &module.findings {
            if is_finding_accepted(finding)
                && matches!(finding.status, FindingStatus::Fail | FindingStatus::Warn)
            {
                accepted_count += 1;
                continue;
            }

            match finding.status {
                FindingStatus::Pass => {
                    passed_count += 1;
                }
                FindingStatus::Inconclusive => {
                    inconclusive_count += 1;
                }
                FindingStatus::Fail | FindingStatus::Warn => {
                    match finding.severity {
                        Severity::Critical => critical_count += 1,
                        Severity::High => high_count += 1,
                        Severity::Medium => medium_count += 1,
                        Severity::Low => low_count += 1,
                        Severity::Informational => info_count += 1,
                    }

                    let mut penalty = severity_penalty(finding.severity);
                    if profile == "public_wifi"
                        && matches!(
                            module.module,
                            ModuleId::Firewall | ModuleId::Network | ModuleId::Ssh
                        )
                    {
                        penalty = (penalty * 3).div_ceil(2);
                    } else if profile == "developer"
                        && matches!(finding.severity, Severity::Low | Severity::Medium)
                        && DEVELOPER_RELAXED_RULES.contains(&finding.rule_id.as_str())
                    {
                        penalty /= 2;
                    }

                    module_penalty += penalty;
                }
            }
        }

        total_penalty += module_penalty.min(MAX_PENALTY_PER_MODULE);
    }

    let coverage_percent = if modules.is_empty() {
        0
    } else {
        ((coverage_weight_sum / modules.len() as f64) * 100.0).round() as u8
    };

    let score = if verifiable_modules == 0 {
        None
    } else {
        let clamped_penalty = total_penalty.min(u32::from(MAX_SCORE)) as u8;
        Some(MAX_SCORE.saturating_sub(clamped_penalty))
    };

    ScoreBreakdown {
        score,
        max_score: MAX_SCORE,
        coverage_percent,
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
        passed_count,
        inconclusive_count,
        accepted_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Finding, ModuleId};
    use serde_json::json;

    fn make_finding(module: ModuleId, severity: Severity, status: FindingStatus) -> Finding {
        Finding {
            id: "f1".to_string(),
            rule_id: "TEST_RULE".to_string(),
            module,
            severity,
            status,
            title: "Test".to_string(),
            description: "Desc".to_string(),
            technical_evidence: "Evidence".to_string(),
            potential_impact: "Impact".to_string(),
            recommended_action: "Action".to_string(),
            component: "test".to_string(),
            requires_elevation: false,
            params: json!({}),
        }
    }

    #[test]
    fn returns_none_when_no_module_was_verifiable() {
        let modules = vec![ModuleResult {
            module: ModuleId::Firewall,
            status: ModuleExecutionStatus::Unavailable,
            duration_ms: 1,
            summary: "Unavailable".to_string(),
            limitations: vec![],
            findings: vec![],
        }];
        let breakdown = calculate_score(&modules);
        assert_eq!(breakdown.score, None);
        assert_eq!(breakdown.coverage_percent, 0);
    }

    #[test]
    fn caps_penalty_per_module_and_tracks_coverage() {
        let modules = vec![
            ModuleResult {
                module: ModuleId::Network,
                status: ModuleExecutionStatus::Completed,
                duration_ms: 5,
                summary: "Done".to_string(),
                limitations: vec![],
                findings: vec![
                    make_finding(ModuleId::Network, Severity::High, FindingStatus::Fail),
                    make_finding(ModuleId::Network, Severity::High, FindingStatus::Fail),
                    make_finding(ModuleId::Network, Severity::High, FindingStatus::Fail),
                ],
            },
            ModuleResult {
                module: ModuleId::Firewall,
                status: ModuleExecutionStatus::Partial,
                duration_ms: 3,
                summary: "Partial".to_string(),
                limitations: vec!["Needs root".to_string()],
                findings: vec![
                    make_finding(ModuleId::Firewall, Severity::Informational, FindingStatus::Inconclusive),
                    make_finding(ModuleId::Firewall, Severity::Informational, FindingStatus::Pass),
                ],
            },
        ];

        let breakdown = calculate_score(&modules);
        // 3 * 15 = 45, capped to 35 for Network module -> 100 - 35 = 65
        assert_eq!(breakdown.score, Some(65));
        assert_eq!(breakdown.high_count, 3);
        assert_eq!(breakdown.passed_count, 1);
        assert_eq!(breakdown.inconclusive_count, 1);
        // (1.0 + 0.6) / 2 = 80%
        assert_eq!(breakdown.coverage_percent, 80);
    }

    #[test]
    fn excludes_accepted_risks_and_supports_revocation() {
        let mut modules = vec![ModuleResult {
            module: ModuleId::Ssh,
            status: ModuleExecutionStatus::Completed,
            duration_ms: 4,
            summary: "SSH running".to_string(),
            limitations: vec![],
            findings: vec![make_finding(ModuleId::Ssh, Severity::High, FindingStatus::Fail)],
        }];

        let accepted = vec![AcceptedRisk {
            id: "r1".to_string(),
            rule_id: "TEST_RULE".to_string(),
            component: "test".to_string(),
            reason: "Intentional SSH jump host".to_string(),
            created_at: "2026-12-29T12:00:00Z".to_string(),
        }];

        apply_accepted_risks(&mut modules, &accepted);
        let b1 = calculate_score_with_profile(&modules, "home");
        assert_eq!(b1.score, Some(100));
        assert_eq!(b1.high_count, 0);
        assert_eq!(b1.accepted_count, 1);
        assert_eq!(modules[0].findings[0].technical_evidence, "Evidence");

        // Revoking restores the original penalty
        apply_accepted_risks(&mut modules, &[]);
        let b2 = calculate_score_with_profile(&modules, "home");
        assert_eq!(b2.score, Some(85));
        assert_eq!(b2.high_count, 1);
        assert_eq!(b2.accepted_count, 0);
    }

    #[test]
    fn applies_public_wifi_and_developer_profiles_deterministically() {
        let mut dev_finding =
            make_finding(ModuleId::Applications, Severity::Medium, FindingStatus::Warn);
        dev_finding.rule_id = "LNX_APP_SNAP_CLASSIC".to_string();

        let modules = vec![
            ModuleResult {
                module: ModuleId::Network,
                status: ModuleExecutionStatus::Completed,
                duration_ms: 2,
                summary: "Net".to_string(),
                limitations: vec![],
                findings: vec![make_finding(
                    ModuleId::Network,
                    Severity::Medium,
                    FindingStatus::Warn,
                )],
            },
            ModuleResult {
                module: ModuleId::Applications,
                status: ModuleExecutionStatus::Completed,
                duration_ms: 2,
                summary: "Apps".to_string(),
                limitations: vec![],
                findings: vec![dev_finding],
            },
        ];

        let home = calculate_score_with_profile(&modules, "home");
        let public_wifi = calculate_score_with_profile(&modules, "public_wifi");
        let developer = calculate_score_with_profile(&modules, "developer");

        // home: 7 + 7 = 14 -> 86
        assert_eq!(home.score, Some(86));
        // public_wifi: ceil(7*1.5)=11 + 7 = 18 -> 82
        assert_eq!(public_wifi.score, Some(82));
        // developer: 7 + floor(7/2)=3 = 10 -> 90
        assert_eq!(developer.score, Some(90));
    }
}
