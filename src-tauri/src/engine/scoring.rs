use crate::models::{
    FindingStatus, ModuleExecutionStatus, ModuleResult, ScoreBreakdown, Severity,
};

const MAX_SCORE: u8 = 100;
const MAX_PENALTY_PER_MODULE: u32 = 35;

fn severity_penalty(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 25,
        Severity::High => 15,
        Severity::Medium => 7,
        Severity::Low => 3,
        Severity::Informational => 0,
    }
}

/// Transparent, deterministic security posture calculation.
///
/// Rules:
/// - Only actual `Fail` and `Warn` findings incur score penalties.
/// - Penalties are capped per module (`MAX_PENALTY_PER_MODULE = 35`) so one noisy
///   category cannot hide the posture of other modules.
/// - `Unavailable` / `Error` modules reduce `coverage_percent` rather than silently
///   counting as secure. If zero modules produce verifiable results, `score` is `None`.
pub fn calculate_score(modules: &[ModuleResult]) -> ScoreBreakdown {
    let mut critical_count = 0_u32;
    let mut high_count = 0_u32;
    let mut medium_count = 0_u32;
    let mut low_count = 0_u32;
    let mut info_count = 0_u32;
    let mut passed_count = 0_u32;
    let mut inconclusive_count = 0_u32;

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
                    module_penalty += severity_penalty(finding.severity);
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
}
