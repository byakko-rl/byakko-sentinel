use crate::models::{AuditRun, Finding, ModuleId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditComparison {
    pub base_audit_id: String,
    pub target_audit_id: String,
    pub base_completed_at: String,
    pub target_completed_at: String,
    pub base_score: Option<u8>,
    pub target_score: Option<u8>,
    pub score_delta: Option<i16>,
    pub base_coverage: u8,
    pub target_coverage: u8,
    pub coverage_delta: i16,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    pub persisting_findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FindingSignature {
    module: ModuleId,
    rule_id: String,
    component: String,
    status: String,
}

impl FindingSignature {
    fn from_finding(f: &Finding) -> Self {
        Self {
            module: f.module,
            rule_id: f.rule_id.clone(),
            component: f.component.clone(),
            status: format!("{:?}", f.status),
        }
    }
}

/// Compares two completed audits (`base` -> `target`) using stable finding signatures.
pub fn compare_audit_runs(base: &AuditRun, target: &AuditRun) -> AuditComparison {
    let base_findings: Vec<&Finding> = base.modules.iter().flat_map(|m| &m.findings).collect();
    let target_findings: Vec<&Finding> = target.modules.iter().flat_map(|m| &m.findings).collect();

    let mut base_map: HashMap<FindingSignature, Vec<&Finding>> = HashMap::new();
    for f in base_findings {
        base_map
            .entry(FindingSignature::from_finding(f))
            .or_default()
            .push(f);
    }

    let mut new_findings = Vec::new();
    let mut persisting_findings = Vec::new();

    for f in target_findings {
        let sig = FindingSignature::from_finding(f);
        if let Some(bucket) = base_map.get_mut(&sig) {
            if !bucket.is_empty() {
                bucket.pop();
                persisting_findings.push(f.clone());
                continue;
            }
        }
        new_findings.push(f.clone());
    }

    let mut resolved_findings = Vec::new();
    for remaining in base_map.into_values() {
        for f in remaining {
            resolved_findings.push(f.clone());
        }
    }

    let score_delta = match (base.score.score, target.score.score) {
        (Some(b), Some(t)) => Some(i16::from(t) - i16::from(b)),
        _ => None,
    };

    let coverage_delta =
        i16::from(target.score.coverage_percent) - i16::from(base.score.coverage_percent);

    AuditComparison {
        base_audit_id: base.id.clone(),
        target_audit_id: target.id.clone(),
        base_completed_at: base.completed_at.clone(),
        target_completed_at: target.completed_at.clone(),
        base_score: base.score.score,
        target_score: target.score.score,
        score_delta,
        base_coverage: base.score.coverage_percent,
        target_coverage: target.score.coverage_percent,
        coverage_delta,
        new_findings,
        resolved_findings,
        persisting_findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        FindingStatus, ModuleExecutionStatus, ModuleResult, ScoreBreakdown, Severity, SystemInfo,
    };
    use serde_json::json;

    fn sample_finding(rule_id: &str, status: FindingStatus, severity: Severity) -> Finding {
        Finding {
            id: format!("id-{rule_id}"),
            rule_id: rule_id.to_string(),
            module: ModuleId::Firewall,
            severity,
            status,
            title: rule_id.to_string(),
            description: "desc".to_string(),
            technical_evidence: "evidence".to_string(),
            potential_impact: "impact".to_string(),
            recommended_action: "action".to_string(),
            component: "ufw".to_string(),
            requires_elevation: false,
            params: json!({}),
        }
    }

    fn sample_run(id: &str, score: u8, findings: Vec<Finding>) -> AuditRun {
        AuditRun {
            id: id.to_string(),
            started_at: "2026-12-22T10:00:00Z".to_string(),
            completed_at: "2026-12-22T10:00:01Z".to_string(),
            duration_ms: 100,
            app_version: "0.1.0".to_string(),
            system_info: SystemInfo {
                os_family: "linux".to_string(),
                os_name: "Ubuntu 26.04.1 LTS".to_string(),
                os_version: "26.04".to_string(),
                kernel_version: "7.0.0".to_string(),
                architecture: "x86_64".to_string(),
                hostname: "host".to_string(),
                current_user: "user".to_string(),
                is_privileged: false,
                supported_for_audit: true,
            },
            score: ScoreBreakdown {
                score: Some(score),
                max_score: 100,
                coverage_percent: 90,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
                info_count: 0,
                passed_count: 0,
                inconclusive_count: 0,
                accepted_count: 0,
            },
            modules: vec![ModuleResult {
                module: ModuleId::Firewall,
                status: ModuleExecutionStatus::Completed,
                duration_ms: 10,
                summary: "ok".to_string(),
                limitations: vec![],
                findings,
            }],
        }
    }

    #[test]
    fn identifies_new_resolved_and_persisting_findings_with_score_delta() {
        let base = sample_run(
            "a1",
            69,
            vec![
                sample_finding("FIREWALL_UFW_DISABLED", FindingStatus::Fail, Severity::High),
                sample_finding("PERSISTING_RULE", FindingStatus::Warn, Severity::Low),
            ],
        );
        let target = sample_run(
            "a2",
            84,
            vec![
                sample_finding("PERSISTING_RULE", FindingStatus::Warn, Severity::Low),
                sample_finding("FIREWALL_UFW_CONFIG_ENABLED", FindingStatus::Pass, Severity::Informational),
            ],
        );

        let diff = compare_audit_runs(&base, &target);
        assert_eq!(diff.score_delta, Some(15));
        assert_eq!(diff.new_findings.len(), 1);
        assert_eq!(diff.new_findings[0].rule_id, "FIREWALL_UFW_CONFIG_ENABLED");
        assert_eq!(diff.resolved_findings.len(), 1);
        assert_eq!(diff.resolved_findings[0].rule_id, "FIREWALL_UFW_DISABLED");
        assert_eq!(diff.persisting_findings.len(), 1);
        assert_eq!(diff.persisting_findings[0].rule_id, "PERSISTING_RULE");
    }
}
