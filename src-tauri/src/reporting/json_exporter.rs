use crate::error::AppResult;
use crate::models::AuditRun;
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonReportEnvelope<'a> {
    schema_version: &'static str,
    generator: &'static str,
    exported_at: String,
    audit: &'a AuditRun,
}

pub fn render_json_report(audit: &AuditRun) -> AppResult<String> {
    let envelope = JsonReportEnvelope {
        schema_version: "1.0",
        generator: "BYAKKO SENTINEL",
        exported_at: chrono::Utc::now().to_rfc3339(),
        audit,
    };
    let formatted = serde_json::to_string_pretty(&envelope)?;
    Ok(formatted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ScoreBreakdown, SystemInfo};

    #[test]
    fn renders_valid_versioned_json_report() {
        let audit = AuditRun {
            id: "audit-json-1".to_string(),
            started_at: "2026-12-22T12:00:00Z".to_string(),
            completed_at: "2026-12-22T12:00:01Z".to_string(),
            duration_ms: 420,
            app_version: "0.1.0".to_string(),
            system_info: SystemInfo {
                os_family: "linux".to_string(),
                os_name: "Ubuntu 26.04.1 LTS".to_string(),
                os_version: "26.04".to_string(),
                kernel_version: "7.0.0".to_string(),
                architecture: "x86_64".to_string(),
                hostname: "workstation".to_string(),
                current_user: "analyst".to_string(),
                is_privileged: false,
                supported_for_audit: true,
            },
            score: ScoreBreakdown {
                score: Some(88),
                max_score: 100,
                coverage_percent: 95,
                critical_count: 0,
                high_count: 0,
                medium_count: 1,
                low_count: 1,
                info_count: 0,
                passed_count: 8,
                inconclusive_count: 1,
                accepted_count: 0,
            },
            modules: vec![],
        };

        let json_str = render_json_report(&audit).expect("render json");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(parsed["schemaVersion"], "1.0");
        assert_eq!(parsed["generator"], "BYAKKO SENTINEL");
        assert_eq!(parsed["audit"]["id"], "audit-json-1");
        assert_eq!(parsed["audit"]["score"]["score"], 88);
    }
}
