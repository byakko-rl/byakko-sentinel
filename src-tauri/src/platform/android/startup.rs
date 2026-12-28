use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::android::{read_android_setting, read_native_telemetry};
use serde_json::json;
use std::time::Instant;
use uuid::Uuid;

pub struct StartupAudit;

impl AuditCheck for StartupAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Startup
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();
        let mut checked_any = false;
        let native = read_native_telemetry();

        // 1. Enabled Accessibility Services (AccessibilityManager native API first)
        let acc_services: Option<Vec<String>> = if let Some(ref t) = native {
            if t.accessibility_checked == Some(true) {
                Some(t.accessibility_services.clone())
            } else {
                None
            }
        } else {
            read_android_setting("secure", "enabled_accessibility_services")
                .map(|raw| parse_colon_component_list(&raw))
        };

        if let Some(services) = acc_services {
            checked_any = true;
            if !services.is_empty() {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_ACCESSIBILITY_SERVICES_ENABLED".to_string(),
                    module: ModuleId::Startup,
                    severity: Severity::Medium,
                    status: FindingStatus::Warn,
                    title: "Accessibility services are active".to_string(),
                    description: format!(
                        "{} accessibility service(s) are currently enabled and can observe screen content or simulate input.",
                        services.len()
                    ),
                    technical_evidence: services.join(", "),
                    potential_impact: "Malicious or over-privileged accessibility services can read sensitive screens, capture credentials, or perform unauthorized taps.".to_string(),
                    recommended_action: "Review Settings → Accessibility and disable any service you do not recognize or actively need.".to_string(),
                    component: "Accessibility Services".to_string(),
                    requires_elevation: false,
                    params: json!({ "count": services.len(), "services": services.join(", ") }),
                });
            } else {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_ACCESSIBILITY_NONE".to_string(),
                    module: ModuleId::Startup,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: "No third-party accessibility services active".to_string(),
                    description: "No enabled accessibility services were reported.".to_string(),
                    technical_evidence: "AccessibilityManager.enabledServices=0".to_string(),
                    potential_impact: "Reduces risk of screen-reading or input-injection persistence.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "Accessibility Services".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
        } else {
            limitations.push("Accessibility services list was not readable.".to_string());
        }

        // 2. Notification Listeners
        let notif_listeners: Option<Vec<String>> = if let Some(ref t) = native {
            if t.notification_listeners_checked == Some(true) {
                Some(t.notification_listeners.clone())
            } else {
                None
            }
        } else {
            read_android_setting("secure", "enabled_notification_listeners")
                .map(|raw| parse_colon_component_list(&raw))
        };

        if let Some(listeners) = notif_listeners {
            checked_any = true;
            if !listeners.is_empty() {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AND_NOTIF_LISTENERS_ENABLED".to_string(),
                    module: ModuleId::Startup,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Notification listener services are active".to_string(),
                    description: format!(
                        "{} service(s) have access to read incoming device notifications (including 2FA codes).",
                        listeners.len()
                    ),
                    technical_evidence: listeners.join(", "),
                    potential_impact: "Apps with Notification Access can read OTP/2FA messages and private notifications.".to_string(),
                    recommended_action: "Audit Settings → Notifications → Notification Access and revoke unused apps.".to_string(),
                    component: "Notification Listeners".to_string(),
                    requires_elevation: false,
                    params: json!({ "count": listeners.len(), "listeners": listeners.join(", ") }),
                });
            }
        }

        if !checked_any {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "AND_STARTUP_UNAVAILABLE".to_string(),
                module: ModuleId::Startup,
                severity: Severity::Low,
                status: FindingStatus::Inconclusive,
                title: "Background accessibility & listener services could not be queried".to_string(),
                description: "Android sandbox restrictions prevented reading secure service settings.".to_string(),
                technical_evidence: "accessibility_manager=unavailable".to_string(),
                potential_impact: "Active accessibility or notification listener services could not be verified automatically.".to_string(),
                recommended_action: "Manually inspect Settings → Accessibility and Notification Access.".to_string(),
                component: "Background Services".to_string(),
                requires_elevation: false,
                params: json!({}),
            });
        }

        let status = if !checked_any {
            ModuleExecutionStatus::Unavailable
        } else if limitations.is_empty() {
            ModuleExecutionStatus::Completed
        } else {
            ModuleExecutionStatus::Partial
        };

        ModuleResult {
            module: ModuleId::Startup,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary: format!("{} проверок", findings.len()),
            limitations,
            findings,
        }
    }
}

pub(crate) fn parse_colon_component_list(raw: &str) -> Vec<String> {
    raw.split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("null"))
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_colon_separated_android_components() {
        let parsed = parse_colon_component_list(
            "com.example.a/.AccService:com.example.b/com.example.b.Service",
        );
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], "com.example.a/.AccService");
        assert!(parse_colon_component_list("").is_empty());
    }
}
