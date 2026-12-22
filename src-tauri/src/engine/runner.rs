use crate::engine::scoring::calculate_score;
use crate::engine::traits::PlatformProvider;
use crate::models::{AuditRun, ModuleId, ModuleResult};
use std::time::Instant;
use uuid::Uuid;

pub struct AuditRunner {
    provider: Box<dyn PlatformProvider>,
}

impl AuditRunner {
    pub fn new(provider: Box<dyn PlatformProvider>) -> Self {
        Self { provider }
    }

    pub fn run_audit(&self, selected_modules: Option<&[ModuleId]>) -> AuditRun {
        let started_at = chrono::Utc::now().to_rfc3339();
        let total_timer = Instant::now();
        let system_info = self.provider.detect_system_info();

        let checks = self.provider.audit_checks();
        let mut results: Vec<ModuleResult> = Vec::with_capacity(checks.len());

        for check in checks {
            if let Some(filter) = selected_modules {
                if !filter.contains(&check.module_id()) {
                    continue;
                }
            }
            results.push(check.run());
        }

        let score = calculate_score(&results);
        let duration_ms = total_timer.elapsed().as_millis() as u64;
        let completed_at = chrono::Utc::now().to_rfc3339();

        AuditRun {
            id: Uuid::new_v4().to_string(),
            started_at,
            completed_at,
            duration_ms,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            system_info,
            score,
            modules: results,
        }
    }
}
