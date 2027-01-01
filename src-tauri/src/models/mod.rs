use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Fail,
    Warn,
    Pass,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    Firewall,
    Updates,
    Ssh,
    Network,
    Startup,
    Permissions,
    SecurityConfig,
    Applications,
}

impl ModuleId {
    pub fn as_str(&self) -> &'static str {
        match self {
            ModuleId::Firewall => "firewall",
            ModuleId::Updates => "updates",
            ModuleId::Ssh => "ssh",
            ModuleId::Network => "network",
            ModuleId::Startup => "startup",
            ModuleId::Permissions => "permissions",
            ModuleId::SecurityConfig => "security_config",
            ModuleId::Applications => "applications",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleExecutionStatus {
    Completed,
    Partial,
    Unavailable,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub module: ModuleId,
    pub severity: Severity,
    pub status: FindingStatus,
    pub title: String,
    pub description: String,
    pub technical_evidence: String,
    pub potential_impact: String,
    pub recommended_action: String,
    pub component: String,
    pub requires_elevation: bool,
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleResult {
    pub module: ModuleId,
    pub status: ModuleExecutionStatus,
    pub duration_ms: u64,
    pub summary: String,
    pub limitations: Vec<String>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreBreakdown {
    pub score: Option<u8>,
    pub max_score: u8,
    pub coverage_percent: u8,
    pub critical_count: u32,
    pub high_count: u32,
    pub medium_count: u32,
    pub low_count: u32,
    pub info_count: u32,
    pub passed_count: u32,
    pub inconclusive_count: u32,
    #[serde(default)]
    pub accepted_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub os_family: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub architecture: String,
    pub hostname: String,
    pub current_user: String,
    pub is_privileged: bool,
    pub supported_for_audit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRun {
    pub id: String,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub app_version: String,
    pub system_info: SystemInfo,
    pub score: ScoreBreakdown,
    pub modules: Vec<ModuleResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSummary {
    pub id: String,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub os_name: String,
    pub hostname: String,
    pub score: Option<u8>,
    pub coverage_percent: u8,
    pub critical_count: u32,
    pub high_count: u32,
    pub medium_count: u32,
    pub low_count: u32,
    pub passed_count: u32,
    pub inconclusive_count: u32,
}

fn default_theme_concept() -> String {
    "soft-graphite".to_string()
}

fn default_theme_mode() -> String {
    "dark".to_string()
}

fn default_ui_scale() -> String {
    "standard".to_string()
}

fn default_audit_profile() -> String {
    "home".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppPreferences {
    pub language: String,
    pub auto_expand_evidence: bool,
    pub history_retention_days: u32,
    #[serde(default)]
    pub auto_check_updates: bool,
    #[serde(default = "default_theme_concept")]
    pub theme_concept: String,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: String,
    #[serde(default = "default_audit_profile")]
    pub audit_profile: String,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            language: "en".to_string(),
            auto_expand_evidence: false,
            history_retention_days: 90,
            auto_check_updates: false,
            theme_concept: default_theme_concept(),
            theme_mode: default_theme_mode(),
            ui_scale: default_ui_scale(),
            audit_profile: default_audit_profile(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AcceptedRisk {
    pub id: String,
    pub rule_id: String,
    pub component: String,
    pub reason: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageStats {
    pub database_path: String,
    pub database_size_bytes: u64,
    pub schema_version: u32,
    pub audit_runs_count: u64,
    pub exported_reports_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub default_language: String,
    pub supported_languages: Vec<String>,
    pub system_info: SystemInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Json,
    Html,
}

impl ReportFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReportFormat::Json => "json",
            ReportFormat::Html => "html",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportExportRecord {
    pub id: String,
    pub audit_id: String,
    pub format: ReportFormat,
    pub file_path: String,
    pub exported_at: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedDeviceSummary {
    pub id: String,
    pub source_file_name: String,
    pub imported_at: String,
    pub audit_completed_at: String,
    pub hostname: String,
    pub os_family: String,
    pub os_name: String,
    pub architecture: String,
    pub app_version: String,
    pub score: Option<u8>,
    pub coverage_percent: u8,
    pub critical_count: u32,
    pub high_count: u32,
    pub medium_count: u32,
    pub low_count: u32,
    pub passed_count: u32,
    pub inconclusive_count: u32,
}
