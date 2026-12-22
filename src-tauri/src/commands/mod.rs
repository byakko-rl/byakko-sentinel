use crate::engine::runner::AuditRunner;
use crate::error::{AppError, AppResult};
use crate::models::{AppInfo, AppPreferences, AuditRun, AuditSummary, ModuleId, StorageStats};
use crate::platform::{default_platform_provider, detect_basic_system_info};
use crate::storage::{repository::SUPPORTED_LANGUAGES, Database};
use tauri::State;

#[tauri::command]
pub fn get_app_info() -> AppResult<AppInfo> {
    Ok(AppInfo {
        name: "BYAKKO SENTINEL".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        default_language: "en".to_string(),
        supported_languages: SUPPORTED_LANGUAGES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        system_info: detect_basic_system_info(),
    })
}

#[tauri::command]
pub fn get_preferences(db: State<'_, Database>) -> AppResult<AppPreferences> {
    db.get_preferences()
}

#[tauri::command]
pub fn update_preferences(
    preferences: AppPreferences,
    db: State<'_, Database>,
) -> AppResult<AppPreferences> {
    db.update_preferences(&preferences)
}

#[tauri::command]
pub fn get_storage_stats(db: State<'_, Database>) -> AppResult<StorageStats> {
    db.get_storage_stats()
}

#[tauri::command]
pub async fn run_security_audit(
    modules: Option<Vec<ModuleId>>,
    db: State<'_, Database>,
) -> AppResult<AuditRun> {
    if let Some(ref list) = modules {
        if list.is_empty() {
            return Err(AppError::Validation(
                "At least one audit module must be selected".to_string(),
            ));
        }
    }

    let audit = tauri::async_runtime::spawn_blocking(move || {
        let runner = AuditRunner::new(default_platform_provider());
        runner.run_audit(modules.as_deref())
    })
    .await
    .map_err(|e| AppError::Internal(format!("Audit worker task failed: {e}")))?;

    db.save_audit_run(&audit)?;
    Ok(audit)
}

#[tauri::command]
pub fn get_latest_audit(db: State<'_, Database>) -> AppResult<Option<AuditRun>> {
    db.get_latest_audit_run()
}

#[tauri::command]
pub fn get_audit_by_id(audit_id: String, db: State<'_, Database>) -> AppResult<Option<AuditRun>> {
    db.get_audit_run(&audit_id)
}

#[tauri::command]
pub fn list_audit_history(
    limit: Option<u32>,
    db: State<'_, Database>,
) -> AppResult<Vec<AuditSummary>> {
    db.list_audit_summaries(limit.unwrap_or(50))
}

#[tauri::command]
pub fn delete_audit(audit_id: String, db: State<'_, Database>) -> AppResult<bool> {
    db.delete_audit_run(&audit_id)
}
