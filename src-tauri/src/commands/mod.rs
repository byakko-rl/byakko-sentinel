use crate::engine::command_runner::{open_directory_in_file_manager, open_external_url_in_browser};
use crate::engine::privileged::{
    build_privileged_audit_plan, run_combined_privileged_audit, PrivilegedAuditPlan,
};
use crate::engine::runner::AuditRunner;
use crate::engine::scoring::{apply_accepted_risks, calculate_score_with_profile};
use crate::error::{AppError, AppResult};
use crate::models::{
    AcceptedRisk, AppInfo, AppPreferences, AuditRun, AuditSummary, ImportedDeviceSummary, ModuleId,
    ReportExportRecord, ReportFormat, StorageStats,
};
use crate::platform::{default_platform_provider, detect_basic_system_info};
use crate::reporting::diff::{compare_audit_runs, AuditComparison};
use crate::reporting::{
    render_report_content, write_rendered_content_to_file, write_report_to_file,
};
use crate::storage::{repository::SUPPORTED_LANGUAGES, Database};
use std::path::PathBuf;
use tauri::State;
use uuid::Uuid;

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
pub fn open_storage_directory(db: State<'_, Database>) -> AppResult<()> {
    let dir = db
        .path()
        .parent()
        .ok_or_else(|| AppError::Internal("Database directory not found".to_string()))?;
    open_directory_in_file_manager(dir)
        .map_err(|e| AppError::Internal(format!("Failed to open storage folder: {e}")))
}

#[tauri::command]
pub fn open_external_url(url: String) -> AppResult<()> {
    open_external_url_in_browser(&url)
        .map_err(|e| AppError::Validation(format!("Failed to open external URL: {e}")))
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

    let mut audit = tauri::async_runtime::spawn_blocking(move || {
        let runner = AuditRunner::new(default_platform_provider());
        runner.run_audit(modules.as_deref())
    })
    .await
    .map_err(|e| AppError::Internal(format!("Audit worker task failed: {e}")))?;

    let accepted = db.list_accepted_risks().unwrap_or_default();
    apply_accepted_risks(&mut audit.modules, &accepted);
    audit.score = calculate_score_with_profile(&audit.modules, "home");

    db.save_audit_run(&audit)?;
    Ok(audit)
}

#[tauri::command]
pub fn get_privileged_audit_plan() -> AppResult<PrivilegedAuditPlan> {
    Ok(build_privileged_audit_plan())
}

#[tauri::command]
pub async fn run_privileged_audit(
    modules: Vec<ModuleId>,
    db: State<'_, Database>,
) -> AppResult<AuditRun> {
    let mut audit = tauri::async_runtime::spawn_blocking(move || {
        run_combined_privileged_audit(&modules)
    })
    .await
    .map_err(|e| AppError::Internal(format!("Privileged audit worker failed: {e}")))??;

    let accepted = db.list_accepted_risks().unwrap_or_default();
    apply_accepted_risks(&mut audit.modules, &accepted);
    audit.score = calculate_score_with_profile(&audit.modules, "home");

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

#[tauri::command]
pub fn compare_audits(
    base_audit_id: String,
    target_audit_id: String,
    db: State<'_, Database>,
) -> AppResult<AuditComparison> {
    if base_audit_id == target_audit_id {
        return Err(AppError::Validation(
            "Select two distinct audits to compare".to_string(),
        ));
    }

    let base = db
        .get_audit_run(&base_audit_id)?
        .ok_or_else(|| AppError::NotFound(format!("Base audit not found: {base_audit_id}")))?;
    let target = db
        .get_audit_run(&target_audit_id)?
        .ok_or_else(|| AppError::NotFound(format!("Target audit not found: {target_audit_id}")))?;

    Ok(compare_audit_runs(&base, &target))
}

fn resolve_export_path(
    db: &Database,
    audit_id: &str,
    format: ReportFormat,
    destination_path: &str,
) -> AppResult<PathBuf> {
    let trimmed = destination_path.trim();
    if trimmed.is_empty() || trimmed == "auto" {
        let base_dir = db
            .path()
            .parent()
            .ok_or_else(|| AppError::Internal("Database directory not found".to_string()))?
            .join("exports");
        std::fs::create_dir_all(&base_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&base_dir, std::fs::Permissions::from_mode(0o700));
        }
        let short_id = audit_id.get(..8).unwrap_or(audit_id);
        let ext = format.as_str();
        Ok(base_dir.join(format!("byakko-sentinel-{short_id}.{ext}")))
    } else {
        Ok(PathBuf::from(trimmed))
    }
}

#[tauri::command]
pub fn export_audit_report(
    audit_id: String,
    format: ReportFormat,
    destination_path: String,
    db: State<'_, Database>,
) -> AppResult<ReportExportRecord> {
    let audit = db
        .get_audit_run(&audit_id)?
        .ok_or_else(|| AppError::NotFound(format!("Audit not found: {audit_id}")))?;

    let path = resolve_export_path(&db, &audit.id, format, &destination_path)?;
    let record = write_report_to_file(&audit, format, &path)?;
    db.record_report_export(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn list_report_exports(
    limit: Option<u32>,
    db: State<'_, Database>,
) -> AppResult<Vec<ReportExportRecord>> {
    db.list_report_exports(limit.unwrap_or(50))
}

#[tauri::command]
pub fn render_audit_report(
    audit_id: String,
    format: ReportFormat,
    db: State<'_, Database>,
) -> AppResult<String> {
    let audit = db
        .get_audit_run(&audit_id)?
        .ok_or_else(|| AppError::NotFound(format!("Audit not found: {audit_id}")))?;
    render_report_content(&audit, format)
}

#[tauri::command]
pub fn record_external_report_export(
    audit_id: String,
    format: ReportFormat,
    file_path: String,
    size_bytes: u64,
    db: State<'_, Database>,
) -> AppResult<ReportExportRecord> {
    let record = ReportExportRecord {
        id: Uuid::new_v4().to_string(),
        audit_id,
        format,
        file_path,
        exported_at: chrono::Utc::now().to_rfc3339(),
        size_bytes,
    };
    db.record_report_export(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn save_finding_self_check(
    audit_id: String,
    finding_id: String,
    option_id: String,
    db: State<'_, Database>,
) -> AppResult<AuditRun> {
    if option_id.trim().is_empty() || option_id.len() > 64 {
        return Err(AppError::Validation(
            "Invalid self-check option identifier".to_string(),
        ));
    }
    db.save_finding_self_check(&audit_id, &finding_id, option_id.trim())
}

#[tauri::command]
pub fn write_rendered_report_file(
    audit_id: String,
    format: ReportFormat,
    destination_path: String,
    content: String,
    db: State<'_, Database>,
) -> AppResult<ReportExportRecord> {
    if db.get_audit_run(&audit_id)?.is_none() {
        return Err(AppError::NotFound(format!("Audit not found: {audit_id}")));
    }

    let path = resolve_export_path(&db, &audit_id, format, &destination_path)?;
    let record = write_rendered_content_to_file(&audit_id, format, &path, &content)?;
    db.record_report_export(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn append_client_log(level: String, tag: String, message: String) -> AppResult<()> {
    crate::diagnostics::append_event(&level, &tag, &message);
    Ok(())
}

#[tauri::command]
pub fn get_diagnostics_log() -> AppResult<String> {
    crate::diagnostics::read_diagnostics_bundle()
}

#[tauri::command]
pub fn export_diagnostics_log(
    destination_path: String,
    db: State<'_, Database>,
) -> AppResult<String> {
    let trimmed = destination_path.trim();
    let target = if trimmed.is_empty() || trimmed == "auto" {
        let base_dir = db
            .path()
            .parent()
            .ok_or_else(|| AppError::Internal("Database directory not found".to_string()))?
            .join("exports");
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        base_dir.join(format!("byakko-sentinel-logs-{ts}.txt"))
    } else {
        PathBuf::from(trimmed)
    };
    let (saved_path, _) = crate::diagnostics::export_diagnostics_log(&target)?;
    Ok(saved_path)
}

#[tauri::command]
pub fn clear_diagnostics_log() -> AppResult<()> {
    crate::diagnostics::clear_diagnostics_log()
}

#[tauri::command]
pub fn list_accepted_risks(db: State<'_, Database>) -> AppResult<Vec<AcceptedRisk>> {
    db.list_accepted_risks()
}

#[tauri::command]
pub fn accept_finding_risk(
    audit_id: Option<String>,
    rule_id: String,
    component: String,
    reason: String,
    db: State<'_, Database>,
) -> AppResult<Option<AuditRun>> {
    db.upsert_accepted_risk(&rule_id, &component, &reason)?;
    let accepted = db.list_accepted_risks()?;
    if let Some(aid) = audit_id.filter(|s| !s.trim().is_empty()) {
        db.recalculate_audit_with_context(&aid, "home", &accepted)
    } else if let Some(latest) = db.get_latest_audit_run()? {
        db.recalculate_audit_with_context(&latest.id, "home", &accepted)
    } else {
        Ok(None)
    }
}

#[tauri::command]
pub fn revoke_finding_risk(
    audit_id: Option<String>,
    rule_id: String,
    component: String,
    db: State<'_, Database>,
) -> AppResult<Option<AuditRun>> {
    db.remove_accepted_risk(&rule_id, &component)?;
    let accepted = db.list_accepted_risks()?;
    if let Some(aid) = audit_id.filter(|s| !s.trim().is_empty()) {
        db.recalculate_audit_with_context(&aid, "home", &accepted)
    } else if let Some(latest) = db.get_latest_audit_run()? {
        db.recalculate_audit_with_context(&latest.id, "home", &accepted)
    } else {
        Ok(None)
    }
}

#[tauri::command]
pub fn recalculate_latest_audit(db: State<'_, Database>) -> AppResult<Option<AuditRun>> {
    let Some(latest) = db.get_latest_audit_run()? else {
        return Ok(None);
    };
    let accepted = db.list_accepted_risks()?;
    db.recalculate_audit_with_context(&latest.id, "home", &accepted)
}

#[tauri::command]
pub async fn recheck_single_module(
    audit_id: Option<String>,
    module: ModuleId,
    db: State<'_, Database>,
) -> AppResult<AuditRun> {
    let fresh = tauri::async_runtime::spawn_blocking(move || {
        let runner = AuditRunner::new(default_platform_provider());
        runner.run_audit(Some(&[module]))
    })
    .await
    .map_err(|e| AppError::Internal(format!("Module re-check worker task failed: {e}")))?;

    let fresh_module = fresh
        .modules
        .into_iter()
        .find(|m| m.module == module)
        .ok_or_else(|| {
            AppError::Internal(format!(
                "Re-check runner did not return results for module '{}'",
                module.as_str()
            ))
        })?;

    let existing_opt = if let Some(aid) = audit_id.filter(|s| !s.trim().is_empty()) {
        db.get_audit_run(&aid)?
    } else {
        db.get_latest_audit_run()?
    };

    let accepted = db.list_accepted_risks().unwrap_or_default();

    let Some(mut existing) = existing_opt else {
        let mut fallback = AuditRun {
            id: fresh.id,
            started_at: fresh.started_at,
            completed_at: fresh.completed_at,
            duration_ms: fresh.duration_ms,
            app_version: fresh.app_version,
            system_info: fresh.system_info,
            score: fresh.score,
            modules: vec![fresh_module],
        };
        apply_accepted_risks(&mut fallback.modules, &accepted);
        fallback.score = calculate_score_with_profile(&fallback.modules, "home");
        db.save_audit_run(&fallback)?;
        return Ok(fallback);
    };

    if let Some(slot) = existing.modules.iter_mut().find(|m| m.module == module) {
        *slot = fresh_module;
    } else {
        existing.modules.push(fresh_module);
    }

    existing.completed_at = fresh.completed_at;
    existing.duration_ms = existing
        .modules
        .iter()
        .map(|m| m.duration_ms)
        .sum::<u64>()
        .max(fresh.duration_ms);

    apply_accepted_risks(&mut existing.modules, &accepted);
    existing.score = calculate_score_with_profile(&existing.modules, "home");
    db.replace_audit_module(&existing, module)?;

    Ok(existing)
}

#[tauri::command]
pub fn import_device_report_json(
    raw_json: String,
    file_name: Option<String>,
    db: State<'_, Database>,
) -> AppResult<ImportedDeviceSummary> {
    db.import_device_report_json(&raw_json, file_name.as_deref())
}

#[tauri::command]
pub fn list_imported_device_reports(
    db: State<'_, Database>,
) -> AppResult<Vec<ImportedDeviceSummary>> {
    db.list_imported_device_reports()
}

#[tauri::command]
pub fn get_imported_device_report(
    report_id: String,
    db: State<'_, Database>,
) -> AppResult<Option<AuditRun>> {
    db.get_imported_device_report(&report_id)
}

#[tauri::command]
pub fn delete_imported_device_report(
    report_id: String,
    db: State<'_, Database>,
) -> AppResult<bool> {
    db.delete_imported_device_report(&report_id)
}
