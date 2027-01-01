pub mod commands;
pub mod diagnostics;
pub mod engine;
pub mod error;
pub mod models;
pub mod platform;
pub mod reporting;
pub mod storage;

use crate::storage::Database;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init());

    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_updater::Builder::new().build());

    builder
        .setup(|app| {
            let app_data_dir = app.path().app_data_dir().map_err(|e| {
                std::io::Error::other(format!("Failed to resolve app data directory: {e}"))
            })?;

            crate::diagnostics::init(app_data_dir.clone());

            #[cfg(target_os = "android")]
            crate::platform::android::set_app_files_dir(app_data_dir.clone());

            let db_path = app_data_dir.join("sentinel.db");
            let db = Database::open(db_path).map_err(|e| {
                std::io::Error::other(format!("Failed to initialize local SQLite storage: {e}"))
            })?;

            app.manage(db);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_app_info,
            commands::get_preferences,
            commands::update_preferences,
            commands::get_storage_stats,
            commands::open_storage_directory,
            commands::open_external_url,
            commands::run_security_audit,
            commands::get_privileged_audit_plan,
            commands::run_privileged_audit,
            commands::get_latest_audit,
            commands::get_audit_by_id,
            commands::list_audit_history,
            commands::delete_audit,
            commands::compare_audits,
            commands::export_audit_report,
            commands::list_report_exports,
            commands::render_audit_report,
            commands::record_external_report_export,
            commands::write_rendered_report_file,
            commands::save_finding_self_check,
            commands::append_client_log,
            commands::get_diagnostics_log,
            commands::export_diagnostics_log,
            commands::clear_diagnostics_log,
            commands::list_accepted_risks,
            commands::accept_finding_risk,
            commands::revoke_finding_risk,
            commands::recalculate_latest_audit,
            commands::recheck_single_module,
            commands::import_device_report_json,
            commands::list_imported_device_reports,
            commands::get_imported_device_report,
            commands::delete_imported_device_report,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Byakko Sentinel");
}
