pub mod commands;
pub mod engine;
pub mod error;
pub mod models;
pub mod platform;
pub mod storage;

use crate::storage::Database;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let app_data_dir = app.path().app_data_dir().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("Failed to resolve app data directory: {e}"),
                )
            })?;

            let db_path = app_data_dir.join("sentinel.db");
            let db = Database::open(db_path).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("Failed to initialize local SQLite storage: {e}"),
                )
            })?;

            app.manage(db);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_app_info,
            commands::get_preferences,
            commands::update_preferences,
            commands::get_storage_stats,
            commands::run_security_audit,
            commands::get_latest_audit,
            commands::get_audit_by_id,
            commands::list_audit_history,
            commands::delete_audit,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Byakko Sentinel");
}
