use crate::error::AppResult;
use rusqlite::Connection;

pub const LATEST_SCHEMA_VERSION: u32 = 3;

pub fn run_migrations(conn: &mut Connection) -> AppResult<()> {
    conn.execute_batch(
        "
        PRAGMA foreign_keys = ON;
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );
        ",
    )?;

    let current_version: u32 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    if current_version < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS audit_runs (
                id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                app_version TEXT NOT NULL,
                os_family TEXT NOT NULL,
                os_name TEXT NOT NULL,
                os_version TEXT NOT NULL,
                kernel_version TEXT NOT NULL,
                architecture TEXT NOT NULL,
                hostname TEXT NOT NULL,
                current_user TEXT NOT NULL,
                is_privileged INTEGER NOT NULL,
                score INTEGER,
                max_score INTEGER NOT NULL,
                coverage_percent INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                info_count INTEGER NOT NULL,
                passed_count INTEGER NOT NULL,
                inconclusive_count INTEGER NOT NULL,
                system_info_json TEXT NOT NULL,
                score_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_runs_started_at
                ON audit_runs(started_at DESC);

            CREATE TABLE IF NOT EXISTS module_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
                module TEXT NOT NULL,
                status TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                summary TEXT NOT NULL,
                limitations_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_module_results_audit_id
                ON module_results(audit_id);

            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                audit_id TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
                rule_id TEXT NOT NULL,
                module TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                technical_evidence TEXT NOT NULL,
                potential_impact TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                component TEXT NOT NULL,
                requires_elevation INTEGER NOT NULL,
                params_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_findings_audit_id
                ON findings(audit_id);
            CREATE INDEX IF NOT EXISTS idx_findings_severity
                ON findings(severity);

            CREATE TABLE IF NOT EXISTS report_exports (
                id TEXT PRIMARY KEY,
                audit_id TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
                format TEXT NOT NULL,
                file_path TEXT NOT NULL,
                exported_at TEXT NOT NULL,
                size_bytes INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_report_exports_audit_id
                ON report_exports(audit_id);

            CREATE TABLE IF NOT EXISTS preferences (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            ",
        )?;

        let now = chrono::Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![1_u32, now],
        )?;
        tx.commit()?;
    }

    if current_version < 2 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS accepted_risks (
                id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                component TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(rule_id, component)
            );

            CREATE INDEX IF NOT EXISTS idx_accepted_risks_rule_comp
                ON accepted_risks(rule_id, component);
            ",
        )?;

        let now = chrono::Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![2_u32, now],
        )?;
        tx.commit()?;
    }

    if current_version < 3 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS imported_device_reports (
                id TEXT PRIMARY KEY,
                device_key TEXT NOT NULL UNIQUE,
                source_file_name TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                audit_completed_at TEXT NOT NULL,
                hostname TEXT NOT NULL,
                os_family TEXT NOT NULL,
                os_name TEXT NOT NULL,
                architecture TEXT NOT NULL,
                app_version TEXT NOT NULL,
                score INTEGER,
                coverage_percent INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                passed_count INTEGER NOT NULL,
                inconclusive_count INTEGER NOT NULL,
                audit_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_imported_device_reports_imported_at
                ON imported_device_reports(imported_at DESC);
            ",
        )?;

        let now = chrono::Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![3_u32, now],
        )?;
        tx.commit()?;
    }

    Ok(())
}
