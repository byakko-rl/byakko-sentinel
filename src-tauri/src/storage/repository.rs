use crate::engine::scoring::{apply_accepted_risks, calculate_score_with_profile};
use crate::error::{AppError, AppResult};
use crate::models::{
    AcceptedRisk, AppPreferences, AuditRun, AuditSummary, Finding, FindingStatus,
    ModuleExecutionStatus, ModuleId, ModuleResult, ReportExportRecord, ReportFormat,
    ScoreBreakdown, Severity, StorageStats, SystemInfo,
};
use crate::storage::{migrations::LATEST_SCHEMA_VERSION, Database};
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;

pub const SUPPORTED_LANGUAGES: &[&str] = &["en", "ru"];
pub const SUPPORTED_THEME_CONCEPTS: &[&str] = &[
    "soft-graphite",
    "warm-neutral",
    "arctic-neutral",
    "byakko-ink",
];
pub const SUPPORTED_THEME_MODES: &[&str] = &["dark", "light"];
pub const SUPPORTED_UI_SCALES: &[&str] = &["compact", "standard", "comfortable", "large"];
pub const SUPPORTED_AUDIT_PROFILES: &[&str] = &["home", "public_wifi", "developer"];

impl Database {
    pub fn get_preferences(&self) -> AppResult<AppPreferences> {
        self.with_conn(|conn| {
            let mut prefs = AppPreferences::default();

            let mut stmt = conn.prepare("SELECT key, value FROM preferences")?;
            let rows = stmt.query_map([], |row| {
                let k: String = row.get(0)?;
                let v: String = row.get(1)?;
                Ok((k, v))
            })?;

            for row in rows {
                let (key, value) = row?;
                match key.as_str() {
                    "language" if SUPPORTED_LANGUAGES.contains(&value.as_str()) => {
                        prefs.language = value;
                    }
                    "auto_expand_evidence" => {
                        if let Ok(parsed) = value.parse::<bool>() {
                            prefs.auto_expand_evidence = parsed;
                        }
                    }
                    "history_retention_days" => {
                        if let Ok(parsed) = value.parse::<u32>() {
                            if (1..=3650).contains(&parsed) {
                                prefs.history_retention_days = parsed;
                            }
                        }
                    }
                    "auto_check_updates" => {
                        if let Ok(parsed) = value.parse::<bool>() {
                            prefs.auto_check_updates = parsed;
                        }
                    }
                    "theme_concept" if SUPPORTED_THEME_CONCEPTS.contains(&value.as_str()) => {
                        prefs.theme_concept = value;
                    }
                    "theme_mode" if SUPPORTED_THEME_MODES.contains(&value.as_str()) => {
                        prefs.theme_mode = value;
                    }
                    "ui_scale" if SUPPORTED_UI_SCALES.contains(&value.as_str()) => {
                        prefs.ui_scale = value;
                    }
                    "audit_profile" if SUPPORTED_AUDIT_PROFILES.contains(&value.as_str()) => {
                        prefs.audit_profile = value;
                    }
                    _ => {}
                }
            }

            Ok(prefs)
        })
    }

    pub fn update_preferences(&self, prefs: &AppPreferences) -> AppResult<AppPreferences> {
        validate_preferences(prefs)?;

        self.with_conn(|conn| {
            let now = chrono::Utc::now().to_rfc3339();
            let tx = conn.transaction()?;

            let entries = [
                ("language", prefs.language.clone()),
                (
                    "auto_expand_evidence",
                    prefs.auto_expand_evidence.to_string(),
                ),
                (
                    "history_retention_days",
                    prefs.history_retention_days.to_string(),
                ),
                (
                    "auto_check_updates",
                    prefs.auto_check_updates.to_string(),
                ),
                ("theme_concept", prefs.theme_concept.clone()),
                ("theme_mode", prefs.theme_mode.clone()),
                ("ui_scale", prefs.ui_scale.clone()),
                ("audit_profile", prefs.audit_profile.clone()),
            ];

            for (key, value) in entries {
                tx.execute(
                    "INSERT INTO preferences (key, value, updated_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at",
                    params![key, value, now],
                )?;
            }

            tx.commit()?;
            Ok(prefs.clone())
        })
    }

    pub fn get_storage_stats(&self) -> AppResult<StorageStats> {
        let db_path = self.path().to_path_buf();
        let main_size = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let wal_path = format!("{}-wal", db_path.display());
        let wal_size = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let db_size = main_size.saturating_add(wal_size);

        self.with_conn(|conn| {
            let schema_version: u32 = conn
                .query_row(
                    "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                    [],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(LATEST_SCHEMA_VERSION);

            let audit_runs_count: u64 =
                conn.query_row("SELECT COUNT(*) FROM audit_runs", [], |row| row.get(0))?;

            let exported_reports_count: u64 = conn.query_row(
                "SELECT COUNT(*) FROM report_exports",
                [],
                |row| row.get(0),
            )?;

            Ok(StorageStats {
                database_path: db_path.display().to_string(),
                database_size_bytes: db_size,
                schema_version,
                audit_runs_count,
                exported_reports_count,
            })
        })
    }

    pub fn save_audit_run(&self, audit: &AuditRun) -> AppResult<()> {
        let system_info_json = serde_json::to_string(&audit.system_info)?;
        let score_json = serde_json::to_string(&audit.score)?;

        self.with_conn(|conn| {
            let tx = conn.transaction()?;

            tx.execute(
                "INSERT INTO audit_runs (
                    id, started_at, completed_at, duration_ms, app_version,
                    os_family, os_name, os_version, kernel_version, architecture,
                    hostname, current_user, is_privileged,
                    score, max_score, coverage_percent,
                    critical_count, high_count, medium_count, low_count,
                    info_count, passed_count, inconclusive_count,
                    system_info_json, score_json
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13,
                    ?14, ?15, ?16,
                    ?17, ?18, ?19, ?20,
                    ?21, ?22, ?23,
                    ?24, ?25
                )",
                params![
                    audit.id,
                    audit.started_at,
                    audit.completed_at,
                    audit.duration_ms as i64,
                    audit.app_version,
                    audit.system_info.os_family,
                    audit.system_info.os_name,
                    audit.system_info.os_version,
                    audit.system_info.kernel_version,
                    audit.system_info.architecture,
                    audit.system_info.hostname,
                    audit.system_info.current_user,
                    if audit.system_info.is_privileged { 1_i32 } else { 0_i32 },
                    audit.score.score.map(i32::from),
                    i32::from(audit.score.max_score),
                    i32::from(audit.score.coverage_percent),
                    audit.score.critical_count,
                    audit.score.high_count,
                    audit.score.medium_count,
                    audit.score.low_count,
                    audit.score.info_count,
                    audit.score.passed_count,
                    audit.score.inconclusive_count,
                    system_info_json,
                    score_json,
                ],
            )?;

            for module in &audit.modules {
                let module_str = serde_json::to_string(&module.module)?;
                let status_str = serde_json::to_string(&module.status)?;
                let limitations_json = serde_json::to_string(&module.limitations)?;

                tx.execute(
                    "INSERT INTO module_results (
                        audit_id, module, status, duration_ms, summary, limitations_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        audit.id,
                        module_str,
                        status_str,
                        module.duration_ms as i64,
                        module.summary,
                        limitations_json,
                    ],
                )?;

                for finding in &module.findings {
                    let f_module = serde_json::to_string(&finding.module)?;
                    let f_severity = serde_json::to_string(&finding.severity)?;
                    let f_status = serde_json::to_string(&finding.status)?;
                    let params_json = serde_json::to_string(&finding.params)?;

                    tx.execute(
                        "INSERT INTO findings (
                            id, audit_id, rule_id, module, severity, status,
                            title, description, technical_evidence, potential_impact,
                            recommended_action, component, requires_elevation, params_json
                        ) VALUES (
                            ?1, ?2, ?3, ?4, ?5, ?6,
                            ?7, ?8, ?9, ?10,
                            ?11, ?12, ?13, ?14
                        )",
                        params![
                            finding.id,
                            audit.id,
                            finding.rule_id,
                            f_module,
                            f_severity,
                            f_status,
                            finding.title,
                            finding.description,
                            finding.technical_evidence,
                            finding.potential_impact,
                            finding.recommended_action,
                            finding.component,
                            if finding.requires_elevation { 1_i32 } else { 0_i32 },
                            params_json,
                        ],
                    )?;
                }
            }

            tx.commit()?;
            Ok(())
        })
    }

    pub fn get_latest_audit_run(&self) -> AppResult<Option<AuditRun>> {
        let latest_id: Option<String> = self.with_conn(|conn| {
            let id = conn
                .query_row(
                    "SELECT id FROM audit_runs ORDER BY started_at DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(id)
        })?;

        match latest_id {
            Some(id) => self.get_audit_run(&id),
            None => Ok(None),
        }
    }

    pub fn get_audit_run(&self, audit_id: &str) -> AppResult<Option<AuditRun>> {
        if audit_id.trim().is_empty() {
            return Err(AppError::Validation("audit_id cannot be empty".to_string()));
        }

        self.with_conn(|conn| {
            let header = conn
                .query_row(
                    "SELECT id, started_at, completed_at, duration_ms, app_version,
                            system_info_json, score_json
                     FROM audit_runs
                     WHERE id = ?1",
                    params![audit_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, String>(6)?,
                        ))
                    },
                )
                .optional()?;

            let Some((
                id,
                started_at,
                completed_at,
                duration_ms,
                app_version,
                system_info_json,
                score_json,
            )) = header
            else {
                return Ok(None);
            };

            let system_info: SystemInfo = serde_json::from_str(&system_info_json)?;
            let score: ScoreBreakdown = serde_json::from_str(&score_json)?;

            // Load findings grouped by module
            let mut findings_by_module: HashMap<ModuleId, Vec<Finding>> = HashMap::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT id, rule_id, module, severity, status, title, description,
                            technical_evidence, potential_impact, recommended_action,
                            component, requires_elevation, params_json
                     FROM findings
                     WHERE audit_id = ?1",
                )?;

                let rows = stmt.query_map(params![audit_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, i32>(11)?,
                        row.get::<_, String>(12)?,
                    ))
                })?;

                for row in rows {
                    let (
                        f_id,
                        rule_id,
                        mod_json,
                        sev_json,
                        st_json,
                        title,
                        description,
                        technical_evidence,
                        potential_impact,
                        recommended_action,
                        component,
                        req_elev,
                        params_json,
                    ) = row?;

                    let module: ModuleId = serde_json::from_str(&mod_json)?;
                    let severity: Severity = serde_json::from_str(&sev_json)?;
                    let status: FindingStatus = serde_json::from_str(&st_json)?;
                    let params_val: Value = serde_json::from_str(&params_json)?;

                    findings_by_module.entry(module).or_default().push(Finding {
                        id: f_id,
                        rule_id,
                        module,
                        severity,
                        status,
                        title,
                        description,
                        technical_evidence,
                        potential_impact,
                        recommended_action,
                        component,
                        requires_elevation: req_elev != 0,
                        params: params_val,
                    });
                }
            }

            // Load module results in insertion order
            let mut modules = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT module, status, duration_ms, summary, limitations_json
                     FROM module_results
                     WHERE audit_id = ?1
                     ORDER BY id ASC",
                )?;

                let rows = stmt.query_map(params![audit_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })?;

                for row in rows {
                    let (mod_json, st_json, mod_duration, summary, lim_json) = row?;
                    let module: ModuleId = serde_json::from_str(&mod_json)?;
                    let status: ModuleExecutionStatus = serde_json::from_str(&st_json)?;
                    let limitations: Vec<String> = serde_json::from_str(&lim_json)?;
                    let findings = findings_by_module.remove(&module).unwrap_or_default();

                    modules.push(ModuleResult {
                        module,
                        status,
                        duration_ms: mod_duration.max(0) as u64,
                        summary,
                        limitations,
                        findings,
                    });
                }
            }

            Ok(Some(AuditRun {
                id,
                started_at,
                completed_at,
                duration_ms: duration_ms.max(0) as u64,
                app_version,
                system_info,
                score,
                modules,
            }))
        })
    }

    pub fn list_audit_summaries(&self, limit: u32) -> AppResult<Vec<AuditSummary>> {
        let clamped_limit = limit.clamp(1, 500) as i64;
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, started_at, completed_at, duration_ms, os_name, hostname,
                        score, coverage_percent, critical_count, high_count,
                        medium_count, low_count, passed_count, inconclusive_count
                 FROM audit_runs
                 ORDER BY started_at DESC
                 LIMIT ?1",
            )?;

            let rows = stmt.query_map(params![clamped_limit], |row| {
                let score_opt: Option<i32> = row.get(6)?;
                let coverage: i32 = row.get(7)?;
                Ok(AuditSummary {
                    id: row.get(0)?,
                    started_at: row.get(1)?,
                    completed_at: row.get(2)?,
                    duration_ms: row.get::<_, i64>(3)?.max(0) as u64,
                    os_name: row.get(4)?,
                    hostname: row.get(5)?,
                    score: score_opt.map(|s| s.clamp(0, 100) as u8),
                    coverage_percent: coverage.clamp(0, 100) as u8,
                    critical_count: row.get(8)?,
                    high_count: row.get(9)?,
                    medium_count: row.get(10)?,
                    low_count: row.get(11)?,
                    passed_count: row.get(12)?,
                    inconclusive_count: row.get(13)?,
                })
            })?;

            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            Ok(list)
        })
    }

    pub fn delete_audit_run(&self, audit_id: &str) -> AppResult<bool> {
        if audit_id.trim().is_empty() {
            return Err(AppError::Validation("audit_id cannot be empty".to_string()));
        }
        self.with_conn(|conn| {
            let deleted = conn.execute("DELETE FROM audit_runs WHERE id = ?1", params![audit_id])?;
            Ok(deleted > 0)
        })
    }

    /// Persists a user's manual self-check selection into `findings.params_json`
    /// without altering `technical_evidence` (preserves strict read-only evidence invariant).
    pub fn save_finding_self_check(
        &self,
        audit_id: &str,
        finding_id: &str,
        option_id: &str,
    ) -> AppResult<AuditRun> {
        let now = chrono::Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let raw_params: Option<String> = conn
                .query_row(
                    "SELECT params_json FROM findings WHERE id = ?1 AND audit_id = ?2",
                    params![finding_id, audit_id],
                    |row| row.get(0),
                )
                .optional()?;

            let raw_params = raw_params.ok_or_else(|| {
                AppError::NotFound(format!(
                    "Finding {finding_id} not found in audit {audit_id}"
                ))
            })?;

            let mut params_val: serde_json::Value =
                serde_json::from_str(&raw_params).unwrap_or_else(|_| serde_json::json!({}));
            if !params_val.is_object() {
                params_val = serde_json::json!({});
            }
            if let Some(obj) = params_val.as_object_mut() {
                obj.insert(
                    "manualSelfCheck".to_string(),
                    serde_json::json!({
                        "optionId": option_id,
                        "checkedAt": now,
                    }),
                );
            }

            let updated_json = serde_json::to_string(&params_val)?;
            conn.execute(
                "UPDATE findings SET params_json = ?1 WHERE id = ?2 AND audit_id = ?3",
                params![updated_json, finding_id, audit_id],
            )?;
            Ok(())
        })?;

        self.get_audit_run(audit_id)?
            .ok_or_else(|| AppError::NotFound(format!("Audit not found: {audit_id}")))
    }

    pub fn record_report_export(&self, record: &ReportExportRecord) -> AppResult<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO report_exports (id, audit_id, format, file_path, exported_at, size_bytes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    record.id,
                    record.audit_id,
                    record.format.as_str(),
                    record.file_path,
                    record.exported_at,
                    record.size_bytes as i64,
                ],
            )?;
            Ok(())
        })
    }

    pub fn list_report_exports(&self, limit: u32) -> AppResult<Vec<ReportExportRecord>> {
        let clamped_limit = limit.clamp(1, 200) as i64;
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, audit_id, format, file_path, exported_at, size_bytes
                 FROM report_exports
                 ORDER BY exported_at DESC
                 LIMIT ?1",
            )?;

            let rows = stmt.query_map(params![clamped_limit], |row| {
                let fmt_str: String = row.get(2)?;
                let format = match fmt_str.as_str() {
                    "html" => ReportFormat::Html,
                    _ => ReportFormat::Json,
                };
                Ok(ReportExportRecord {
                    id: row.get(0)?,
                    audit_id: row.get(1)?,
                    format,
                    file_path: row.get(3)?,
                    exported_at: row.get(4)?,
                    size_bytes: row.get::<_, i64>(5)?.max(0) as u64,
                })
            })?;

            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            Ok(list)
        })
    }

    pub fn list_accepted_risks(&self) -> AppResult<Vec<AcceptedRisk>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, rule_id, component, reason, created_at
                 FROM accepted_risks
                 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(AcceptedRisk {
                    id: row.get(0)?,
                    rule_id: row.get(1)?,
                    component: row.get(2)?,
                    reason: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            Ok(list)
        })
    }

    pub fn upsert_accepted_risk(
        &self,
        rule_id: &str,
        component: &str,
        reason: &str,
    ) -> AppResult<AcceptedRisk> {
        let rule_id = rule_id.trim();
        let component = component.trim();
        let reason = reason.trim();
        if rule_id.is_empty() || rule_id.len() > 128 {
            return Err(AppError::Validation("Invalid rule_id".to_string()));
        }
        if component.len() > 256 {
            return Err(AppError::Validation("Component name is too long".to_string()));
        }
        if reason.len() > 500 {
            return Err(AppError::Validation(
                "Acceptance reason must be at most 500 characters".to_string(),
            ));
        }

        let id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO accepted_risks (id, rule_id, component, reason, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(rule_id, component) DO UPDATE SET
                    reason = excluded.reason,
                    created_at = excluded.created_at",
                params![id, rule_id, component, reason, now],
            )?;
            let saved = conn.query_row(
                "SELECT id, rule_id, component, reason, created_at
                 FROM accepted_risks
                 WHERE rule_id = ?1 AND component = ?2",
                params![rule_id, component],
                |row| {
                    Ok(AcceptedRisk {
                        id: row.get(0)?,
                        rule_id: row.get(1)?,
                        component: row.get(2)?,
                        reason: row.get(3)?,
                        created_at: row.get(4)?,
                    })
                },
            )?;
            Ok(saved)
        })
    }

    pub fn remove_accepted_risk(&self, rule_id: &str, component: &str) -> AppResult<bool> {
        let rule_id = rule_id.trim();
        let component = component.trim();
        if rule_id.is_empty() {
            return Err(AppError::Validation("rule_id cannot be empty".to_string()));
        }
        self.with_conn(|conn| {
            let deleted = conn.execute(
                "DELETE FROM accepted_risks WHERE rule_id = ?1 AND component = ?2",
                params![rule_id, component],
            )?;
            Ok(deleted > 0)
        })
    }

    /// Re-applies accepted risk metadata and recalculates score/counters for an existing
    /// audit run under the active audit profile without ever altering `technical_evidence`.
    pub fn recalculate_audit_with_context(
        &self,
        audit_id: &str,
        profile: &str,
        accepted_risks: &[AcceptedRisk],
    ) -> AppResult<Option<AuditRun>> {
        let Some(mut audit) = self.get_audit_run(audit_id)? else {
            return Ok(None);
        };

        apply_accepted_risks(&mut audit.modules, accepted_risks);
        audit.score = calculate_score_with_profile(&audit.modules, profile);
        let score_json = serde_json::to_string(&audit.score)?;

        self.with_conn(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE audit_runs
                 SET score = ?1,
                     coverage_percent = ?2,
                     critical_count = ?3,
                     high_count = ?4,
                     medium_count = ?5,
                     low_count = ?6,
                     info_count = ?7,
                     passed_count = ?8,
                     inconclusive_count = ?9,
                     score_json = ?10
                 WHERE id = ?11",
                params![
                    audit.score.score.map(i64::from),
                    i64::from(audit.score.coverage_percent),
                    i64::from(audit.score.critical_count),
                    i64::from(audit.score.high_count),
                    i64::from(audit.score.medium_count),
                    i64::from(audit.score.low_count),
                    i64::from(audit.score.info_count),
                    i64::from(audit.score.passed_count),
                    i64::from(audit.score.inconclusive_count),
                    score_json,
                    audit.id,
                ],
            )?;

            for module in &audit.modules {
                for finding in &module.findings {
                    let params_json = serde_json::to_string(&finding.params)?;
                    tx.execute(
                        "UPDATE findings SET params_json = ?1 WHERE id = ?2 AND audit_id = ?3",
                        params![params_json, finding.id, audit.id],
                    )?;
                }
            }

            tx.commit()?;
            Ok(())
        })?;

        Ok(Some(audit))
    }
}

pub fn validate_preferences(prefs: &AppPreferences) -> AppResult<()> {
    if !SUPPORTED_LANGUAGES.contains(&prefs.language.as_str()) {
        return Err(AppError::Validation(format!(
            "Unsupported language '{}'. Allowed values: {}",
            prefs.language,
            SUPPORTED_LANGUAGES.join(", ")
        )));
    }
    if !(1..=3650).contains(&prefs.history_retention_days) {
        return Err(AppError::Validation(
            "history_retention_days must be between 1 and 3650".to_string(),
        ));
    }
    if !SUPPORTED_THEME_CONCEPTS.contains(&prefs.theme_concept.as_str()) {
        return Err(AppError::Validation(format!(
            "Unsupported theme_concept '{}'. Allowed values: {}",
            prefs.theme_concept,
            SUPPORTED_THEME_CONCEPTS.join(", ")
        )));
    }
    if !SUPPORTED_THEME_MODES.contains(&prefs.theme_mode.as_str()) {
        return Err(AppError::Validation(format!(
            "Unsupported theme_mode '{}'. Allowed values: {}",
            prefs.theme_mode,
            SUPPORTED_THEME_MODES.join(", ")
        )));
    }
    if !SUPPORTED_UI_SCALES.contains(&prefs.ui_scale.as_str()) {
        return Err(AppError::Validation(format!(
            "Unsupported ui_scale '{}'. Allowed values: {}",
            prefs.ui_scale,
            SUPPORTED_UI_SCALES.join(", ")
        )));
    }
    if !SUPPORTED_AUDIT_PROFILES.contains(&prefs.audit_profile.as_str()) {
        return Err(AppError::Validation(format!(
            "Unsupported audit_profile '{}'. Allowed values: {}",
            prefs.audit_profile,
            SUPPORTED_AUDIT_PROFILES.join(", ")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn test_db() -> (TempDir, Database) {
        let dir = TempDir::new().expect("create temp dir");
        let path = dir.path().join("sentinel.db");
        let db = Database::open(path).expect("open test db");
        (dir, db)
    }

    #[test]
    fn defaults_to_english_preferences() {
        let (_dir, db) = test_db();
        let prefs = db.get_preferences().expect("read default preferences");
        assert_eq!(prefs.language, "en");
        assert!(!prefs.auto_expand_evidence);
        assert_eq!(prefs.history_retention_days, 90);
        assert_eq!(prefs.ui_scale, "standard");
    }

    #[test]
    fn persists_and_reloads_preferences() {
        let (_dir, db) = test_db();
        let updated = AppPreferences {
            language: "ru".to_string(),
            auto_expand_evidence: true,
            history_retention_days: 180,
            auto_check_updates: true,
            theme_concept: "arctic-neutral".to_string(),
            theme_mode: "light".to_string(),
            ui_scale: "comfortable".to_string(),
            audit_profile: "developer".to_string(),
        };

        db.update_preferences(&updated)
            .expect("update preferences");
        let reloaded = db.get_preferences().expect("reload preferences");
        assert_eq!(reloaded, updated);
    }

    #[test]
    fn persists_and_validates_ui_scale_preferences() {
        let (_dir, db) = test_db();

        for scale in SUPPORTED_UI_SCALES {
            let next = AppPreferences {
                ui_scale: (*scale).to_string(),
                ..AppPreferences::default()
            };
            db.update_preferences(&next)
                .expect("valid ui_scale should persist");
            let reloaded = db.get_preferences().expect("reload preferences");
            assert_eq!(reloaded.ui_scale, *scale);
        }

        let bad_scale = AppPreferences {
            ui_scale: "huge".to_string(),
            ..AppPreferences::default()
        };
        assert!(db.update_preferences(&bad_scale).is_err());

        // Legacy JSON payloads without uiScale must deserialize cleanly to "standard"
        let legacy: AppPreferences = serde_json::from_str(
            r#"{"language":"en","autoExpandEvidence":false,"historyRetentionDays":90}"#,
        )
        .expect("legacy preferences deserialize");
        assert_eq!(legacy.ui_scale, "standard");
    }

    #[test]
    fn rejects_invalid_theme_preferences() {
        let (_dir, db) = test_db();
        let bad_concept = AppPreferences {
            theme_concept: "neon-purple".to_string(),
            ..AppPreferences::default()
        };
        assert!(db.update_preferences(&bad_concept).is_err());

        let bad_mode = AppPreferences {
            theme_mode: "sepia".to_string(),
            ..AppPreferences::default()
        };
        assert!(db.update_preferences(&bad_mode).is_err());
    }

    #[test]
    fn rejects_invalid_language_and_retention() {
        let (_dir, db) = test_db();
        let bad_lang = AppPreferences {
            language: "xx".to_string(),
            ..AppPreferences::default()
        };
        assert!(db.update_preferences(&bad_lang).is_err());

        let bad_retention = AppPreferences {
            history_retention_days: 0,
            ..AppPreferences::default()
        };
        assert!(db.update_preferences(&bad_retention).is_err());
    }

    #[test]
    fn reports_accurate_storage_stats_and_migrations() {
        let (_dir, db) = test_db();
        let stats = db.get_storage_stats().expect("storage stats");
        assert_eq!(stats.schema_version, LATEST_SCHEMA_VERSION);
        assert_eq!(stats.audit_runs_count, 0);
        assert_eq!(stats.exported_reports_count, 0);
        assert!(stats.database_size_bytes > 0);
    }

    #[test]
    fn saves_reads_lists_and_deletes_audit_runs() {
        let (_dir, db) = test_db();
        let audit = AuditRun {
            id: "audit-1".to_string(),
            started_at: "2026-12-22T12:00:00Z".to_string(),
            completed_at: "2026-12-22T12:00:02Z".to_string(),
            duration_ms: 1500,
            app_version: "0.1.0".to_string(),
            system_info: SystemInfo {
                os_family: "linux".to_string(),
                os_name: "Ubuntu 26.04.1 LTS".to_string(),
                os_version: "26.04".to_string(),
                kernel_version: "7.0.0".to_string(),
                architecture: "x86_64".to_string(),
                hostname: "test-host".to_string(),
                current_user: "tester".to_string(),
                is_privileged: false,
                supported_for_audit: true,
            },
            score: ScoreBreakdown {
                score: Some(85),
                max_score: 100,
                coverage_percent: 90,
                critical_count: 0,
                high_count: 1,
                medium_count: 0,
                low_count: 0,
                info_count: 0,
                passed_count: 1,
                inconclusive_count: 0,
                accepted_count: 0,
            },
            modules: vec![ModuleResult {
                module: ModuleId::Firewall,
                status: ModuleExecutionStatus::Completed,
                duration_ms: 20,
                summary: "UFW disabled".to_string(),
                limitations: vec![],
                findings: vec![Finding {
                    id: "finding-1".to_string(),
                    rule_id: "FIREWALL_UFW_DISABLED".to_string(),
                    module: ModuleId::Firewall,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "UFW disabled".to_string(),
                    description: "UFW is disabled".to_string(),
                    technical_evidence: "ENABLED=no".to_string(),
                    potential_impact: "Exposed ports".to_string(),
                    recommended_action: "Enable UFW".to_string(),
                    component: "ufw".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                }],
            }],
        };

        db.save_audit_run(&audit).expect("save audit");
        let loaded = db
            .get_latest_audit_run()
            .expect("get latest")
            .expect("should exist");
        assert_eq!(loaded.id, "audit-1");
        assert_eq!(loaded.modules.len(), 1);
        assert_eq!(loaded.modules[0].findings.len(), 1);
        assert_eq!(loaded.modules[0].findings[0].rule_id, "FIREWALL_UFW_DISABLED");

        let summaries = db.list_audit_summaries(20).expect("list summaries");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].score, Some(85));

        assert!(db.delete_audit_run("audit-1").expect("delete"));
        assert!(db.get_latest_audit_run().expect("latest after delete").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn sets_restrictive_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, db) = test_db();
        let mode = fs::metadata(db.path())
            .expect("db metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn persists_audit_profile_and_accepted_risks_with_recalculation() {
        let (_dir, db) = test_db();
        let mut prefs = db.get_preferences().expect("prefs");
        assert_eq!(prefs.audit_profile, "home");

        prefs.audit_profile = "public_wifi".to_string();
        db.update_preferences(&prefs).expect("save profile");
        assert_eq!(db.get_preferences().expect("reload").audit_profile, "public_wifi");

        let mut bad_prefs = prefs.clone();
        bad_prefs.audit_profile = "invalid_profile".to_string();
        assert!(db.update_preferences(&bad_prefs).is_err());

        let saved = db
            .upsert_accepted_risk("FIREWALL_UFW_DISABLED", "ufw", "Lab test VM")
            .expect("upsert risk");
        assert_eq!(saved.rule_id, "FIREWALL_UFW_DISABLED");
        assert_eq!(saved.reason, "Lab test VM");
        assert_eq!(db.list_accepted_risks().expect("list risks").len(), 1);

        assert!(db
            .remove_accepted_risk("FIREWALL_UFW_DISABLED", "ufw")
            .expect("remove risk"));
        assert!(db.list_accepted_risks().expect("list empty").is_empty());
    }
}
