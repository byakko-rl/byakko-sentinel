pub mod diff;
pub mod html_exporter;
pub mod json_exporter;

use crate::error::{AppError, AppResult};
use crate::models::{AuditRun, ReportExportRecord, ReportFormat};
use std::fs;
use std::path::Path;
use uuid::Uuid;

/// Renders a formatted JSON or standalone HTML report string in memory.
pub fn render_report_content(audit: &AuditRun, format: ReportFormat) -> AppResult<String> {
    match format {
        ReportFormat::Json => json_exporter::render_json_report(audit),
        ReportFormat::Html => Ok(html_exporter::render_html_report(audit)),
    }
}

/// Writes pre-rendered JSON or standalone HTML report content to a destination path
/// with restrictive permissions (0600 on Unix) and returns export metadata.
pub fn write_rendered_content_to_file(
    audit_id: &str,
    format: ReportFormat,
    destination: &Path,
    content: &str,
) -> AppResult<ReportExportRecord> {
    if destination.as_os_str().is_empty() {
        return Err(AppError::Validation(
            "Destination file path cannot be empty".to_string(),
        ));
    }
    if destination.is_dir() {
        return Err(AppError::Validation(
            "Destination path points to a directory, expected a file path".to_string(),
        ));
    }

    if let Some(parent) = destination.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(AppError::Validation(format!(
                "Destination parent directory does not exist: {}",
                parent.display()
            )));
        }
    }

    fs::write(destination, content.as_bytes())?;
    set_report_permissions(destination);

    let size_bytes = content.len() as u64;
    Ok(ReportExportRecord {
        id: Uuid::new_v4().to_string(),
        audit_id: audit_id.to_string(),
        format,
        file_path: destination.display().to_string(),
        exported_at: chrono::Utc::now().to_rfc3339(),
        size_bytes,
    })
}

/// Writes a formatted JSON or standalone HTML report to a user-selected path
/// with restrictive permissions (0600 on Unix) and returns export metadata.
pub fn write_report_to_file(
    audit: &AuditRun,
    format: ReportFormat,
    destination: &Path,
) -> AppResult<ReportExportRecord> {
    let content = render_report_content(audit, format)?;
    write_rendered_content_to_file(&audit.id, format, destination, &content)
}

#[cfg(unix)]
fn set_report_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_report_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ScoreBreakdown, SystemInfo};
    use tempfile::TempDir;

    fn minimal_audit() -> AuditRun {
        AuditRun {
            id: "audit-file-1".to_string(),
            started_at: "2026-12-22T12:00:00Z".to_string(),
            completed_at: "2026-12-22T12:00:01Z".to_string(),
            duration_ms: 100,
            app_version: "0.1.0".to_string(),
            system_info: SystemInfo {
                os_family: "linux".to_string(),
                os_name: "Ubuntu 26.04.1 LTS".to_string(),
                os_version: "26.04".to_string(),
                kernel_version: "7.0.0".to_string(),
                architecture: "x86_64".to_string(),
                hostname: "host".to_string(),
                current_user: "user".to_string(),
                is_privileged: false,
                supported_for_audit: true,
            },
            score: ScoreBreakdown {
                score: Some(90),
                max_score: 100,
                coverage_percent: 100,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 1,
                info_count: 0,
                passed_count: 5,
                inconclusive_count: 0,
                accepted_count: 0,
            },
            modules: vec![],
        }
    }

    #[test]
    fn writes_json_and_html_reports_with_restrictive_permissions() {
        let dir = TempDir::new().expect("temp dir");
        let audit = minimal_audit();

        let json_path = dir.path().join("report.json");
        let json_rec =
            write_report_to_file(&audit, ReportFormat::Json, &json_path).expect("write json");
        assert!(json_rec.size_bytes > 50);
        assert!(json_path.is_file());

        let html_path = dir.path().join("report.html");
        let html_rec =
            write_report_to_file(&audit, ReportFormat::Html, &html_path).expect("write html");
        assert!(html_rec.size_bytes > 500);
        assert!(html_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&html_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn writes_rendered_localized_report_with_restrictive_permissions() {
        let dir = TempDir::new().expect("temp dir");
        let html_ru = "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"UTF-8\"></head><body>Отчёт аудита</body></html>";
        let html_path = dir.path().join("localized-ru.html");

        let rec = write_rendered_content_to_file(
            "audit-localized-1",
            ReportFormat::Html,
            &html_path,
            html_ru,
        )
        .expect("write rendered html");

        assert_eq!(rec.audit_id, "audit-localized-1");
        assert_eq!(rec.size_bytes, html_ru.len() as u64);
        assert_eq!(fs::read_to_string(&html_path).expect("read"), html_ru);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&html_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
