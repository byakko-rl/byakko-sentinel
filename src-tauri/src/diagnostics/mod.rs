#[cfg(unix)]
use crate::error::AppError;
use crate::error::AppResult;
use crate::platform::detect_basic_system_info;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const LOG_FILE_NAME: &str = "diagnostics.log";
const MAX_LOG_BYTES: u64 = 512 * 1024; // 512 KiB
const TRIM_KEEP_BYTES: usize = 256 * 1024; // keep newest 256 KiB on rotation
const MAX_MESSAGE_CHARS: usize = 1000;

static LOG_DIR: OnceLock<PathBuf> = OnceLock::new();
static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Initializes the local diagnostics logger inside the application's private data directory.
pub fn init(app_data_dir: PathBuf) {
    let _ = fs::create_dir_all(&app_data_dir);
    let _ = LOG_DIR.set(app_data_dir);
    let sys = detect_basic_system_info();
    log_info(
        "app",
        &format!(
            "Byakko Sentinel v{} started on {} ({}, {}, privileged={})",
            env!("CARGO_PKG_VERSION"),
            sys.os_name,
            sys.os_family,
            sys.architecture,
            sys.is_privileged
        ),
    );
}

pub fn log_file_path() -> Option<PathBuf> {
    LOG_DIR.get().map(|dir| dir.join(LOG_FILE_NAME))
}

pub fn log_info(tag: &str, message: &str) {
    append_event("INFO", tag, message);
}

pub fn log_warn(tag: &str, message: &str) {
    append_event("WARN", tag, message);
}

pub fn log_error(tag: &str, message: &str) {
    append_event("ERROR", tag, message);
}

/// Appends a single sanitized, bounded line to the local ring-buffered diagnostics log.
/// Never fails the caller — logging must never interrupt an audit or UI action.
pub fn append_event(level: &str, tag: &str, message: &str) {
    let Some(path) = log_file_path() else {
        return;
    };
    let line = format_log_line(level, tag, message);
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = append_line_to_path(&path, &line, MAX_LOG_BYTES, TRIM_KEEP_BYTES);
}

/// Builds a self-contained plain-text diagnostic report with system metadata header + log entries.
pub fn read_diagnostics_bundle() -> AppResult<String> {
    let sys = detect_basic_system_info();
    let now = chrono::Utc::now().to_rfc3339();
    let mut out = String::new();
    out.push_str("================================================================================\n");
    out.push_str("BYAKKO SENTINEL — LOCAL DIAGNOSTICS LOG\n");
    out.push_str("================================================================================\n");
    out.push_str(&format!("App Version:  {}\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!("Generated At: {}\n", now));
    out.push_str(&format!(
        "OS / Arch:    {} ({} {}, {})\n",
        sys.os_name, sys.os_family, sys.os_version, sys.architecture
    ));
    out.push_str(&format!("Kernel:       {}\n", sys.kernel_version));
    out.push_str(&format!("Privileged:   {}\n", sys.is_privileged));
    out.push_str("Privacy:      Local-first log. Review before sharing.\n");
    out.push_str("================================================================================\n\n");

    let body = {
        let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        match log_file_path() {
            Some(path) if path.exists() => fs::read_to_string(&path).unwrap_or_default(),
            _ => String::new(),
        }
    };

    if body.trim().is_empty() {
        out.push_str("(No diagnostic events recorded yet.)\n");
    } else {
        out.push_str(&body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
    }

    Ok(out)
}

/// Writes the full diagnostic bundle to `destination_path` with restrictive permissions (0600 on Unix).
pub fn export_diagnostics_log(destination_path: &Path) -> AppResult<(String, u64)> {
    let content = read_diagnostics_bundle()?;
    if let Some(parent) = destination_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(destination_path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    set_restrictive_permissions(destination_path)?;

    let size_bytes = fs::metadata(destination_path)?.len();
    Ok((destination_path.display().to_string(), size_bytes))
}

/// Clears the local diagnostics log file while keeping the file private (0600 on Unix).
pub fn clear_diagnostics_log() -> AppResult<()> {
    let Some(path) = log_file_path() else {
        return Ok(());
    };
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if path.exists() {
        fs::write(&path, b"")?;
        set_restrictive_permissions(&path)?;
    }
    Ok(())
}

pub(crate) fn format_log_line(level: &str, tag: &str, message: &str) -> String {
    let clean_level = match level.trim().to_ascii_uppercase().as_str() {
        "ERROR" => "ERROR",
        "WARN" | "WARNING" => "WARN",
        _ => "INFO",
    };
    let clean_tag: String = tag
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(32)
        .collect();
    let final_tag = if clean_tag.is_empty() {
        "app"
    } else {
        &clean_tag
    };

    let sanitized: String = message
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            other => other,
        })
        .take(MAX_MESSAGE_CHARS)
        .collect();
    let trimmed = sanitized.trim();
    let suffix = if message.chars().count() > MAX_MESSAGE_CHARS {
        " [truncated]"
    } else {
        ""
    };

    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    format!("[{ts}] [{clean_level}] [{final_tag}] {trimmed}{suffix}\n")
}

fn append_line_to_path(
    path: &Path,
    line: &str,
    max_bytes: u64,
    keep_bytes: usize,
) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    if let Ok(meta) = fs::metadata(path) {
        if meta.len().saturating_add(line.len() as u64) > max_bytes {
            trim_log_file(path, keep_bytes)?;
        }
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    set_restrictive_permissions(path)?;
    Ok(())
}

fn trim_log_file(path: &Path, keep_bytes: usize) -> AppResult<()> {
    let data = fs::read(path)?;
    if data.len() <= keep_bytes {
        return Ok(());
    }
    let slice = &data[data.len() - keep_bytes..];
    // Align to the next newline so we never leave a broken UTF-8 or partial line
    let start_idx = slice
        .iter()
        .position(|&b| b == b'\n')
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let kept = &slice[start_idx..];
    fs::write(path, kept)?;
    set_restrictive_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn set_restrictive_permissions(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(AppError::Io)
}

#[cfg(not(unix))]
fn set_restrictive_permissions(_path: &Path) -> AppResult<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_control_chars_and_truncates_long_messages() {
        let long = "a".repeat(MAX_MESSAGE_CHARS + 50);
        let line = format_log_line("error", "uac/win!", &format!("line1\nline2\t{long}"));
        assert!(line.contains("[ERROR]"));
        assert!(line.contains("[uacwin]"));
        assert!(line.contains("[truncated]"));
        assert_eq!(line.matches('\n').count(), 1);
    }

    #[test]
    fn trims_log_file_when_exceeding_max_bytes() {
        let dir = std::env::temp_dir().join(format!("byakko-diag-test-{}", uuid::Uuid::new_v4()));
        let path = dir.join("diagnostics.log");
        for i in 0..40 {
            let line = format!("[2026-12-29T00:00:00Z] [INFO] [test] event-{i:02}\n");
            append_line_to_path(&path, &line, 512, 256).expect("append should succeed");
        }
        let content = fs::read_to_string(&path).expect("read should succeed");
        assert!(content.len() <= 512);
        assert!(content.contains("event-39"));
        let _ = fs::remove_dir_all(&dir);
    }
}
