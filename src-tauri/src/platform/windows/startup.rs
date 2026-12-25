use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::parse_reg_query_line;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use uuid::Uuid;

pub struct StartupAudit;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StartupEntry {
    pub source: String,
    pub name: String,
    pub command: String,
}

impl AuditCheck for StartupAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Startup
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let limitations = Vec::new();

        let mut entries = collect_registry_run_entries();
        entries.extend(collect_startup_folder_entries());

        let unusual: Vec<&StartupEntry> = entries
            .iter()
            .filter(|e| is_unusual_startup_command(&e.command))
            .collect();

        if !unusual.is_empty() {
            let evidence = unusual
                .iter()
                .map(|e| format!("[{}] {} -> {}", e.source, e.name, e.command))
                .collect::<Vec<_>>()
                .join("\n");

            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_STARTUP_UNUSUAL_PATH".to_string(),
                module: ModuleId::Startup,
                severity: Severity::Medium,
                status: FindingStatus::Warn,
                title: format!(
                    "{} startup entry(ies) execute from temporary or unusual locations",
                    unusual.len()
                ),
                description: "One or more Windows startup items invoke binaries or scripts from Temp/Public directories or encoded script launchers. This is not proof of malware, but warrants manual review.".to_string(),
                technical_evidence: evidence,
                potential_impact: "Startup entries running from world-writable or temporary directories can indicate unwanted background software or persistence mechanisms.".to_string(),
                recommended_action: "Review the listed entries in Task Manager -> Startup apps or Autoruns and remove any unrecognized items.".to_string(),
                component: "startup".to_string(),
                requires_elevation: false,
                params: json!({ "count": unusual.len() }),
            });
        }

        if entries.len() > 15 {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                rule_id: "WIN_STARTUP_HIGH_COUNT".to_string(),
                module: ModuleId::Startup,
                severity: Severity::Low,
                status: FindingStatus::Warn,
                title: format!(
                    "High number of Windows startup entries detected ({})",
                    entries.len()
                ),
                description: "A large number of programs are configured to launch automatically at Windows sign-in.".to_string(),
                technical_evidence: entries
                    .iter()
                    .take(30)
                    .map(|e| format!("[{}] {} -> {}", e.source, e.name, e.command))
                    .collect::<Vec<_>>()
                    .join("\n"),
                potential_impact: "Increases background attack surface and makes unexpected persistence harder to notice.".to_string(),
                recommended_action: "Audit Task Manager -> Startup apps and disable applications you do not need on sign-in.".to_string(),
                component: "startup".to_string(),
                requires_elevation: false,
                params: json!({ "count": entries.len() }),
            });
        }

        let inventory_evidence = if entries.is_empty() {
            "No Registry Run or Startup folder entries found.".to_string()
        } else {
            entries
                .iter()
                .take(40)
                .map(|e| format!("[{}] {} -> {}", e.source, e.name, e.command))
                .collect::<Vec<_>>()
                .join("\n")
        };

        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "WIN_STARTUP_INVENTORY".to_string(),
            module: ModuleId::Startup,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!("{} Windows startup entry(ies) inventoried", entries.len()),
            description: "Read-only inventory of HKCU/HKLM Run registry keys and Startup folders.".to_string(),
            technical_evidence: inventory_evidence,
            potential_impact: "Provides transparent visibility into programs launching automatically on Windows.".to_string(),
            recommended_action: "Periodically review startup items and disable unneeded entries.".to_string(),
            component: "startup".to_string(),
            requires_elevation: false,
            params: json!({ "count": entries.len() }),
        });

        let summary = format!(
            "Inspected {} Windows startup entry(ies). {} finding(s) recorded.",
            entries.len(),
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Startup,
            status: ModuleExecutionStatus::Completed,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

fn collect_registry_run_entries() -> Vec<StartupEntry> {
    let keys = [
        ("HKCU\\Run", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU\\RunOnce", r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM\\Run", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (
            "HKLM\\WOW6432\\Run",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
    ];

    let mut entries = Vec::new();
    for (label, key) in keys {
        if let Ok(out) = run_readonly_command(AllowedBinary::WinReg, &["query", key]) {
            if out.success() {
                entries.extend(parse_run_key_output(label, &out.stdout));
            }
        }
    }
    entries
}

pub(crate) fn parse_run_key_output(source: &str, output: &str) -> Vec<StartupEntry> {
    let mut list = Vec::new();
    for line in output.lines() {
        let Some((name, _rtype, val)) = parse_reg_query_line(line) else {
            continue;
        };
        if name == "(Default)" && val.eq_ignore_ascii_case("(value not set)") {
            continue;
        }
        list.push(StartupEntry {
            source: source.to_string(),
            name: name.to_string(),
            command: val.to_string(),
        });
    }
    list
}

fn collect_startup_folder_entries() -> Vec<StartupEntry> {
    let mut dirs: Vec<(&str, PathBuf)> = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        dirs.push((
            "User Startup Folder",
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        ));
    }
    if let Some(progdata) = std::env::var_os("ProgramData") {
        dirs.push((
            "All Users Startup Folder",
            PathBuf::from(progdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        ));
    }

    let mut entries = Vec::new();
    for (label, dir) in dirs {
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        for item in read_dir.flatten() {
            let file_name = item.file_name().to_string_lossy().into_owned();
            if file_name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            entries.push(StartupEntry {
                source: label.to_string(),
                name: file_name,
                command: item.path().display().to_string(),
            });
        }
    }
    entries
}

pub(crate) fn is_unusual_startup_command(command: &str) -> bool {
    let lower = command.to_lowercase();
    let suspicious_patterns = [
        r"\appdata\local\temp\",
        r"\windows\temp\",
        r"\users\public\",
        "powershell -enc",
        "powershell.exe -enc",
        "-encodedcommand",
        "mshta ",
        "mshta.exe",
        "certutil ",
        "curl ",
        "bitsadmin",
    ];
    suspicious_patterns.iter().any(|p| lower.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_registry_run_key_and_detects_unusual_paths() {
        let sample = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
    OneDrive    REG_SZ    "C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background
    TempHelper    REG_SZ    "C:\Users\alice\AppData\Local\Temp\helper.exe"
"#;
        let entries = parse_run_key_output("HKCU\\Run", sample);
        assert_eq!(entries.len(), 2);
        assert!(!is_unusual_startup_command(&entries[0].command));
        assert!(is_unusual_startup_command(&entries[1].command));
    }
}
