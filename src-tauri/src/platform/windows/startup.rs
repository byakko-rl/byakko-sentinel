use crate::engine::command_runner::{
    run_readonly_command, run_readonly_powershell, AllowedBinary,
};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::parse_reg_query_line;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub struct StartupAudit;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StartupEntry {
    pub source: String,
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScheduledTaskEntry {
    pub task_name: String,
    pub status: String,
    pub command: String,
    pub enabled: bool,
}

impl AuditCheck for StartupAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Startup
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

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

        // 2. Scheduled Tasks outside \Microsoft\Windows\* (read-only)
        let custom_tasks_count = match collect_custom_scheduled_tasks() {
            Some(tasks) => {
                let active_tasks: Vec<&ScheduledTaskEntry> =
                    tasks.iter().filter(|t| t.enabled).collect();
                let suspicious_tasks: Vec<&ScheduledTaskEntry> = active_tasks
                    .iter()
                    .copied()
                    .filter(|t| is_suspicious_scheduled_task_command(&t.command))
                    .collect();

                if !suspicious_tasks.is_empty() {
                    let evidence = suspicious_tasks
                        .iter()
                        .take(30)
                        .map(|t| format!("{} [{}] -> {}", t.task_name, t.status, t.command))
                        .collect::<Vec<_>>()
                        .join("\n");

                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_STARTUP_SCHEDULED_TASK_SUSPICIOUS".to_string(),
                        module: ModuleId::Startup,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: format!(
                            "{} custom scheduled task(s) run from temporary, user-writable, or encoded locations",
                            suspicious_tasks.len()
                        ),
                        description: "One or more enabled Windows Scheduled Tasks outside `\\Microsoft\\Windows\\*` execute scripts or binaries from Temp, Downloads, Public, AppData, or encoded PowerShell commands.".to_string(),
                        technical_evidence: evidence,
                        potential_impact: "Scheduled tasks invoking scripts from user-writable folders or encoded commands are a common persistence mechanism for unwanted software.".to_string(),
                        recommended_action: "Inspect the listed tasks in Task Scheduler (`taskschd.msc`) and disable or remove any unrecognized entries.".to_string(),
                        component: "scheduled-tasks".to_string(),
                        requires_elevation: false,
                        params: json!({ "count": suspicious_tasks.len() }),
                    });
                }

                let task_evidence = if active_tasks.is_empty() {
                    "No enabled custom scheduled tasks found outside \\Microsoft\\Windows\\*."
                        .to_string()
                } else {
                    active_tasks
                        .iter()
                        .take(40)
                        .map(|t| format!("{} [{}] -> {}", t.task_name, t.status, t.command))
                        .collect::<Vec<_>>()
                        .join("\n")
                };

                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_STARTUP_SCHEDULED_TASKS_INVENTORY".to_string(),
                    module: ModuleId::Startup,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: format!(
                        "{} enabled custom scheduled task(s) outside \\Microsoft\\Windows\\*",
                        active_tasks.len()
                    ),
                    description: "Read-only inventory of enabled Windows Scheduled Tasks outside built-in `\\Microsoft\\Windows\\*` folders.".to_string(),
                    technical_evidence: task_evidence,
                    potential_impact: "Provides visibility into third-party and user-created scheduled tasks that run automatically.".to_string(),
                    recommended_action: "Periodically review custom scheduled tasks in Task Scheduler (`taskschd.msc`).".to_string(),
                    component: "scheduled-tasks".to_string(),
                    requires_elevation: false,
                    params: json!({ "count": active_tasks.len() }),
                });

                active_tasks.len()
            }
            None => {
                limitations.push(
                    "Could not query Windows Scheduled Tasks via `schtasks` or `Get-ScheduledTask`."
                        .to_string(),
                );
                0
            }
        };

        let summary = format!(
            "Inspected {} Windows startup entry(ies) and {} custom scheduled task(s). {} finding(s) recorded.",
            entries.len(),
            custom_tasks_count,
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

fn collect_custom_scheduled_tasks() -> Option<Vec<ScheduledTaskEntry>> {
    // Primary: `schtasks /query /fo CSV /v` (fast, read-only, uses AllowedBinary::WinSchtasks)
    if let Ok(out) = run_readonly_command(
        AllowedBinary::WinSchtasks,
        &["/query", "/fo", "CSV", "/v"],
    ) {
        if out.success() && !out.stdout.trim().is_empty() {
            return Some(parse_schtasks_csv_output(&out.stdout));
        }
    }

    // Fallback: PowerShell Get-ScheduledTask (locale-independent JSON)
    crate::diagnostics::log_info(
        "win-startup",
        "schtasks /query unavailable or empty; falling back to Get-ScheduledTask",
    );
    let ps_script = "Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\Windows\\*' } | ForEach-Object { $acts = ($_.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() }) -join '; '; [PSCustomObject]@{ TaskName = ($_.TaskPath + $_.TaskName); State = $_.State.ToString(); Command = $acts } } | ConvertTo-Json -Compress";
    let out = run_readonly_powershell(ps_script, Duration::from_secs(12)).ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_scheduled_tasks_powershell_json(&out.stdout))
}

pub(crate) fn is_builtin_windows_task(task_name: &str) -> bool {
    let normalized = task_name.trim().replace('/', "\\").to_lowercase();
    normalized.starts_with(r"\microsoft\windows\")
        || normalized.starts_with(r"microsoft\windows\")
}

fn is_disabled_task_status(status: &str) -> bool {
    let lower = status.trim().to_lowercase();
    lower == "disabled" || lower == "отключено" || lower == "отключена"
}

/// Parses RFC-4180 CSV output from `schtasks /query /fo CSV /v`, handling:
/// - localized column headers (EN + RU + positional fallback `[1]`, `[3]`, `[8]`)
/// - repeated header rows emitted between folders
/// - filtering out built-in `\Microsoft\Windows\*` tasks
pub(crate) fn parse_schtasks_csv_output(output: &str) -> Vec<ScheduledTaskEntry> {
    let mut name_idx: usize = 1;
    let mut status_idx: usize = 3;
    let mut cmd_idx: usize = 8;
    let mut header_seen = false;
    let mut seen_names = std::collections::BTreeSet::new();
    let mut tasks = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }
        let cols = parse_csv_row(line);
        if cols.len() < 4 {
            continue;
        }

        // Detect header row (initial or repeated between task folders)
        if is_schtasks_header_row(&cols) {
            if !header_seen {
                for (i, col) in cols.iter().enumerate() {
                    let c = col.trim().to_lowercase();
                    if c == "taskname" || c == "имя задачи" {
                        name_idx = i;
                    } else if c == "status" || c == "состояние" {
                        status_idx = i;
                    } else if c == "task to run" || c == "задача для выполнения" {
                        cmd_idx = i;
                    }
                }
                header_seen = true;
            }
            continue;
        }

        let Some(task_name) = cols.get(name_idx).map(|s| s.trim()) else {
            continue;
        };
        if task_name.is_empty() || !task_name.starts_with('\\') {
            continue;
        }
        if is_builtin_windows_task(task_name) {
            continue;
        }

        let status = cols
            .get(status_idx)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let command = cols
            .get(cmd_idx)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        if command.is_empty() || command.eq_ignore_ascii_case("n/a") || command == "Н/Д" {
            continue;
        }

        let dedup_key = format!("{}|{}", task_name.to_lowercase(), command.to_lowercase());
        if !seen_names.insert(dedup_key) {
            continue;
        }

        let enabled = !is_disabled_task_status(&status);
        tasks.push(ScheduledTaskEntry {
            task_name: task_name.to_string(),
            status,
            command,
            enabled,
        });
    }

    tasks
}

fn is_schtasks_header_row(cols: &[String]) -> bool {
    let first = cols.first().map(|s| s.trim().to_lowercase()).unwrap_or_default();
    let second = cols.get(1).map(|s| s.trim().to_lowercase()).unwrap_or_default();
    first == "hostname"
        || first == "имя узла"
        || second == "taskname"
        || second == "имя задачи"
}

fn parse_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        current.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    in_quotes = true;
                }
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

pub(crate) fn parse_scheduled_tasks_powershell_json(json_str: &str) -> Vec<ScheduledTaskEntry> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    let mut tasks = Vec::new();
    for item in items {
        let Some(task_name) = item
            .get("TaskName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if is_builtin_windows_task(task_name) {
            continue;
        }
        let command = item
            .get("Command")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if command.is_empty() {
            continue;
        }
        let status = item
            .get("State")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("Ready")
            .to_string();
        let enabled = !is_disabled_task_status(&status);
        tasks.push(ScheduledTaskEntry {
            task_name: task_name.to_string(),
            status,
            command,
            enabled,
        });
    }
    tasks
}

pub(crate) fn is_suspicious_scheduled_task_command(command: &str) -> bool {
    if is_unusual_startup_command(command) {
        return true;
    }
    let lower = command.to_lowercase();
    let task_patterns = [
        "%temp%",
        "%tmp%",
        "%appdata%",
        "%public%",
        r"\appdata\roaming\",
        r"\downloads\",
        "pwsh -enc",
        "pwsh.exe -enc",
        "wscript ",
        "wscript.exe",
        "cscript ",
        "cscript.exe",
        "regsvr32 ",
        "regsvr32.exe",
    ];
    if task_patterns.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Scripts launched from AppData\Local or %LOCALAPPDATA%
    let in_local_appdata = lower.contains(r"\appdata\local\") || lower.contains("%localappdata%");
    let script_ext = [".ps1", ".vbs", ".js", ".jse", ".bat", ".cmd", ".hta"]
        .iter()
        .any(|ext| lower.contains(ext));
    in_local_appdata && script_ext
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

    #[test]
    fn parses_schtasks_csv_filters_builtin_and_flags_suspicious() {
        let sample = r#""HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run"
"WORKSTATION","\Microsoft\Windows\Defrag\ScheduledDefrag","N/A","Ready","Interactive","N/A","0","Microsoft","%windir%\system32\defrag.exe -c"
"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run"
"WORKSTATION","\GoogleUpdateTaskMachineCore","N/A","Ready","Interactive","N/A","0","Google","C:\Program Files (x86)\Google\Update\GoogleUpdate.exe /c"
"WORKSTATION","\UserSync","N/A","Ready","Interactive","N/A","0","alice","powershell.exe -enc SQBFAFgA"
"WORKSTATION","\TempDropper","N/A","Ready","Interactive","N/A","0","alice","""%TEMP%\updater.exe"" /silent"
"WORKSTATION","\DownloadsScript","N/A","Ready","Interactive","N/A","0","alice","C:\Users\alice\Downloads\run.bat"
"WORKSTATION","\OldDisabledTask","N/A","Disabled","Interactive","N/A","0","alice","C:\Users\Public\legacy.exe"
"#;
        let tasks = parse_schtasks_csv_output(sample);
        // \Microsoft\Windows\* must be excluded
        assert_eq!(tasks.len(), 5);
        assert!(tasks.iter().all(|t| !t.task_name.starts_with(r"\Microsoft\Windows\")));

        let active: Vec<&ScheduledTaskEntry> = tasks.iter().filter(|t| t.enabled).collect();
        assert_eq!(active.len(), 4);

        let suspicious: Vec<&ScheduledTaskEntry> = active
            .iter()
            .copied()
            .filter(|t| is_suspicious_scheduled_task_command(&t.command))
            .collect();
        assert_eq!(suspicious.len(), 3);
        assert_eq!(suspicious[0].task_name, r"\UserSync");
        assert_eq!(suspicious[1].task_name, r"\TempDropper");
        assert_eq!(suspicious[2].task_name, r"\DownloadsScript");
    }

    #[test]
    fn parses_schtasks_csv_russian_headers_and_powershell_json() {
        let ru_sample = r#""Имя узла","Имя задачи","Время следующего запуска","Состояние","Режим входа","Время последнего запуска","Последний результат","Автор","Задача для выполнения"
"PC","\Microsoft\Windows\UpdateOrchestrator\Schedule Scan","Н/Д","Готово","Интерактивный","Н/Д","0","Microsoft","%systemroot%\system32\usoclient.exe"
"PC","\AppDataUpdater","Н/Д","Готово","Интерактивный","Н/Д","0","User","%APPDATA%\sync\agent.exe"
"PC","\DisabledOne","Н/Д","Отключено","Интерактивный","Н/Д","0","User","C:\Users\Public\old.exe"
"#;
        let ru_tasks = parse_schtasks_csv_output(ru_sample);
        assert_eq!(ru_tasks.len(), 2);
        assert!(ru_tasks[0].enabled);
        assert!(is_suspicious_scheduled_task_command(&ru_tasks[0].command));
        assert!(!ru_tasks[1].enabled);

        let ps_json = r#"{"TaskName":"\\CustomBackup","State":"Ready","Command":"C:\\Users\\alice\\AppData\\Local\\backup.ps1"}"#;
        let ps_tasks = parse_scheduled_tasks_powershell_json(ps_json);
        assert_eq!(ps_tasks.len(), 1);
        assert!(ps_tasks[0].enabled);
        assert!(is_suspicious_scheduled_task_command(&ps_tasks[0].command));
    }
}
