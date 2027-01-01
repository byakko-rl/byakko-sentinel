use crate::engine::command_runner::{
    run_readonly_command, run_readonly_powershell, AllowedBinary,
};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use crate::platform::windows::{parse_reg_dword, parse_reg_query_line};
use serde_json::json;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub struct PermissionsAudit;

impl AuditCheck for PermissionsAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Permissions
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        // 1. User Account Control (UAC) policy checks
        let enable_lua = query_reg_dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA",
        );
        let consent_admin = query_reg_dword(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "ConsentPromptBehaviorAdmin",
        );

        match enable_lua {
            Some(0) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_PERMISSIONS_UAC_DISABLED".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "User Account Control (UAC) is disabled".to_string(),
                    description: "Registry policy `EnableLUA` is set to `0`, disabling UAC privilege separation on Windows.".to_string(),
                    technical_evidence: format!(
                        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA = 0, ConsentPromptBehaviorAdmin = {:?}",
                        consent_admin
                    ),
                    potential_impact: "Applications launched by administrators run with full elevated privileges silently without confirmation prompts.".to_string(),
                    recommended_action: "Re-enable UAC in Control Panel -> User Account Control settings (or set `EnableLUA=1` and reboot).".to_string(),
                    component: "uac".to_string(),
                    requires_elevation: false,
                    params: json!({ "enableLua": 0 }),
                });
            }
            Some(_) => {
                if consent_admin == Some(0) {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_UAC_NO_PROMPT".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: "UAC is configured to elevate administrators without prompting".to_string(),
                        description: "`ConsentPromptBehaviorAdmin` is set to `0` (Never notify), allowing silent elevation for administrator accounts.".to_string(),
                        technical_evidence: r"EnableLUA = 1, ConsentPromptBehaviorAdmin = 0 (Elevate without prompting)".to_string(),
                        potential_impact: "Background processes or untrusted apps can request elevation without an interactive UAC consent dialog.".to_string(),
                        recommended_action: "Set UAC slider to at least the default level ('Notify me only when apps try to make changes', `ConsentPromptBehaviorAdmin=5`).".to_string(),
                        component: "uac".to_string(),
                        requires_elevation: false,
                        params: json!({ "consentPromptBehaviorAdmin": 0 }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_UAC_ENABLED".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: "User Account Control (UAC) is enabled with consent prompts".to_string(),
                        description: "UAC privilege separation (`EnableLUA=1`) and interactive elevation prompts are active.".to_string(),
                        technical_evidence: format!(
                            "EnableLUA = 1, ConsentPromptBehaviorAdmin = {:?}",
                            consent_admin.unwrap_or(5)
                        ),
                        potential_impact: "Administrative elevation requires explicit user consent.".to_string(),
                        recommended_action: "No action required.".to_string(),
                        component: "uac".to_string(),
                        requires_elevation: false,
                        params: json!({ "consentPromptBehaviorAdmin": consent_admin.unwrap_or(5) }),
                    });
                }
            }
            None => {
                limitations.push("Could not read UAC registry policy (EnableLUA).".to_string());
            }
        }

        // 2. Check built-in Guest account (SID ending in -501, locale-independent)
        match check_guest_account_enabled() {
            Some(true) => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_PERMISSIONS_GUEST_ENABLED".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: "Built-in Windows Guest account is enabled".to_string(),
                    description: "The local Guest account (SID *-501) is currently enabled.".to_string(),
                    technical_evidence: "Local account with SID ending in -501 has Enabled=True.".to_string(),
                    potential_impact: "Permits unauthenticated or low-trust local/network guest sign-ins.".to_string(),
                    recommended_action: "Disable the Guest account via elevated PowerShell (locale-independent by SID): `Get-LocalUser | Where-Object {$_.SID -like '*-501'} | Disable-LocalUser` (or Computer Management -> Local Users).".to_string(),
                    component: "local-users".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                });
            }
            Some(false) => {}
            None => {
                limitations.push("Could not verify built-in Guest account state.".to_string());
            }
        }

        // 3. Check Local Administrators group members (SID S-1-5-32-544, locale-independent)
        match query_local_administrators() {
            Some(admins) => {
                if admins.len() > 3 {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_MANY_ADMINS".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Medium,
                        status: FindingStatus::Warn,
                        title: format!(
                            "{} accounts are members of the local Administrators group",
                            admins.len()
                        ),
                        description: "Multiple accounts hold local Administrator privileges on this host.".to_string(),
                        technical_evidence: format!(
                            "Administrators (S-1-5-32-544):\n{}",
                            admins.join("\n")
                        ),
                        potential_impact: "Compromise of any local Administrator account grants full control over the system.".to_string(),
                        recommended_action: "Audit members of the local Administrators group and demote accounts that do not require administrative privileges.".to_string(),
                        component: "administrators-group".to_string(),
                        requires_elevation: false,
                        params: json!({ "users": admins }),
                    });
                } else {
                    findings.push(Finding {
                        id: Uuid::new_v4().to_string(),
                        rule_id: "WIN_PERMISSIONS_ADMINS_INVENTORY".to_string(),
                        module: ModuleId::Permissions,
                        severity: Severity::Informational,
                        status: FindingStatus::Pass,
                        title: format!(
                            "Local Administrators group members: {}",
                            if admins.is_empty() {
                                "none".to_string()
                            } else {
                                admins.join(", ")
                            }
                        ),
                        description: "Reviewed membership of the local Administrators group (S-1-5-32-544).".to_string(),
                        technical_evidence: format!(
                            "Administrators (S-1-5-32-544):\n{}",
                            admins.join("\n")
                        ),
                        potential_impact: "Administrative group membership is concise.".to_string(),
                        recommended_action: "Keep local Administrator membership restricted to necessary accounts.".to_string(),
                        component: "administrators-group".to_string(),
                        requires_elevation: false,
                        params: json!({ "users": admins }),
                    });
                }
            }
            None => {
                limitations.push("Could not enumerate local Administrators group members.".to_string());
            }
        }

        // 4. SSH private key ACL hygiene in %USERPROFILE%\.ssh
        match audit_ssh_key_permissions() {
            SshKeyAuditOutcome::NoKeys => {}
            SshKeyAuditOutcome::Broad { files, evidence } => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SSH_KEY_PERMISSIONS_BROAD".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::High,
                    status: FindingStatus::Fail,
                    title: format!(
                        "Overly permissive ACLs on {} SSH private key file(s)",
                        files.len()
                    ),
                    description: "One or more SSH private keys in `%USERPROFILE%\\.ssh` grant read or write permissions to broad Windows identities (Everyone, BUILTIN\\Users, or Authenticated Users).".to_string(),
                    technical_evidence: evidence,
                    potential_impact: "Other local users or low-privilege processes on this machine may be able to read or tamper with your SSH private keys.".to_string(),
                    recommended_action: "Restrict private key ACLs to your account only via Command Prompt / PowerShell: `icacls \"%USERPROFILE%\\.ssh\\<key>\" /inheritance:r /grant:r \"%USERNAME%:R\"`.".to_string(),
                    component: "ssh-keys".to_string(),
                    requires_elevation: false,
                    params: json!({ "files": files, "count": files.len() }),
                });
            }
            SshKeyAuditOutcome::Ok { files, evidence } => {
                findings.push(Finding {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "WIN_SSH_KEY_PERMISSIONS_OK".to_string(),
                    module: ModuleId::Permissions,
                    severity: Severity::Informational,
                    status: FindingStatus::Pass,
                    title: format!(
                        "SSH private key permissions are properly restricted ({} key file(s))",
                        files.len()
                    ),
                    description: "All detected SSH private keys in `%USERPROFILE%\\.ssh` exclude broad identities (Everyone, BUILTIN\\Users, Authenticated Users) from read/write access.".to_string(),
                    technical_evidence: evidence,
                    potential_impact: "Private SSH keys are protected against unauthorized local access.".to_string(),
                    recommended_action: "No action required.".to_string(),
                    component: "ssh-keys".to_string(),
                    requires_elevation: false,
                    params: json!({ "files": files, "count": files.len() }),
                });
            }
            SshKeyAuditOutcome::Error(msg) => {
                limitations.push(msg);
            }
        }

        let summary = format!(
            "UAC, Guest account, local Administrators group, and SSH key ACLs inspected. {} finding(s) recorded.",
            findings.len()
        );

        ModuleResult {
            module: ModuleId::Permissions,
            status: if limitations.is_empty() {
                ModuleExecutionStatus::Completed
            } else {
                ModuleExecutionStatus::Partial
            },
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

fn query_reg_dword(key: &str, value_name: &str) -> Option<u32> {
    let out = run_readonly_command(AllowedBinary::WinReg, &["query", key, "/v", value_name]).ok()?;
    if !out.success() {
        return None;
    }
    for line in out.stdout.lines() {
        if let Some((name, _rtype, val)) = parse_reg_query_line(line) {
            if name.eq_ignore_ascii_case(value_name) {
                return parse_reg_dword(val);
            }
        }
    }
    None
}

fn check_guest_account_enabled() -> Option<bool> {
    let script = "Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1 -ExpandProperty Enabled";
    let out = run_readonly_powershell(script, Duration::from_secs(8)).ok()?;
    if !out.success() {
        return None;
    }
    let val = out.stdout.trim().to_lowercase();
    match val.as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn query_local_administrators() -> Option<Vec<String>> {
    let script = "Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object -ExpandProperty Name";
    let out = run_readonly_powershell(script, Duration::from_secs(8)).ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_admin_members(&out.stdout))
}

pub(crate) fn parse_admin_members(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshKeyAce {
    pub identity: String,
    pub sid: Option<String>,
    pub rights: String,
    pub access_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshKeyAclEntry {
    pub file: String,
    pub access: Vec<SshKeyAce>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SshKeyAuditOutcome {
    NoKeys,
    Broad {
        files: Vec<String>,
        evidence: String,
    },
    Ok {
        files: Vec<String>,
        evidence: String,
    },
    Error(String),
}

pub(crate) fn is_ssh_private_key_filename(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.ends_with(".pub")
        || lower == "config"
        || lower.starts_with("known_hosts")
        || lower.starts_with("authorized_keys")
    {
        return false;
    }
    lower.starts_with("id_") || lower.ends_with(".pem")
}

fn find_local_ssh_private_keys() -> Vec<String> {
    let Ok(profile) = std::env::var("USERPROFILE") else {
        return Vec::new();
    };
    let ssh_dir = PathBuf::from(profile).join(".ssh");
    let Ok(entries) = std::fs::read_dir(&ssh_dir) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            if is_ssh_private_key_filename(name) {
                keys.push(name.to_string());
            }
        }
    }
    keys.sort();
    keys
}

fn audit_ssh_key_permissions() -> SshKeyAuditOutcome {
    let local_keys = find_local_ssh_private_keys();
    if local_keys.is_empty() {
        return SshKeyAuditOutcome::NoKeys;
    }

    let script = "$dir = Join-Path $env:USERPROFILE '.ssh'; if (Test-Path $dir) { Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | ForEach-Object { $acl = Get-Acl -LiteralPath $_.FullName -ErrorAction SilentlyContinue; if ($acl) { [PSCustomObject]@{ File=$_.Name; Access=@($acl.Access | ForEach-Object { $sid = ''; try { $sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}; [PSCustomObject]@{ Identity=$_.IdentityReference.Value; Sid=$sid; Rights=$_.FileSystemRights.ToString(); Type=$_.AccessControlType.ToString() } }) } } } | ConvertTo-Json -Depth 4 -Compress }";

    let Ok(out) = run_readonly_powershell(script, Duration::from_secs(10)) else {
        return SshKeyAuditOutcome::Error(
            "Could not inspect ACL permissions for SSH private keys in %USERPROFILE%\\.ssh."
                .to_string(),
        );
    };
    if !out.success() {
        return SshKeyAuditOutcome::Error(
            "PowerShell Get-Acl failed while inspecting %USERPROFILE%\\.ssh private keys."
                .to_string(),
        );
    }

    let Some(entries) = parse_ssh_key_acls_json(&out.stdout) else {
        return SshKeyAuditOutcome::Error(
            "Could not parse Get-Acl JSON output for %USERPROFILE%\\.ssh private keys.".to_string(),
        );
    };

    evaluate_ssh_key_acls(&entries)
}

pub(crate) fn parse_ssh_key_acls_json(json_str: &str) -> Option<Vec<SshKeyAclEntry>> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Some(Vec::new());
    }
    let val = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => return None,
    };

    let mut entries = Vec::new();
    for item in items {
        let Some(file) = item
            .get("File")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let access_items: Vec<&serde_json::Value> = match item.get("Access") {
            Some(serde_json::Value::Array(arr)) => arr.iter().collect(),
            Some(obj @ serde_json::Value::Object(_)) => vec![obj],
            _ => Vec::new(),
        };

        let mut aces = Vec::new();
        for ace in access_items {
            let identity = ace
                .get("Identity")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let sid = ace
                .get("Sid")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let rights = ace
                .get("Rights")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let access_type = ace
                .get("Type")
                .and_then(|v| v.as_str())
                .unwrap_or("Allow")
                .trim()
                .to_string();
            if !identity.is_empty() || sid.is_some() {
                aces.push(SshKeyAce {
                    identity,
                    sid,
                    rights,
                    access_type,
                });
            }
        }

        entries.push(SshKeyAclEntry {
            file: file.to_string(),
            access: aces,
        });
    }

    Some(entries)
}

fn is_broad_identity(identity: &str, sid: Option<&str>) -> bool {
    if let Some(s) = sid {
        // S-1-1-0 = Everyone, S-1-5-32-545 = BUILTIN\Users, S-1-5-11 = NT AUTHORITY\Authenticated Users
        if matches!(s, "S-1-1-0" | "S-1-5-32-545" | "S-1-5-11") {
            return true;
        }
    }
    let lower = identity.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "everyone"
            | "builtin\\users"
            | "users"
            | "authenticated users"
            | "nt authority\\authenticated users"
    )
}

fn grants_read_or_write(rights: &str) -> bool {
    let lower = rights.to_ascii_lowercase();
    lower.contains("fullcontrol")
        || lower.contains("modify")
        || lower.contains("read")
        || lower.contains("write")
        || lower.contains("genericall")
        || lower.contains("genericread")
        || lower.contains("genericwrite")
}

pub(crate) fn evaluate_ssh_key_acls(entries: &[SshKeyAclEntry]) -> SshKeyAuditOutcome {
    let private_keys: Vec<&SshKeyAclEntry> = entries
        .iter()
        .filter(|e| is_ssh_private_key_filename(&e.file))
        .collect();

    if private_keys.is_empty() {
        return SshKeyAuditOutcome::NoKeys;
    }

    let mut broad_files = Vec::new();
    let mut broad_lines = Vec::new();
    let mut checked_files = Vec::new();

    for entry in &private_keys {
        checked_files.push(entry.file.clone());
        let mut offending = Vec::new();
        for ace in &entry.access {
            if !ace.access_type.eq_ignore_ascii_case("allow") && ace.access_type != "0" {
                continue;
            }
            if is_broad_identity(&ace.identity, ace.sid.as_deref())
                && grants_read_or_write(&ace.rights)
            {
                offending.push(format!("{} ({})", ace.identity, ace.rights));
            }
        }
        if !offending.is_empty() {
            broad_files.push(entry.file.clone());
            broad_lines.push(format!("{}: {}", entry.file, offending.join(", ")));
        }
    }

    if !broad_files.is_empty() {
        SshKeyAuditOutcome::Broad {
            files: broad_files,
            evidence: broad_lines.join("\n"),
        }
    } else {
        SshKeyAuditOutcome::Ok {
            evidence: format!(
                "Checked private keys in %USERPROFILE%\\.ssh: {}",
                checked_files.join(", ")
            ),
            files: checked_files,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_admin_member_list() {
        let sample = "DESKTOP-01\\Administrator\r\nDESKTOP-01\\byakko\r\n";
        let members = parse_admin_members(sample);
        assert_eq!(members, vec!["DESKTOP-01\\Administrator", "DESKTOP-01\\byakko"]);
    }

    #[test]
    fn identifies_ssh_private_key_filenames() {
        assert!(is_ssh_private_key_filename("id_ed25519"));
        assert!(is_ssh_private_key_filename("id_rsa"));
        assert!(is_ssh_private_key_filename("prod-server.pem"));
        assert!(!is_ssh_private_key_filename("id_ed25519.pub"));
        assert!(!is_ssh_private_key_filename("id_rsa.pub"));
        assert!(!is_ssh_private_key_filename("config"));
        assert!(!is_ssh_private_key_filename("known_hosts"));
        assert!(!is_ssh_private_key_filename("known_hosts.old"));
        assert!(!is_ssh_private_key_filename("authorized_keys"));
    }

    #[test]
    fn parses_and_evaluates_ssh_key_acls() {
        // Broad ACL on id_ed25519, public key ignored
        let broad_json = r#"[
            {
                "File": "id_ed25519",
                "Access": [
                    {"Identity": "DESKTOP-01\\byakko", "Sid": "S-1-5-21-1001", "Rights": "FullControl", "Type": "Allow"},
                    {"Identity": "BUILTIN\\Users", "Sid": "S-1-5-32-545", "Rights": "ReadAndExecute, Synchronize", "Type": "Allow"}
                ]
            },
            {
                "File": "id_ed25519.pub",
                "Access": [
                    {"Identity": "Everyone", "Sid": "S-1-1-0", "Rights": "Read", "Type": "Allow"}
                ]
            }
        ]"#;
        let parsed = parse_ssh_key_acls_json(broad_json).expect("parsed");
        match evaluate_ssh_key_acls(&parsed) {
            SshKeyAuditOutcome::Broad { files, evidence } => {
                assert_eq!(files, vec!["id_ed25519"]);
                assert!(evidence.contains("BUILTIN\\Users"));
            }
            other => panic!("expected Broad, got {other:?}"),
        }

        // Locale-independent SID detection (e.g. Russian localized identity name with S-1-1-0)
        let localized_json = r#"{
            "File": "deploy.pem",
            "Access": [
                {"Identity": "Все", "Sid": "S-1-1-0", "Rights": "Read", "Type": "Allow"}
            ]
        }"#;
        let parsed_loc = parse_ssh_key_acls_json(localized_json).expect("parsed");
        assert!(matches!(
            evaluate_ssh_key_acls(&parsed_loc),
            SshKeyAuditOutcome::Broad { .. }
        ));

        // Restricted ACL + Deny rule on Everyone -> Ok
        let restricted_json = r#"{
            "File": "id_rsa",
            "Access": [
                {"Identity": "DESKTOP-01\\byakko", "Sid": "S-1-5-21-1001", "Rights": "FullControl", "Type": "Allow"},
                {"Identity": "NT AUTHORITY\\SYSTEM", "Sid": "S-1-5-18", "Rights": "FullControl", "Type": "Allow"},
                {"Identity": "Everyone", "Sid": "S-1-1-0", "Rights": "Read", "Type": "Deny"}
            ]
        }"#;
        let parsed_ok = parse_ssh_key_acls_json(restricted_json).expect("parsed");
        match evaluate_ssh_key_acls(&parsed_ok) {
            SshKeyAuditOutcome::Ok { files, .. } => {
                assert_eq!(files, vec!["id_rsa"]);
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // Only non-private files -> NoKeys
        let only_pub = r#"{"File": "config", "Access": []}"#;
        let parsed_none = parse_ssh_key_acls_json(only_pub).expect("parsed");
        assert_eq!(evaluate_ssh_key_acls(&parsed_none), SshKeyAuditOutcome::NoKeys);
    }
}
