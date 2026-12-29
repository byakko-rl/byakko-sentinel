use crate::engine::command_runner::{run_readonly_command, AllowedBinary};
use crate::engine::traits::AuditCheck;
use crate::models::{
    Finding, FindingStatus, ModuleExecutionStatus, ModuleId, ModuleResult, Severity,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

const MAX_FLATPAK_APPS_TO_INSPECT: usize = 40;

pub struct ApplicationsAudit;

impl AuditCheck for ApplicationsAudit {
    fn module_id(&self) -> ModuleId {
        ModuleId::Applications
    }

    fn run(&self) -> ModuleResult {
        let timer = Instant::now();
        let mut findings = Vec::new();
        let mut limitations = Vec::new();

        let mut repo_summary_parts: Vec<String> = Vec::new();

        // 1a. Inspect APT software sources (Debian / Ubuntu)
        if Path::new("/etc/apt").is_dir() {
            let apt_sources = collect_apt_sources();
            evaluate_apt_sources(&apt_sources, &mut findings);
            let third_party = apt_sources.iter().filter(|s| !s.is_official).count();
            repo_summary_parts.push(format!(
                "{} APT source(s) ({} third-party)",
                apt_sources.len(),
                third_party
            ));
        }

        // 1b. Inspect RPM / DNF / YUM & Zypper repositories (Fedora / RHEL / openSUSE)
        let rpm_repos = collect_rpm_repos();
        if !rpm_repos.is_empty() {
            evaluate_rpm_repos(&rpm_repos, &mut findings);
            let third_party = rpm_repos.iter().filter(|r| !r.is_official).count();
            repo_summary_parts.push(format!(
                "{} RPM/Zypper repo(s) ({} third-party)",
                rpm_repos.len(),
                third_party
            ));
        }

        // 1c. Inspect Pacman repositories (Arch / Manjaro / EndeavourOS / CachyOS)
        if let Ok(pacman_content) = fs::read_to_string("/etc/pacman.conf") {
            let pacman_audit = parse_pacman_conf(&pacman_content);
            if !pacman_audit.repos.is_empty() || !pacman_audit.unsigned_sections.is_empty() {
                evaluate_pacman_conf(&pacman_audit, &mut findings);
                repo_summary_parts.push(format!(
                    "{} Pacman repo(s)",
                    pacman_audit.repos.len()
                ));
            }
        }

        // 2. Inspect Snap confinement (devmode / classic vs strict)
        let mut snap_count = 0_usize;
        if AllowedBinary::Snap.is_available() {
            match run_readonly_command(AllowedBinary::Snap, &["list"]) {
                Ok(out) if out.success() => {
                    let snaps = parse_snap_list(&out.stdout);
                    snap_count = snaps.len();
                    evaluate_snaps(&snaps, &mut findings);
                }
                Ok(out) => {
                    limitations.push(format!(
                        "`snap list` exited unsuccessfully: {}",
                        out.stderr.trim()
                    ));
                }
                Err(e) => {
                    limitations.push(format!("Unable to query snap packages: {e}"));
                }
            }
        }

        // 3. Inspect Flatpak app permissions (if flatpak is installed)
        let mut flatpak_count = 0_usize;
        if AllowedBinary::Flatpak.is_available() {
            match run_readonly_command(
                AllowedBinary::Flatpak,
                &["list", "--app", "--columns=application,name"],
            ) {
                Ok(out) if out.success() => {
                    let apps = parse_flatpak_app_list(&out.stdout);
                    flatpak_count = apps.len();
                    if apps.len() > MAX_FLATPAK_APPS_TO_INSPECT {
                        limitations.push(format!(
                            "Inspected first {MAX_FLATPAK_APPS_TO_INSPECT} of {} installed Flatpak applications.",
                            apps.len()
                        ));
                    }
                    evaluate_flatpaks(&apps, &mut findings);
                }
                Ok(out) => {
                    limitations.push(format!(
                        "`flatpak list` exited unsuccessfully: {}",
                        out.stderr.trim()
                    ));
                }
                Err(e) => {
                    limitations.push(format!("Unable to query Flatpak apps: {e}"));
                }
            }
        }

        let status = if limitations.is_empty() {
            ModuleExecutionStatus::Completed
        } else {
            ModuleExecutionStatus::Partial
        };

        let repos_desc = if repo_summary_parts.is_empty() {
            "0 repository configs".to_string()
        } else {
            repo_summary_parts.join(", ")
        };
        let summary = format!(
            "Checked {repos_desc}, {snap_count} Snap package(s), {flatpak_count} Flatpak app(s)."
        );

        ModuleResult {
            module: ModuleId::Applications,
            status,
            duration_ms: timer.elapsed().as_millis() as u64,
            summary,
            limitations,
            findings,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AptSourceEntry {
    pub file: String,
    pub uri: String,
    pub is_official: bool,
    pub trusted_yes: bool,
    pub uses_http: bool,
}

fn collect_apt_sources() -> Vec<AptSourceEntry> {
    let mut entries = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();

    let legacy_main = PathBuf::from("/etc/apt/sources.list");
    if legacy_main.is_file() {
        files.push(legacy_main);
    }

    let sources_dir = Path::new("/etc/apt/sources.list.d");
    if let Ok(read_dir) = fs::read_dir(sources_dir) {
        let mut extra: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && matches!(
                        p.extension().and_then(|e| e.to_str()),
                        Some("list" | "sources")
                    )
            })
            .collect();
        extra.sort();
        files.extend(extra);
    }

    for path in files {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let label = path.display().to_string();
        if path.extension().and_then(|e| e.to_str()) == Some("sources") {
            entries.extend(parse_deb822_sources(&content, &label));
        } else {
            entries.extend(parse_legacy_apt_list(&content, &label));
        }
    }

    entries
}

pub(crate) fn is_official_ubuntu_debian_uri(uri: &str) -> bool {
    let lower = uri.to_lowercase();
    let host = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower)
        .split('/')
        .next()
        .unwrap_or("");

    host == "archive.ubuntu.com"
        || host.ends_with(".archive.ubuntu.com")
        || host == "security.ubuntu.com"
        || host == "ports.ubuntu.com"
        || host == "esm.ubuntu.com"
        || host == "deb.debian.org"
        || host == "security.debian.org"
        || host.ends_with(".debian.org")
}

pub(crate) fn parse_legacy_apt_list(content: &str, file_label: &str) -> Vec<AptSourceEntry> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || (!line.starts_with("deb ") && !line.starts_with("deb[")) {
            continue;
        }
        let lower = line.to_lowercase();
        let trusted_yes = lower.contains("trusted=yes");

        // Extract first http:// or https:// token
        let uri = line
            .split_whitespace()
            .find(|tok| tok.starts_with("http://") || tok.starts_with("https://"))
            .map(|s| s.to_string());

        if let Some(uri) = uri {
            let dedup = (file_label.to_string(), uri.clone(), trusted_yes);
            if seen.insert(dedup) {
                let is_official = is_official_ubuntu_debian_uri(&uri);
                let uses_http = uri.to_lowercase().starts_with("http://");
                out.push(AptSourceEntry {
                    file: file_label.to_string(),
                    uri,
                    is_official,
                    trusted_yes,
                    uses_http,
                });
            }
        }
    }

    out
}

pub(crate) fn parse_deb822_sources(content: &str, file_label: &str) -> Vec<AptSourceEntry> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for stanza in content.split("\n\n") {
        let mut enabled = true;
        let mut is_deb = false;
        let mut trusted_yes = false;
        let mut uris: Vec<String> = Vec::new();

        for raw in stanza.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "enabled" => {
                        if val.eq_ignore_ascii_case("no") || val.eq_ignore_ascii_case("false") {
                            enabled = false;
                        }
                    }
                    "types" => {
                        if val.split_whitespace().any(|t| t.eq_ignore_ascii_case("deb")) {
                            is_deb = true;
                        }
                    }
                    "trusted" => {
                        if val.eq_ignore_ascii_case("yes") || val.eq_ignore_ascii_case("true") {
                            trusted_yes = true;
                        }
                    }
                    "uris" => {
                        for tok in val.split_whitespace() {
                            if tok.starts_with("http://") || tok.starts_with("https://") {
                                uris.push(tok.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if !enabled || !is_deb {
            continue;
        }

        for uri in uris {
            let dedup = (file_label.to_string(), uri.clone(), trusted_yes);
            if seen.insert(dedup) {
                let is_official = is_official_ubuntu_debian_uri(&uri);
                let uses_http = uri.to_lowercase().starts_with("http://");
                out.push(AptSourceEntry {
                    file: file_label.to_string(),
                    uri,
                    is_official,
                    trusted_yes,
                    uses_http,
                });
            }
        }
    }

    out
}

fn evaluate_apt_sources(sources: &[AptSourceEntry], findings: &mut Vec<Finding>) {
    let unsigned: Vec<&AptSourceEntry> = sources.iter().filter(|s| s.trusted_yes).collect();
    if !unsigned.is_empty() {
        let evidence = unsigned
            .iter()
            .map(|s| format!("{} -> {} [trusted=yes]", s.file, s.uri))
            .collect::<Vec<_>>()
            .join("\n");
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_APT_UNSIGNED_REPO".to_string(),
            module: ModuleId::Applications,
            severity: Severity::High,
            status: FindingStatus::Fail,
            title: format!(
                "{} APT repository source(s) bypass GPG signature verification (trusted=yes)",
                unsigned.len()
            ),
            description: "One or more APT repository definitions set `trusted=yes`, instructing APT to accept packages from that source without verifying cryptographic signatures.".to_string(),
            technical_evidence: evidence,
            potential_impact: "A compromised mirror or man-in-the-middle attacker could deliver tampered packages installed with root privileges.".to_string(),
            recommended_action: "Remove `trusted=yes` and configure a proper `Signed-By` keyring file, or remove the repository if unneeded.".to_string(),
            component: "apt-sources".to_string(),
            requires_elevation: false,
            params: json!({ "count": unsigned.len() }),
        });
    }

    let insecure_third_party: Vec<&AptSourceEntry> = sources
        .iter()
        .filter(|s| !s.is_official && s.uses_http)
        .collect();
    if !insecure_third_party.is_empty() {
        let evidence = insecure_third_party
            .iter()
            .map(|s| format!("{} -> {}", s.file, s.uri))
            .collect::<Vec<_>>()
            .join("\n");
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_APT_INSECURE_HTTP_REPO".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Medium,
            status: FindingStatus::Warn,
            title: format!(
                "{} third-party APT repository source(s) use unencrypted HTTP",
                insecure_third_party.len()
            ),
            description: "External third-party APT repositories are configured with `http://` instead of `https://`.".to_string(),
            technical_evidence: evidence,
            potential_impact: "Package metadata and download requests are visible on the network and more exposed to downgrade or interception attacks.".to_string(),
            recommended_action: "Switch third-party repository URIs to `https://` whenever supported by the vendor.".to_string(),
            component: "apt-sources".to_string(),
            requires_elevation: false,
            params: json!({ "count": insecure_third_party.len() }),
        });
    }

    let third_party: Vec<&AptSourceEntry> = sources.iter().filter(|s| !s.is_official).collect();
    if third_party.is_empty() {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_APT_OFFICIAL_ONLY".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: "Only official Ubuntu/Debian APT repositories are configured".to_string(),
            description: "No third-party PPAs or external APT repositories were found in `/etc/apt/sources.list.d/`.".to_string(),
            technical_evidence: sources
                .iter()
                .map(|s| format!("{} -> {}", s.file, s.uri))
                .collect::<Vec<_>>()
                .join("\n"),
            potential_impact: "Minimizes third-party software supply-chain exposure during system updates.".to_string(),
            recommended_action: "No action required.".to_string(),
            component: "apt-sources".to_string(),
            requires_elevation: false,
            params: json!({ "officialCount": sources.len() }),
        });
    } else {
        let evidence = third_party
            .iter()
            .map(|s| format!("{} -> {}", s.file, s.uri))
            .collect::<Vec<_>>()
            .join("\n");
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_APT_THIRD_PARTY_REPOS".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!(
                "{} third-party APT software repository(s) configured",
                third_party.len()
            ),
            description: "Third-party APT sources can run package maintainer scripts as root during updates. Keep only vendors you actively trust.".to_string(),
            technical_evidence: evidence,
            potential_impact: "Each external APT repository expands your software supply-chain trust boundary.".to_string(),
            recommended_action: "Periodically review `/etc/apt/sources.list.d/` and remove repositories for software you no longer use.".to_string(),
            component: "apt-sources".to_string(),
            requires_elevation: false,
            params: json!({ "count": third_party.len() }),
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpmRepoEntry {
    pub file: String,
    pub repo_id: String,
    pub uri: String,
    pub is_official: bool,
    pub gpgcheck_disabled: bool,
    pub uses_http: bool,
}

fn collect_rpm_repos() -> Vec<RpmRepoEntry> {
    let mut entries = Vec::new();
    let dirs = ["/etc/yum.repos.d", "/etc/zypp/repos.d"];

    for dir in dirs {
        let path = Path::new(dir);
        let Ok(read_dir) = fs::read_dir(path) else {
            continue;
        };
        let mut files: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("repo"))
            .collect();
        files.sort();

        for file_path in files {
            let Ok(content) = fs::read_to_string(&file_path) else {
                continue;
            };
            let label = file_path.display().to_string();
            entries.extend(parse_rpm_repo_file(&content, &label));
        }
    }

    entries
}

pub(crate) fn is_official_rpm_or_suse_uri(uri: &str) -> bool {
    let lower = uri.to_lowercase();
    let host = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower)
        .split('/')
        .next()
        .unwrap_or("");

    host.ends_with(".fedoraproject.org")
        || host == "fedoraproject.org"
        || host.ends_with(".redhat.com")
        || host.ends_with(".rockylinux.org")
        || host.ends_with(".almalinux.org")
        || host.ends_with(".centos.org")
        || host.ends_with(".opensuse.org")
        || host.ends_with(".suse.com")
        || host.ends_with(".oracle.com")
}

pub(crate) fn parse_rpm_repo_file(content: &str, file_label: &str) -> Vec<RpmRepoEntry> {
    let mut out = Vec::new();
    let mut current_id: Option<String> = None;
    let mut enabled = true;
    let mut gpgcheck_disabled = false;
    let mut uri: Option<String> = None;

    let flush = |out: &mut Vec<RpmRepoEntry>,
                 current_id: &mut Option<String>,
                 enabled: bool,
                 gpgcheck_disabled: bool,
                 uri: &mut Option<String>| {
        if let Some(repo_id) = current_id.take() {
            let repo_uri = uri.take().unwrap_or_default();
            if enabled {
                let uses_http = repo_uri.to_lowercase().starts_with("http://");
                let is_official = !repo_uri.is_empty() && is_official_rpm_or_suse_uri(&repo_uri);
                out.push(RpmRepoEntry {
                    file: file_label.to_string(),
                    repo_id,
                    uri: repo_uri,
                    is_official,
                    gpgcheck_disabled,
                    uses_http,
                });
            }
        } else {
            *uri = None;
        }
    };

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            flush(&mut out, &mut current_id, enabled, gpgcheck_disabled, &mut uri);
            current_id = Some(line[1..line.len() - 1].trim().to_string());
            enabled = true;
            gpgcheck_disabled = false;
            continue;
        }
        if current_id.is_none() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_lowercase();
        let val = v.trim();
        match key.as_str() {
            "enabled" => {
                if matches!(val.to_lowercase().as_str(), "0" | "false" | "no") {
                    enabled = false;
                }
            }
            "gpgcheck" | "pkg_gpgcheck" => {
                if matches!(val.to_lowercase().as_str(), "0" | "false" | "no") {
                    gpgcheck_disabled = true;
                }
            }
            "baseurl" | "metalink" | "mirrorlist"
                if uri.is_none()
                    && (val.starts_with("http://") || val.starts_with("https://")) =>
            {
                uri = Some(val.to_string());
            }
            _ => {}
        }
    }

    flush(&mut out, &mut current_id, enabled, gpgcheck_disabled, &mut uri);
    out
}

fn evaluate_rpm_repos(repos: &[RpmRepoEntry], findings: &mut Vec<Finding>) {
    let unsigned: Vec<&RpmRepoEntry> = repos.iter().filter(|r| r.gpgcheck_disabled).collect();
    if !unsigned.is_empty() {
        let evidence = unsigned
            .iter()
            .map(|r| format!("{} [{}] -> {} (gpgcheck=0)", r.file, r.repo_id, r.uri))
            .collect::<Vec<_>>()
            .join("\n");
        let repo_ids: Vec<&str> = unsigned.iter().map(|r| r.repo_id.as_str()).collect();
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_RPM_GPGCHECK_DISABLED".to_string(),
            module: ModuleId::Applications,
            severity: Severity::High,
            status: FindingStatus::Fail,
            title: format!(
                "{} enabled RPM/Zypper repository(s) have GPG signature checking disabled (gpgcheck=0)",
                unsigned.len()
            ),
            description: "One or more enabled repositories set `gpgcheck=0`, allowing unsigned or tampered RPM packages to be installed without signature verification.".to_string(),
            technical_evidence: evidence,
            potential_impact: "A compromised mirror or man-in-the-middle attacker could deliver malicious packages installed with root privileges.".to_string(),
            recommended_action: "Set `gpgcheck=1` and configure a valid `gpgkey=` for every enabled repository, or disable untrusted `.repo` files.".to_string(),
            component: "rpm-repos".to_string(),
            requires_elevation: false,
            params: json!({ "count": unsigned.len(), "repos": repo_ids }),
        });
    }

    let insecure_http: Vec<&RpmRepoEntry> = repos
        .iter()
        .filter(|r| !r.is_official && r.uses_http)
        .collect();
    if !insecure_http.is_empty() {
        let evidence = insecure_http
            .iter()
            .map(|r| format!("{} [{}] -> {}", r.file, r.repo_id, r.uri))
            .collect::<Vec<_>>()
            .join("\n");
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_RPM_INSECURE_HTTP_REPO".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Medium,
            status: FindingStatus::Warn,
            title: format!(
                "{} third-party RPM/Zypper repository(s) use unencrypted HTTP",
                insecure_http.len()
            ),
            description: "Enabled third-party RPM/Zypper repositories are configured with `http://` instead of `https://`.".to_string(),
            technical_evidence: evidence,
            potential_impact: "Package metadata and download traffic are exposed on the network to observation or downgrade attacks.".to_string(),
            recommended_action: "Switch repository URLs to `https://` whenever supported by the vendor.".to_string(),
            component: "rpm-repos".to_string(),
            requires_elevation: false,
            params: json!({ "count": insecure_http.len() }),
        });
    }

    let third_party: Vec<&RpmRepoEntry> = repos.iter().filter(|r| !r.is_official).collect();
    if third_party.is_empty() {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_RPM_REPOS_OK".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!(
                "All {} enabled RPM/Zypper repository(s) are official",
                repos.len()
            ),
            description: "Only official distribution repositories were found enabled in `/etc/yum.repos.d/` or `/etc/zypp/repos.d/`.".to_string(),
            technical_evidence: repos
                .iter()
                .map(|r| format!("[{}] -> {}", r.repo_id, r.uri))
                .collect::<Vec<_>>()
                .join("\n"),
            potential_impact: "Minimizes third-party software supply-chain exposure during system updates.".to_string(),
            recommended_action: "No action required.".to_string(),
            component: "rpm-repos".to_string(),
            requires_elevation: false,
            params: json!({ "officialCount": repos.len() }),
        });
    } else {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_RPM_THIRD_PARTY_REPOS".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!(
                "{} third-party RPM/Zypper repository(s) enabled",
                third_party.len()
            ),
            description: "Third-party RPM repositories can execute package scriptlets as root during updates. Keep only vendors you actively trust.".to_string(),
            technical_evidence: third_party
                .iter()
                .map(|r| format!("{} [{}] -> {}", r.file, r.repo_id, r.uri))
                .collect::<Vec<_>>()
                .join("\n"),
            potential_impact: "Each external repository expands your software supply-chain trust boundary.".to_string(),
            recommended_action: "Periodically review enabled `.repo` files and disable repositories you no longer use.".to_string(),
            component: "rpm-repos".to_string(),
            requires_elevation: false,
            params: json!({ "count": third_party.len() }),
        });
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PacmanConfAudit {
    pub repos: Vec<String>,
    pub third_party_repos: Vec<String>,
    pub unsigned_sections: Vec<String>,
    pub http_servers: Vec<String>,
}

pub(crate) fn parse_pacman_conf(content: &str) -> PacmanConfAudit {
    let mut audit = PacmanConfAudit::default();
    let mut current_section: Option<String> = None;

    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            let section = line[1..line.len() - 1].trim().to_string();
            if !section.eq_ignore_ascii_case("options") {
                audit.repos.push(section.clone());
                if !is_official_arch_repo(&section) {
                    audit.third_party_repos.push(section.clone());
                }
            }
            current_section = Some(section);
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let sec_label = current_section.as_deref().unwrap_or("options");

        if key.eq_ignore_ascii_case("SigLevel") {
            let disables_sig = val.split_whitespace().any(|tok| {
                tok.eq_ignore_ascii_case("Never") || tok.eq_ignore_ascii_case("PackageNever")
            });
            if disables_sig {
                audit
                    .unsigned_sections
                    .push(format!("[{sec_label}] SigLevel = {val}"));
            }
        } else if key.eq_ignore_ascii_case("Server") && val.to_lowercase().starts_with("http://") {
            audit.http_servers.push(format!("[{sec_label}] {val}"));
        }
    }

    audit
}

fn is_official_arch_repo(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "core"
            | "extra"
            | "multilib"
            | "community"
            | "core-testing"
            | "extra-testing"
            | "multilib-testing"
            | "endeavouros"
            | "cachyos"
            | "cachyos-v3"
            | "cachyos-v4"
            | "cachyos-core-v3"
            | "cachyos-extra-v3"
            | "cachyos-core-v4"
            | "cachyos-extra-v4"
            | "garuda"
            | "manjaro"
    )
}

fn evaluate_pacman_conf(audit: &PacmanConfAudit, findings: &mut Vec<Finding>) {
    if !audit.unsigned_sections.is_empty() {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_PACMAN_SIGLEVEL_NEVER".to_string(),
            module: ModuleId::Applications,
            severity: Severity::High,
            status: FindingStatus::Fail,
            title: format!(
                "{} section(s) in /etc/pacman.conf disable package signature verification (SigLevel = Never)",
                audit.unsigned_sections.len()
            ),
            description: "One or more sections in `/etc/pacman.conf` set `SigLevel = Never` (or `PackageNever`), disabling cryptographic package signature checks.".to_string(),
            technical_evidence: audit.unsigned_sections.join("\n"),
            potential_impact: "A compromised mirror or attacker could deliver tampered packages installed with root privileges.".to_string(),
            recommended_action: "Restore `SigLevel = Required DatabaseOptional` in `[options]` and avoid `SigLevel = Never` on repositories.".to_string(),
            component: "pacman".to_string(),
            requires_elevation: false,
            params: json!({
                "count": audit.unsigned_sections.len(),
                "sections": audit.unsigned_sections
            }),
        });
    }

    if !audit.http_servers.is_empty() {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_PACMAN_INSECURE_HTTP_REPO".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Medium,
            status: FindingStatus::Warn,
            title: format!(
                "{} repository server(s) in /etc/pacman.conf use unencrypted HTTP",
                audit.http_servers.len()
            ),
            description: "Direct `Server = http://...` entries were found in `/etc/pacman.conf`.".to_string(),
            technical_evidence: audit.http_servers.join("\n"),
            potential_impact: "Package downloads over plain HTTP expose metadata and traffic to network interception.".to_string(),
            recommended_action: "Switch direct repository servers to `https://` mirrors where available.".to_string(),
            component: "pacman".to_string(),
            requires_elevation: false,
            params: json!({ "count": audit.http_servers.len() }),
        });
    }

    if audit.unsigned_sections.is_empty() && !audit.repos.is_empty() {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_PACMAN_REPOS_OK".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!(
                "Pacman configuration checks passed ({} repository(s), {} third-party)",
                audit.repos.len(),
                audit.third_party_repos.len()
            ),
            description: "No `SigLevel = Never` directives were found in `/etc/pacman.conf`.".to_string(),
            technical_evidence: format!(
                "Enabled repos: {}\nThird-party repos: {}",
                audit.repos.join(", "),
                if audit.third_party_repos.is_empty() {
                    "none".to_string()
                } else {
                    audit.third_party_repos.join(", ")
                }
            ),
            potential_impact: "Pacman package signature verification remains enforced.".to_string(),
            recommended_action: "Keep `archlinux-keyring` updated and periodically review third-party repos in `/etc/pacman.conf`.".to_string(),
            component: "pacman".to_string(),
            requires_elevation: false,
            params: json!({
                "repoCount": audit.repos.len(),
                "thirdPartyCount": audit.third_party_repos.len()
            }),
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapEntry {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub notes: String,
}

pub(crate) fn parse_snap_list(stdout: &str) -> Vec<SnapEntry> {
    let mut entries = Vec::new();
    for (idx, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || idx == 0 {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        entries.push(SnapEntry {
            name: cols[0].to_string(),
            version: cols[1].to_string(),
            publisher: cols[4].to_string(),
            notes: cols[5..].join(" "),
        });
    }
    entries
}

fn evaluate_snaps(snaps: &[SnapEntry], findings: &mut Vec<Finding>) {
    let devmode: Vec<&SnapEntry> = snaps
        .iter()
        .filter(|s| s.notes.split(',').any(|n| n.trim() == "devmode"))
        .collect();

    if !devmode.is_empty() {
        let evidence = devmode
            .iter()
            .map(|s| format!("{} ({}) publisher={} notes={}", s.name, s.version, s.publisher, s.notes))
            .collect::<Vec<_>>()
            .join("\n");
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_SNAP_DEVMODE".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Medium,
            status: FindingStatus::Warn,
            title: format!("{} Snap package(s) installed in devmode (unconfined)", devmode.len()),
            description: "Snap packages installed with `--devmode` bypass AppArmor sandbox confinement entirely.".to_string(),
            technical_evidence: evidence,
            potential_impact: "Devmode snaps run without sandbox isolation and do not receive automatic confinement updates.".to_string(),
            recommended_action: "Reinstall production versions from stable channels without `--devmode`, or remove test packages.".to_string(),
            component: "snap".to_string(),
            requires_elevation: false,
            params: json!({
                "count": devmode.len(),
                "names": devmode.iter().map(|s| s.name.as_str()).collect::<Vec<_>>()
            }),
        });
    }

    let classic: Vec<&SnapEntry> = snaps
        .iter()
        .filter(|s| s.notes.split(',').any(|n| n.trim() == "classic"))
        .collect();

    if !classic.is_empty() {
        let evidence = classic
            .iter()
            .map(|s| format!("{} ({}) publisher={} notes={}", s.name, s.version, s.publisher, s.notes))
            .collect::<Vec<_>>()
            .join("\n");
        let names: Vec<&str> = classic.iter().map(|s| s.name.as_str()).collect();
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_SNAP_CLASSIC_CONFINEMENT".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Low,
            status: FindingStatus::Warn,
            title: format!(
                "{} Snap package(s) run with classic confinement (no sandbox): {}",
                classic.len(),
                names.join(", ")
            ),
            description: "Classic-confinement Snap packages have unrestricted access to your user files and system, similar to traditional `.deb` apps. This is normal for IDEs/CLI tools like VS Code, but requires full trust in the publisher.".to_string(),
            technical_evidence: evidence,
            potential_impact: "A compromised classic Snap is not restricted by Snap's AppArmor sandbox.".to_string(),
            recommended_action: "Verify that you recognize and trust the publisher of every listed classic Snap (`snap list`).".to_string(),
            component: "snap".to_string(),
            requires_elevation: false,
            params: json!({
                "count": classic.len(),
                "names": names
            }),
        });
    } else if devmode.is_empty() && !snaps.is_empty() {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_SNAP_CONFINED_OK".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!("All {} installed Snap package(s) use strict confinement", snaps.len()),
            description: "No Snap packages with classic or devmode confinement were found.".to_string(),
            technical_evidence: format!("Inspected {} Snap package(s): 0 classic, 0 devmode.", snaps.len()),
            potential_impact: "Snap applications are confined by AppArmor sandbox policies.".to_string(),
            recommended_action: "No action required.".to_string(),
            component: "snap".to_string(),
            requires_elevation: false,
            params: json!({ "count": snaps.len() }),
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FlatpakApp {
    pub app_id: String,
    pub name: String,
}

pub(crate) fn parse_flatpak_app_list(stdout: &str) -> Vec<FlatpakApp> {
    let mut apps = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, '\t');
        let Some(app_id) = parts.next().map(str::trim) else {
            continue;
        };
        if !is_valid_flatpak_id(app_id) {
            continue;
        }
        let name = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(app_id);
        apps.push(FlatpakApp {
            app_id: app_id.to_string(),
            name: name.to_string(),
        });
    }
    apps
}

fn is_valid_flatpak_id(id: &str) -> bool {
    !id.is_empty()
        && id.contains('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct FlatpakBroadPerms {
    pub high_scope: Vec<String>,   // host, host-os, session-bus, system-bus
    pub medium_scope: Vec<String>, // home, devices=all
}

pub(crate) fn parse_flatpak_broad_permissions(metadata: &str) -> FlatpakBroadPerms {
    let mut result = FlatpakBroadPerms::default();
    let mut in_context = false;

    for raw in metadata.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_context = line == "[Context]";
            continue;
        }
        if !in_context {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let items: Vec<&str> = val
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        match key.trim() {
            "filesystems" => {
                for item in items {
                    if item.starts_with('!') {
                        continue;
                    }
                    let base = item.split(':').next().unwrap_or(item);
                    match base {
                        "host" | "host-os" | "host-etc" => {
                            result.high_scope.push(format!("filesystems={item}"));
                        }
                        "home" => {
                            result.medium_scope.push(format!("filesystems={item}"));
                        }
                        _ => {}
                    }
                }
            }
            "sockets" => {
                for item in items {
                    if matches!(item, "session-bus" | "system-bus") {
                        result.high_scope.push(format!("sockets={item}"));
                    }
                }
            }
            "devices" => {
                for item in items {
                    if item == "all" {
                        result.medium_scope.push("devices=all".to_string());
                    }
                }
            }
            _ => {}
        }
    }

    result
}

fn evaluate_flatpaks(apps: &[FlatpakApp], findings: &mut Vec<Finding>) {
    if apps.is_empty() {
        return;
    }

    let mut high_risk_apps = Vec::new();
    let mut broad_apps = Vec::new();

    for app in apps.iter().take(MAX_FLATPAK_APPS_TO_INSPECT) {
        let Ok(out) = run_readonly_command(
            AllowedBinary::Flatpak,
            &["info", "--show-permissions", &app.app_id],
        ) else {
            continue;
        };
        if !out.success() {
            continue;
        }
        let perms = parse_flatpak_broad_permissions(&out.stdout);
        if !perms.high_scope.is_empty() {
            let mut all_flags = perms.high_scope;
            all_flags.extend(perms.medium_scope);
            high_risk_apps.push(format!(
                "{} ({}): {}",
                app.name,
                app.app_id,
                all_flags.join(", ")
            ));
        } else if !perms.medium_scope.is_empty() {
            broad_apps.push(format!(
                "{} ({}): {}",
                app.name,
                app.app_id,
                perms.medium_scope.join(", ")
            ));
        }
    }

    if !high_risk_apps.is_empty() || !broad_apps.is_empty() {
        let has_high = !high_risk_apps.is_empty();
        let total = high_risk_apps.len() + broad_apps.len();
        let mut lines = Vec::new();
        lines.extend(high_risk_apps);
        lines.extend(broad_apps);

        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_FLATPAK_BROAD_PERMISSIONS".to_string(),
            module: ModuleId::Applications,
            severity: if has_high { Severity::Medium } else { Severity::Low },
            status: FindingStatus::Warn,
            title: format!(
                "{total} Flatpak application(s) have broad host/home sandbox permissions"
            ),
            description: "One or more Flatpak apps request broad access to your home directory, host filesystem, D-Bus, or all devices, weakening sandbox isolation.".to_string(),
            technical_evidence: lines.join("\n"),
            potential_impact: "If an app with broad filesystem or device access is compromised, it can read or modify data outside its sandbox.".to_string(),
            recommended_action: "Review and tighten unnecessary permissions using Flatseal or `flatpak override --user` where practical.".to_string(),
            component: "flatpak".to_string(),
            requires_elevation: false,
            params: json!({ "count": total, "hasHostAccess": has_high }),
        });
    } else {
        findings.push(Finding {
            id: Uuid::new_v4().to_string(),
            rule_id: "APPS_FLATPAK_PERMISSIONS_OK".to_string(),
            module: ModuleId::Applications,
            severity: Severity::Informational,
            status: FindingStatus::Pass,
            title: format!(
                "All {} inspected Flatpak app(s) use scoped sandbox permissions",
                apps.len().min(MAX_FLATPAK_APPS_TO_INSPECT)
            ),
            description: "No Flatpak applications with full host/home filesystem or D-Bus bypass permissions were detected.".to_string(),
            technical_evidence: apps
                .iter()
                .map(|a| format!("{} ({})", a.name, a.app_id))
                .collect::<Vec<_>>()
                .join("\n"),
            potential_impact: "Flatpak applications operate within tight sandbox boundaries.".to_string(),
            recommended_action: "No action required.".to_string(),
            component: "flatpak".to_string(),
            requires_elevation: false,
            params: json!({ "count": apps.len() }),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_and_deb822_apt_sources() {
        let deb822 = "\
Types: deb
URIs: http://ru.archive.ubuntu.com/ubuntu/
Suites: resolute
Components: main

Types: deb
URIs: https://persistent.oaistatic.com/codex-app-prod/linux/deb
Suites: stable
Components: main
";
        let entries = parse_deb822_sources(deb822, "test.sources");
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_official);
        assert!(!entries[1].is_official);
        assert!(!entries[1].trusted_yes);

        let legacy = "deb [trusted=yes] http://example.com/repo noble main\n";
        let l_entries = parse_legacy_apt_list(legacy, "custom.list");
        assert_eq!(l_entries.len(), 1);
        assert!(l_entries[0].trusted_yes);
        assert!(l_entries[0].uses_http);
        assert!(!l_entries[0].is_official);
    }

    #[test]
    fn parses_snap_list_and_detects_classic_and_devmode() {
        let sample = "\
Name     Version  Rev  Tracking       Publisher    Notes
firefox  161.0    926  latest/stable  mozilla**    -
code     c1c08d4b 285  latest/stable  vscode**     classic
";
        let snaps = parse_snap_list(sample);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[1].name, "code");
        assert_eq!(snaps[1].notes, "classic");
    }

    #[test]
    fn parses_flatpak_broad_permissions() {
        let sample = "\
[Context]
shared=network;ipc;
sockets=x11;session-bus;
devices=all;
filesystems=home;host:ro;
";
        let perms = parse_flatpak_broad_permissions(sample);
        assert!(perms.high_scope.iter().any(|p| p.contains("host:ro")));
        assert!(perms.high_scope.iter().any(|p| p.contains("session-bus")));
        assert!(perms.medium_scope.iter().any(|p| p.contains("home")));
        assert!(perms.medium_scope.iter().any(|p| p.contains("devices=all")));
    }

    #[test]
    fn parses_rpm_and_zypper_repo_files() {
        let sample = "\
[fedora]
name=Fedora 42 - x86_64
metalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-42&arch=x86_64
enabled=1
gpgcheck=1

[insecure-third-party]
name=Custom Repo
baseurl=http://repo.example.com/rpm/
enabled=1
gpgcheck=0

[disabled-repo]
name=Disabled Repo
baseurl=http://disabled.example.com/rpm/
enabled=0
gpgcheck=0
";
        let repos = parse_rpm_repo_file(sample, "/etc/yum.repos.d/test.repo");
        assert_eq!(repos.len(), 2);
        assert_eq!(repos[0].repo_id, "fedora");
        assert!(repos[0].is_official);
        assert!(!repos[0].gpgcheck_disabled);
        assert!(!repos[0].uses_http);

        assert_eq!(repos[1].repo_id, "insecure-third-party");
        assert!(!repos[1].is_official);
        assert!(repos[1].gpgcheck_disabled);
        assert!(repos[1].uses_http);
    }

    #[test]
    fn parses_pacman_conf_siglevel_and_repos() {
        let sample = "\
[options]
HoldPkg = pacman glibc
SigLevel = Required DatabaseOptional

[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

[custom-unsafe]
SigLevel = Never
Server = http://mirror.example.org/arch/$arch
";
        let audit = parse_pacman_conf(sample);
        assert_eq!(audit.repos, vec!["core", "extra", "custom-unsafe"]);
        assert_eq!(audit.third_party_repos, vec!["custom-unsafe"]);
        assert_eq!(audit.unsigned_sections.len(), 1);
        assert!(audit.unsigned_sections[0].contains("[custom-unsafe]"));
        assert_eq!(audit.http_servers.len(), 1);
    }
}
