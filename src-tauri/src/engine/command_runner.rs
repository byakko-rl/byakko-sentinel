use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTPUT_BYTES: usize = 1024 * 1024; // 1 MiB cap per stream

/// Strictly allowlisted system binaries for read-only inspection.
/// Never executes a shell (`sh -c`) and never resolves from untrusted user PATH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedBinary {
    // Linux system binaries
    Systemctl,
    Ss,
    AptCheck,
    AptGet,
    Getent,
    Ufw,
    Nft,
    Iptables,
    FirewallCmd,
    AaStatus,
    Sshd,
    Lsblk,
    XdgOpen,
    Pkexec,
    Snap,
    Flatpak,
    Dnf,
    Pacman,
    Checkupdates,
    Zypper,
    Getenforce,
    Sestatus,
    Rpm,
    // Windows system binaries (resolved strictly under %SystemRoot%\System32)
    WinNetsh,
    WinNetstat,
    WinReg,
    WinSc,
    WinPowerShell,
    WinNet,
    WinManageBde,
    WinTasklist,
    WinSchtasks,
    WinSshd,
    WinWhoami,
    WinIcacls,
    // Android system binaries (resolved strictly under /system/bin or /system/xbin)
    AndroidGetprop,
    AndroidSettings,
    AndroidGetenforce,
    AndroidPm,
    AndroidIp,
    AndroidSs,
    AndroidNetstat,
    AndroidId,
}

impl AllowedBinary {
    pub fn candidate_paths(self) -> &'static [&'static str] {
        match self {
            AllowedBinary::Systemctl => &["/usr/bin/systemctl", "/bin/systemctl"],
            AllowedBinary::Ss => &["/usr/bin/ss", "/bin/ss"],
            AllowedBinary::AptCheck => &["/usr/lib/update-notifier/apt-check"],
            AllowedBinary::AptGet => &["/usr/bin/apt-get"],
            AllowedBinary::Getent => &["/usr/bin/getent"],
            AllowedBinary::Ufw => &["/usr/sbin/ufw", "/sbin/ufw"],
            AllowedBinary::Nft => &["/usr/sbin/nft", "/sbin/nft"],
            AllowedBinary::Iptables => &["/usr/sbin/iptables", "/sbin/iptables"],
            AllowedBinary::FirewallCmd => &["/usr/bin/firewall-cmd"],
            AllowedBinary::AaStatus => &["/usr/sbin/aa-status", "/sbin/aa-status"],
            AllowedBinary::Sshd => &["/usr/sbin/sshd", "/sbin/sshd"],
            AllowedBinary::Lsblk => &["/usr/bin/lsblk", "/bin/lsblk"],
            AllowedBinary::XdgOpen => &["/usr/bin/xdg-open"],
            AllowedBinary::Pkexec => &["/usr/bin/pkexec"],
            AllowedBinary::Snap => &["/usr/bin/snap"],
            AllowedBinary::Flatpak => &["/usr/bin/flatpak"],
            AllowedBinary::Dnf => &["/usr/bin/dnf", "/usr/bin/dnf5"],
            AllowedBinary::Pacman => &["/usr/bin/pacman"],
            AllowedBinary::Checkupdates => &["/usr/bin/checkupdates"],
            AllowedBinary::Zypper => &["/usr/bin/zypper"],
            AllowedBinary::Getenforce => &["/usr/sbin/getenforce", "/usr/bin/getenforce", "/sbin/getenforce"],
            AllowedBinary::Sestatus => &["/usr/sbin/sestatus", "/usr/bin/sestatus", "/sbin/sestatus"],
            AllowedBinary::Rpm => &["/usr/bin/rpm"],
            AllowedBinary::AndroidGetprop => &["/system/bin/getprop"],
            AllowedBinary::AndroidSettings => &["/system/bin/settings"],
            AllowedBinary::AndroidGetenforce => &["/system/bin/getenforce"],
            AllowedBinary::AndroidPm => &["/system/bin/pm"],
            AllowedBinary::AndroidIp => &["/system/bin/ip"],
            AllowedBinary::AndroidSs => &["/system/bin/ss"],
            AllowedBinary::AndroidNetstat => &["/system/bin/netstat"],
            AllowedBinary::AndroidId => &["/system/bin/id"],
            AllowedBinary::WinNetsh
            | AllowedBinary::WinNetstat
            | AllowedBinary::WinReg
            | AllowedBinary::WinSc
            | AllowedBinary::WinPowerShell
            | AllowedBinary::WinNet
            | AllowedBinary::WinManageBde
            | AllowedBinary::WinTasklist
            | AllowedBinary::WinSchtasks
            | AllowedBinary::WinSshd
            | AllowedBinary::WinWhoami
            | AllowedBinary::WinIcacls => &[],
        }
    }

    fn windows_relative_path(self) -> Option<&'static str> {
        match self {
            AllowedBinary::WinNetsh => Some(r"System32\netsh.exe"),
            AllowedBinary::WinNetstat => Some(r"System32\netstat.exe"),
            AllowedBinary::WinReg => Some(r"System32\reg.exe"),
            AllowedBinary::WinSc => Some(r"System32\sc.exe"),
            AllowedBinary::WinPowerShell => Some(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
            AllowedBinary::WinNet => Some(r"System32\net.exe"),
            AllowedBinary::WinManageBde => Some(r"System32\manage-bde.exe"),
            AllowedBinary::WinTasklist => Some(r"System32\tasklist.exe"),
            AllowedBinary::WinSchtasks => Some(r"System32\schtasks.exe"),
            AllowedBinary::WinSshd => Some(r"System32\OpenSSH\sshd.exe"),
            AllowedBinary::WinWhoami => Some(r"System32\whoami.exe"),
            AllowedBinary::WinIcacls => Some(r"System32\icacls.exe"),
            _ => None,
        }
    }

    pub fn resolve(self) -> Option<PathBuf> {
        if let Some(rel) = self.windows_relative_path() {
            let root = windows_system_root()?;
            let candidate = root.join(rel);
            return candidate.is_file().then_some(candidate);
        }

        self.candidate_paths()
            .iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .map(Path::to_path_buf)
    }

    pub fn is_available(self) -> bool {
        self.resolve().is_some()
    }
}

fn windows_system_root() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        if root.is_absolute() && root.is_dir() {
            Some(root)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CommandRunError {
    #[error("Binary is not installed on this host")]
    BinaryNotFound,
    #[error("Invalid command argument")]
    InvalidArgument,
    #[error("Failed to spawn process: {0}")]
    SpawnFailed(#[from] std::io::Error),
}

pub fn run_readonly_command(
    binary: AllowedBinary,
    args: &[&str],
) -> Result<CommandOutput, CommandRunError> {
    run_readonly_command_with_timeout(binary, args, DEFAULT_TIMEOUT)
}

pub fn run_readonly_command_with_timeout(
    binary: AllowedBinary,
    args: &[&str],
    timeout: Duration,
) -> Result<CommandOutput, CommandRunError> {
    for arg in args {
        if arg.contains('\0') {
            return Err(CommandRunError::InvalidArgument);
        }
    }

    let path = binary.resolve().ok_or(CommandRunError::BinaryNotFound)?;

    let mut cmd = Command::new(&path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    configure_sanitized_env(&mut cmd);
    configure_no_window(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            crate::diagnostics::log_warn(
                "cmd",
                &format!("spawn failed for {binary:?}: {err}"),
            );
            return Err(err.into());
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || read_capped(stdout_pipe, MAX_OUTPUT_BYTES));
    let stderr_handle = thread::spawn(move || read_capped(stderr_pipe, MAX_OUTPUT_BYTES));

    let start = Instant::now();
    let mut timed_out = false;
    let mut exit_code = None;

    loop {
        match child.try_wait()? {
            Some(status) => {
                exit_code = status.code();
                break;
            }
            None => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    let (stdout_bytes, stdout_trunc) = stdout_handle
        .join()
        .unwrap_or_else(|_| (Vec::new(), false));
    let (stderr_bytes, stderr_trunc) = stderr_handle
        .join()
        .unwrap_or_else(|_| (Vec::new(), false));

    let stdout_str = decode_console_output(&stdout_bytes);
    let stderr_str = decode_console_output(&stderr_bytes);
    let elapsed_ms = start.elapsed().as_millis();

    let is_expected_reg_missing = binary == AllowedBinary::WinReg && exit_code == Some(1);

    if timed_out {
        crate::diagnostics::log_warn(
            "cmd",
            &format!(
                "{binary:?} timed out after {}ms (limit {}ms)",
                elapsed_ms,
                timeout.as_millis()
            ),
        );
    } else if exit_code != Some(0) && !is_expected_reg_missing {
        crate::diagnostics::log_warn(
            "cmd",
            &format!(
                "{binary:?} exited with {:?} in {}ms; stderr='{}'",
                exit_code,
                elapsed_ms,
                snippet_for_log(&stderr_str, 200)
            ),
        );
    }

    Ok(CommandOutput {
        exit_code,
        stdout: stdout_str,
        stderr: stderr_str,
        timed_out,
        truncated: stdout_trunc || stderr_trunc,
    })
}

fn configure_sanitized_env(cmd: &mut Command) {
    cmd.env_clear();

    #[cfg(target_os = "android")]
    {
        cmd.env("LC_ALL", "C")
            .env("LANG", "C")
            .env("PATH", "/system/bin:/system/xbin:/vendor/bin");
    }

    #[cfg(not(any(target_os = "windows", target_os = "android")))]
    {
        cmd.env("LC_ALL", "C")
            .env("LANG", "C")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    }

    #[cfg(target_os = "windows")]
    {
        let root = windows_system_root()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| r"C:\Windows".to_string());
        let safe_path = format!(
            r"{root}\System32;{root};{root}\System32\Wbem;{root}\System32\WindowsPowerShell\v1.0"
        );
        cmd.env("PATH", safe_path);

        for var in [
            "SystemRoot",
            "WINDIR",
            "SystemDrive",
            "COMSPEC",
            "PATHEXT",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "ProgramData",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "PSModulePath",
            "COMPUTERNAME",
            "USERNAME",
            "USERDOMAIN",
        ] {
            if let Ok(val) = std::env::var(var) {
                cmd.env(var, val);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn configure_no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(target_os = "windows"))]
fn configure_no_window(_cmd: &mut Command) {}

/// Helper to run a read-only PowerShell script snippet with `-NoProfile -NonInteractive -ExecutionPolicy Bypass`
/// and UTF-8 output encoding forced so stdout is always clean UTF-8 regardless of Windows system locale.
pub fn run_readonly_powershell(
    script: &str,
    timeout: Duration,
) -> Result<CommandOutput, CommandRunError> {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; {script}"
    );
    run_readonly_command_with_timeout(
        AllowedBinary::WinPowerShell,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &wrapped,
        ],
        timeout,
    )
}

/// Builds a safely quoted Windows `Start-Process -ArgumentList` string for `--privileged-probe-file`.
/// PowerShell 5.1 joins string arrays with spaces WITHOUT quoting elements that contain spaces
/// (such as `C:\Users\John Doe\AppData\Local\Byakko Sentinel\...`), which breaks argument parsing.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn format_windows_uac_argument_list(
    modules_csv: &str,
    output_path: &Path,
) -> Result<String, CommandRunError> {
    if modules_csv.is_empty()
        || !modules_csv
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '_' || c == ',')
    {
        return Err(CommandRunError::InvalidArgument);
    }

    let out_str = output_path.to_str().ok_or(CommandRunError::InvalidArgument)?;
    if out_str.is_empty()
        || out_str
            .chars()
            .any(|c| matches!(c, '\0' | '"' | '\r' | '\n'))
    {
        return Err(CommandRunError::InvalidArgument);
    }

    Ok(format!("--privileged-probe-file {modules_csv} \"{out_str}\""))
}

/// Runs our own compiled binary in strictly read-only `--privileged-probe-file` mode via Windows UAC (`RunAs`).
/// Passes executable path and pre-quoted argument string via environment variables to prevent argument injection.
#[cfg(target_os = "windows")]
pub fn run_self_windows_elevated_probe(
    exe_path: &Path,
    modules_csv: &str,
    output_path: &Path,
    timeout: Duration,
) -> Result<CommandOutput, CommandRunError> {
    let arg_list = format_windows_uac_argument_list(modules_csv, output_path)?;

    let ps_path = AllowedBinary::WinPowerShell
        .resolve()
        .ok_or(CommandRunError::BinaryNotFound)?;

    // Note: Do NOT pass `-WindowStyle Hidden` to `Start-Process -Verb RunAs` and do NOT pass
    // `-NonInteractive` to powershell.exe — that combination suppresses or breaks the UAC prompt
    // on Windows 10/11. Our compiled binary already uses `windows_subsystem = "windows"`, so no
    // console window is created for the elevated probe process.
    let script = concat!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
        "try { ",
        "$p = Start-Process -FilePath $env:BYAKKO_PROBE_EXE ",
        "-ArgumentList $env:BYAKKO_PROBE_ARGS ",
        "-Verb RunAs -Wait -PassThru -ErrorAction Stop; ",
        "if ($null -eq $p) { ",
        "[Console]::Error.WriteLine('UAC_LAUNCH_FAILED: Start-Process returned null process handle'); exit 1 ",
        "} ",
        "if ($p.ExitCode -ne 0) { ",
        "[Console]::Error.WriteLine(\"ELEVATED_PROBE_FAILED: child exited with code $($p.ExitCode)\"); exit $p.ExitCode ",
        "} ",
        "if (-not (Test-Path -LiteralPath $env:BYAKKO_PROBE_OUT)) { ",
        "[Console]::Error.WriteLine(\"ELEVATED_PROBE_NO_OUTPUT: probe completed without writing $($env:BYAKKO_PROBE_OUT)\"); exit 1 ",
        "} ",
        "exit 0 ",
        "} catch [System.ComponentModel.Win32Exception] { ",
        "if ($_.Exception.NativeErrorCode -eq 1223) { [Console]::Error.WriteLine('UAC_CANCELLED'); exit 1223 } ",
        "[Console]::Error.WriteLine(\"Win32Exception ($($_.Exception.NativeErrorCode)): $($_.Exception.Message)\"); exit 1 ",
        "} catch { ",
        "[Console]::Error.WriteLine($_.Exception.Message); exit 1 ",
        "}"
    );

    let mut cmd = Command::new(&ps_path);
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    configure_sanitized_env(&mut cmd);
    cmd.env("BYAKKO_PROBE_EXE", exe_path)
        .env("BYAKKO_PROBE_ARGS", &arg_list)
        .env("BYAKKO_PROBE_OUT", output_path);

    crate::diagnostics::log_info(
        "uac",
        &format!(
            "starting Windows UAC elevated probe: modules=[{modules_csv}], out={}",
            output_path.display()
        ),
    );

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            crate::diagnostics::log_error(
                "uac",
                &format!("failed to spawn PowerShell UAC launcher: {err}"),
            );
            return Err(err.into());
        }
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || read_capped(stdout_pipe, MAX_OUTPUT_BYTES));
    let stderr_handle = thread::spawn(move || read_capped(stderr_pipe, MAX_OUTPUT_BYTES));

    let start = Instant::now();
    let mut timed_out = false;
    let mut exit_code = None;

    loop {
        match child.try_wait()? {
            Some(status) => {
                exit_code = status.code();
                break;
            }
            None => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let (stdout_bytes, stdout_trunc) = stdout_handle
        .join()
        .unwrap_or_else(|_| (Vec::new(), false));
    let (stderr_bytes, stderr_trunc) = stderr_handle
        .join()
        .unwrap_or_else(|_| (Vec::new(), false));

    let stdout_str = decode_console_output(&stdout_bytes);
    let stderr_str = decode_console_output(&stderr_bytes);
    let elapsed_ms = start.elapsed().as_millis();

    if timed_out {
        crate::diagnostics::log_warn(
            "uac",
            &format!("Windows UAC probe timed out after {}ms", elapsed_ms),
        );
    } else if exit_code == Some(1223) || stderr_str.contains("UAC_CANCELLED") {
        crate::diagnostics::log_warn(
            "uac",
            &format!(
                "Windows UAC prompt cancelled by user (exit={:?}, elapsed={}ms)",
                exit_code, elapsed_ms
            ),
        );
    } else if exit_code != Some(0) {
        crate::diagnostics::log_error(
            "uac",
            &format!(
                "Windows UAC probe failed (exit={:?}, elapsed={}ms): stderr='{}'",
                exit_code,
                elapsed_ms,
                snippet_for_log(&stderr_str, 200)
            ),
        );
    } else {
        crate::diagnostics::log_info(
            "uac",
            &format!("Windows UAC probe succeeded in {}ms", elapsed_ms),
        );
    }

    Ok(CommandOutput {
        exit_code,
        stdout: stdout_str,
        stderr: stderr_str,
        timed_out,
        truncated: stdout_trunc || stderr_trunc,
    })
}

fn snippet_for_log(text: &str, max_chars: usize) -> String {
    let compact: String = text
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            other => other,
        })
        .collect();
    let trimmed = compact.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars).collect();
        s.push_str("...");
        s
    }
}

fn read_capped<R: Read>(stream: Option<R>, cap: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = stream else {
        return (Vec::new(), false);
    };

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < cap {
                    let remaining = cap - buf.len();
                    let to_copy = n.min(remaining);
                    buf.extend_from_slice(&chunk[..to_copy]);
                    if to_copy < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }

    (buf, truncated)
}

/// Safely opens an existing local directory in the system's default file manager.
/// Keeps all process spawning isolated inside `command_runner.rs` without shell execution.
pub fn open_directory_in_file_manager(dir: &Path) -> Result<(), CommandRunError> {
    if !dir.is_dir() {
        return Err(CommandRunError::InvalidArgument);
    }

    #[cfg(target_os = "linux")]
    {
        let bin = AllowedBinary::XdgOpen
            .resolve()
            .ok_or(CommandRunError::BinaryNotFound)?;
        Command::new(bin)
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        Command::new("explorer.exe")
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = dir;
        Err(CommandRunError::BinaryNotFound)
    }
}

const ALLOWED_EXTERNAL_URL_PREFIXES: &[&str] = &[
    "https://byakko-rl.github.io/",
    "https://github.com/byakko-rl/byakko-sentinel/",
];

/// Validates that an external URL is strictly HTTPS, belongs to the official Byakko
/// allowlist, and contains no whitespace, control characters, or shell metacharacters.
pub fn is_allowed_external_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.len() > 512 {
        return false;
    }
    if !ALLOWED_EXTERNAL_URL_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return false;
    }
    !trimmed.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '"' | '\'' | '`' | '$' | ';' | '|' | '<' | '>' | '\\')
    })
}

/// Safely opens an allowlisted HTTPS URL in the user's default system browser without a shell.
pub fn open_external_url_in_browser(url: &str) -> Result<(), CommandRunError> {
    let trimmed = url.trim();
    if !is_allowed_external_url(trimmed) {
        return Err(CommandRunError::InvalidArgument);
    }

    #[cfg(target_os = "linux")]
    {
        let bin = AllowedBinary::XdgOpen
            .resolve()
            .ok_or(CommandRunError::BinaryNotFound)?;
        Command::new(bin)
            .arg(trimmed)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        // Use rundll32 url.dll,FileProtocolHandler directly (no cmd.exe shell),
        // so query parameters containing '&' are never interpreted as shell separators.
        let mut cmd = Command::new("rundll32.exe");
        configure_no_window(&mut cmd);
        cmd.arg("url.dll,FileProtocolHandler")
            .arg(trimmed)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg(trimmed)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = trimmed;
        Err(CommandRunError::BinaryNotFound)
    }
}

/// Runs our own compiled binary in strictly read-only `--privileged-probe` mode via `/usr/bin/pkexec`.
/// Preserves only the minimal desktop session variables required by the Polkit authentication prompt.
#[cfg(target_os = "linux")]
pub fn run_self_privileged_probe(
    exe_path: &Path,
    modules_csv: &str,
    timeout: Duration,
) -> Result<CommandOutput, CommandRunError> {
    if modules_csv.is_empty()
        || !modules_csv
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '_' || c == ',')
    {
        return Err(CommandRunError::InvalidArgument);
    }

    let pkexec_path = AllowedBinary::Pkexec
        .resolve()
        .ok_or(CommandRunError::BinaryNotFound)?;

    let mut cmd = Command::new(&pkexec_path);
    cmd.arg(exe_path)
        .arg("--privileged-probe")
        .arg(modules_csv)
        .env_clear()
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Preserve only display/session variables needed by the native Polkit GUI agent
    for var in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
    ] {
        if let Ok(val) = std::env::var(var) {
            cmd.env(var, val);
        }
    }

    crate::diagnostics::log_info(
        "pkexec",
        &format!("starting Linux pkexec elevated probe: modules=[{modules_csv}]"),
    );

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            crate::diagnostics::log_error("pkexec", &format!("failed to spawn pkexec: {err}"));
            return Err(err.into());
        }
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || read_capped(stdout_pipe, MAX_OUTPUT_BYTES * 4));
    let stderr_handle = thread::spawn(move || read_capped(stderr_pipe, MAX_OUTPUT_BYTES));

    let start = Instant::now();
    let mut timed_out = false;
    let mut exit_code = None;

    loop {
        match child.try_wait()? {
            Some(status) => {
                exit_code = status.code();
                break;
            }
            None => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let (stdout_bytes, stdout_trunc) = stdout_handle
        .join()
        .unwrap_or_else(|_| (Vec::new(), false));
    let (stderr_bytes, stderr_trunc) = stderr_handle
        .join()
        .unwrap_or_else(|_| (Vec::new(), false));

    let stdout_str = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_str = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let elapsed_ms = start.elapsed().as_millis();

    if timed_out {
        crate::diagnostics::log_warn(
            "pkexec",
            &format!("Linux pkexec probe timed out after {}ms", elapsed_ms),
        );
    } else if matches!(exit_code, Some(126) | Some(127)) {
        crate::diagnostics::log_warn(
            "pkexec",
            &format!(
                "Linux pkexec authentication cancelled/dismissed (exit={:?}, elapsed={}ms)",
                exit_code, elapsed_ms
            ),
        );
    } else if exit_code != Some(0) {
        crate::diagnostics::log_error(
            "pkexec",
            &format!(
                "Linux pkexec probe failed (exit={:?}, elapsed={}ms): stderr='{}'",
                exit_code,
                elapsed_ms,
                snippet_for_log(&stderr_str, 200)
            ),
        );
    } else {
        crate::diagnostics::log_info(
            "pkexec",
            &format!("Linux pkexec probe succeeded in {}ms", elapsed_ms),
        );
    }

    Ok(CommandOutput {
        exit_code,
        stdout: stdout_str,
        stderr: stderr_str,
        timed_out,
        truncated: stdout_trunc || stderr_trunc,
    })
}

/// Pure-safe IBM/DOS CP866 high-byte (0x80..=0xFF) table for decoding Russian Windows
/// OEM console output (`schtasks.exe`, `reg.exe`, `netstat.exe`, `manage-bde.exe`)
/// without any `unsafe` FFI calls.
#[cfg(any(target_os = "windows", test))]
const CP866_HIGH: [char; 128] = [
    'А', 'Б', 'В', 'Г', 'Д', 'Е', 'Ж', 'З', 'И', 'Й', 'К', 'Л', 'М', 'Н', 'О', 'П',
    'Р', 'С', 'Т', 'У', 'Ф', 'Х', 'Ц', 'Ч', 'Ш', 'Щ', 'Ъ', 'Ы', 'Ь', 'Э', 'Ю', 'Я',
    'а', 'б', 'в', 'г', 'д', 'е', 'ж', 'з', 'и', 'й', 'к', 'л', 'м', 'н', 'о', 'п',
    '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐',
    '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧',
    '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀',
    'р', 'с', 'т', 'у', 'ф', 'х', 'ц', 'ч', 'ш', 'щ', 'ъ', 'ы', 'ь', 'э', 'ю', 'я',
    'Ё', 'ё', 'Є', 'є', 'Ї', 'ї', 'Ў', 'ў', '°', '∙', '·', '√', '№', '¤', '■', '\u{00A0}',
];

/// Decodes raw console output bytes: returns valid UTF-8 verbatim (preserving PowerShell
/// UTF-8 and Unix outputs), and falls back to CP866 OEM decoding on Windows when
/// legacy console utilities emit non-UTF-8 OEM bytes.
pub(crate) fn decode_console_output(bytes: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }

    #[cfg(any(target_os = "windows", test))]
    {
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            if b < 0x80 {
                out.push(char::from(b));
            } else {
                out.push(CP866_HIGH[(b - 0x80) as usize]);
            }
        }
        out
    }

    #[cfg(not(any(target_os = "windows", test)))]
    {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_nul_byte_arguments() {
        let err = run_readonly_command(AllowedBinary::Getent, &["group\0sudo"]).unwrap_err();
        assert!(matches!(err, CommandRunError::InvalidArgument));
    }

    #[test]
    fn formats_windows_uac_argument_list_with_spaces_safely() {
        let path = Path::new(r"C:\Users\John Doe\AppData\Local\Byakko Sentinel\probes\probe-123.json");
        let args = format_windows_uac_argument_list("security_config,firewall", path)
            .expect("valid windows UAC argument string");
        assert_eq!(
            args,
            r#"--privileged-probe-file security_config,firewall "C:\Users\John Doe\AppData\Local\Byakko Sentinel\probes\probe-123.json""#
        );
    }

    #[test]
    fn rejects_unsafe_windows_uac_arguments_and_quotes() {
        let bad_quote = Path::new(r#"C:\Users\Bad"Path\probe.json"#);
        assert!(matches!(
            format_windows_uac_argument_list("firewall", bad_quote),
            Err(CommandRunError::InvalidArgument)
        ));
        let ok_path = Path::new(r"C:\Temp\probe.json");
        assert!(matches!(
            format_windows_uac_argument_list("firewall;whoami", ok_path),
            Err(CommandRunError::InvalidArgument)
        ));
        assert!(matches!(
            format_windows_uac_argument_list("", ok_path),
            Err(CommandRunError::InvalidArgument)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runs_allowlisted_getent_safely() {
        if AllowedBinary::Getent.is_available() {
            let out = run_readonly_command(AllowedBinary::Getent, &["passwd", "root"])
                .expect("getent passwd root should run");
            assert!(out.success());
            assert!(out.stdout.starts_with("root:"));
        }
    }

    #[test]
    fn decodes_windows_cp866_console_output_and_preserves_utf8() {
        // Valid UTF-8 must pass through unchanged
        let utf8 = "Готово / Ready / Обработчик COM";
        assert_eq!(decode_console_output(utf8.as_bytes()), utf8);

        // CP866 bytes for "Готово"
        let cp866_gotovo: &[u8] = &[0x83, 0xAE, 0xE2, 0xAE, 0xA2, 0xAE];
        assert_eq!(decode_console_output(cp866_gotovo), "Готово");

        // CP866 bytes for "Выполняется"
        let cp866_running: &[u8] = &[
            0x82, 0xEB, 0xAF, 0xAE, 0xAB, 0xAD, 0xEF, 0xA5, 0xE2, 0xE1, 0xEF,
        ];
        assert_eq!(decode_console_output(cp866_running), "Выполняется");

        // CP866 bytes for "Обработчик COM"
        let cp866_com: &[u8] = &[
            0x8E, 0xA1, 0xE0, 0xA0, 0xA1, 0xAE, 0xE2, 0xE7, 0xA8, 0xAA, b' ', b'C', b'O', b'M',
        ];
        assert_eq!(decode_console_output(cp866_com), "Обработчик COM");
    }

    #[test]
    fn validates_allowlisted_external_urls() {
        assert!(is_allowed_external_url(
            "https://byakko-rl.github.io/feedback/sentinel/?os=linux&v=0.6.3"
        ));
        assert!(is_allowed_external_url(
            "https://byakko-rl.github.io/feedback/sentinel/?os=android-tv&v=0.6.4"
        ));
        assert!(is_allowed_external_url(
            "https://github.com/byakko-rl/byakko-sentinel/releases/latest"
        ));

        // Reject non-HTTPS, foreign hosts, and shell/whitespace injection
        assert!(!is_allowed_external_url(
            "http://byakko-rl.github.io/feedback/sentinel/"
        ));
        assert!(!is_allowed_external_url("https://example.com/feedback"));
        assert!(!is_allowed_external_url(
            "https://byakko-rl.github.io/feedback/sentinel/?os=linux;rm -rf /"
        ));
        assert!(!is_allowed_external_url(
            "https://byakko-rl.github.io/feedback/sentinel/\" && calc.exe"
        ));
    }
}
