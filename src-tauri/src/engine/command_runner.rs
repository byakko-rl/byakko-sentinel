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
        }
    }

    pub fn resolve(self) -> Option<PathBuf> {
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
        .env_clear()
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;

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

    Ok(CommandOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
        truncated: stdout_trunc || stderr_trunc,
    })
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

    let mut child = cmd.spawn()?;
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

    Ok(CommandOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
        truncated: stdout_trunc || stderr_trunc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_nul_byte_arguments() {
        let err = run_readonly_command(AllowedBinary::Getent, &["group\0sudo"]).unwrap_err();
        assert!(matches!(err, CommandRunError::InvalidArgument));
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
}
