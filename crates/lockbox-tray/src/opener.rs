//! Opens a vault by starting `lockbox unlock` (the command-line tool), and
//! closes it with the same named event `lockbox lock` uses.
//!
//! Each open vault runs in its own `lockbox` process, as it does from the
//! command line, so the tray app crashing or being closed never touches an
//! open vault's files, and a vault opened from the command line can be
//! locked from the tray (and the other way round).
//!
//! The password goes to the process on its standard input (a pipe), as the
//! tests and scripts give it. Its messages go to a log file
//! (`logs\<name>-<hash>.log` in the settings folder), not to a pipe: a pipe
//! would break if the tray app closed while the vault was open, and the
//! mount must never fail writing a message. Only the first line of its
//! standard output, where the vault opened, comes back through a pipe.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use lockbox_vault::config::{self, OpenAt};

/// Why a vault didn't open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenError {
    /// What `lockbox` said, without its `lockbox: ` prefix.
    pub message: String,
    /// The password was wrong (so asking again makes sense).
    pub wrong_password: bool,
}

impl OpenError {
    fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        let wrong_password = message.contains("wrong password");
        Self {
            message,
            wrong_password,
        }
    }
}

/// Starts `lockbox unlock` processes.
#[derive(Debug, Clone)]
pub struct Opener {
    /// `lockbox.exe`.
    pub exe: PathBuf,
    /// Lockbox's settings folder, given to each process so it reads the
    /// same vault list and settings as the tray. Messages go to its `logs`.
    pub config_dir: PathBuf,
}

impl Opener {
    /// `lockbox` beside the running program (`LOCKBOX_CLI` overrides it),
    /// logging under `config_dir\logs`.
    pub fn beside_this_program(config_dir: &Path) -> anyhow::Result<Self> {
        let exe = match std::env::var_os("LOCKBOX_CLI") {
            Some(p) => PathBuf::from(p),
            None => {
                let me = std::env::current_exe()?;
                me.with_file_name(if cfg!(windows) {
                    "lockbox.exe"
                } else {
                    "lockbox"
                })
            }
        };
        if !exe.is_file() {
            anyhow::bail!(
                "can't find the Lockbox command-line tool at {}; reinstall Lockbox",
                exe.display()
            );
        }
        Ok(Self {
            exe,
            config_dir: config_dir.to_path_buf(),
        })
    }

    /// Where each process's messages go.
    pub fn log_dir(&self) -> PathBuf {
        self.config_dir.join("logs")
    }

    /// The log file for the vault at `vault`.
    pub fn log_file(&self, vault: &Path) -> PathBuf {
        let name: String = config::display_name(vault)
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == ' ' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(40)
            .collect();
        // FNV-1a of the path, so two vaults with one name keep two logs.
        let mut hash: u32 = 0x811c_9dc5;
        for b in vault.to_string_lossy().to_lowercase().bytes() {
            hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
        self.log_dir().join(format!("{name}-{hash:08x}.log"))
    }

    /// Opens the vault at `vault` with `password`, where `open_at` says,
    /// and returns where it opened (`V:\` or a folder). Blocks for the
    /// password check (about a second). `on_exit` runs on another thread
    /// when the `lockbox` process ends (the vault was locked, or it died),
    /// so the tray can refresh.
    pub fn open(
        &self,
        vault: &Path,
        open_at: OpenAt,
        password: &str,
        on_exit: impl FnOnce() + Send + 'static,
    ) -> Result<String, OpenError> {
        let log_dir = self.log_dir();
        fs::create_dir_all(&log_dir)
            .map_err(|e| OpenError::new(format!("can't create {}: {e}", log_dir.display())))?;
        let log_path = self.log_file(vault);
        let log = File::create(&log_path)
            .map_err(|e| OpenError::new(format!("can't write {}: {e}", log_path.display())))?;

        let mut cmd = Command::new(&self.exe);
        cmd.arg("unlock")
            .arg(vault)
            .env("LOCKBOX_CONFIG_DIR", &self.config_dir)
            .env_remove("LOCKBOX_TEST_CRASH_AT");
        match open_at {
            OpenAt::Drive(Some(letter)) => {
                cmd.arg("--drive").arg(format!("{letter}:"));
            }
            OpenAt::Folder => {
                cmd.arg("--at-folder");
            }
            // The list's own choice, which is a free letter.
            OpenAt::Drive(None) => {}
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(log));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| OpenError::new(format!("can't start {}: {e}", self.exe.display())))?;

        {
            let mut stdin = child.stdin.take().expect("stdin is piped");
            let mut line = zeroize::Zeroizing::new(Vec::with_capacity(password.len() + 1));
            line.extend_from_slice(password.as_bytes());
            line.push(b'\n');
            // It may have stopped before reading (a vault already open).
            let _ = stdin.write_all(&line);
        }
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout is piped"));
        let mut first = String::new();
        let read = stdout.read_line(&mut first);
        let opened = first.trim();
        if read.is_ok() && !opened.is_empty() {
            let opened = opened.to_string();
            std::thread::spawn(move || {
                // Keep reading so the process never blocks writing.
                let mut rest = String::new();
                while matches!(stdout.read_line(&mut rest), Ok(n) if n > 0) {
                    rest.clear();
                }
                let _ = child.wait();
                on_exit();
            });
            return Ok(opened);
        }
        let status = child.wait();
        on_exit();
        let said = fs::read_to_string(&log_path).unwrap_or_default();
        Err(OpenError::new(error_from_log(&said).unwrap_or_else(|| {
            format!(
                "lockbox stopped ({}) without opening the vault",
                status.map_or_else(|e| e.to_string(), |s| s.to_string())
            )
        })))
    }
}

/// The error `lockbox` reported: its last `lockbox: ...` message. The
/// password prompt (`Password: `) has no line break after it, so the first
/// message can share its line.
pub fn error_from_log(text: &str) -> Option<String> {
    text.lines()
        .rev()
        .find_map(|l| l.find("lockbox: ").map(|at| &l[at + "lockbox: ".len()..]))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Closes the open vault at `vault` (as `lockbox lock` does) and waits
/// until it has saved and closed. `Ok(false)` if it wasn't open.
pub fn close(vault: &Path) -> anyhow::Result<bool> {
    lockbox_mount::request_close(vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_come_from_the_last_lockbox_line() {
        // As `lockbox unlock` writes it: the prompt, then the error.
        let log = "Password: lockbox: wrong password (or the vault header is damaged)\n";
        let e = OpenError::new(error_from_log(log).unwrap());
        assert!(e.wrong_password);
        assert_eq!(e.message, "wrong password (or the vault header is damaged)");
        let log = "Password: lockbox: a warning\nmore\nlockbox: the last one\n";
        assert_eq!(error_from_log(log).unwrap(), "the last one");
        assert_eq!(error_from_log("Password: \n"), None);
        assert!(!OpenError::new("this vault is already open").wrong_password);
    }

    #[test]
    fn log_names_are_tidy_and_differ_by_path() {
        let o = Opener {
            exe: PathBuf::from("lockbox"),
            config_dir: PathBuf::from("config"),
        };
        let a = o.log_file(Path::new("/one/Tax: 2026?.lockbox"));
        let b = o.log_file(Path::new("/two/Tax: 2026?.lockbox"));
        assert_ne!(a, b);
        let name = a.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("Tax_ 2026_-"), "{name}");
        assert!(name.ends_with(".log"));
    }
}
