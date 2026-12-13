//! Asking for passwords, recovery words and confirmations.
//!
//! At a terminal, passwords are read without echo. When standard input is
//! a pipe or file (scripts and tests), each answer is one line from it.
//! With `--windows` (the right-click menu), each question is a window
//! instead ([`use_windows`]), with Show password; cancelling one stops the
//! command with [`Cancelled`].

use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use lockbox_core::RecoveryKey;
use zeroize::Zeroizing;

/// The vault's name in the windows' titles, once `--windows` is on.
#[cfg_attr(not(windows), allow(dead_code))]
static WINDOWS: OnceLock<String> = OnceLock::new();

/// Someone cancelled a window: the command stops having changed nothing,
/// and says nothing more.
#[derive(Debug)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled; nothing was changed")
    }
}

impl std::error::Error for Cancelled {}

/// Asks in windows from now on, titled with `name` (the folder or vault).
#[cfg(windows)]
pub fn use_windows(name: &str) {
    if WINDOWS.set(name.to_string()).is_ok() {
        lockbox_ui::dpi_aware();
    }
}

/// The vault's name, if questions are asked in windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn in_windows() -> Option<&'static str> {
    WINDOWS.get().map(String::as_str)
}

/// The title of the windows for `name`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn window_title(name: &str) -> String {
    format!("Lockbox: {name}")
}

/// Reads one line from standard input, without its line ending.
fn read_line(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush().ok();
    let mut line = Zeroizing::new(String::new());
    let n = io::stdin()
        .lock()
        .read_line(&mut line)
        .context("can't read from standard input")?;
    if n == 0 {
        bail!("no answer (standard input ended)");
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Asks for a secret, without echo at a terminal.
pub fn secret(prompt: &str) -> Result<Zeroizing<String>> {
    #[cfg(windows)]
    if let Some(name) = in_windows() {
        return windows::secret(name, prompt.trim_end(), None);
    }
    if io::stdin().is_terminal() {
        let answer = rpassword::prompt_password(prompt).context("can't read the password")?;
        Ok(Zeroizing::new(answer))
    } else {
        read_line(prompt)
    }
}

/// Asks for a line of text that isn't secret.
pub fn line(prompt: &str) -> Result<Zeroizing<String>> {
    read_line(prompt)
}

/// Asks for the master password of an existing vault.
pub fn password() -> Result<Zeroizing<String>> {
    secret("Password: ")
}

/// Asks for a new password twice and checks both match.
pub fn new_password(prompt: &str) -> Result<Zeroizing<String>> {
    #[cfg(windows)]
    if let Some(name) = in_windows() {
        return windows::new_password(name);
    }
    let first = secret(prompt)?;
    if first.is_empty() {
        bail!("the password can't be empty");
    }
    let second = secret("Type it again: ")?;
    if *first != *second {
        bail!("the two passwords don't match; nothing was changed");
    }
    Ok(first)
}

/// Asks for the 24 recovery words.
pub fn recovery_key() -> Result<RecoveryKey> {
    #[cfg(windows)]
    if let Some(name) = in_windows() {
        return windows::recovery_key(name);
    }
    let words = secret("Recovery key (24 words): ")?;
    RecoveryKey::from_words(&words).context("those aren't the 24 words of a recovery key")
}

#[cfg(windows)]
mod windows {
    use anyhow::Result;
    use lockbox_core::RecoveryKey;
    use lockbox_ui::{ask, password};
    use zeroize::Zeroizing;

    use super::{Cancelled, window_title};

    pub fn secret(name: &str, prompt: &str, problem: Option<&str>) -> Result<Zeroizing<String>> {
        let title = window_title(name);
        ask::ask(&ask::Ask {
            title: &title,
            prompt,
            problem,
            secret: true,
        })
        .ok_or_else(|| Cancelled.into())
    }

    pub fn new_password(name: &str) -> Result<Zeroizing<String>> {
        let title = window_title(name);
        password::new_password(&password::NewPassword {
            title: &title,
            intro: "Choose the password you'll type to unlock this vault. Next comes a \
                    recovery key, which opens it if you forget the password.",
        })
        .ok_or_else(|| Cancelled.into())
    }

    pub fn recovery_key(name: &str) -> Result<RecoveryKey> {
        let mut problem = None;
        loop {
            let words = secret(name, "Recovery key (24 words):", problem)?;
            match RecoveryKey::from_words(&words) {
                Ok(key) => return Ok(key),
                Err(_) => problem = Some("Those aren't the 24 words of a recovery key."),
            }
        }
    }
}
