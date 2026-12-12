//! Asking for passwords, recovery words and confirmations.
//!
//! At a terminal, passwords are read without echo. When standard input is
//! a pipe or file (scripts and tests), each answer is one line from it.

use std::io::{self, BufRead, IsTerminal, Write};

use anyhow::{Context, Result, bail};
use lockbox_core::RecoveryKey;
use zeroize::Zeroizing;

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
    let words = secret("Recovery key (24 words): ")?;
    RecoveryKey::from_words(&words).context("those aren't the 24 words of a recovery key")
}
