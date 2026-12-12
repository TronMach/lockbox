//! `lockbox unlock <vault>`: opens a vault as a read-only drive until it's
//! locked again (Ctrl+C here, or `lockbox lock` from anywhere).

use std::io::Write;
use std::path::Path;

use anyhow::{Result, bail};
use lockbox_mount::ReadOnlyFs;

use crate::prompt;
use crate::vault::{self, Vault};

/// Parses a `--drive` value: a letter, optionally followed by `:` or `:\`.
pub fn parse_drive(value: &str) -> Result<char, String> {
    let trimmed = value.trim_end_matches(['\\', '/']).trim_end_matches(':');
    let mut chars = trimmed.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Ok(c.to_ascii_uppercase()),
        _ => Err(format!("{value:?} isn't a drive letter (for example Z: )")),
    }
}

pub fn run(path: &Path, drive: Option<char>) -> Result<()> {
    if !cfg!(windows) {
        bail!(
            "opening a vault as a drive needs Windows with WinFsp. To decrypt it back into a \
             normal folder instead, run `lockbox unlock --extract {}`",
            path.display()
        );
    }
    let root = vault::resolve(path)?;
    if root.join(vault::JOURNAL_FILE).is_file() {
        bail!(
            "{} has an unfinished lock or unlock. Finish it first: run `lockbox lock` on the \
             folder again, or `lockbox unlock --extract` on the vault",
            root.display()
        );
    }
    if lockbox_mount::is_mounted(&root) {
        bail!(
            "{} is already open; run `lockbox lock {}` to lock it again",
            root.display(),
            path.display()
        );
    }
    let password = prompt::password()?;
    let vault = Vault::open(&root, password.as_bytes())?;
    drop(password);
    let original = vault.read_info().ok();
    let fs = ReadOnlyFs::new(vault, |problem| eprintln!("lockbox: {problem}"))?;
    let lock_name = original.as_deref().unwrap_or(&root).display().to_string();
    lockbox_mount::mount_and_wait(fs, drive, |point| {
        // The drive on standard output, for scripts.
        println!("{point}\\");
        std::io::stdout().flush().ok();
        eprintln!(
            "Opened {} as {point}\\ (read-only for now). Leave this running; to lock it \
             again, press Ctrl+C here or run `lockbox lock \"{lock_name}\"`.",
            root.display()
        );
    })?;
    eprintln!("Locked again: {} is closed.", root.display());
    Ok(())
}
