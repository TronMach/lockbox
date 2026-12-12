//! `lockbox unlock <vault>`: opens a vault until it's locked again (Ctrl+C
//! here, `lockbox lock` from anywhere, or the tray app). It shows up on a
//! drive letter, or where the folder was locked from with `--at-folder` or
//! the vault list's `open=folder` (see `vaults.rs`). Changes are saved into
//! the vault as programs save them.

use std::io::Write;
use std::path::Path;

use anyhow::{Result, bail};
use lockbox_mount::{MountAt, VaultFs};
use lockbox_vault::config::{self, OpenAt};

use crate::prompt;
use crate::vault::{self, Vault};
use crate::vaults;

/// Parses a `--drive` value: a letter, optionally followed by `:` or `:\`.
pub fn parse_drive(value: &str) -> Result<char, String> {
    config::parse_drive_letter(value)
        .ok_or_else(|| format!("{value:?} isn't a drive letter (for example Z: )"))
}

/// Parses `lockbox vaults open-at`'s choice: `drive`, a letter, or `folder`.
pub fn parse_open_at(value: &str) -> Result<OpenAt, String> {
    OpenAt::parse(value).map_err(|_| {
        format!("{value:?} isn't `drive`, a drive letter (for example V: ) or `folder`")
    })
}

pub fn run(path: &Path, drive: Option<char>, at_folder: bool) -> Result<()> {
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
    let fs = VaultFs::new(vault, |problem| eprintln!("lockbox: {problem}"))?;
    let at = match (vaults::where_to_open(&root, drive, at_folder), &original) {
        (OpenAt::Drive(d), _) => MountAt::Drive(d),
        (OpenAt::Folder, Some(folder)) => MountAt::Folder(folder.clone()),
        (OpenAt::Folder, None) => {
            eprintln!(
                "lockbox: the vault doesn't say which folder it was locked from; opening it \
                 on a drive letter instead"
            );
            MountAt::Drive(None)
        }
    };
    let lock_name = original.as_deref().unwrap_or(&root).display().to_string();
    lockbox_mount::mount_and_wait(fs, at, |point| {
        // Where it is, on standard output, for scripts: `Z:\` or a folder.
        let shown = if point.ends_with(':') {
            format!("{point}\\")
        } else {
            point.to_string()
        };
        println!("{shown}");
        std::io::stdout().flush().ok();
        eprintln!(
            "Opened {} at {shown}. Changes are saved into the vault. Leave this running; to \
             lock it again, press Ctrl+C here or run `lockbox lock \"{lock_name}\"`.",
            root.display()
        );
    })?;
    eprintln!("Locked again: {} is closed.", root.display());
    Ok(())
}
