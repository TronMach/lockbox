//! `lockbox unlock <vault>`: opens a vault until it's locked again (Ctrl+C
//! here, `lockbox lock` from anywhere, or the tray app). It shows up on a
//! drive letter, or where the folder was locked from with `--at-folder` or
//! the vault list's `open=folder` (see `vaults.rs`). Changes are saved into
//! the vault as programs save them.
//!
//! A vault that holds one locked file always opens on a drive letter (a
//! folder can't be put where a file was), and the first line it prints is
//! the file's path there (`Z:\report.pdf`), so the tray opens the file.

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
    let original = vault.read_original().ok();
    let single_file = original
        .as_ref()
        .filter(|o| o.is_file)
        .and_then(|o| o.path.file_name())
        .map(|n| n.to_string_lossy().into_owned());
    let vault_name = root
        .file_name()
        .map(|n| n.to_string_lossy().trim_end_matches(".lockbox").to_string())
        .unwrap_or_default();
    let fs = VaultFs::new(vault, move |problem| report(&vault_name, problem))?;
    let at = match (vaults::where_to_open(&root, drive, at_folder), &original) {
        (OpenAt::Drive(d), _) => MountAt::Drive(d),
        (OpenAt::Folder, Some(o)) if o.is_file => {
            eprintln!(
                "lockbox: a locked file opens on a drive letter, not where the file was; \
                 opening it on a drive letter"
            );
            MountAt::Drive(None)
        }
        (OpenAt::Folder, Some(o)) => MountAt::Folder(o.path.clone()),
        (OpenAt::Folder, None) => {
            eprintln!(
                "lockbox: the vault doesn't say which folder it was locked from; opening it \
                 on a drive letter instead"
            );
            MountAt::Drive(None)
        }
    };
    let lock_name = original
        .as_ref()
        .map_or(root.as_path(), |o| o.path.as_path())
        .display()
        .to_string();
    lockbox_mount::mount_and_wait(fs, at, |point| {
        // Where it is, on standard output, for scripts: `Z:\` or a folder.
        let shown = if point.ends_with(':') {
            format!("{point}\\")
        } else {
            point.to_string()
        };
        let shown = match &single_file {
            Some(name) => format!("{shown}{name}"),
            None => shown,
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

/// Writes a problem to the log; a save that failed is also shown in a
/// window, since the program that saved the file wasn't told.
fn report(vault: &str, problem: &str) {
    eprintln!("lockbox: {problem}");
    #[cfg(windows)]
    if problem.contains("couldn't be saved") {
        show_save_problem(vault, problem);
    }
    #[cfg(not(windows))]
    let _ = vault;
}

/// Shows one window at a time about saves that failed, on a thread of its
/// own so the drive keeps working while it's up.
#[cfg(windows)]
fn show_save_problem(vault: &str, problem: &str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static SHOWING: AtomicBool = AtomicBool::new(false);
    if std::env::var_os("LOCKBOX_NO_SAVE_WINDOWS").is_some() || SHOWING.swap(true, Ordering::SeqCst)
    {
        return;
    }
    let title = format!("Lockbox: {vault}");
    let text = problem.to_string();
    std::thread::spawn(move || {
        lockbox_ui::notice::notice(&title, "A file couldn't be saved", &text);
        SHOWING.store(false, Ordering::SeqCst);
    });
}
