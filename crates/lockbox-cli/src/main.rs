//! `lockbox`: the command-line tool for Lockbox vaults.
//!
//! - `lockbox lock <folder>` encrypts a folder into a vault (by default
//!   `<folder>.lockbox` beside it) and removes the plain folder;
//!   `lockbox lock <file>` does the same for one file.
//! - `lockbox unlock <vault>` opens it, on a drive letter or where the
//!   folder was, for reading and changing until `lockbox lock`, the tray app
//!   or Ctrl+C closes it; `lockbox unlock --extract <vault>`
//!   decrypts it back into a folder and removes the vault.
//! - `lockbox vaults` lists the vaults the tray app shows and sets where
//!   each one opens.
//! - `lockbox menu add` puts "Lock with Lockbox" on files' and folders'
//!   right-click menu, and "Unlock with Lockbox" on vaults' (Windows).
//! - `lockbox passwd`, `lockbox recover` and `lockbox verify` change the
//!   password, reset it with the recovery key, and check every chunk.
//!
//! Lock and unlock are crash-safe: see `lock.rs`, `extract.rs` and
//! `journal.rs`.

mod extract;
mod journal;
mod keys;
mod lock;
mod menu;
mod open;
mod prompt;
mod settings;
mod vaults;
mod verify;

use lockbox_vault::{fsutil, vault};

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "lockbox",
    version,
    about = "Encrypts folders and files into vaults.",
    long_about = "Encrypts folders and files into vaults. Without the password or the recovery key, \
                  a vault's files can't be recovered: there is no back door."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a folder or a file into a vault and remove the plain one, or
    /// close a vault that's open as a drive.
    ///
    /// Running it again after an interruption finishes the lock.
    Lock {
        /// The folder or file to lock (or the vault, to close it if it's
        /// open).
        folder: PathBuf,
        /// Where to put the vault (default: `<name>.lockbox` beside it).
        #[arg(long, value_name = "VAULT")]
        vault: Option<PathBuf>,
        /// Use an existing recovery key (24 words) instead of making a new one,
        /// so one key opens several vaults.
        #[arg(long, conflicts_with = "recovery_key_out")]
        use_recovery_key: bool,
        /// Write the new recovery key to this file (to print it) instead of
        /// showing it on screen. The file mustn't exist yet.
        #[arg(long, value_name = "FILE")]
        recovery_key_out: Option<PathBuf>,
        /// Wait for Enter before exiting, so a window opened for this
        /// command stays open.
        #[arg(long)]
        wait_at_end: bool,
        /// Ask for the password and show the recovery key in windows,
        /// with Show password, Save to a file and Copy, and show the
        /// outcome in a window (Windows; the right-click menu uses it).
        #[arg(long, conflicts_with = "wait_at_end")]
        windows: bool,
    },
    /// Open a vault on a drive letter or where its folder was (needs
    /// WinFsp), or with --extract, decrypt it back into a normal folder
    /// (or file).
    ///
    /// Without --extract, the vault stays open until `lockbox lock` on it,
    /// the tray app, or Ctrl+C here. Changes made to its files are saved
    /// into the vault. It opens where `lockbox vaults open-at` says, or on
    /// the highest free drive letter. A vault that holds one file always
    /// opens on a drive letter, and prints the file's path there.
    Unlock {
        /// The vault, or the folder or file it was locked from.
        vault: PathBuf,
        /// Decrypt the files back into a normal folder and remove the vault.
        #[arg(long)]
        extract: bool,
        /// Open the vault on this drive letter.
        #[arg(long, value_name = "LETTER", value_parser = open::parse_drive, conflicts_with_all = ["extract", "at_folder"])]
        drive: Option<char>,
        /// Open the vault where its folder was, instead of on a drive letter.
        /// Programs that ask Windows for a file's full path (git, cargo,
        /// .NET) can fail there.
        #[arg(long, conflicts_with = "extract")]
        at_folder: bool,
        /// Where to put the files (default: the folder it was locked from).
        /// For a vault that holds one file: the file's new path.
        #[arg(long, value_name = "FOLDER", requires = "extract")]
        to: Option<PathBuf>,
    },
    /// Change a vault's password. No file is encrypted again.
    Passwd {
        /// The vault, or the folder it was locked from.
        vault: PathBuf,
    },
    /// Set a new password using the recovery key.
    Recover {
        /// The vault, or the folder it was locked from.
        vault: PathBuf,
        /// Also replace the recovery key; the old one stops working.
        #[arg(long)]
        new_recovery_key: bool,
        /// Write the new recovery key to this file instead of showing it.
        #[arg(long, value_name = "FILE", requires = "new_recovery_key")]
        recovery_key_out: Option<PathBuf>,
    },
    /// Check every name and every chunk of a vault and report damage.
    Verify {
        /// The vault, or the folder it was locked from.
        vault: PathBuf,
    },
    /// The list of vaults the tray app shows, and where each one opens.
    Vaults {
        #[command(subcommand)]
        command: VaultsCommand,
    },
    /// "Lock with Lockbox" on files' and folders' right-click menu, and
    /// "Unlock with Lockbox" on vaults' (Windows; the installer adds them).
    Menu {
        #[command(subcommand)]
        command: MenuCommand,
    },
}

#[derive(Subcommand)]
enum MenuCommand {
    /// Add them, running this lockbox.exe and the lockbox-tray.exe beside it.
    Add,
    /// Remove them.
    Remove,
    /// Say whether they're there, and which copy of Lockbox they run.
    Status,
}

#[derive(Subcommand)]
enum VaultsCommand {
    /// Show every listed vault: name, locked or open, where it opens, path.
    List,
    /// Add a vault to the list (`lockbox lock` adds the vaults it makes).
    Add {
        /// The vault, or the folder it was locked from.
        vault: PathBuf,
    },
    /// Take a vault off the list. The vault itself isn't changed.
    Remove {
        /// The vault, or the folder it was locked from.
        vault: PathBuf,
    },
    /// Choose where a vault opens: `drive` (a free letter), a letter such
    /// as `V:`, or `folder` (where it was locked from).
    OpenAt {
        /// The vault, or the folder it was locked from.
        vault: PathBuf,
        /// `drive`, a drive letter, or `folder`.
        #[arg(value_name = "WHERE", value_parser = open::parse_open_at)]
        place: lockbox_vault::config::OpenAt,
    },
}

fn run(cli: Cli, locked: &mut Option<lock::Outcome>) -> Result<bool> {
    match cli.command {
        Command::Lock {
            folder,
            vault,
            use_recovery_key,
            recovery_key_out,
            ..
        } => {
            let choice = lock::RecoveryChoice {
                reuse: use_recovery_key,
                out: recovery_key_out.as_deref(),
            };
            *locked = Some(lock::run(&folder, vault.as_deref(), &choice)?);
        }
        Command::Unlock {
            vault,
            extract,
            drive,
            at_folder,
            to,
        } => {
            if extract {
                extract::run(&vault, to.as_deref())?;
            } else {
                open::run(&vault, drive, at_folder)?;
            }
        }
        Command::Passwd { vault } => keys::passwd(&vault)?,
        Command::Recover {
            vault,
            new_recovery_key,
            recovery_key_out,
        } => keys::recover(&vault, new_recovery_key, recovery_key_out.as_deref())?,
        Command::Verify { vault } => return verify::run(&vault),
        Command::Vaults { command } => match command {
            VaultsCommand::List => vaults::list()?,
            VaultsCommand::Add { vault } => vaults::add(&vault)?,
            VaultsCommand::Remove { vault } => vaults::remove(&vault)?,
            VaultsCommand::OpenAt { vault, place } => vaults::open_at(&vault, place)?,
        },
        Command::Menu { command } => match command {
            MenuCommand::Add => menu::add()?,
            MenuCommand::Remove => menu::remove()?,
            MenuCommand::Status => menu::status()?,
        },
    }
    Ok(true)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let wait = matches!(
        cli.command,
        Command::Lock {
            wait_at_end: true,
            ..
        }
    );
    let windows = match &cli.command {
        Command::Lock {
            windows: true,
            folder,
            ..
        } => Some(name_of(folder)),
        _ => None,
    };
    #[cfg(windows)]
    if let Some(name) = &windows {
        prompt::use_windows(name);
    }
    #[cfg(not(windows))]
    if windows.is_some() {
        eprintln!("lockbox: --windows needs Windows");
        return ExitCode::FAILURE;
    }

    let mut locked = None;
    let result = run(cli, &mut locked);
    #[cfg(windows)]
    if let Some(name) = &windows {
        show_outcome(name, &result, locked.as_ref());
    }
    let code = match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("lockbox: {e:#}");
            ExitCode::FAILURE
        }
    };
    if wait {
        // The window the right-click menu opened closes when this exits:
        // keep the outcome (or the error) on screen until it's read.
        eprintln!();
        eprintln!("Press Enter to close this window.");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
    code
}

/// A folder's or vault's name for windows' titles ("Taxes"), or the whole
/// path when it has none (a drive).
fn name_of(path: &std::path::Path) -> String {
    match path.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => path.display().to_string(),
    }
}

/// With `--windows`, the outcome in a window that stays until OK. A
/// cancelled window shows nothing more.
#[cfg(windows)]
fn show_outcome(name: &str, result: &Result<bool>, locked: Option<&lock::Outcome>) {
    use lockbox_ui::notice::notice;
    let title = prompt::window_title(name);
    match (result, locked) {
        (Err(e), _) if e.chain().any(|c| c.is::<prompt::Cancelled>()) => {}
        (Err(e), _) => notice(&title, "Lockbox couldn't finish", &format!("{e:#}")),
        (
            Ok(_),
            Some(lock::Outcome::Locked {
                is_file: true,
                vault,
                ..
            }),
        ) => notice(
            &title,
            "Locked",
            &format!(
                "{name} is now in the vault {}.\n\nTo open it, right-click the vault and choose \
                 Unlock with Lockbox (on Windows 11, under Show more options).",
                vault.display()
            ),
        ),
        (
            Ok(_),
            Some(lock::Outcome::Locked {
                files,
                folders,
                vault,
                ..
            }),
        ) => notice(
            &title,
            "Locked",
            &format!(
                "{files} files and {folders} folders are now in the vault {}.\n\nTo open it, \
                 right-click it and choose Unlock with Lockbox (on Windows 11, under Show more \
                 options).",
                vault.display()
            ),
        ),
        (Ok(_), Some(lock::Outcome::Closed(vault))) => notice(
            &title,
            "Locked",
            &format!("Closed the open vault {}.", vault.display()),
        ),
        (Ok(_), None) => {}
    }
}
