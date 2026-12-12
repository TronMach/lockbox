//! `lockbox`: the command-line tool for Lockbox vaults.
//!
//! - `lockbox lock <folder>` encrypts a folder into a vault (by default
//!   `<folder>.lockbox` beside it) and removes the plain folder.
//! - `lockbox unlock <vault>` opens it, where the folder was or on a drive
//!   letter, for reading and changing until `lockbox lock` (or Ctrl+C)
//!   closes it; `lockbox unlock --extract <vault>`
//!   decrypts it back into a folder and removes the vault.
//! - `lockbox passwd`, `lockbox recover` and `lockbox verify` change the
//!   password, reset it with the recovery key, and check every chunk.
//!
//! Lock and unlock are crash-safe: see `lock.rs`, `extract.rs` and
//! `journal.rs`.

mod extract;
mod journal;
mod keys;
mod lock;
mod open;
mod prompt;
mod settings;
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
    about = "Encrypts folders into vaults.",
    long_about = "Encrypts folders into vaults. Without the password or the recovery key, \
                  a vault's files can't be recovered: there is no back door."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a folder into a vault and remove the plain folder, or close
    /// a vault that's open as a drive.
    ///
    /// Running it again after an interruption finishes the lock.
    Lock {
        /// The folder to lock (or the vault, to close it if it's open).
        folder: PathBuf,
        /// Where to put the vault (default: `<folder>.lockbox` beside it).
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
    },
    /// Open a vault where its folder was, or on a drive letter (needs
    /// WinFsp), or with --extract, decrypt it back into a normal folder.
    ///
    /// Without --extract, the vault stays open until `lockbox lock` on it,
    /// or Ctrl+C here. Changes made to its files are saved into the vault.
    Unlock {
        /// The vault, or the folder it was locked from.
        vault: PathBuf,
        /// Decrypt the files back into a normal folder and remove the vault.
        #[arg(long)]
        extract: bool,
        /// Open the vault on this drive letter instead of where its folder was.
        #[arg(long, value_name = "LETTER", value_parser = open::parse_drive, conflicts_with = "extract")]
        drive: Option<char>,
        /// Where to put the files (default: the folder it was locked from).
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
}

fn run(cli: Cli) -> Result<bool> {
    match cli.command {
        Command::Lock {
            folder,
            vault,
            use_recovery_key,
            recovery_key_out,
        } => {
            let choice = lock::RecoveryChoice {
                reuse: use_recovery_key,
                out: recovery_key_out.as_deref(),
            };
            lock::run(&folder, vault.as_deref(), &choice)?;
        }
        Command::Unlock {
            vault,
            extract,
            drive,
            to,
        } => {
            if extract {
                extract::run(&vault, to.as_deref())?;
            } else {
                open::run(&vault, drive)?;
            }
        }
        Command::Passwd { vault } => keys::passwd(&vault)?,
        Command::Recover {
            vault,
            new_recovery_key,
            recovery_key_out,
        } => keys::recover(&vault, new_recovery_key, recovery_key_out.as_deref())?,
        Command::Verify { vault } => return verify::run(&vault),
    }
    Ok(true)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("lockbox: {e:#}");
            ExitCode::FAILURE
        }
    }
}
