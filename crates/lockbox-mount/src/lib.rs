//! Shows an unlocked Lockbox vault as a drive or folder through WinFsp.
//!
//! - [`fs`]: an open vault as a file system (lookups, listings, reads that
//!   decrypt only the chunks they touch, and changes saved atomically
//!   through drafts). No Windows code, so it's tested everywhere.
//! - [`Mount`] (Windows): serves it on a drive letter or on a folder path,
//!   normally the folder the vault was locked from.
//! - [`mount_and_wait`], [`is_mounted`] and [`request_close`]: how the
//!   command-line tool opens a vault, and how `lockbox lock` closes it
//!   again from another process (a named event per vault).

mod draft;
pub mod fs;
mod trace;
#[cfg(windows)]
mod win;
#[cfg(windows)]
mod winfsp_host;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;

pub use fs::{FileState, ReadOnlyFs, VaultFs};
#[cfg(windows)]
pub use win::{CloseSignal, winfsp_install_dir};
#[cfg(windows)]
pub use winfsp_host::Mount;

/// Where to show an open vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountAt {
    /// A drive letter, or the highest free one.
    Drive(Option<char>),
    /// A folder path that doesn't exist yet, normally the folder the vault
    /// was locked from. WinFsp creates it and removes it when the vault
    /// closes.
    Folder(PathBuf),
}

/// Removes a mount point a crashed `lockbox` left at `path`: a link folder
/// that leads nowhere. Returns whether there was one. Anything else at
/// `path` is left alone.
pub fn remove_stale_mount_point(path: &Path) -> Result<bool> {
    #[cfg(windows)]
    {
        win::remove_stale_mount_point(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(false)
    }
}

/// Vault format version this mount layer understands.
pub fn supported_format() -> u16 {
    lockbox_core::FORMAT_VERSION
}

/// How long `lockbox lock` waits for an open vault to close.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

/// The vault ID of the vault at `root`, from its header (no password needed).
fn vault_id(root: &Path) -> Result<[u8; 16]> {
    Ok(*lockbox_vault::vault::read_header(root)?.vault_id())
}

/// Whether the vault at `root` is open (mounted) in a running `lockbox`.
pub fn is_mounted(root: &Path) -> bool {
    #[cfg(windows)]
    {
        vault_id(root).is_ok_and(|id| win::is_mounted(&id))
    }
    #[cfg(not(windows))]
    {
        let _ = root;
        false
    }
}

/// Asks the running `lockbox` that has the vault at `root` open to close it,
/// and waits until it has. Returns `false` if it wasn't open.
pub fn request_close(root: &Path) -> Result<bool> {
    #[cfg(windows)]
    {
        win::request_close(&vault_id(root)?, CLOSE_TIMEOUT)
    }
    #[cfg(not(windows))]
    {
        let _ = (root, vault_id);
        Ok(false)
    }
}

/// Mounts `fs` at `at`, calls `on_mounted` with the mount point, then waits
/// until Ctrl+C or [`request_close`], unmounts and saves anything unsaved.
pub fn mount_and_wait(fs: VaultFs, at: MountAt, on_mounted: impl FnOnce(&str)) -> Result<()> {
    #[cfg(windows)]
    {
        // Claim the vault first, so it can't be mounted twice.
        let signal = CloseSignal::create(&fs.vault_id())?;
        // Now nothing else has it open: clear what a killed mount left.
        let removed = fs.remove_stray_temporary_files();
        if removed > 0 {
            fs.report_problem(&format!(
                "removed {removed} unsaved temporary file(s) left by an earlier crash"
            ));
        }
        let finished = fs.finish_interrupted_saves();
        if finished > 0 {
            fs.report_problem(&format!(
                "finished {finished} save(s) an earlier crash stopped partway"
            ));
        }
        let header = fs.vault_root().join(lockbox_vault::vault::HEADER_FILE);
        let mount = Mount::new(fs, at)?;
        signal.catch_ctrl_c();
        on_mounted(mount.mount_point());
        let gone = wait_until_closed_or_gone(&signal, &header);
        drop(mount);
        drop(signal);
        if gone {
            anyhow::bail!(
                "the vault isn't at {} any more (its drive was removed, or the vault was moved), \
                 so Lockbox closed it. Files saved before then are in the vault; a file still \
                 open in a program may not have been saved",
                header.parent().unwrap_or(&header).display()
            );
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (fs, at, on_mounted);
        anyhow::bail!(
            "opening a vault as a drive needs Windows with WinFsp. To decrypt it back into a \
             normal folder instead, use `lockbox unlock --extract`"
        )
    }
}

/// How often an open vault checks that its folder is still there.
#[cfg(windows)]
const STILL_THERE_EVERY: Duration = Duration::from_secs(2);

/// Waits for a close request, checking every few seconds that the vault's
/// header is still on disk. Returns `true` if it went missing twice in a
/// row: the USB drive holding the vault was pulled out, and the mount has
/// nothing left to save into.
#[cfg(windows)]
fn wait_until_closed_or_gone(signal: &CloseSignal, header: &Path) -> bool {
    let mut misses = 0;
    while !signal.wait_for(STILL_THERE_EVERY) {
        if header.is_file() {
            misses = 0;
        } else {
            misses += 1;
            if misses >= 2 {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn supports_core_format() {
        assert_eq!(super::supported_format(), lockbox_core::FORMAT_VERSION);
    }
}
