//! `lockbox vaults`: the list of vaults the tray app shows, and where each
//! one opens (`lockbox_vault::config`).
//!
//! `lockbox lock` adds a vault it makes, and `lockbox unlock --extract`
//! removes one it unlocks for good, so the list mostly keeps itself.

use std::path::Path;

use anyhow::{Result, bail};
use lockbox_vault::config::{self, OpenAt, VaultList};

use crate::vault;

/// Adds the vault at `root` to the list. A failure is only a warning: the
/// vault itself is fine, and `lockbox vaults add` can list it later.
pub fn remember(root: &Path) {
    if let Err(e) = config::update_vault_list(|list| list.add(root)) {
        eprintln!(
            "lockbox: warning: couldn't add the vault to Lockbox's list ({e:#}); run `lockbox \
             vaults add \"{}\"` to show it in the tray app",
            root.display()
        );
    }
}

/// Removes the vault at `root` from the list (it no longer exists).
pub fn forget(root: &Path) {
    if let Err(e) = config::update_vault_list(|list| Ok(list.remove(root))) {
        eprintln!("lockbox: warning: couldn't take the vault off Lockbox's list ({e:#})");
    }
}

/// `lockbox vaults list`.
pub fn list() -> Result<()> {
    let list = VaultList::load()?;
    if list.entries.is_empty() {
        eprintln!("No vaults listed yet. `lockbox lock` adds the vaults it makes.");
    }
    for entry in &list.entries {
        let state = if !entry.path.join(vault::HEADER_FILE).is_file() {
            "missing"
        } else if lockbox_mount::is_mounted(&entry.path) {
            "open"
        } else {
            "locked"
        };
        println!(
            "{}\t{}\topens at: {}\t{}",
            entry.display_name(),
            state,
            entry.open_at.as_setting(),
            entry.path.display()
        );
    }
    Ok(())
}

/// `lockbox vaults add <vault>`.
pub fn add(path: &Path) -> Result<()> {
    let root = vault::resolve(path)?;
    let mut added = false;
    config::update_vault_list(|list| {
        added = list.add(&root)?;
        Ok(added)
    })?;
    if added {
        eprintln!("Added {} to Lockbox's list.", root.display());
    } else {
        eprintln!("{} is already on Lockbox's list.", root.display());
    }
    Ok(())
}

/// `lockbox vaults remove <vault>`: takes it off the list only; the vault
/// itself isn't touched.
pub fn remove(path: &Path) -> Result<()> {
    let root = vault::resolve(path).or_else(|_| lockbox_vault::fsutil::absolute(path))?;
    let mut removed = false;
    config::update_vault_list(|list| {
        removed = list.remove(&root);
        Ok(removed)
    })?;
    if !removed {
        bail!("{} isn't on Lockbox's list", root.display());
    }
    eprintln!(
        "Took {} off Lockbox's list. The vault itself wasn't changed.",
        root.display()
    );
    Ok(())
}

/// `lockbox vaults open-at <vault> <drive | X: | folder>`.
pub fn open_at(path: &Path, open_at: OpenAt) -> Result<()> {
    let root = vault::resolve(path)?;
    config::update_vault_list(|list| {
        list.add(&root)?;
        Ok(list.set_open_at(&root, open_at))
    })?;
    let shown = match open_at {
        OpenAt::Drive(Some(c)) => format!("on drive {c}:"),
        OpenAt::Drive(None) => "on a free drive letter".to_string(),
        OpenAt::Folder => "where its folder was".to_string(),
    };
    eprintln!("{} will open {shown}.", config::display_name(&root));
    Ok(())
}

/// Where `lockbox unlock` opens the vault at `root`: what the command line
/// asks for, else the list's setting, else a drive letter.
pub fn where_to_open(root: &Path, drive: Option<char>, at_folder: bool) -> OpenAt {
    if let Some(d) = drive {
        return OpenAt::Drive(Some(d));
    }
    if at_folder {
        return OpenAt::Folder;
    }
    match VaultList::load() {
        Ok(list) => list.get(root).map(|e| e.open_at).unwrap_or_default(),
        Err(e) => {
            eprintln!("lockbox: warning: can't read Lockbox's list of vaults ({e:#})");
            OpenAt::default()
        }
    }
}
