//! `lockbox menu add | remove | status`: "Lock with Lockbox" on files' and
//! folders' right-click menu and "Unlock with Lockbox" on vaults'
//! (`lockbox_vault::shell`).
//!
//! The menu runs this `lockbox.exe` and the `lockbox-tray.exe` beside it.
//! The installer runs `lockbox menu add`; running it from a build folder
//! points the menu at that build instead, until `add` runs again from the
//! installed copy.

use anyhow::Result;

#[cfg(windows)]
pub fn add() -> Result<()> {
    use anyhow::{Context, bail};
    use lockbox_vault::shell::{self, Registry};
    let lockbox = std::env::current_exe().context("can't find lockbox.exe's own path")?;
    let tray = shell::tray_beside(&lockbox);
    if !tray.is_file() {
        bail!(
            "lockbox-tray.exe isn't beside {}; \"Unlock with Lockbox\" runs it, so the menu \
             wasn't added",
            lockbox.display()
        );
    }
    Registry::from_env().add_menu(&lockbox, &tray)?;
    println!(
        "Added \"Lock with Lockbox\" to files' and folders' right-click menu and \"Unlock with \
         Lockbox\" to vaults' (on Windows 11, under Show more options)."
    );
    Ok(())
}

#[cfg(windows)]
pub fn remove() -> Result<()> {
    lockbox_vault::shell::Registry::from_env().remove_menu()?;
    println!("Removed Lockbox from the right-click menu.");
    Ok(())
}

#[cfg(windows)]
pub fn status() -> Result<()> {
    use anyhow::Context;
    use lockbox_vault::shell::{self, MenuState, Registry};
    let lockbox = std::env::current_exe().context("can't find lockbox.exe's own path")?;
    let tray = shell::tray_beside(&lockbox);
    match Registry::from_env().menu_state(&lockbox, &tray) {
        MenuState::On => println!("on: the right-click menu runs {}", lockbox.display()),
        MenuState::Off => println!("off"),
        MenuState::Elsewhere(command) => {
            println!("on, for another copy of Lockbox: {command}")
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn windows_only() -> Result<()> {
    anyhow::bail!("the right-click menu is part of Windows; there's nothing to change here")
}

#[cfg(not(windows))]
pub fn add() -> Result<()> {
    windows_only()
}

#[cfg(not(windows))]
pub fn remove() -> Result<()> {
    windows_only()
}

#[cfg(not(windows))]
pub fn status() -> Result<()> {
    windows_only()
}
