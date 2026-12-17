//! `lockbox menu add | remove | status`: "Lock with Lockbox" on files' and
//! folders' right-click menu and "Unlock with Lockbox" on vaults'
//! (`lockbox_vault::shell`).
//!
//! The menu runs this `lockbox.exe` and the `lockbox-tray.exe` beside it.
//! The installer runs `lockbox menu add`; running it from a build folder
//! points the menu at that build instead, until `add` runs again from the
//! installed copy.
//!
//! On Windows 11 an installed copy also has `menu.ps1` beside it, which
//! puts the same two items on the first right-click menu through Lockbox's
//! sparse package (`crates/lockbox-menu`). `add` and `remove` run it too,
//! and `status` reports it. Only Setup can do the administrator step the
//! package needs the first time, so `add` says when that's still to do.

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
    match top_menu("Add") {
        Some((0, _)) => println!("They're on Windows 11's first right-click menu too."),
        Some((2, _)) => println!(
            "To have them on Windows 11's first right-click menu as well, run Lockbox's setup \
             again: Windows needs one administrator step first."
        ),
        Some((code, out)) if code != 3 => {
            eprintln!("Windows 11's first right-click menu wasn't changed ({code}): {out}")
        }
        _ => {}
    }
    Ok(())
}

/// Runs `menu.ps1 -Action <action>` beside this `lockbox.exe` (an installed
/// copy), giving its exit code and what it printed; `None` without it, or
/// while tests point the registry elsewhere.
#[cfg(windows)]
fn top_menu(action: &str) -> Option<(i32, String)> {
    if std::env::var_os(lockbox_vault::shell::ROOT_ENV).is_some() {
        return None;
    }
    let script = std::env::current_exe().ok()?.with_file_name("menu.ps1");
    if !script.is_file() {
        return None;
    }
    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script)
        .args(["-Action", action])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some((out.status.code().unwrap_or(-1), text))
}

#[cfg(windows)]
pub fn remove() -> Result<()> {
    lockbox_vault::shell::Registry::from_env().remove_menu()?;
    if let Some((code, out)) = top_menu("Remove")
        && code != 0
    {
        eprintln!("Windows 11's first right-click menu wasn't changed ({code}): {out}");
    }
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
    if let Some((0, out)) = top_menu("Status") {
        println!("Windows 11's first menu: {out}");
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
