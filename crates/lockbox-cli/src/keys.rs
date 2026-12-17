//! `passwd`, `recover`, and showing a new recovery key.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use lockbox_core::RecoveryKey;

use crate::{prompt, settings, vault};

/// Printed whenever a recovery key is made.
pub const NO_BACK_DOOR: &str = "Without your password or this recovery key, the files can't be \
recovered. There is no back door.";

/// Shows a new recovery key once and makes sure it was saved: either it's
/// written to `out` (a file the user chose, to print), or the user types back two of
/// the words (with `--windows`, clicks them). `avoid` are folders the key
/// mustn't be saved in from the window (the folder being locked, the
/// vault).
pub fn show_new_recovery_key(
    key: &RecoveryKey,
    out: Option<&Path>,
    vault: &Path,
    avoid: &[&Path],
) -> Result<()> {
    let words = key.to_words();
    let list: Vec<&str> = words.split(' ').collect();
    #[cfg(windows)]
    if out.is_none()
        && let Some(name) = prompt::in_windows()
    {
        return in_windows(name, &words, &list, vault, avoid);
    }
    #[cfg(not(windows))]
    let _ = avoid;
    if let Some(out) = out {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)
            .with_context(|| format!("can't create {} (it mustn't exist yet)", out.display()))?;
        file.write_all(file_text(vault, &words).as_bytes())?;
        file.sync_all()?;
        eprintln!(
            "The recovery key is in {}. Print it or copy it somewhere safe, then delete that \
             file from this PC.",
            out.display()
        );
        eprintln!("{NO_BACK_DOOR}");
        return Ok(());
    }

    println!();
    println!("Your recovery key (shown only this once):");
    println!();
    for row in 0..6 {
        let line: Vec<String> = (0..4)
            .map(|col| {
                let i = row * 4 + col;
                format!("{:>2}. {:<10}", i + 1, list[i])
            })
            .collect();
        println!("  {}", line.join(" "));
    }
    println!();
    println!("Write these 24 words down and keep them somewhere safe. {NO_BACK_DOOR}");
    println!();

    let first = random_index(None)?;
    let second = random_index(Some(first))?;
    for i in [first, second] {
        let answer = prompt::line(&format!(
            "To check you've saved them, type word number {}: ",
            i + 1
        ))?;
        if !answer.trim().eq_ignore_ascii_case(list[i]) {
            bail!("that isn't word number {}; nothing was changed", i + 1);
        }
    }
    Ok(())
}

/// What a saved recovery key file says.
fn file_text(vault: &Path, words: &str) -> String {
    format!(
        "Lockbox recovery key for the vault at {}\n\n{words}\n\n{NO_BACK_DOOR}\n\
         Anyone with these words can open the vault, so keep them somewhere safe.\n",
        vault.display()
    )
}

/// The recovery key in windows: the words with Save and Copy, then two
/// words to click.
#[cfg(windows)]
fn in_windows(name: &str, words: &str, list: &[&str], vault: &Path, avoid: &[&Path]) -> Result<()> {
    use lockbox_ui::recovery;
    let text = zeroize::Zeroizing::new(file_text(vault, words));
    let file_name = format!("{name} recovery key.txt");
    let can_save_at = |path: &Path| -> std::result::Result<(), String> {
        let path = crate::fsutil::absolute(path).map_err(|e| format!("{e:#}"))?;
        for folder in avoid {
            if crate::fsutil::is_within(&path, folder) {
                return Err(format!(
                    "That's inside {}, which Lockbox is locking, so the key would be locked \
                     away too. Choose somewhere else.",
                    folder.display()
                ));
            }
        }
        Ok(())
    };
    let key = recovery::NewKey {
        name,
        words: list,
        file_name: &file_name,
        file_text: &text,
        can_save_at: &can_save_at,
    };
    let mut random = |below: usize| getrandom::u32().map_or(0, |n| n as usize % below.max(1));
    if recovery::show_and_check(&key, &mut random) {
        Ok(())
    } else {
        Err(prompt::Cancelled.into())
    }
}

/// A random word position, different from `not`.
fn random_index(not: Option<usize>) -> Result<usize> {
    loop {
        let i = getrandom::u32().context("random number generator failed")? as usize % 24;
        if Some(i) != not {
            return Ok(i);
        }
    }
}

/// `lockbox passwd`: changes the master password of a vault.
pub fn passwd(path: &Path) -> Result<()> {
    let root = vault::resolve(path)?;
    let old = prompt::secret("Current password: ")?;
    let opened = vault::Vault::open(&root, old.as_bytes())?;
    let kdf = settings::kdf_for_new_password()?;
    let new = prompt::new_password("New password: ")?;
    let (mut header, key) = opened.into_parts();
    header.set_password(&key, new.as_bytes(), kdf)?;
    vault::write_header(&root, &header, new.as_bytes())?;
    println!("Password changed. The recovery key still works.");
    Ok(())
}

/// `lockbox recover`: sets a new password using the recovery key, and
/// optionally replaces the recovery key.
pub fn recover(path: &Path, new_recovery_key: bool, out: Option<&Path>) -> Result<()> {
    let root = vault::resolve(path)?;
    let recovery = prompt::recovery_key()?;
    let opened = vault::Vault::open_with_recovery(&root, &recovery)?;
    let kdf = settings::kdf_for_new_password()?;
    let new = prompt::new_password("New password: ")?;
    let (mut header, key) = opened.into_parts();
    header.set_password(&key, new.as_bytes(), kdf)?;
    if new_recovery_key {
        let fresh = RecoveryKey::generate()?;
        show_new_recovery_key(&fresh, out, &root, &[&root])?;
        header.set_recovery_key(&key, &fresh)?;
    }
    vault::write_header(&root, &header, new.as_bytes())?;
    if new_recovery_key {
        println!("New password set. The old recovery key no longer works; use the new one.");
    } else {
        println!("New password set. The same recovery key still works.");
    }
    Ok(())
}
