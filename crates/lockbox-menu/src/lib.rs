//! "Lock with Lockbox" and "Unlock with Lockbox" on Windows 11's first
//! right-click menu, without **Show more options**.
//!
//! Windows 11 puts only packaged shell extensions on its first menu: a COM
//! class that implements `IExplorerCommand`, named in an app package's
//! manifest. Lockbox isn't a packaged app, so the installer registers a
//! sparse package (`packaging/windows/menu/AppxManifest.xml`) whose files
//! stay in Lockbox's install folder: this library, built as
//! `lockbox_menu.dll`, is the class it names, and Explorer loads it in a
//! `dllhost.exe` of its own.
//!
//! One command serves files and folders. On a vault's folder (its name
//! ends in `.lockbox`) it's "Unlock with Lockbox" and runs
//! `lockbox-tray.exe --unlock "<vault>"`; on anything else it's "Lock with
//! Lockbox" and runs `lockbox.exe lock --windows "<path>"`: the same
//! programs and arguments as the classic verbs in
//! `lockbox_vault::shell`, found beside this library. It hides itself when
//! more than one thing is selected, or on what isn't a file or folder on a
//! disk (This PC, a drive's root, a library).
//!
//! What to show and run is worked out here without Windows code
//! ([`choose`], [`command`]), so it can be tested anywhere; the COM class is
//! in `win.rs`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod win;

/// The COM class Explorer creates. The sparse package's manifest names the
/// same id twice (`packaging/windows/menu/AppxManifest.xml`); never change
/// either without the other.
pub const CLSID: u128 = 0x42e7_3222_5777_4363_9ace_dc17_615a_c7bc;
/// The same, as the manifest writes it.
pub const CLSID_TEXT: &str = "42E73222-5777-4363-9ACE-DC17615AC7BC";

/// The menu's labels, the same as the classic verbs'.
pub const LOCK_TITLE: &str = "Lock with Lockbox";
pub const UNLOCK_TITLE: &str = "Unlock with Lockbox";

/// What the command does for the selected item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// Lock this file or folder into a vault.
    Lock(PathBuf),
    /// Unlock this vault.
    Unlock(PathBuf),
}

impl Choice {
    pub fn title(&self) -> &'static str {
        match self {
            Choice::Lock(_) => LOCK_TITLE,
            Choice::Unlock(_) => UNLOCK_TITLE,
        }
    }
}

/// Whether a name is a vault's: it ends in `.lockbox`, in any case, after
/// at least one other character.
pub fn is_vault_name(name: &str) -> bool {
    let cut = match name.len().checked_sub(".lockbox".len()) {
        Some(cut) if cut > 0 => cut,
        _ => return false,
    };
    name.is_char_boundary(cut) && name[cut..].eq_ignore_ascii_case(".lockbox")
}

/// The command for what's selected: `paths` are the file-system paths of the
/// selected items (`None` for one that has none), and `is_dir` tells a
/// folder from a file. `None` hides the command.
pub fn choose(paths: &[Option<PathBuf>], is_dir: impl Fn(&Path) -> bool) -> Option<Choice> {
    let [Some(path)] = paths else {
        return None;
    };
    // A drive's root (C:\, or a vault's own drive) has no name to lock into.
    let name = path.file_name()?.to_str()?;
    if is_vault_name(name) && is_dir(path) {
        Some(Choice::Unlock(path.clone()))
    } else {
        Some(Choice::Lock(path.clone()))
    }
}

/// The program to start and its arguments, with Lockbox's programs in
/// `install_dir` (the folder this library is in).
pub fn command(choice: &Choice, install_dir: &Path) -> (PathBuf, Vec<OsString>) {
    match choice {
        Choice::Lock(path) => (
            install_dir.join("lockbox.exe"),
            vec!["lock".into(), "--windows".into(), path.into()],
        ),
        Choice::Unlock(path) => (
            install_dir.join("lockbox-tray.exe"),
            vec!["--unlock".into(), path.into()],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Option<PathBuf> {
        Some(PathBuf::from(s))
    }

    #[test]
    fn vault_names_end_in_lockbox() {
        assert!(is_vault_name("Taxes.lockbox"));
        assert!(is_vault_name("Taxes.LOCKBOX"));
        assert!(is_vault_name("report.pdf.lockbox"));
        assert!(!is_vault_name(".lockbox"));
        assert!(!is_vault_name("Taxes"));
        assert!(!is_vault_name("Taxes.lockbox.bak"));
        assert!(!is_vault_name("é"));
    }

    #[test]
    fn a_vault_folder_unlocks_and_anything_else_locks() {
        let dirs = |p: &Path| p.extension().is_some_and(|e| e == "lockbox");
        assert_eq!(
            choose(&[p("/home/a/Taxes.lockbox")], dirs),
            Some(Choice::Unlock(PathBuf::from("/home/a/Taxes.lockbox")))
        );
        assert_eq!(
            choose(&[p("/home/a/Taxes")], dirs),
            Some(Choice::Lock(PathBuf::from("/home/a/Taxes")))
        );
        assert_eq!(
            choose(&[p("/home/a/notes.txt")], dirs),
            Some(Choice::Lock(PathBuf::from("/home/a/notes.txt")))
        );
        // A file that only has the name is locked like any other file.
        assert_eq!(
            choose(&[p("/home/a/odd.lockbox")], |_| false),
            Some(Choice::Lock(PathBuf::from("/home/a/odd.lockbox")))
        );
    }

    #[test]
    fn hidden_for_several_items_roots_and_virtual_items() {
        let any = |_: &Path| true;
        assert_eq!(choose(&[], any), None);
        assert_eq!(choose(&[p("/a/x"), p("/a/y")], any), None);
        assert_eq!(choose(&[None], any), None);
        assert_eq!(choose(&[p("/")], any), None);
    }

    #[test]
    fn runs_the_same_programs_as_the_classic_menu() {
        let dir = Path::new("/opt/Lockbox");
        let (exe, args) = command(&Choice::Lock(PathBuf::from("/home/a/Taxes")), dir);
        assert_eq!(exe, dir.join("lockbox.exe"));
        assert_eq!(args, ["lock", "--windows", "/home/a/Taxes"]);
        let (exe, args) = command(&Choice::Unlock(PathBuf::from("/home/a/T.lockbox")), dir);
        assert_eq!(exe, dir.join("lockbox-tray.exe"));
        assert_eq!(args, ["--unlock", "/home/a/T.lockbox"]);
    }

    #[test]
    fn the_class_id_matches_its_text_and_the_manifest() {
        let hex: String = CLSID_TEXT.chars().filter(|c| *c != '-').collect();
        assert_eq!(u128::from_str_radix(&hex, 16).unwrap(), CLSID);
        let manifest = include_str!("../../../packaging/windows/menu/AppxManifest.xml");
        assert_eq!(manifest.matches(CLSID_TEXT).count(), 3, "{manifest}");
    }
}
