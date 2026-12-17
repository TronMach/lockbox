//! Lockbox's settings folder and its list of vaults.
//!
//! The command-line tool and the tray app share both. A vault opens without
//! either (its header is self-contained); the list only remembers which
//! vaults the tray shows and where each one opens.
//!
//! The list (`vaults.txt`) holds one block per vault:
//!
//! ```text
//! [vault]
//! path=C:\Users\me\Documents\Taxes.lockbox
//! open=drive
//! ```
//!
//! `open` is `drive` (the highest free drive letter), `drive X` (that
//! letter), or `folder` (where the folder was locked from). A missing
//! `open` means `drive`. On Windows a block can also hold
//! `volume=1a2b3c4d`, the serial number of the drive the vault is on, so
//! the tray can find a vault on a USB drive that comes back under another
//! letter (`crate::volume`). Only vault paths are kept, never the original
//! folder paths, which the vault keeps encrypted; a vault's name on disk is
//! `<folder>.lockbox`, so the list shows nothing the disk doesn't already.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::fsutil;

/// The vault list's file name in the settings folder.
pub const VAULT_LIST_FILE: &str = "vaults.txt";

/// The folder for Lockbox's settings: `LOCKBOX_CONFIG_DIR` if set, else
/// `%APPDATA%\Lockbox` on Windows and `~/.config/lockbox` elsewhere.
pub fn config_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("LOCKBOX_CONFIG_DIR") {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return Ok(PathBuf::from(appdata).join("Lockbox"));
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(xdg).join("lockbox"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home).join(".config").join("lockbox"));
    }
    bail!("can't find a folder for Lockbox's settings; set LOCKBOX_CONFIG_DIR")
}

/// Where an unlocked vault appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAt {
    /// On a drive letter: this one, or the highest free one. `Drive(None)`
    /// is the default: it passed every load test (`docs/STATUS.md`,
    /// milestone 6).
    Drive(Option<char>),
    /// Where the folder was locked from. Programs that ask Windows for a
    /// file's full path (git, cargo, .NET) can fail there.
    Folder,
}

impl Default for OpenAt {
    fn default() -> Self {
        Self::Drive(None)
    }
}

impl OpenAt {
    /// Parses an `open=` value: `drive`, `drive X` (or `X:`), or `folder`.
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        let lower = value.to_ascii_lowercase();
        if lower == "folder" {
            return Ok(Self::Folder);
        }
        if lower == "drive" || lower.is_empty() {
            return Ok(Self::Drive(None));
        }
        let letter = lower.strip_prefix("drive").unwrap_or(&lower).trim();
        match parse_drive_letter(letter) {
            Some(c) => Ok(Self::Drive(Some(c))),
            None => bail!("{value:?} isn't `drive`, `drive X` or `folder`"),
        }
    }

    /// The `open=` value for this choice.
    pub fn as_setting(self) -> String {
        match self {
            Self::Drive(Some(c)) => format!("drive {c}"),
            Self::Drive(None) => "drive".to_string(),
            Self::Folder => "folder".to_string(),
        }
    }
}

/// Parses a drive letter: `X`, `x:`, `X:\`. Returns it in upper case.
pub fn parse_drive_letter(value: &str) -> Option<char> {
    let trimmed = value
        .trim()
        .trim_end_matches(['\\', '/'])
        .trim_end_matches(':');
    let mut chars = trimmed.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Some(c.to_ascii_uppercase()),
        _ => None,
    }
}

/// One vault in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEntry {
    /// The vault folder (absolute).
    pub path: PathBuf,
    /// Where it opens.
    pub open_at: OpenAt,
    /// The serial number of the drive it's on, if known.
    pub volume: Option<u32>,
}

impl VaultEntry {
    /// The name to show: the vault folder's name without `.lockbox`.
    pub fn display_name(&self) -> String {
        display_name(&self.path)
    }
}

/// A vault's name to show: its folder name without `.lockbox`.
pub fn display_name(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    match name.len().checked_sub(".lockbox".len()) {
        Some(cut)
            if cut > 0
                && name.is_char_boundary(cut)
                && name[cut..].eq_ignore_ascii_case(".lockbox") =>
        {
            name[..cut].to_string()
        }
        _ => name,
    }
}

/// The list of vaults (`vaults.txt`), in the order they were added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultList {
    pub entries: Vec<VaultEntry>,
}

impl VaultList {
    /// Parses the list's text. Unknown keys are ignored, so a newer
    /// Lockbox's list still loads; a block without a path is an error.
    pub fn parse(text: &str) -> Result<Self> {
        let mut entries = Vec::new();
        type Block = (Option<PathBuf>, OpenAt, Option<u32>);
        let mut current: Option<Block> = None;
        let finish = |current: Option<Block>, entries: &mut Vec<VaultEntry>| -> Result<()> {
            if let Some((path, open_at, volume)) = current {
                let Some(path) = path else {
                    bail!("a [vault] block in the vault list has no path=");
                };
                entries.push(VaultEntry {
                    path,
                    open_at,
                    volume,
                });
            }
            Ok(())
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.eq_ignore_ascii_case("[vault]") {
                finish(current.take(), &mut entries)?;
                current = Some((None, OpenAt::default(), None));
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                bail!("line {} of the vault list has no '=': {line}", n + 1);
            };
            let Some((path, open_at, volume)) = current.as_mut() else {
                bail!(
                    "line {} of the vault list is outside a [vault] block",
                    n + 1
                );
            };
            match key.trim().to_ascii_lowercase().as_str() {
                "path" => *path = Some(PathBuf::from(value.trim())),
                "open" => {
                    *open_at = OpenAt::parse(value)
                        .with_context(|| format!("line {} of the vault list", n + 1))?;
                }
                // An unreadable serial only means the vault isn't found
                // under another drive letter; it's not worth refusing the
                // whole list over.
                "volume" => *volume = u32::from_str_radix(value.trim(), 16).ok(),
                _ => {}
            }
        }
        finish(current, &mut entries)?;
        Ok(Self { entries })
    }

    /// The list's text.
    pub fn format(&self) -> String {
        let mut out = String::from(
            "# Lockbox's vaults: the ones the tray app shows, and where each one opens\n\
             # (open=drive, open=drive X, or open=folder for where it was locked from).\n",
        );
        for entry in &self.entries {
            out.push_str(&format!(
                "\n[vault]\npath={}\nopen={}\n",
                entry.path.display(),
                entry.open_at.as_setting()
            ));
            if let Some(serial) = entry.volume {
                out.push_str(&format!("volume={serial:08x}\n"));
            }
        }
        out
    }

    /// Loads the list from the settings folder `dir`; no file is an empty list.
    pub fn load_from(dir: &Path) -> Result<Self> {
        let path = dir.join(VAULT_LIST_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).with_context(|| format!("in {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("can't read {}", path.display())),
        }
    }

    /// Loads the list from the settings folder.
    pub fn load() -> Result<Self> {
        Self::load_from(&config_dir()?)
    }

    /// Saves the list to the settings folder `dir`, atomically.
    pub fn save_to(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("can't create {}", dir.display()))?;
        write_settings_file(&dir.join(VAULT_LIST_FILE), self.format().as_bytes())
    }

    /// Saves the list to the settings folder.
    pub fn save(&self) -> Result<()> {
        self.save_to(&config_dir()?)
    }

    /// The index of the vault at `path`, compared as the file system does.
    pub fn find(&self, path: &Path) -> Option<usize> {
        let path = normalized(path);
        self.entries
            .iter()
            .position(|e| fsutil::same_path(&normalized(&e.path), &path))
    }

    /// The entry for the vault at `path`, if it's listed.
    pub fn get(&self, path: &Path) -> Option<&VaultEntry> {
        self.find(path).map(|i| &self.entries[i])
    }

    /// Adds the vault at `path` (made absolute), with the serial number of
    /// its drive where Windows gives one. Returns `false` if it was already
    /// listed.
    pub fn add(&mut self, path: &Path) -> Result<bool> {
        if self.find(path).is_some() {
            return Ok(false);
        }
        let path = fsutil::absolute(path)?;
        let volume = crate::volume::info(&path).map(|v| v.serial);
        self.entries.push(VaultEntry {
            path,
            open_at: OpenAt::default(),
            volume,
        });
        Ok(true)
    }

    /// Removes the vault at `path`. Returns whether it was listed.
    pub fn remove(&mut self, path: &Path) -> bool {
        match self.find(path) {
            Some(i) => {
                self.entries.remove(i);
                true
            }
            None => false,
        }
    }

    /// Sets where the vault at `path` opens. Returns whether it was listed.
    pub fn set_open_at(&mut self, path: &Path, open_at: OpenAt) -> bool {
        match self.find(path) {
            Some(i) => {
                self.entries[i].open_at = open_at;
                true
            }
            None => false,
        }
    }
}

/// Writes a settings file atomically (a temporary file, flushed, then
/// renamed into place). Unlike `fsutil::write_atomic` it has no test crash
/// points: the kill tests count the steps of a lock or unlock, and keeping
/// the list current isn't one of them.
pub fn write_settings_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = fsutil::with_suffix(path, ".tmp");
    let mut file =
        fs::File::create(&tmp).with_context(|| format!("can't write {}", tmp.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("can't write {}", tmp.display()))?;
    drop(file);
    fsutil::replace(&tmp, path).with_context(|| format!("can't write {}", path.display()))
}

/// `path` made absolute where possible, for comparing.
fn normalized(path: &Path) -> PathBuf {
    fsutil::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Loads the list, lets `change` edit it, and saves it if `change` returns
/// `true`. Used by `lockbox lock` and `unlock --extract` to keep the list
/// current; they treat a failure here as a warning, not an error.
pub fn update_vault_list(change: impl FnOnce(&mut VaultList) -> Result<bool>) -> Result<()> {
    let dir = config_dir()?;
    let mut list = VaultList::load_from(&dir)?;
    if change(&mut list)? {
        list.save_to(&dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_at_values() {
        assert_eq!(OpenAt::parse("drive").unwrap(), OpenAt::Drive(None));
        assert_eq!(OpenAt::parse(" Drive ").unwrap(), OpenAt::Drive(None));
        assert_eq!(OpenAt::parse("drive v").unwrap(), OpenAt::Drive(Some('V')));
        assert_eq!(OpenAt::parse("drive V:").unwrap(), OpenAt::Drive(Some('V')));
        assert_eq!(OpenAt::parse("Q:\\").unwrap(), OpenAt::Drive(Some('Q')));
        assert_eq!(OpenAt::parse("folder").unwrap(), OpenAt::Folder);
        assert!(OpenAt::parse("drive 12").is_err());
        assert!(OpenAt::parse("somewhere").is_err());
        for v in [
            OpenAt::Drive(None),
            OpenAt::Drive(Some('K')),
            OpenAt::Folder,
        ] {
            assert_eq!(OpenAt::parse(&v.as_setting()).unwrap(), v);
        }
        assert_eq!(OpenAt::default(), OpenAt::Drive(None));
    }

    #[test]
    fn names_to_show() {
        assert_eq!(display_name(Path::new("/a/Taxes.lockbox")), "Taxes");
        assert_eq!(display_name(Path::new("/a/Taxes.LOCKBOX")), "Taxes");
        assert_eq!(display_name(Path::new("/a/elsewhere")), "elsewhere");
        assert_eq!(display_name(Path::new("/a/.lockbox")), ".lockbox");
        assert_eq!(
            display_name(Path::new("/a/r\u{e9}sum\u{e9}.lockbox")),
            "r\u{e9}sum\u{e9}"
        );
    }

    #[test]
    fn list_round_trip_and_edits() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("A.lockbox");
        let b = dir.path().join("B b.lockbox");
        let mut list = VaultList::default();
        assert!(list.add(&a).unwrap());
        assert!(list.add(&b).unwrap());
        assert!(!list.add(&a).unwrap(), "already listed");
        assert!(list.set_open_at(&b, OpenAt::Folder));
        assert!(list.set_open_at(&a, OpenAt::Drive(Some('V'))));
        list.entries[1].volume = Some(0x00ab_12cd);
        list.save_to(dir.path()).unwrap();
        let text = std::fs::read_to_string(dir.path().join(VAULT_LIST_FILE)).unwrap();
        assert!(text.contains("volume=00ab12cd"), "{text}");

        let back = VaultList::load_from(dir.path()).unwrap();
        assert_eq!(back, list);
        assert_eq!(back.entries[0].display_name(), "A");
        assert_eq!(back.get(&b).unwrap().open_at, OpenAt::Folder);

        let mut back = back;
        assert!(back.remove(&a));
        assert!(!back.remove(&a));
        assert_eq!(back.entries.len(), 1);
        assert!(!back.set_open_at(&a, OpenAt::Folder));
    }

    #[test]
    fn missing_file_is_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            VaultList::load_from(dir.path()).unwrap(),
            VaultList::default()
        );
    }

    #[test]
    fn parsing_is_forgiving_but_not_careless() {
        let list = VaultList::parse(
            "# comment\n\n[vault]\npath=/x/One.lockbox\nfuture=thing\n[VAULT]\n path = /x/Two.lockbox \n",
        )
        .unwrap();
        assert_eq!(list.entries.len(), 2);
        assert_eq!(list.entries[0].open_at, OpenAt::default());
        assert_eq!(list.entries[1].path, PathBuf::from("/x/Two.lockbox"));
        let list = VaultList::parse(
            "[vault]\npath=/x/A\nvolume=DEADbeef\n[vault]\npath=/x/B\nvolume=zz\n",
        )
        .unwrap();
        assert_eq!(list.entries[0].volume, Some(0xdead_beef));
        assert_eq!(list.entries[1].volume, None, "unreadable serial is ignored");
        assert!(
            VaultList::parse("[vault]\nopen=drive\n").is_err(),
            "no path"
        );
        assert!(VaultList::parse("path=/x\n").is_err(), "outside a block");
        assert!(VaultList::parse("[vault]\npath=/x\nopen=moon\n").is_err());
        assert!(VaultList::parse("[vault]\njunk\n").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn paths_compare_without_case_on_windows() {
        let mut list = VaultList::default();
        list.add(Path::new("C:\\Data\\Taxes.lockbox")).unwrap();
        assert!(list.find(Path::new("c:\\data\\TAXES.lockbox")).is_some());
        assert!(list.find(Path::new("C:\\Data\\Taxes.lockbox\\")).is_some());
    }
}
