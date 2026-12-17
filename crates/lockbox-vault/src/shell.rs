//! Lockbox in Windows itself: "Lock with Lockbox" on a folder's or file's
//! right-click menu, "Unlock with Lockbox" on a vault's, and starting the
//! tray app when the user signs in.
//!
//! Both are plain values under `HKEY_CURRENT_USER`, so neither needs an
//! administrator:
//!
//! - `Software\Classes\Directory\shell\Lockbox.Lock` and `…\Lockbox.Unlock`
//!   are classic verbs (Windows 11 shows them under **Show more options**).
//!   Lock runs `lockbox.exe lock --windows "<folder>"`, which asks for the
//!   password and shows the recovery key in windows; Unlock runs
//!   `lockbox-tray.exe --unlock "<vault>"` and shows only on folders whose
//!   name ends in `.lockbox`.
//! - `Software\Classes\*\shell\Lockbox.Lock` is the same Lock for files
//!   (`lockbox.exe lock --windows "<file>"`).
//! - `Software\Microsoft\Windows\CurrentVersion\Run`, value `Lockbox`,
//!   starts `lockbox-tray.exe`.
//!
//! What gets written is worked out by [`menu_values`] and [`run_value`],
//! which have no Windows code; [`Registry`] writes it. The installer runs
//! `lockbox menu add` rather than repeating these values, and removes the
//! same keys when it uninstalls (`packaging/windows/Lockbox.iss`).

use std::path::Path;

/// The verbs' keys, under the classes root.
pub const LOCK_VERB: &str = r"Directory\shell\Lockbox.Lock";
pub const UNLOCK_VERB: &str = r"Directory\shell\Lockbox.Unlock";
pub const FILE_LOCK_VERB: &str = r"*\shell\Lockbox.Lock";
/// The value under the `Run` key.
pub const RUN_NAME: &str = "Lockbox";
/// The classes root and the `Run` key, under `HKEY_CURRENT_USER`.
pub const CLASSES: &str = r"Software\Classes";
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Lets tests write somewhere harmless instead: with it set to
/// `Software\LockboxTest\x`, the classes root is `…\x\Classes` and the
/// `Run` key `…\x\Run`.
pub const ROOT_ENV: &str = "LOCKBOX_REGISTRY_ROOT";

/// The right-click menu's labels.
pub const LOCK_LABEL: &str = "Lock with Lockbox";
pub const UNLOCK_LABEL: &str = "Unlock with Lockbox";

/// Unlock shows only on vault folders (Advanced Query Syntax on the
/// folder's name: "ends with").
pub const UNLOCK_APPLIES_TO: &str = r#"System.ItemName:~>".lockbox""#;

/// One string value: its key (relative to the classes root), its name
/// (`None` for the key's default value) and its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub key: String,
    pub name: Option<&'static str>,
    pub data: String,
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

/// The command each verb runs.
pub fn lock_command(lockbox: &Path) -> String {
    format!("{} lock --windows \"%V\"", quoted(lockbox))
}

/// Lock for a file (`%1` is the file's path).
pub fn file_lock_command(lockbox: &Path) -> String {
    format!("{} lock --windows \"%1\"", quoted(lockbox))
}

pub fn unlock_command(tray: &Path) -> String {
    format!("{} --unlock \"%V\"", quoted(tray))
}

/// Everything the right-click menu needs, for `lockbox.exe` and
/// `lockbox-tray.exe` at these paths.
pub fn menu_values(lockbox: &Path, tray: &Path) -> Vec<Value> {
    let v = |key: &str, name: Option<&'static str>, data: String| Value {
        key: key.to_string(),
        name,
        data,
    };
    let lock_cmd = format!(r"{LOCK_VERB}\command");
    let unlock_cmd = format!(r"{UNLOCK_VERB}\command");
    let file_lock_cmd = format!(r"{FILE_LOCK_VERB}\command");
    vec![
        v(LOCK_VERB, None, LOCK_LABEL.into()),
        v(LOCK_VERB, Some("MultiSelectModel"), "Single".into()),
        v(&lock_cmd, None, lock_command(lockbox)),
        v(UNLOCK_VERB, None, UNLOCK_LABEL.into()),
        v(UNLOCK_VERB, Some("AppliesTo"), UNLOCK_APPLIES_TO.into()),
        v(UNLOCK_VERB, Some("MultiSelectModel"), "Single".into()),
        v(&unlock_cmd, None, unlock_command(tray)),
        v(FILE_LOCK_VERB, None, LOCK_LABEL.into()),
        v(FILE_LOCK_VERB, Some("MultiSelectModel"), "Single".into()),
        v(&file_lock_cmd, None, file_lock_command(lockbox)),
    ]
}

/// The `Run` value's data for the tray at this path.
pub fn run_value(tray: &Path) -> String {
    quoted(tray)
}

/// `lockbox-tray.exe` beside `lockbox.exe`, and the other way round.
pub fn tray_beside(lockbox: &Path) -> std::path::PathBuf {
    lockbox.with_file_name(if cfg!(windows) {
        "lockbox-tray.exe"
    } else {
        "lockbox-tray"
    })
}

/// Whether the right-click menu is there, and whether it runs these
/// programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuState {
    Off,
    /// There, and runs the programs asked about.
    On,
    /// There, but runs other copies (another install, or a build): the
    /// lock verb's command.
    Elsewhere(String),
}

/// Compares two commands as Windows would run them: paths ignore case.
#[cfg_attr(not(windows), allow(dead_code))]
fn same_command(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[cfg(windows)]
pub use win::Registry;

#[cfg(windows)]
mod win {
    #![allow(unsafe_code)]

    use super::*;

    use std::ptr::null_mut;

    use anyhow::{Result, bail};
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteTreeW, RegGetValueW,
        RegSetValueExW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Where the values go: the real places under `HKEY_CURRENT_USER`, or
    /// a test root.
    #[derive(Debug, Clone)]
    pub struct Registry {
        classes: String,
        run: String,
    }

    impl Registry {
        /// The real places, unless `LOCKBOX_REGISTRY_ROOT` names a test root.
        pub fn from_env() -> Self {
            match std::env::var(ROOT_ENV) {
                Ok(root) if !root.trim().is_empty() => Self::under(root.trim()),
                _ => Self {
                    classes: CLASSES.to_string(),
                    run: RUN_KEY.to_string(),
                },
            }
        }

        /// A test root under `HKEY_CURRENT_USER`.
        pub fn under(root: &str) -> Self {
            let root = root.trim_end_matches('\\');
            Self {
                classes: format!(r"{root}\Classes"),
                run: format!(r"{root}\Run"),
            }
        }

        /// Adds the right-click menu, replacing any earlier one.
        pub fn add_menu(&self, lockbox: &Path, tray: &Path) -> Result<()> {
            self.remove_menu()?;
            for value in menu_values(lockbox, tray) {
                set(
                    &format!(r"{}\{}", self.classes, value.key),
                    value.name,
                    &value.data,
                )?;
            }
            Ok(())
        }

        /// Removes the right-click menu. Not there is fine.
        pub fn remove_menu(&self) -> Result<()> {
            delete_tree(&format!(r"{}\{LOCK_VERB}", self.classes))?;
            delete_tree(&format!(r"{}\{UNLOCK_VERB}", self.classes))?;
            delete_tree(&format!(r"{}\{FILE_LOCK_VERB}", self.classes))
        }

        /// Whether the right-click menu is there and runs these programs.
        pub fn menu_state(&self, lockbox: &Path, tray: &Path) -> MenuState {
            let lock = get(&format!(r"{}\{LOCK_VERB}\command", self.classes), None);
            let unlock = get(&format!(r"{}\{UNLOCK_VERB}\command", self.classes), None);
            let file_lock = get(&format!(r"{}\{FILE_LOCK_VERB}\command", self.classes), None);
            match (lock, unlock, file_lock) {
                (None, None, None) => MenuState::Off,
                (Some(l), Some(u), Some(f))
                    if same_command(&l, &lock_command(lockbox))
                        && same_command(&u, &unlock_command(tray))
                        && same_command(&f, &file_lock_command(lockbox)) =>
                {
                    MenuState::On
                }
                (l, u, f) => MenuState::Elsewhere(l.or(u).or(f).unwrap_or_default()),
            }
        }

        /// What the registry holds where `value` goes (`None`: not there).
        pub fn read(&self, value: &Value) -> Option<String> {
            get(&format!(r"{}\{}", self.classes, value.key), value.name)
        }

        /// The `Run` value, if there is one.
        pub fn start_at_sign_in(&self) -> Option<String> {
            get(&self.run, Some(RUN_NAME))
        }

        /// Starts `tray` when the user signs in, or (`None`) stops it.
        pub fn set_start_at_sign_in(&self, tray: Option<&Path>) -> Result<()> {
            match tray {
                Some(tray) => set(&self.run, Some(RUN_NAME), &run_value(tray)),
                None => delete_value(&self.run, RUN_NAME),
            }
        }

        /// Removes everything under a test root (tests only).
        pub fn remove_test_root(root: &str) -> Result<()> {
            delete_tree(root)
        }
    }

    fn set(key: &str, name: Option<&str>, data: &str) -> Result<()> {
        let wkey = wide(key);
        let wname = name.map(wide);
        let wdata = wide(data);
        let mut hkey: HKEY = null_mut();
        // SAFETY: the key name is null-terminated; `hkey` receives the
        // opened key, which is closed below.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wkey.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null_mut(),
                &mut hkey,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            bail!(r"can't create HKEY_CURRENT_USER\{key} (error {status})");
        }
        // SAFETY: `hkey` is open; the name (or null for the default value)
        // is null-terminated; the data is `wdata.len() * 2` bytes,
        // including its terminator, as REG_SZ wants.
        let status = unsafe {
            let status = RegSetValueExW(
                hkey,
                wname.as_ref().map_or(std::ptr::null(), |n| n.as_ptr()),
                0,
                REG_SZ,
                wdata.as_ptr().cast(),
                (wdata.len() * 2) as u32,
            );
            RegCloseKey(hkey);
            status
        };
        if status != ERROR_SUCCESS {
            bail!(r"can't write HKEY_CURRENT_USER\{key} (error {status})");
        }
        Ok(())
    }

    fn get(key: &str, name: Option<&str>) -> Option<String> {
        let wkey = wide(key);
        let wname = name.map(wide);
        let mut buf = vec![0u16; 2048];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: names are null-terminated (or null for the default
        // value); `buf` is writable for `size` bytes, which the call
        // updates to what it wrote.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                wkey.as_ptr(),
                wname.as_ref().map_or(std::ptr::null(), |n| n.as_ptr()),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let len = (size as usize / 2).min(buf.len());
        let text = String::from_utf16(&buf[..len]).ok()?;
        Some(text.trim_end_matches('\0').to_string())
    }

    fn delete_tree(key: &str) -> Result<()> {
        let wkey = wide(key);
        // SAFETY: the key name is null-terminated.
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wkey.as_ptr()) };
        // RegDeleteTreeW removes the key with everything in it; the
        // RegDeleteKeyW after it is for any version that only empties it.
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            bail!(r"can't remove HKEY_CURRENT_USER\{key} (error {status})");
        }
        if status == ERROR_SUCCESS {
            let wkey = wide(key);
            // SAFETY: as above.
            let status = unsafe {
                windows_sys::Win32::System::Registry::RegDeleteKeyW(
                    HKEY_CURRENT_USER,
                    wkey.as_ptr(),
                )
            };
            if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
                bail!(r"can't remove HKEY_CURRENT_USER\{key} (error {status})");
            }
        }
        Ok(())
    }

    fn delete_value(key: &str, name: &str) -> Result<()> {
        let wkey = wide(key);
        let wname = wide(name);
        // SAFETY: both names are null-terminated.
        let status =
            unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, wkey.as_ptr(), wname.as_ptr()) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            bail!(r"can't remove {name} from HKEY_CURRENT_USER\{key} (error {status})");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn the_menu_runs_the_programs_with_the_folder_quoted() {
        let lockbox = PathBuf::from(r"C:\Users\Jo Doe\AppData\Local\Programs\Lockbox\lockbox.exe");
        let tray = tray_beside(&lockbox);
        let values = menu_values(&lockbox, &tray);
        let find = |key: &str, name: Option<&str>| {
            values
                .iter()
                .find(|v| v.key == key && v.name == name)
                .map(|v| v.data.clone())
                .unwrap_or_else(|| panic!("no {key} {name:?}"))
        };
        assert_eq!(find(LOCK_VERB, None), "Lock with Lockbox");
        assert_eq!(find(UNLOCK_VERB, None), "Unlock with Lockbox");
        assert_eq!(
            find(&format!(r"{LOCK_VERB}\command"), None),
            format!("\"{}\" lock --windows \"%V\"", lockbox.display())
        );
        assert_eq!(
            find(&format!(r"{UNLOCK_VERB}\command"), None),
            format!("\"{}\" --unlock \"%V\"", tray.display())
        );
        assert_eq!(
            find(UNLOCK_VERB, Some("AppliesTo")),
            r#"System.ItemName:~>".lockbox""#
        );
        // Lock shows on every folder: on a vault it closes it if it's open.
        assert!(
            !values
                .iter()
                .any(|v| v.key == LOCK_VERB && v.name == Some("AppliesTo"))
        );
        // Files get Lock too.
        assert_eq!(find(FILE_LOCK_VERB, None), "Lock with Lockbox");
        assert_eq!(
            find(&format!(r"{FILE_LOCK_VERB}\command"), None),
            format!("\"{}\" lock --windows \"%1\"", lockbox.display())
        );
        for verb in [LOCK_VERB, UNLOCK_VERB, FILE_LOCK_VERB] {
            assert_eq!(find(verb, Some("MultiSelectModel")), "Single");
        }
        assert_eq!(run_value(&tray), format!("\"{}\"", tray.display()));
    }

    #[test]
    fn commands_compare_without_case() {
        assert!(same_command(
            r#""C:\A\lockbox.exe" x"#,
            r#""c:\a\LOCKBOX.EXE" x"#
        ));
        assert!(!same_command(
            r#""C:\A\lockbox.exe""#,
            r#""C:\B\lockbox.exe""#
        ));
    }
}
