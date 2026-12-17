//! The tray app's settings (`tray.txt` in Lockbox's settings folder): when
//! open vaults lock by themselves, the "lock everything" shortcut, and
//! whether Lockbox updates itself.
//!
//! ```text
//! idle_minutes=30
//! lock_on_screen_lock=yes
//! lock_on_sleep=yes
//! hotkey=Ctrl+Alt+L
//! update_automatically=yes
//! ```
//!
//! `idle_minutes=0` turns the idle lock off; `hotkey=off` turns the
//! shortcut off. Missing lines keep their defaults, and a line that doesn't
//! parse is reported and keeps its default too, so a typo never stops the
//! tray from starting.

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use lockbox_vault::config::write_settings_file;

use crate::hotkey::Hotkey;

/// The settings file's name.
pub const FILE_NAME: &str = "tray.txt";

/// The idle times the menu offers, in minutes (0 is never).
pub const IDLE_CHOICES: [u32; 5] = [5, 15, 30, 60, 0];

/// The tray app's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraySettings {
    /// Lock every open vault after this many minutes without keyboard or
    /// mouse input; 0 is never.
    pub idle_minutes: u32,
    /// Lock every open vault when Windows locks the screen.
    pub lock_on_screen_lock: bool,
    /// Lock every open vault when the PC goes to sleep or hibernates.
    pub lock_on_sleep: bool,
    /// The "lock everything" shortcut, if any.
    pub hotkey: Option<Hotkey>,
    /// Check for a newer Lockbox once a day, download it, and install it
    /// when no vault is open.
    pub update_automatically: bool,
}

impl Default for TraySettings {
    fn default() -> Self {
        Self {
            idle_minutes: 30,
            lock_on_screen_lock: true,
            lock_on_sleep: true,
            hotkey: Some(Hotkey::DEFAULT),
            update_automatically: true,
        }
    }
}

impl TraySettings {
    /// Parses the file's text. Returns the settings and a note for each
    /// line that didn't parse.
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let mut s = Self::default();
        let mut problems = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                problems.push(format!("ignored a line without '=': {line}"));
                continue;
            };
            let value = value.trim();
            let ok = match key.trim().to_ascii_lowercase().as_str() {
                "idle_minutes" => match value.parse::<u32>() {
                    Ok(m) if m <= 24 * 60 => {
                        s.idle_minutes = m;
                        true
                    }
                    _ => false,
                },
                "lock_on_screen_lock" => parse_bool(value)
                    .map(|b| s.lock_on_screen_lock = b)
                    .is_some(),
                "lock_on_sleep" => parse_bool(value).map(|b| s.lock_on_sleep = b).is_some(),
                "update_automatically" => parse_bool(value)
                    .map(|b| s.update_automatically = b)
                    .is_some(),
                "hotkey" => {
                    if matches!(value.to_ascii_lowercase().as_str(), "off" | "none" | "") {
                        s.hotkey = None;
                        true
                    } else {
                        match Hotkey::parse(value) {
                            Ok(k) => {
                                s.hotkey = Some(k);
                                true
                            }
                            Err(e) => {
                                problems.push(format!("ignored the hotkey: {e:#}"));
                                continue;
                            }
                        }
                    }
                }
                _ => true,
            };
            if !ok {
                problems.push(format!("ignored a setting that didn't make sense: {line}"));
            }
        }
        (s, problems)
    }

    /// The file's text.
    pub fn format(&self) -> String {
        format!(
            "# Lockbox tray app settings.\n\
             # idle_minutes: lock open vaults after this many minutes without input (0 = never).\n\
             # hotkey: the shortcut that locks every open vault, e.g. Ctrl+Alt+L, or off.\n\
             # update_automatically: download new versions and install them when no vault is open.\n\
             idle_minutes={}\nlock_on_screen_lock={}\nlock_on_sleep={}\nhotkey={}\n\
             update_automatically={}\n",
            self.idle_minutes,
            yes_no(self.lock_on_screen_lock),
            yes_no(self.lock_on_sleep),
            self.hotkey
                .map_or_else(|| "off".to_string(), |k| k.to_string()),
            yes_no(self.update_automatically)
        )
    }

    /// The idle limit, if the idle lock is on.
    pub fn idle_limit(&self) -> Option<Duration> {
        (self.idle_minutes > 0).then(|| Duration::from_secs(u64::from(self.idle_minutes) * 60))
    }

    /// Loads the settings from the settings folder `dir`; no file gives
    /// the defaults.
    pub fn load_from(dir: &Path) -> Result<(Self, Vec<String>)> {
        let path = dir.join(FILE_NAME);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Self::parse(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((Self::default(), vec![])),
            Err(e) => Err(e).with_context(|| format!("can't read {}", path.display())),
        }
    }

    /// Saves the settings to the settings folder `dir`.
    pub fn save_to(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("can't create {}", dir.display()))?;
        write_settings_file(&dir.join(FILE_NAME), self.format().as_bytes())
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "on" | "1" => Some(true),
        "no" | "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_round_trip() {
        let d = TraySettings::default();
        assert_eq!(d.idle_limit(), Some(Duration::from_secs(30 * 60)));
        assert_eq!(TraySettings::parse(&d.format()), (d.clone(), vec![]));
        let custom = TraySettings {
            idle_minutes: 0,
            lock_on_screen_lock: false,
            lock_on_sleep: true,
            hotkey: None,
            update_automatically: false,
        };
        assert_eq!(custom.idle_limit(), None);
        assert_eq!(TraySettings::parse(&custom.format()), (custom, vec![]));
    }

    #[test]
    fn bad_lines_keep_their_defaults_and_are_reported() {
        let (s, problems) = TraySettings::parse(
            "idle_minutes=soon\nlock_on_sleep=maybe\nhotkey=L\nlock_on_screen_lock=no\nfuture=1\nnonsense\nupdate_automatically=sometimes\n",
        );
        assert_eq!(s.idle_minutes, 30);
        assert!(s.lock_on_sleep);
        assert_eq!(s.hotkey, Some(Hotkey::DEFAULT));
        assert!(!s.lock_on_screen_lock);
        assert!(s.update_automatically);
        assert_eq!(problems.len(), 5, "{problems:?}");
    }

    #[test]
    fn saves_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            TraySettings::load_from(dir.path()).unwrap().0,
            TraySettings::default()
        );
        let s = TraySettings {
            idle_minutes: 5,
            hotkey: Some(Hotkey::parse("Win+Shift+K").unwrap()),
            ..TraySettings::default()
        };
        s.save_to(&dir.path().join("new")).unwrap();
        assert_eq!(
            TraySettings::load_from(&dir.path().join("new")).unwrap().0,
            s
        );
    }
}
