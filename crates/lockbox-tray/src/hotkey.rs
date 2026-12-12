//! The "lock everything" shortcut: parsed from text such as `Ctrl+Alt+L`,
//! and turned into what Windows' `RegisterHotKey` takes.

use std::fmt;

use anyhow::{Result, bail};

/// A global keyboard shortcut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hotkey {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub win: bool,
    pub key: Key,
}

/// The key pressed with the modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// `A` to `Z` or `0` to `9`.
    Char(char),
    /// `F1` to `F24`.
    F(u8),
}

impl Hotkey {
    /// The default: Ctrl+Alt+L.
    pub const DEFAULT: Hotkey = Hotkey {
        ctrl: true,
        alt: true,
        shift: false,
        win: false,
        key: Key::Char('L'),
    };

    /// Parses `Ctrl+Alt+L`, `ctrl + shift + f9` and the like. Needs Ctrl,
    /// Alt or Win, so a shortcut never takes over plain typing.
    pub fn parse(text: &str) -> Result<Self> {
        let mut hotkey = Hotkey {
            ctrl: false,
            alt: false,
            shift: false,
            win: false,
            key: Key::Char('L'),
        };
        let mut key = None;
        for part in text.split('+') {
            let part = part.trim();
            match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => hotkey.ctrl = true,
                "alt" => hotkey.alt = true,
                "shift" => hotkey.shift = true,
                "win" | "windows" => hotkey.win = true,
                "" => bail!("{text:?} has an empty part"),
                other => {
                    if key.is_some() {
                        bail!("{text:?} names more than one key");
                    }
                    key = Some(parse_key(other).ok_or_else(|| {
                        anyhow::anyhow!("{part:?} isn't a key Lockbox can use (A-Z, 0-9, F1-F24)")
                    })?);
                }
            }
        }
        let Some(key) = key else {
            bail!("{text:?} has no key, only modifiers");
        };
        if !(hotkey.ctrl || hotkey.alt || hotkey.win) {
            bail!("{text:?} needs Ctrl, Alt or Win, so it doesn't take over typing");
        }
        hotkey.key = key;
        Ok(hotkey)
    }

    /// `RegisterHotKey`'s modifier flags (`MOD_ALT` 1, `MOD_CONTROL` 2,
    /// `MOD_SHIFT` 4, `MOD_WIN` 8), plus `MOD_NOREPEAT` (0x4000).
    pub fn modifiers(&self) -> u32 {
        let mut m = 0x4000;
        if self.alt {
            m |= 1;
        }
        if self.ctrl {
            m |= 2;
        }
        if self.shift {
            m |= 4;
        }
        if self.win {
            m |= 8;
        }
        m
    }

    /// The key's virtual-key code: `'A'`..`'Z'` and `'0'`..`'9'` are their
    /// ASCII codes, F1 is 0x70.
    pub fn virtual_key(&self) -> u32 {
        match self.key {
            Key::Char(c) => c as u32,
            Key::F(n) => 0x6F + u32::from(n),
        }
    }
}

fn parse_key(text: &str) -> Option<Key> {
    let upper = text.to_ascii_uppercase();
    let mut chars = upper.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_uppercase() || c.is_ascii_digit() => Some(Key::Char(c)),
        (Some('F'), Some(_)) => match upper[1..].parse::<u8>() {
            Ok(n @ 1..=24) => Some(Key::F(n)),
            _ => None,
        },
        _ => None,
    }
}

impl fmt::Display for Hotkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (on, name) in [
            (self.ctrl, "Ctrl+"),
            (self.alt, "Alt+"),
            (self.shift, "Shift+"),
            (self.win, "Win+"),
        ] {
            if on {
                f.write_str(name)?;
            }
        }
        match self.key {
            Key::Char(c) => write!(f, "{c}"),
            Key::F(n) => write!(f, "F{n}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_shows() {
        let k = Hotkey::parse("Ctrl+Alt+L").unwrap();
        assert_eq!(k, Hotkey::DEFAULT);
        assert_eq!(k.to_string(), "Ctrl+Alt+L");
        let k = Hotkey::parse(" shift + win + f9 ").unwrap();
        assert!(k.shift && k.win && !k.ctrl && !k.alt);
        assert_eq!(k.key, Key::F(9));
        assert_eq!(k.to_string(), "Shift+Win+F9");
        assert_eq!(Hotkey::parse(&k.to_string()).unwrap(), k);
        assert_eq!(Hotkey::parse("control+7").unwrap().key, Key::Char('7'));
    }

    #[test]
    fn refuses_what_would_get_in_the_way() {
        for bad in [
            "L",
            "Shift+L",
            "Ctrl+Alt",
            "Ctrl+L+K",
            "Ctrl+Space",
            "Ctrl+F25",
            "Ctrl+F0",
            "Ctrl++L",
            "",
        ] {
            assert!(Hotkey::parse(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn windows_codes() {
        let k = Hotkey::DEFAULT;
        assert_eq!(k.modifiers(), 0x4000 | 1 | 2);
        assert_eq!(k.virtual_key(), 0x4C);
        assert_eq!(Hotkey::parse("Win+F1").unwrap().virtual_key(), 0x70);
        assert_eq!(Hotkey::parse("Win+F24").unwrap().virtual_key(), 0x87);
        assert_eq!(
            Hotkey::parse("Alt+Shift+0").unwrap().modifiers(),
            0x4000 | 1 | 4
        );
    }
}
