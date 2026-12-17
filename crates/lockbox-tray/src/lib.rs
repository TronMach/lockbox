//! Lockbox's tray app: a shield in the notification area that lists your
//! vaults, unlocks them with a password window, and locks every open vault
//! from its menu, a shortcut, or by itself when the screen locks, the PC
//! sleeps or nobody has touched it for a while.
//!
//! Everything it decides is in [`app`], which has no Windows code and is
//! tested everywhere. [`win`] is the Windows side: the icon, its menu, the
//! password window and the messages Windows sends.

pub mod app;
pub mod hotkey;
pub mod opener;
pub mod settings;
pub mod update;

#[cfg(windows)]
pub mod win;
