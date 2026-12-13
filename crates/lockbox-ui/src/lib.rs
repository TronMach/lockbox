//! Lockbox's windows, shared by the tray app and the `lockbox` command's
//! `--windows` mode (the right-click menu's Lock with Lockbox):
//!
//! - [`ask`]: one box, for a password (with Show password) or a path.
//! - [`password`]: a new password, typed twice, with Show password.
//! - [`recovery`]: a new vault's recovery key, with Save to a file and
//!   Copy, then two checks where the right word is clicked, not typed.
//! - [`notice`]: the outcome, in a window that stays until OK.
//! - [`remote`]: finds those windows from another process and fills them
//!   in, for tests.
//!
//! Everything is sized from Windows' message font, a quarter larger, with
//! big buttons, so it's easy to hit with an eye tracker or a mouse. The
//! parts with no Windows code ([`choices`]) are tested everywhere.

pub mod choices;

#[cfg(windows)]
mod win;

#[cfg(windows)]
pub use win::{
    ID_CANCEL, ID_EDIT, ID_OK, ID_PROBLEM, ID_SHOW, Shown, ask, dpi_aware, notice, password,
    recovery, remote,
};
