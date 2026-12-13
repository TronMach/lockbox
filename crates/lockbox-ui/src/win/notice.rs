//! The outcome of something the person started, in a window that stays
//! until OK: a heading, then the details in a box that scrolls (and can be
//! selected and copied).

use windows_sys::Win32::UI::WindowsAndMessaging::{
    ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, WS_TABSTOP, WS_VSCROLL,
};

pub use super::Shown;
use super::{Fonts, Form, ID_CANCEL, ID_OK, Step};

/// The details box.
pub const ID_TEXT: i32 = 120;
/// The heading.
pub const ID_HEADING: i32 = 121;

/// Shows `heading` and `text` until OK, Esc or closing the window.
pub fn notice(title: &str, heading: &str, text: &str) {
    notice_with(title, heading, text, |_| {});
}

/// [`notice`], calling `on_shown` once the window is up.
pub fn notice_with(title: &str, heading: &str, text: &str, on_shown: impl FnOnce(&Shown)) {
    let fonts = Fonts::new();
    let u = fonts.unit;
    let (line, button_h) = (fonts.line(), fonts.button_height());
    let pad = u;
    let width = u * 28;
    let button_w = u * 6;
    let mut y = pad;
    let heading_y = y;
    y += line * 3 / 2;
    let text_y = y;
    let text_h = line * 6;
    y += text_h + u;
    let buttons_y = y;
    y += button_h + pad;

    let Some(form) = Form::new(title, width + pad * 2, y, fonts) else {
        return;
    };
    form.add(
        "STATIC",
        heading,
        0,
        ID_HEADING,
        (pad, heading_y, width, line * 3 / 2),
        true,
    );
    // A multi-line box wants Windows line endings.
    let text = text.replace("\r\n", "\n").replace('\n', "\r\n");
    form.add(
        "EDIT",
        &text,
        (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL | WS_TABSTOP,
        ID_TEXT,
        (pad, text_y, width, text_h),
        false,
    );
    let ok = form.button(
        ID_OK,
        "OK",
        true,
        (pad + width - button_w, buttons_y, button_w, button_h),
    );
    form.run(ok, on_shown, |id| match id {
        ID_OK | ID_CANCEL => Step::Close,
        _ => Step::Stay,
    });
}
