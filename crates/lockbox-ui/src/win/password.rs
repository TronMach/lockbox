//! A new password: typed twice, with a Show password tick box that shows
//! both boxes. OK only closes the window once both match and aren't empty;
//! otherwise a red line says what to fix.

use zeroize::Zeroizing;

pub use super::Shown;
use super::{
    Fonts, Form, ID_CANCEL, ID_EDIT, ID_OK, ID_SHOW, Step, focus, mask_of, secret_of, set_mask,
    set_text, ticked,
};

/// The second box.
pub const ID_AGAIN: i32 = 103;

/// What the window says.
pub struct NewPassword<'a> {
    /// The window's title, such as "Lockbox: Taxes".
    pub title: &'a str,
    /// A line or two above the boxes.
    pub intro: &'a str,
}

/// Asks for a new password twice: the password on OK, `None` on Cancel.
pub fn new_password(what: &NewPassword) -> Option<Zeroizing<String>> {
    new_password_with(what, |_| {})
}

/// [`new_password`], calling `on_shown` once the window is up.
pub fn new_password_with(
    what: &NewPassword,
    on_shown: impl FnOnce(&Shown),
) -> Option<Zeroizing<String>> {
    let fonts = Fonts::new();
    let u = fonts.unit;
    let (line, edit_h, button_h) = (fonts.line(), fonts.edit_height(), fonts.button_height());
    let pad = u;
    let width = u * 24;
    let button_w = u * 6;
    let mut y = pad;
    let intro_y = y;
    y += line * 3;
    let first_label_y = y;
    y += line;
    let first_y = y;
    y += edit_h + u / 2;
    let again_label_y = y;
    y += line;
    let again_y = y;
    y += edit_h + u / 2;
    let show_y = y;
    y += line + u / 4;
    let problem_y = y;
    y += line * 2;
    let buttons_y = y;
    y += button_h + pad;

    let mut form = Form::new(what.title, width + pad * 2, y, fonts)?;
    form.label(0, what.intro, (pad, intro_y, width, line * 3));
    form.label(0, "Password:", (pad, first_label_y, width, line));
    let first = form.edit(ID_EDIT, true, (pad, first_y, width, edit_h));
    form.label(0, "Type it again:", (pad, again_label_y, width, line));
    let again = form.edit(ID_AGAIN, true, (pad, again_y, width, edit_h));
    let mask = mask_of(first);
    let show = form.tick_box(ID_SHOW, "Show password", (pad, show_y, width, line));
    let problem = form.problem("", (pad, problem_y, width, line * 2));
    form.button(
        ID_OK,
        "OK",
        true,
        (
            pad + width - button_w * 2 - u / 2,
            buttons_y,
            button_w,
            button_h,
        ),
    );
    form.button(
        ID_CANCEL,
        "Cancel",
        false,
        (pad + width - button_w, buttons_y, button_w, button_h),
    );

    let mut answer = None;
    form.run(first, on_shown, |id| match id {
        ID_OK => {
            let a = secret_of(first);
            let b = secret_of(again);
            if a.is_empty() {
                set_text(problem, "Type a password in both boxes.");
                focus(first);
                Step::Stay
            } else if *a != *b {
                set_text(
                    problem,
                    "The two passwords don't match. Type it again in the second box.",
                );
                set_text(again, "");
                focus(again);
                Step::Stay
            } else {
                set_text(first, "");
                set_text(again, "");
                answer = Some(a);
                Step::Close
            }
        }
        ID_CANCEL => {
            set_text(first, "");
            set_text(again, "");
            Step::Close
        }
        ID_SHOW => {
            let m = if ticked(show) { 0 } else { mask };
            set_mask(first, m);
            set_mask(again, m);
            Step::Stay
        }
        _ => Step::Stay,
    });
    answer
}
