//! A window with one box: a password (hidden, with a Show password tick
//! box) or a path. A line of text above it, a red line for what went wrong
//! last time, and OK and Cancel. Enter is OK and Esc is Cancel.

use zeroize::Zeroizing;

pub use super::Shown;
use super::{
    Fonts, Form, ID_CANCEL, ID_EDIT, ID_OK, ID_SHOW, Step, mask_of, secret_of, set_mask, set_text,
    ticked,
};

/// What the window was opened for.
pub struct Ask<'a> {
    /// The window's title, such as "Unlock Taxes".
    pub title: &'a str,
    /// The line above the box, such as "Password:".
    pub prompt: &'a str,
    /// What went wrong last time, shown in red.
    pub problem: Option<&'a str>,
    /// Hide what's typed (a password), with a tick box to show it.
    pub secret: bool,
}

/// Shows the window and waits for an answer: the text on OK (or Enter),
/// `None` on Cancel, Esc or closing it.
pub fn ask(what: &Ask) -> Option<Zeroizing<String>> {
    ask_with(what, |_| {})
}

/// [`ask`], calling `on_shown` once the window is up (tests type and press
/// buttons from there).
pub fn ask_with(what: &Ask, on_shown: impl FnOnce(&Shown)) -> Option<Zeroizing<String>> {
    let fonts = Fonts::new();
    let u = fonts.unit;
    let (line, edit_h, button_h) = (fonts.line(), fonts.edit_height(), fonts.button_height());
    let pad = u;
    let width = u * 20;
    let button_w = u * 6;
    let mut y = pad;
    let prompt_y = y;
    y += line;
    let edit_y = y;
    y += edit_h + u / 2;
    let show_y = y;
    if what.secret {
        y += line + u / 4;
    }
    let problem_y = y;
    y += line * 2;
    let buttons_y = y;
    y += button_h + pad;

    let mut form = Form::new(what.title, width + pad * 2, y, fonts)?;
    form.label(0, what.prompt, (pad, prompt_y, width, line));
    let edit = form.edit(ID_EDIT, what.secret, (pad, edit_y, width, edit_h));
    let mask = mask_of(edit);
    let show = what
        .secret
        .then(|| form.tick_box(ID_SHOW, "Show password", (pad, show_y, width, line)));
    form.problem(
        what.problem.unwrap_or(""),
        (pad, problem_y, width, line * 2),
    );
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
    form.run(edit, on_shown, |id| match id {
        ID_OK => {
            answer = Some(secret_of(edit));
            set_text(edit, "");
            Step::Close
        }
        ID_CANCEL => {
            set_text(edit, "");
            Step::Close
        }
        ID_SHOW => {
            if let Some(show) = show {
                set_mask(edit, if ticked(show) { 0 } else { mask });
            }
            Step::Stay
        }
        _ => Step::Stay,
    });
    answer
}
