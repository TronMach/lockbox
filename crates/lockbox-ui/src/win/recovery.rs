//! A new vault's recovery key: the 24 words, numbered, with Save to a file
//! and Copy; then two checks, each asking which word is number N and
//! offering four words to click. A wrong click says so and stays; Show the
//! key again goes back to the words. Nothing is typed.

use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetSaveFileNameW, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
    OPENFILENAMEW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{BS_PUSHBUTTON, WS_TABSTOP};
use zeroize::Zeroize;

pub use super::Shown;
use super::{Fonts, Form, ID_CANCEL, ID_OK, Step, set_text, wide};
use crate::choices::{two_positions, word_choices};

/// The first word's label; word `i` (0-based) is `ID_WORD + i`.
pub const ID_WORD: i32 = 200;
/// What Save and Copy did.
pub const ID_STATUS: i32 = 130;
pub const ID_SAVE: i32 = 131;
pub const ID_COPY: i32 = 132;
/// The check's question.
pub const ID_QUESTION: i32 = 140;
/// Show the key again.
pub const ID_BACK: i32 = 141;
/// The first word to click; choice `i` is `ID_CHOICE + i`.
pub const ID_CHOICE: i32 = 300;

/// The key window's title for the vault `name`.
pub fn key_title(name: &str) -> String {
    format!("Recovery key for {name}")
}

/// The check windows' title for the vault `name`.
pub fn check_title(name: &str) -> String {
    format!("Check the recovery key for {name}")
}

/// A new recovery key to show.
pub struct NewKey<'a> {
    /// The vault's name, for the titles.
    pub name: &'a str,
    /// The 24 words.
    pub words: &'a [&'a str],
    /// The file name Save to a file suggests.
    pub file_name: &'a str,
    /// What Save to a file writes.
    pub file_text: &'a str,
    /// Refuses places the key mustn't be saved, such as inside the folder
    /// being locked (where it would be locked away with the files).
    pub can_save_at: &'a dyn Fn(&Path) -> Result<(), String>,
}

/// Shows the key, then checks two of its words. `true` once both are
/// right; `false` if cancelled. `random(n)` returns a number below `n`.
pub fn show_and_check(key: &NewKey, random: &mut dyn FnMut(usize) -> usize) -> bool {
    show_and_check_with(key, random, &mut |_| {})
}

/// [`show_and_check`], calling `on_shown` as each window comes up.
pub fn show_and_check_with(
    key: &NewKey,
    random: &mut dyn FnMut(usize) -> usize,
    on_shown: &mut dyn FnMut(&Shown),
) -> bool {
    let (first, second) = two_positions(key.words.len(), random);
    let mut step = 0;
    loop {
        match step {
            0 => {
                if !show_key(key, on_shown) {
                    return false;
                }
                step = 1;
            }
            _ => {
                let i = if step == 1 { first } else { second };
                let offered = word_choices(key.words, i, random);
                match check(key.name, i, key.words[i], &offered, on_shown) {
                    Check::Right if step == 2 => return true,
                    Check::Right => step = 2,
                    Check::Back => step = 0,
                    Check::Cancel => return false,
                }
            }
        }
    }
}

/// The words, Save to a file, Copy, Next and Cancel. `true` on Next.
fn show_key(key: &NewKey, on_shown: &mut dyn FnMut(&Shown)) -> bool {
    let fonts = Fonts::new();
    let u = fonts.unit;
    let (line, button_h) = (fonts.line(), fonts.button_height());
    let pad = u;
    let width = u * 34;
    let columns = 4;
    let rows = key.words.len().div_ceil(columns) as i32;
    let cell_w = width / columns as i32;
    let cell_h = u * 2;
    let mut y = pad;
    let intro_y = y;
    y += line * 3;
    let grid_y = y;
    y += rows * cell_h + u / 2;
    let status_y = y;
    y += line * 2;
    let buttons_y = y;
    y += button_h + pad;

    let Some(form) = Form::new(&key_title(key.name), width + pad * 2, y, fonts) else {
        return false;
    };
    form.label(
        0,
        "This recovery key opens the vault if you forget the password, and Lockbox shows it \
         only now. Save it to a file to print, or copy it somewhere safe. Then choose Next.",
        (pad, intro_y, width, line * 3),
    );
    for (i, word) in key.words.iter().enumerate() {
        let (row, col) = ((i % rows as usize) as i32, (i / rows as usize) as i32);
        form.add(
            "STATIC",
            &format!("{}. {word}", i + 1),
            0,
            ID_WORD + i as i32,
            (pad + col * cell_w, grid_y + row * cell_h, cell_w, cell_h),
            true,
        );
    }
    let status = form.label(ID_STATUS, "", (pad, status_y, width, line * 2));
    let mut x = pad;
    form.button(
        ID_SAVE,
        "Save to a file...",
        false,
        (x, buttons_y, u * 9, button_h),
    );
    x += u * 9 + u / 2;
    form.button(ID_COPY, "Copy", false, (x, buttons_y, u * 5, button_h));
    let next = form.button(
        ID_OK,
        "Next",
        true,
        (pad + width - u * 12 - u / 2, buttons_y, u * 6, button_h),
    );
    form.button(
        ID_CANCEL,
        "Cancel",
        false,
        (pad + width - u * 6, buttons_y, u * 6, button_h),
    );

    let window = form.window;
    let closed_by = form.run(
        next,
        |s| on_shown(s),
        |id| {
            match id {
                ID_OK | ID_CANCEL => return Step::Close,
                ID_SAVE => {
                    if let Some(path) = choose_file(window, key.file_name) {
                        let said = match (key.can_save_at)(&path) {
                            Err(why) => why,
                            Ok(()) => match std::fs::write(&path, key.file_text) {
                                Ok(()) => format!(
                                    "Saved to {}. Print it or copy it somewhere safe, then delete \
                                 that file from this PC.",
                                    path.display()
                                ),
                                Err(e) => format!("Couldn't save it there: {e}"),
                            },
                        };
                        set_text(status, &said);
                    }
                }
                ID_COPY => {
                    let said = if copy_text(window, &key.words.join(" ")) {
                        "Copied. Paste it somewhere safe, such as a password manager."
                    } else {
                        "Couldn't copy it. Try again, or save it to a file."
                    };
                    set_text(status, said);
                }
                _ => {}
            }
            Step::Stay
        },
    );
    closed_by == ID_OK
}

enum Check {
    Right,
    Back,
    Cancel,
}

/// Which is word number `i + 1`? Four words to click.
fn check(
    name: &str,
    i: usize,
    right: &str,
    offered: &[String],
    on_shown: &mut dyn FnMut(&Shown),
) -> Check {
    let fonts = Fonts::new();
    let u = fonts.unit;
    let (line, button_h) = (fonts.line(), fonts.button_height());
    let pad = u;
    let width = u * 24;
    let choice_w = (width - u / 2) / 2;
    let choice_h = u * 3;
    let mut y = pad;
    let question_y = y;
    y += line * 2;
    let choices_y = y;
    let rows = offered.len().div_ceil(2) as i32;
    y += rows * (choice_h + u / 2);
    let problem_y = y;
    y += line * 2;
    let buttons_y = y;
    y += button_h + pad;

    let Some(mut form) = Form::new(&check_title(name), width + pad * 2, y, fonts) else {
        return Check::Cancel;
    };
    form.add(
        "STATIC",
        &format!("Which is word number {} of your recovery key?", i + 1),
        0,
        ID_QUESTION,
        (pad, question_y, width, line * 2),
        true,
    );
    let mut first = null_mut();
    for (n, word) in offered.iter().enumerate() {
        let (row, col) = ((n / 2) as i32, (n % 2) as i32);
        let b = form.add(
            "BUTTON",
            word,
            WS_TABSTOP | BS_PUSHBUTTON as u32,
            ID_CHOICE + n as i32,
            (
                pad + col * (choice_w + u / 2),
                choices_y + row * (choice_h + u / 2),
                choice_w,
                choice_h,
            ),
            true,
        );
        if n == 0 {
            first = b;
        }
    }
    let problem = form.problem("", (pad, problem_y, width, line * 2));
    form.button(
        ID_BACK,
        "Show the key again",
        false,
        (pad, buttons_y, u * 10, button_h),
    );
    form.button(
        ID_CANCEL,
        "Cancel",
        false,
        (pad + width - u * 6, buttons_y, u * 6, button_h),
    );

    let mut outcome = Check::Cancel;
    form.run(
        first,
        |s| on_shown(s),
        |id| match id {
            ID_CANCEL => Step::Close,
            ID_BACK => {
                outcome = Check::Back;
                Step::Close
            }
            id if id >= ID_CHOICE && ((id - ID_CHOICE) as usize) < offered.len() => {
                if offered[(id - ID_CHOICE) as usize] == right {
                    outcome = Check::Right;
                    Step::Close
                } else {
                    set_text(
                        problem,
                        &format!(
                            "That isn't word number {}. Look at your saved copy, or choose Show \
                         the key again.",
                            i + 1
                        ),
                    );
                    Step::Stay
                }
            }
            _ => Step::Stay,
        },
    );
    outcome
}

/// Windows' Save As window, starting with `suggested`; the chosen path.
fn choose_file(owner: HWND, suggested: &str) -> Option<PathBuf> {
    let clean: String = suggested
        .chars()
        .map(|c| if r#"\/:*?"<>|"#.contains(c) { '_' } else { c })
        .collect();
    let mut buf = vec![0u16; 1024];
    for (slot, c) in buf.iter_mut().zip(clean.encode_utf16().take(1000)) {
        *slot = c;
    }
    let filter: Vec<u16> = "Text files (*.txt)\0*.txt\0All files\0*.*\0\0"
        .encode_utf16()
        .collect();
    let ext = wide("txt");
    let title = wide("Save the recovery key");
    // SAFETY: every pointer in the struct points at a live local that
    // outlives the call; the buffer's length is passed with it.
    unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.nFilterIndex = 1;
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.lpstrDefExt = ext.as_ptr();
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY;
        if GetSaveFileNameW(&mut ofn) == 0 {
            return None;
        }
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// Puts `text` on the clipboard, marked to stay out of Windows' clipboard
/// history and the cloud clipboard.
fn copy_text(owner: HWND, text: &str) -> bool {
    let mut w = wide(text);
    // SAFETY: the clipboard is opened and closed here; each block is
    // allocated with room for what's copied into it, and is the
    // clipboard's once `SetClipboardData` takes it.
    let done = unsafe {
        if OpenClipboard(owner) == 0 {
            false
        } else {
            EmptyClipboard();
            let ok = put(13, w.as_ptr().cast(), w.len() * 2); // CF_UNICODETEXT
            if ok {
                for name in ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"] {
                    let n = wide(name);
                    let format = RegisterClipboardFormatW(n.as_ptr());
                    if format != 0 {
                        let zero = 0u32;
                        put(format, (&zero as *const u32).cast(), 4);
                    }
                }
            }
            CloseClipboard();
            ok
        }
    };
    w.zeroize();
    done
}

/// Copies `len` bytes at `data` into a new block and gives it to the open
/// clipboard as `format`.
///
/// # Safety
/// The clipboard must be open on this thread and `data` readable for
/// `len` bytes.
unsafe fn put(format: u32, data: *const u8, len: usize) -> bool {
    // SAFETY: as the caller promises; the block is `len` bytes.
    unsafe {
        let block = GlobalAlloc(GMEM_MOVEABLE, len);
        if block.is_null() {
            return false;
        }
        let at = GlobalLock(block);
        if at.is_null() {
            GlobalFree(block);
            return false;
        }
        std::ptr::copy_nonoverlapping(data, at.cast::<u8>(), len);
        GlobalUnlock(block);
        if SetClipboardData(format, block as HANDLE).is_null() {
            GlobalFree(block);
            return false;
        }
        true
    }
}
