//! The small window that asks for a password (or a vault's path): a line
//! of text, a box to type in, a red line for what went wrong last time,
//! and OK and Cancel. Enter is OK and Esc is Cancel.
//!
//! It's an ordinary window run in its own message loop until it closes,
//! so it needs no dialog resource and nothing beyond user32.

use std::cell::RefCell;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, CreateFontIndirectW, DeleteObject, GetSysColorBrush, HDC, HFONT, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use zeroize::{Zeroize, Zeroizing};

use super::wide;

const ID_EDIT: i32 = 100;
const IDOK_: usize = IDOK as usize;
const IDCANCEL_: usize = IDCANCEL as usize;

/// What the window was opened for.
pub struct Ask<'a> {
    /// The window's title, such as "Unlock Taxes".
    pub title: &'a str,
    /// The line above the box, such as "Password:".
    pub prompt: &'a str,
    /// What went wrong last time, shown in red.
    pub problem: Option<&'a str>,
    /// Hide what's typed (a password).
    pub secret: bool,
}

/// Lets a test type into a shown window and press its buttons.
pub struct Shown {
    window: HWND,
    edit: HWND,
}

impl Shown {
    /// Puts `text` in the box.
    pub fn type_text(&self, text: &str) {
        let w = wide(text);
        // SAFETY: both windows belong to this thread and are alive.
        unsafe { SetWindowTextW(self.edit, w.as_ptr()) };
    }

    /// Presses OK.
    pub fn ok(&self) {
        // SAFETY: posting to a live window.
        unsafe { PostMessageW(self.window, WM_COMMAND, IDOK_, 0) };
    }

    /// Presses Cancel.
    pub fn cancel(&self) {
        // SAFETY: posting to a live window.
        unsafe { PostMessageW(self.window, WM_COMMAND, IDCANCEL_, 0) };
    }

    /// The red line, if one is shown.
    pub fn problem_text(&self) -> String {
        DIALOG.with(|d| {
            d.borrow()
                .as_ref()
                .map(|d| window_text(d.problem))
                .unwrap_or_default()
        })
    }
}

struct DialogState {
    edit: HWND,
    problem: HWND,
    done: bool,
    answer: Option<Zeroizing<String>>,
}

thread_local! {
    static DIALOG: RefCell<Option<DialogState>> = const { RefCell::new(None) };
}

const CLASS: &str = "LockboxAsk";

/// Shows the window and waits for an answer: the text on OK (or Enter),
/// `None` on Cancel, Esc or closing it.
pub fn ask(what: &Ask) -> Option<Zeroizing<String>> {
    ask_with(what, |_| {})
}

/// [`ask`], calling `on_shown` once the window is up (tests type and press
/// buttons from there).
pub fn ask_with(what: &Ask, on_shown: impl FnOnce(&Shown)) -> Option<Zeroizing<String>> {
    if DIALOG.with(|d| d.borrow().is_some()) {
        // One at a time; the tray queues its questions.
        return None;
    }
    // SAFETY: plain Win32 calls on windows this thread creates; every
    // pointer passed points at a live local.
    unsafe {
        let instance = GetModuleHandleW(null_mut());
        let class = wide(CLASS);
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(dialog_proc),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: GetSysColorBrush(COLOR_BTNFACE),
            lpszClassName: class.as_ptr(),
            hIcon: LoadIconW(null_mut(), IDI_SHIELD),
            ..std::mem::zeroed()
        };
        // Fails harmlessly when already registered.
        RegisterClassExW(&wc);

        let (font, unit) = message_font();
        let pad = unit;
        let width = unit * 22;
        let line = unit + unit / 2;
        let edit_h = unit * 2;
        let button_w = unit * 5;
        let button_h = unit * 2;
        let mut y = pad;
        let prompt_y = y;
        y += line;
        let edit_y = y;
        y += edit_h + unit / 2;
        let problem_y = y;
        let problem_h = line * 2;
        y += problem_h;
        let buttons_y = y;
        y += button_h + pad;
        let client_w = width + pad * 2;
        let client_h = y;

        let style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
        let ex = WS_EX_DLGMODALFRAME | WS_EX_TOPMOST | WS_EX_CONTROLPARENT | WS_EX_APPWINDOW;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: client_w,
            bottom: client_h,
        };
        AdjustWindowRectEx(&mut rect, style, 0, ex);
        let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
        let x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
        let top = (GetSystemMetrics(SM_CYSCREEN) - h) / 3;

        let title = wide(what.title);
        let window = CreateWindowExW(
            ex,
            class.as_ptr(),
            title.as_ptr(),
            style,
            x,
            top,
            w,
            h,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if window.is_null() {
            DeleteObject(font);
            return None;
        }
        let child = |class: &str, text: &str, style: u32, ex: u32, id: usize, x, y, w, h| {
            let c = wide(class);
            let t = wide(text);
            let hwnd = CreateWindowExW(
                ex,
                c.as_ptr(),
                t.as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                w,
                h,
                window,
                id as HMENU,
                instance,
                null_mut(),
            );
            SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
            hwnd
        };
        child("STATIC", what.prompt, 0, 0, 0, pad, prompt_y, width, line);
        let edit_style = WS_TABSTOP
            | WS_BORDER
            | ES_AUTOHSCROLL as u32
            | if what.secret { ES_PASSWORD as u32 } else { 0 };
        let edit = child(
            "EDIT",
            "",
            edit_style,
            WS_EX_CLIENTEDGE,
            ID_EDIT as usize,
            pad,
            edit_y,
            width,
            edit_h,
        );
        let problem = child(
            "STATIC",
            what.problem.unwrap_or(""),
            0,
            0,
            0,
            pad,
            problem_y,
            width,
            problem_h,
        );
        child(
            "BUTTON",
            "OK",
            WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            0,
            IDOK_,
            pad + width - button_w * 2 - unit / 2,
            buttons_y,
            button_w,
            button_h,
        );
        child(
            "BUTTON",
            "Cancel",
            WS_TABSTOP | BS_PUSHBUTTON as u32,
            0,
            IDCANCEL_,
            pad + width - button_w,
            buttons_y,
            button_w,
            button_h,
        );
        DIALOG.with(|d| {
            *d.borrow_mut() = Some(DialogState {
                edit,
                problem,
                done: false,
                answer: None,
            })
        });

        ShowWindow(window, SW_SHOWNORMAL);
        SetForegroundWindow(window);
        SetFocus(edit);
        on_shown(&Shown { window, edit });

        let mut msg: MSG = std::mem::zeroed();
        loop {
            if DIALOG.with(|d| d.borrow().as_ref().is_none_or(|d| d.done)) {
                break;
            }
            let got = GetMessageW(&mut msg, null_mut(), 0, 0);
            if got <= 0 {
                if got == 0 {
                    // Pass a quit on to the outer loop.
                    PostQuitMessage(msg.wParam as i32);
                }
                break;
            }
            if IsDialogMessageW(window, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        let answer = DIALOG.with(|d| d.borrow_mut().take().and_then(|d| d.answer));
        if IsWindow(window) != 0 {
            DestroyWindow(window);
        }
        DeleteObject(font);
        answer
    }
}

unsafe extern "system" fn dialog_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: called by Windows on this thread with valid arguments.
    unsafe {
        match msg {
            WM_COMMAND => {
                let id = wparam & 0xffff;
                if id == IDOK_ || id == IDCANCEL_ {
                    finish(hwnd, id == IDOK_);
                    return 0;
                }
            }
            WM_CLOSE => {
                finish(hwnd, false);
                return 0;
            }
            WM_CTLCOLORSTATIC => {
                let is_problem = DIALOG.with(|d| {
                    d.borrow()
                        .as_ref()
                        .is_some_and(|d| d.problem == lparam as HWND)
                });
                if is_problem {
                    let dc = wparam as HDC;
                    SetTextColor(dc, 0x0000_00c0);
                    SetBkMode(dc, TRANSPARENT as i32);
                    return GetSysColorBrush(COLOR_BTNFACE) as LRESULT;
                }
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

/// Ends the loop; on OK, takes the text and wipes it from the box.
fn finish(hwnd: HWND, ok: bool) {
    DIALOG.with(|d| {
        if let Some(d) = d.borrow_mut().as_mut() {
            if ok {
                d.answer = Some(take_text(d.edit));
            }
            d.done = true;
        }
    });
    // SAFETY: our own live window.
    unsafe { ShowWindow(hwnd, SW_HIDE) };
}

/// The edit box's text, then empties the box.
fn take_text(edit: HWND) -> Zeroizing<String> {
    // SAFETY: `edit` is a live window on this thread; the buffer holds
    // `len + 1` characters.
    unsafe {
        let len = GetWindowTextLengthW(edit).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let got = GetWindowTextW(edit, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
        let text = Zeroizing::new(String::from_utf16_lossy(&buf[..got]));
        buf.zeroize();
        let empty = [0u16];
        SetWindowTextW(edit, empty.as_ptr());
        text
    }
}

fn window_text(hwnd: HWND) -> String {
    // SAFETY: as in `take_text`.
    unsafe {
        let len = GetWindowTextLengthW(hwnd).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
        String::from_utf16_lossy(&buf[..got])
    }
}

/// Windows' message font (Segoe UI at the screen's scale) and its height
/// in pixels.
fn message_font() -> (HFONT, i32) {
    // SAFETY: the struct is sized for the call.
    unsafe {
        let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
        ncm.cbSize = size_of::<NONCLIENTMETRICSW>() as u32;
        if SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            ncm.cbSize,
            (&mut ncm as *mut NONCLIENTMETRICSW).cast(),
            0,
        ) == 0
        {
            return (null_mut(), 16);
        }
        let height = ncm.lfMessageFont.lfHeight.abs().max(12);
        (CreateFontIndirectW(&ncm.lfMessageFont), height)
    }
}
