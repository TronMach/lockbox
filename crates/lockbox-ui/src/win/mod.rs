//! The Windows side: one window class, a small form builder, and a message
//! loop that runs one window at a time until it closes.
//!
//! The window procedure only records which button was clicked; the loop
//! then hands it to the window's own code, outside the procedure, so that
//! code can change the window without being called back into itself.
#![allow(unsafe_code)]

pub mod ask;
pub mod notice;
pub mod password;
pub mod recovery;
pub mod remote;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, CreateFontIndirectW, DeleteObject, GetSysColorBrush, HDC, HFONT, InvalidateRect,
    SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    BST_CHECKED, BST_UNCHECKED, EM_GETPASSWORDCHAR, EM_SETPASSWORDCHAR,
};
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use zeroize::{Zeroize, Zeroizing};

/// OK (and Enter) and Cancel (and Esc, and closing the window).
pub const ID_OK: i32 = IDOK;
pub const ID_CANCEL: i32 = IDCANCEL;
/// The box of an [`ask`] window, and the first box of a [`password`] one.
pub const ID_EDIT: i32 = 100;
/// The red line saying what went wrong.
pub const ID_PROBLEM: i32 = 101;
/// The "Show password" tick box.
pub const ID_SHOW: i32 = 102;

/// Every Lockbox window's class, which [`remote`] looks for.
pub const CLASS: &str = "LockboxWindow";

/// Makes this process draw sharply on scaled screens. The tray does its
/// own; `lockbox --windows` calls this before its first window.
pub fn dpi_aware() {
    // SAFETY: a plain call; failing (already set) is harmless.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

/// A NUL-terminated UTF-16 string.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Windows' message font a quarter larger, a half-larger one for things to
/// read carefully (the recovery words), and the first one's height in
/// pixels, which every size is measured in.
pub(crate) struct Fonts {
    pub normal: HFONT,
    pub big: HFONT,
    pub unit: i32,
}

impl Fonts {
    pub fn new() -> Self {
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
                return Self {
                    normal: null_mut(),
                    big: null_mut(),
                    unit: 20,
                };
            }
            let base = ncm.lfMessageFont.lfHeight.abs().max(12);
            let mut normal = ncm.lfMessageFont;
            normal.lfHeight = -(base * 5 / 4);
            let mut big = ncm.lfMessageFont;
            big.lfHeight = -(base * 3 / 2);
            Self {
                normal: CreateFontIndirectW(&normal),
                big: CreateFontIndirectW(&big),
                unit: base * 5 / 4,
            }
        }
    }

    /// A line of text.
    pub fn line(&self) -> i32 {
        self.unit * 3 / 2
    }

    /// A box to type in.
    pub fn edit_height(&self) -> i32 {
        self.unit * 2
    }

    /// A button: big enough to hit easily.
    pub fn button_height(&self) -> i32 {
        self.unit * 5 / 2
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        // SAFETY: fonts this struct created; null is skipped.
        unsafe {
            for font in [self.normal, self.big] {
                if !font.is_null() {
                    DeleteObject(font);
                }
            }
        }
    }
}

/// What a window's code tells the loop after a click.
pub(crate) enum Step {
    Stay,
    Close,
}

struct Running {
    /// Buttons clicked, oldest first.
    clicked: VecDeque<i32>,
    /// Text shown in red.
    red: Vec<HWND>,
}

thread_local! {
    static RUNNING: RefCell<Option<Running>> = const { RefCell::new(None) };
}

/// A window being put together, then run.
pub(crate) struct Form {
    pub window: HWND,
    instance: HINSTANCE,
    pub fonts: Fonts,
    red: Vec<HWND>,
}

impl Form {
    /// A window titled `title` with a client area of `width` by `height`,
    /// centred across and a third of the way down the screen.
    pub fn new(title: &str, width: i32, height: i32, fonts: Fonts) -> Option<Self> {
        // SAFETY: plain Win32 calls; every pointer passed points at a live
        // local.
        unsafe {
            let instance = GetModuleHandleW(null_mut());
            let class = wide(CLASS);
            let wc = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(window_proc),
                hInstance: instance,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: GetSysColorBrush(COLOR_BTNFACE),
                lpszClassName: class.as_ptr(),
                hIcon: LoadIconW(null_mut(), IDI_SHIELD),
                ..std::mem::zeroed()
            };
            // Fails harmlessly when already registered.
            RegisterClassExW(&wc);

            let style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
            let ex = WS_EX_DLGMODALFRAME | WS_EX_TOPMOST | WS_EX_CONTROLPARENT | WS_EX_APPWINDOW;
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: width,
                bottom: height,
            };
            AdjustWindowRectEx(&mut rect, style, 0, ex);
            let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
            let x = ((GetSystemMetrics(SM_CXSCREEN) - w) / 2).max(0);
            let y = ((GetSystemMetrics(SM_CYSCREEN) - h) / 3).max(0);
            let title = wide(title);
            let window = CreateWindowExW(
                ex,
                class.as_ptr(),
                title.as_ptr(),
                style,
                x,
                y,
                w,
                h,
                null_mut(),
                null_mut(),
                instance,
                null_mut(),
            );
            if window.is_null() {
                return None;
            }
            Some(Self {
                window,
                instance,
                fonts,
                red: Vec::new(),
            })
        }
    }

    /// Adds a control. `(x, y, w, h)` is in the client area.
    pub fn add(
        &self,
        class: &str,
        text: &str,
        style: u32,
        id: i32,
        (x, y, w, h): (i32, i32, i32, i32),
        big: bool,
    ) -> HWND {
        let c = wide(class);
        let t = wide(text);
        let ex = if class == "EDIT" { WS_EX_CLIENTEDGE } else { 0 };
        // SAFETY: the parent is our live window; the strings outlive the
        // call.
        unsafe {
            let hwnd = CreateWindowExW(
                ex,
                c.as_ptr(),
                t.as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                w,
                h,
                self.window,
                id as isize as HMENU,
                self.instance,
                null_mut(),
            );
            let font = if big {
                self.fonts.big
            } else {
                self.fonts.normal
            };
            SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
            hwnd
        }
    }

    /// A line (or lines) of text.
    pub fn label(&self, id: i32, text: &str, rect: (i32, i32, i32, i32)) -> HWND {
        self.add("STATIC", text, 0, id, rect, false)
    }

    /// The red line for what went wrong.
    pub fn problem(&mut self, text: &str, rect: (i32, i32, i32, i32)) -> HWND {
        let hwnd = self.label(ID_PROBLEM, text, rect);
        self.red.push(hwnd);
        hwnd
    }

    /// A box to type in; `secret` hides what's typed.
    pub fn edit(&self, id: i32, secret: bool, rect: (i32, i32, i32, i32)) -> HWND {
        let style = WS_TABSTOP
            | WS_BORDER
            | ES_AUTOHSCROLL as u32
            | if secret { ES_PASSWORD as u32 } else { 0 };
        self.add("EDIT", "", style, id, rect, false)
    }

    /// A button; `default` makes it the one Enter presses (only OK is).
    pub fn button(&self, id: i32, text: &str, default: bool, rect: (i32, i32, i32, i32)) -> HWND {
        let kind = if default {
            BS_DEFPUSHBUTTON
        } else {
            BS_PUSHBUTTON
        };
        self.add("BUTTON", text, WS_TABSTOP | kind as u32, id, rect, false)
    }

    /// A tick box.
    pub fn tick_box(&self, id: i32, text: &str, rect: (i32, i32, i32, i32)) -> HWND {
        self.add(
            "BUTTON",
            text,
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            id,
            rect,
            false,
        )
    }

    /// Shows the window, calls `on_shown` (tests fill it in from there),
    /// then hands each click to `on_click` until it says [`Step::Close`].
    /// Returns the button that closed it; Cancel if the loop ended
    /// another way.
    pub fn run(
        &self,
        focus: HWND,
        on_shown: impl FnOnce(&Shown),
        mut on_click: impl FnMut(i32) -> Step,
    ) -> i32 {
        if RUNNING.with(|r| r.borrow().is_some()) {
            // One window at a time on a thread.
            return ID_CANCEL;
        }
        RUNNING.with(|r| {
            *r.borrow_mut() = Some(Running {
                clicked: VecDeque::new(),
                red: self.red.clone(),
            })
        });
        let mut closed_by = ID_CANCEL;
        // SAFETY: our own window, on this thread; `msg` is a live local.
        unsafe {
            ShowWindow(self.window, SW_SHOWNORMAL);
            SetForegroundWindow(self.window);
            SetFocus(focus);
            on_shown(&Shown {
                window: self.window,
            });
            let mut msg: MSG = std::mem::zeroed();
            'run: loop {
                while let Some(id) =
                    RUNNING.with(|r| r.borrow_mut().as_mut().and_then(|r| r.clicked.pop_front()))
                {
                    if let Step::Close = on_click(id) {
                        closed_by = id;
                        break 'run;
                    }
                }
                let got = GetMessageW(&mut msg, null_mut(), 0, 0);
                if got <= 0 {
                    if got == 0 {
                        // Pass a quit on to the outer loop.
                        PostQuitMessage(msg.wParam as i32);
                    }
                    break;
                }
                if IsDialogMessageW(self.window, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            ShowWindow(self.window, SW_HIDE);
        }
        RUNNING.with(|r| r.borrow_mut().take());
        closed_by
    }
}

impl Drop for Form {
    fn drop(&mut self) {
        // SAFETY: our own window; it's gone before the fonts are deleted
        // (fields drop after this).
        unsafe {
            if IsWindow(self.window) != 0 {
                DestroyWindow(self.window);
            }
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: called by Windows on this thread with valid arguments.
    unsafe {
        match msg {
            WM_COMMAND => {
                // Clicks (and Enter and Esc) only; boxes' change notices
                // have a code in the high word.
                if (wparam >> 16) & 0xffff == 0 {
                    let id = (wparam & 0xffff) as i32;
                    RUNNING.with(|r| {
                        if let Some(r) = r.borrow_mut().as_mut() {
                            r.clicked.push_back(id);
                        }
                    });
                    return 0;
                }
            }
            WM_CLOSE => {
                RUNNING.with(|r| {
                    if let Some(r) = r.borrow_mut().as_mut() {
                        r.clicked.push_back(ID_CANCEL);
                    }
                });
                return 0;
            }
            WM_CTLCOLORSTATIC => {
                let red = RUNNING.with(|r| {
                    r.borrow()
                        .as_ref()
                        .is_some_and(|r| r.red.contains(&(lparam as HWND)))
                });
                if red {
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

/// A shown window, for tests in this process: fill in boxes and click
/// buttons as a person would. [`remote`] does the same from another
/// process.
pub struct Shown {
    window: HWND,
}

impl Shown {
    fn item(&self, id: i32) -> HWND {
        // SAFETY: our live window.
        unsafe { GetDlgItem(self.window, id) }
    }

    /// The window's title.
    pub fn title(&self) -> String {
        text_of(self.window)
    }

    /// The text of the control `id`.
    pub fn text(&self, id: i32) -> String {
        text_of(self.item(id))
    }

    /// Puts `text` in the box `id`.
    pub fn set_text(&self, id: i32, text: &str) {
        set_text(self.item(id), text);
    }

    /// Clicks the button `id` (it takes effect once the window runs).
    pub fn click(&self, id: i32) {
        // SAFETY: posting to a live window.
        unsafe { PostMessageW(self.window, WM_COMMAND, id as usize, 0) };
    }

    /// Ticks or unticks the tick box `id`, then reports the click.
    pub fn tick(&self, id: i32, on: bool) {
        // SAFETY: a live control of our window.
        unsafe {
            SendMessageW(
                self.item(id),
                BM_SETCHECK,
                if on { BST_CHECKED } else { BST_UNCHECKED } as usize,
                0,
            )
        };
        self.click(id);
    }

    /// Types `text` in the (first) box.
    pub fn type_text(&self, text: &str) {
        self.set_text(ID_EDIT, text);
    }

    /// Clicks OK.
    pub fn ok(&self) {
        self.click(ID_OK);
    }

    /// Clicks Cancel.
    pub fn cancel(&self) {
        self.click(ID_CANCEL);
    }

    /// The red line, if one is shown.
    pub fn problem_text(&self) -> String {
        self.text(ID_PROBLEM)
    }
}

/// A window's or control's text.
pub(crate) fn text_of(hwnd: HWND) -> String {
    // SAFETY: the buffer holds `len + 1` characters.
    unsafe {
        let len = GetWindowTextLengthW(hwnd).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
        String::from_utf16_lossy(&buf[..got])
    }
}

/// A box's text, wiped from the copy this reads it through.
pub(crate) fn secret_of(edit: HWND) -> Zeroizing<String> {
    // SAFETY: as in `text_of`.
    unsafe {
        let len = GetWindowTextLengthW(edit).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let got = GetWindowTextW(edit, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
        let text = Zeroizing::new(String::from_utf16_lossy(&buf[..got]));
        buf.zeroize();
        text
    }
}

pub(crate) fn set_text(hwnd: HWND, text: &str) {
    let w = wide(text);
    // SAFETY: a live window; the string outlives the call.
    unsafe { SetWindowTextW(hwnd, w.as_ptr()) };
}

/// Whether a tick box is ticked.
pub(crate) fn ticked(hwnd: HWND) -> bool {
    // SAFETY: a live control.
    unsafe { SendMessageW(hwnd, BM_GETCHECK, 0, 0) == BST_CHECKED as isize }
}

/// The character a password box shows instead of what's typed.
pub(crate) fn mask_of(edit: HWND) -> usize {
    // SAFETY: a live control.
    unsafe { SendMessageW(edit, EM_GETPASSWORDCHAR, 0, 0) as usize }
}

/// Shows what's typed in a password box (`mask` 0) or hides it again.
pub(crate) fn set_mask(edit: HWND, mask: usize) {
    // SAFETY: a live control.
    unsafe {
        SendMessageW(edit, EM_SETPASSWORDCHAR, mask, 0);
        InvalidateRect(edit, std::ptr::null(), 1);
    }
}

/// Moves the keyboard to `hwnd`.
pub(crate) fn focus(hwnd: HWND) {
    // SAFETY: a live control.
    unsafe { SetFocus(hwnd) };
}
