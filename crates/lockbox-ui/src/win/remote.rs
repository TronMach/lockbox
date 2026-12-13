//! Finds a Lockbox window shown by another process and fills it in as a
//! person would: for tests of `lockbox lock --windows`, the right-click
//! menu's Lock with Lockbox.

use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Controls::{BST_CHECKED, BST_UNCHECKED};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BM_SETCHECK, FindWindowW, GetDlgItem, IsWindow, IsWindowVisible, PostMessageW, SendMessageW,
    WM_COMMAND, WM_GETTEXT, WM_GETTEXTLENGTH, WM_SETTEXT,
};

use super::{CLASS, ID_CANCEL, ID_EDIT, ID_OK, ID_PROBLEM, wide};

/// A Lockbox window in another process.
pub struct Remote {
    window: HWND,
}

/// Waits up to `timeout` for a shown Lockbox window titled `title`.
pub fn wait_for(title: &str, timeout: Duration) -> Option<Remote> {
    let class = wide(CLASS);
    let title = wide(title);
    let start = Instant::now();
    loop {
        // SAFETY: both strings outlive the calls.
        let window = unsafe { FindWindowW(class.as_ptr(), title.as_ptr()) };
        // SAFETY: a window handle, possibly stale, which these accept.
        if !window.is_null() && unsafe { IsWindowVisible(window) } != 0 {
            return Some(Remote { window });
        }
        if start.elapsed() > timeout {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl Remote {
    fn item(&self, id: i32) -> HWND {
        // SAFETY: a window handle; a stale one gives null.
        unsafe { GetDlgItem(self.window, id) }
    }

    /// The text of the control `id` (Windows copies it across).
    pub fn text(&self, id: i32) -> String {
        let item = self.item(id);
        if item.is_null() {
            return String::new();
        }
        // SAFETY: the buffer holds `len + 1` characters.
        unsafe {
            let len = SendMessageW(item, WM_GETTEXTLENGTH, 0, 0).max(0) as usize;
            let mut buf = vec![0u16; len + 1];
            let got = SendMessageW(item, WM_GETTEXT, buf.len(), buf.as_mut_ptr() as isize).max(0)
                as usize;
            String::from_utf16_lossy(&buf[..got.min(len)])
        }
    }

    /// Puts `text` in the box `id`.
    pub fn set_text(&self, id: i32, text: &str) {
        let w = wide(text);
        // SAFETY: the string outlives the (sent, so finished) call.
        unsafe { SendMessageW(self.item(id), WM_SETTEXT, 0, w.as_ptr() as isize) };
    }

    /// Clicks the button `id`.
    pub fn click(&self, id: i32) {
        // SAFETY: posting to a window handle.
        unsafe { PostMessageW(self.window, WM_COMMAND, id as usize, 0) };
    }

    /// Ticks or unticks the tick box `id`, then reports the click.
    pub fn tick(&self, id: i32, on: bool) {
        // SAFETY: a window handle.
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

    pub fn ok(&self) {
        self.click(ID_OK);
    }

    pub fn cancel(&self) {
        self.click(ID_CANCEL);
    }

    /// The red line.
    pub fn problem_text(&self) -> String {
        self.text(ID_PROBLEM)
    }

    /// Waits up to `timeout` for the window to close (or hide); whether it
    /// did.
    pub fn wait_closed(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        loop {
            // SAFETY: a window handle, possibly stale, which these accept.
            let open = unsafe { IsWindow(self.window) != 0 && IsWindowVisible(self.window) != 0 };
            if !open {
                return true;
            }
            if start.elapsed() > timeout {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
