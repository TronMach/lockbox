//! Small Windows API helpers for the mount: loading WinFsp, the volume's
//! security descriptor, free drive letters and disk space, folder mount
//! points (and removing stale ones), and the named event that asks a mount
//! to close.
//!
//! This is the only module with `unsafe` besides the WinFsp layer. Each
//! block says why it's sound.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorLength, GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FindClose, FindFirstFileW,
    GetDiskFreeSpaceExW, GetLogicalDrives, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, GetCurrentProcess, INFINITE, OpenEventW,
    OpenProcessToken, SYNCHRONIZATION_SYNCHRONIZE, SetEvent, WaitForSingleObject,
};

/// A string as a null-terminated UTF-16 buffer.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a string value under `HKEY_LOCAL_MACHINE`.
fn registry_string(subkey: &str, value: &str) -> Option<String> {
    let subkey = wide(subkey);
    let value = wide(value);
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: the key and value names are null-terminated; `buf` is
    // writable for `size` bytes, and the call writes at most that and
    // updates `size` to the bytes written (including the terminator).
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    let len = (size as usize / 2).min(buf.len());
    let text = String::from_utf16(&buf[..len]).ok()?;
    Some(text.trim_end_matches('\0').to_string())
}

/// WinFsp's install folder, from the registry its installer writes.
pub fn winfsp_install_dir() -> Option<String> {
    registry_string("SOFTWARE\\WOW6432Node\\WinFsp", "InstallDir")
        .or_else(|| registry_string("SOFTWARE\\WinFsp", "InstallDir"))
}

/// Loads the installed WinFsp DLL, so the delay-loaded imports and
/// `winfsp::winfsp_init` find it (it isn't on the DLL search path).
pub fn load_winfsp() -> Result<()> {
    let dll = if cfg!(target_arch = "aarch64") {
        "winfsp-a64.dll"
    } else if cfg!(target_arch = "x86") {
        "winfsp-x86.dll"
    } else {
        "winfsp-x64.dll"
    };
    let dir = winfsp_install_dir().ok_or_else(|| {
        anyhow!(
            "WinFsp isn't installed. Lockbox needs it to open a vault as a drive: \
             install it from https://winfsp.dev/rel/ and try again"
        )
    })?;
    let path = format!("{}\\bin\\{dll}", dir.trim_end_matches(['\\', '/']));
    let wpath = wide(&path);
    // SAFETY: `wpath` is a null-terminated path. Loading WinFsp's DLL runs
    // only its own initialization.
    let module = unsafe { LoadLibraryW(wpath.as_ptr()) };
    if module.is_null() {
        bail!("can't load WinFsp from {path}; reinstall WinFsp from https://winfsp.dev/rel/");
    }
    Ok(())
}

/// A self-relative security descriptor that gives the current user and
/// SYSTEM full access and nobody else any, owned by the current user.
pub fn user_only_security_descriptor() -> Result<Vec<u8>> {
    let sid = current_user_sid()?;
    let sddl = wide(&format!("O:{sid}G:{sid}D:P(A;;FA;;;SY)(A;;FA;;;{sid})"));
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is null-terminated. On success the call allocates the
    // descriptor with LocalAlloc and stores it in `descriptor`, which is
    // freed below with LocalFree after copying its bytes out.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            bail!(
                "can't build the drive's permissions (error {})",
                GetLastError()
            );
        }
        let len = GetSecurityDescriptorLength(descriptor) as usize;
        let bytes = std::slice::from_raw_parts(descriptor.cast::<u8>(), len).to_vec();
        LocalFree(descriptor);
        Ok(bytes)
    }
}

/// The current user's SID as a string (`S-1-5-21-...`).
fn current_user_sid() -> Result<String> {
    // SAFETY: the token handle is closed before returning; the buffer is
    // sized by the first GetTokenInformation call and holds a TOKEN_USER
    // whose SID points inside the buffer, which outlives its use; the
    // string ConvertSidToStringSidW allocates is freed with LocalFree.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            bail!("can't read the current user (error {})", GetLastError());
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        // u64 elements keep the buffer aligned for TOKEN_USER.
        let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast::<c_void>(),
            (buf.len() * 8) as u32,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            bail!("can't read the current user (error {})", GetLastError());
        }
        let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
        let mut text: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            bail!("can't read the current user (error {})", GetLastError());
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// A drive letter held for one vault while it's mounted: a named mutex
/// (`Local\\Lockbox.Drive.<letter>`) that every Lockbox mount on a letter
/// takes first. Two vaults opening at the same moment can both see the
/// same letter free, but only one can hold its claim, so they never end up
/// on the same letter (the second would hide the first). Windows lets go
/// of it when the mount ends, even if its process is killed.
pub struct DriveClaim(HANDLE);

// SAFETY: a mutex handle can be used and closed from any thread.
unsafe impl Send for DriveClaim {}
// SAFETY: the handle is only closed, by Drop.
unsafe impl Sync for DriveClaim {}

impl Drop for DriveClaim {
    fn drop(&mut self) {
        // SAFETY: our handle, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Claims `letter` for this process, or `None` if another Lockbox mount
/// holds it (or the claim couldn't be made).
pub fn claim_drive(letter: char) -> Option<DriveClaim> {
    let letter = letter.to_ascii_uppercase();
    if !letter.is_ascii_uppercase() {
        return None;
    }
    let name: Vec<u16> = format!("Local\\Lockbox.Drive.{letter}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: `name` is null-terminated; the handle is closed by
    // DriveClaim or here.
    unsafe {
        let handle = CreateMutexW(null(), 0, name.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return None;
        }
        Some(DriveClaim(handle))
    }
}

/// The highest drive letter that's free and not claimed by another
/// Lockbox mount, from Z: down to D:, claimed for this one.
pub fn claim_free_drive() -> Option<(char, DriveClaim)> {
    ('D'..='Z').rev().find_map(|c| {
        if drive_in_use(c) {
            return None;
        }
        let claim = claim_drive(c)?;
        // Another mount may have finished on it between the two looks.
        (!drive_in_use(c)).then_some((c, claim))
    })
}

/// Whether drive `letter` is in use.
pub fn drive_in_use(letter: char) -> bool {
    let letter = letter.to_ascii_uppercase();
    if !letter.is_ascii_uppercase() {
        return true;
    }
    // SAFETY: no arguments; returns a bit mask of drives in use.
    let used = unsafe { GetLogicalDrives() };
    used & (1 << (letter as u32 - 'A' as u32)) != 0
}

/// A path as a null-terminated UTF-16 buffer, in `\\?\` form when it's too
/// long for `MAX_PATH`. A mount point is a path someone typed, so it can be
/// longer than the old limit; `fsutil` holds the one conversion.
fn wide_path(path: &Path) -> Vec<u16> {
    lockbox_vault::fsutil::wide_path(path)
}

/// Total and free bytes on the disk holding `path`.
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    let wpath = wide_path(path);
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: `wpath` is null-terminated; the two outputs are valid u64s
    // and the third is allowed to be null.
    let ok = unsafe { GetDiskFreeSpaceExW(wpath.as_ptr(), &mut free, &mut total, null_mut()) };
    (ok != 0).then_some((total, free))
}

/// The attributes and reparse tag of `path` itself (not what it links to),
/// or `None` if nothing is there.
fn attributes_and_tag(path: &Path) -> Option<(u32, u32)> {
    let wpath = wide_path(path);
    // SAFETY: WIN32_FIND_DATAW is plain data; all zeros is a valid value.
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: `wpath` is null-terminated and `data` is writable; the find
    // handle is closed right after.
    let find = unsafe { FindFirstFileW(wpath.as_ptr(), &mut data) };
    if find == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: closing the handle just opened.
    unsafe { FindClose(find) };
    // For a reparse point, dwReserved0 holds its tag.
    Some((data.dwFileAttributes, data.dwReserved0))
}

/// Removes a mount point left at `path` by a `lockbox` that didn't close
/// normally: a link folder (reparse point) that can't be opened any more.
/// Removing it removes only the link. Returns whether there was one.
pub fn remove_stale_mount_point(path: &Path) -> Result<bool> {
    let Some((attributes, _tag)) = attributes_and_tag(path) else {
        return Ok(false);
    };
    let is_link_folder = attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        && attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if !is_link_folder || std::fs::read_dir(path).is_ok() {
        return Ok(false);
    }
    std::fs::remove_dir(path).map_err(|e| {
        anyhow!(
            "{} is left over from a vault that didn't close normally, and it can't be              removed: {e}",
            path.display()
        )
    })?;
    Ok(true)
}

/// Gets `path` ready for WinFsp to mount on: it must not exist, and its
/// parent folder must. A stale mount point or an empty folder there is
/// removed; anything else is refused.
pub fn prepare_folder_mount_point(path: &Path) -> Result<()> {
    remove_stale_mount_point(path)?;
    if let Some((attributes, _)) = attributes_and_tag(path) {
        let empty_folder = attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_none());
        if !empty_folder {
            bail!(
                "{} already exists, so the vault can't be opened there. Move it away, or open                  the vault on a drive letter with --drive",
                path.display()
            );
        }
        std::fs::remove_dir(path)
            .map_err(|e| anyhow!("can't remove the empty folder {}: {e}", path.display()))?;
    }
    match path.parent() {
        Some(parent) if parent.is_dir() => Ok(()),
        _ => bail!(
            "the folder that held {} is gone, so the vault can't be opened there. Open it on a              drive letter with --drive",
            path.display()
        ),
    }
}

/// The name of the event that asks the mount of a vault to close.
fn event_name(vault_id: &[u8; 16]) -> Vec<u16> {
    let hex: String = vault_id.iter().map(|b| format!("{b:02x}")).collect();
    wide(&format!("Local\\LockboxMount-{hex}"))
}

/// Set by Ctrl+C: the event the running mount waits on.
static CTRL_EVENT: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn on_console_ctrl(kind: u32) -> windows_sys::core::BOOL {
    match kind {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT => {
            let event = CTRL_EVENT.load(Ordering::SeqCst);
            if event != 0 {
                // SAFETY: the handle stays open while it's registered here
                // (`CloseSignal::drop` clears it before closing).
                unsafe { SetEvent(event as HANDLE) };
                return 1;
            }
            0
        }
        _ => 0,
    }
}

/// The running mount's side of the close request: a named event that
/// `lockbox lock` (or Ctrl+C) sets. Creating it fails if the vault is
/// already open, so one vault is never mounted twice.
pub struct CloseSignal {
    event: HANDLE,
}

// SAFETY: an event handle can be used from any thread.
unsafe impl Send for CloseSignal {}
unsafe impl Sync for CloseSignal {}

impl CloseSignal {
    pub fn create(vault_id: &[u8; 16]) -> Result<Self> {
        let name = event_name(vault_id);
        // SAFETY: `name` is null-terminated; default security (this user).
        let event = unsafe { CreateEventW(null(), 1, 0, name.as_ptr()) };
        if event.is_null() {
            // SAFETY: no arguments.
            bail!("can't create the close signal (error {})", unsafe {
                GetLastError()
            });
        }
        // SAFETY: GetLastError right after CreateEventW tells whether the
        // event already existed.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: closing the handle just created.
            unsafe { CloseHandle(event) };
            bail!("this vault is already open; run `lockbox lock` on it to close it first");
        }
        Ok(Self { event })
    }

    /// Makes Ctrl+C (and closing the console window) set this signal.
    pub fn catch_ctrl_c(&self) {
        CTRL_EVENT.store(self.event as usize, Ordering::SeqCst);
        // SAFETY: registers a handler that only sets an event.
        unsafe { SetConsoleCtrlHandler(Some(on_console_ctrl), 1) };
    }

    /// Sets the signal (used by tests and the tray to close the mount).
    pub fn set(&self) {
        // SAFETY: the handle is open for this value's life.
        unsafe { SetEvent(self.event) };
    }

    /// Waits until the signal is set or `timeout` passes; `true` if it
    /// was set.
    pub fn wait_for(&self, timeout: Duration) -> bool {
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(INFINITE - 1);
        // SAFETY: as above. WAIT_OBJECT_0 is 0.
        unsafe { WaitForSingleObject(self.event, ms) == 0 }
    }
}

impl Drop for CloseSignal {
    fn drop(&mut self) {
        if CTRL_EVENT.load(Ordering::SeqCst) == self.event as usize {
            // SAFETY: unregisters the handler before the handle closes.
            unsafe { SetConsoleCtrlHandler(Some(on_console_ctrl), 0) };
            CTRL_EVENT.store(0, Ordering::SeqCst);
        }
        // SAFETY: the handle is ours and closed once.
        unsafe { CloseHandle(self.event) };
    }
}

/// Opens a running mount's close signal, if there is one.
fn open_signal(vault_id: &[u8; 16], access: u32) -> Option<HANDLE> {
    let name = event_name(vault_id);
    // SAFETY: `name` is null-terminated.
    let handle = unsafe { OpenEventW(access, 0, name.as_ptr()) };
    (!handle.is_null()).then_some(handle)
}

/// Whether a vault with this ID is mounted by a running `lockbox`.
pub fn is_mounted(vault_id: &[u8; 16]) -> bool {
    match open_signal(vault_id, SYNCHRONIZATION_SYNCHRONIZE) {
        Some(h) => {
            // SAFETY: closing the handle just opened.
            unsafe { CloseHandle(h) };
            true
        }
        None => false,
    }
}

/// Asks the running mount of this vault to close and waits until it has.
/// `Ok(false)` if it isn't mounted.
pub fn request_close(vault_id: &[u8; 16], timeout: Duration) -> Result<bool> {
    let Some(handle) = open_signal(vault_id, EVENT_MODIFY_STATE) else {
        return Ok(false);
    };
    // SAFETY: the handle was just opened with EVENT_MODIFY_STATE; it's
    // closed right after, so it doesn't keep the event alive.
    unsafe {
        SetEvent(handle);
        CloseHandle(handle);
    }
    // The event goes away when the mounting process closes it, after it
    // has unmounted.
    let start = Instant::now();
    while is_mounted(vault_id) {
        if start.elapsed() > timeout {
            bail!(
                "it's still saving files after {} seconds. It locks by itself once they're all \
                 saved; keep the PC on and its drive connected until then",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(true)
}

#[cfg(test)]
mod drive_claim_tests {
    use super::*;

    #[test]
    fn a_drive_letter_is_claimed_by_one_mount_at_a_time() {
        let (first, held) = claim_free_drive().expect("a free letter");
        // Another claim on the same letter fails while it's held, so the
        // next free claim is a different letter.
        assert!(claim_drive(first).is_none());
        let (second, other) = claim_free_drive().expect("another free letter");
        assert_ne!(first, second);
        drop(held);
        let again = claim_drive(first).expect("free again once let go");
        drop((again, other));
        assert!(claim_drive('1').is_none());
    }
}
