//! Downloads over HTTPS with WinHTTP, Windows' own HTTP client, so the
//! tray needs no TLS library and uses the system's proxy settings and
//! certificates.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::*;

use super::wide;

/// Closes a WinHTTP handle when dropped.
struct Handle(*mut c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a handle WinHTTP gave us, closed once.
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn check(handle: *mut c_void, what: &str) -> Result<Handle> {
    if handle.is_null() {
        // SAFETY: reads this thread's last error.
        bail!("{what} failed (WinHTTP error {})", unsafe {
            GetLastError()
        });
    }
    Ok(Handle(handle))
}

fn ok(result: i32, what: &str) -> Result<()> {
    if result == 0 {
        // SAFETY: reads this thread's last error.
        bail!("{what} failed (WinHTTP error {})", unsafe {
            GetLastError()
        });
    }
    Ok(())
}

/// Reads `url` (https, or http for tests), following redirects to https.
/// Fails on any answer but 200, or if the body is over `max` bytes.
pub fn get(url: &str, max: usize) -> Result<Vec<u8>> {
    let url_w = wide(url);
    let mut parts = URL_COMPONENTS {
        dwStructSize: size_of::<URL_COMPONENTS>() as u32,
        // Non-zero lengths ask for pointers into `url_w`.
        dwSchemeLength: u32::MAX,
        dwHostNameLength: u32::MAX,
        dwUrlPathLength: u32::MAX,
        dwExtraInfoLength: u32::MAX,
        ..URL_COMPONENTS::default()
    };
    // SAFETY: `url_w` is null-terminated and outlives `parts`' pointers.
    ok(
        unsafe { WinHttpCrackUrl(url_w.as_ptr(), 0, 0, &mut parts) },
        "reading the address",
    )?;
    let secure = parts.nScheme == WINHTTP_INTERNET_SCHEME_HTTPS;
    // SAFETY: WinHttpCrackUrl pointed these into `url_w` with these lengths.
    let piece = |p: *mut u16, len: u32| -> Vec<u16> {
        if p.is_null() || len == 0 {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(p, len as usize) }.to_vec()
    };
    let mut host = piece(parts.lpszHostName, parts.dwHostNameLength);
    host.push(0);
    let mut path = piece(parts.lpszUrlPath, parts.dwUrlPathLength);
    path.extend(piece(parts.lpszExtraInfo, parts.dwExtraInfoLength));
    if path.is_empty() {
        path.push(u16::from(b'/'));
    }
    path.push(0);

    let agent = wide(&format!("Lockbox/{}", env!("CARGO_PKG_VERSION")));
    // SAFETY: plain WinHTTP calls; every string is null-terminated and
    // outlives the call, and each handle is closed by its guard after the
    // ones made from it (they're dropped in reverse order).
    unsafe {
        let session = check(
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                null(),
                null(),
                0,
            ),
            "starting WinHTTP",
        )?;
        WinHttpSetTimeouts(session.0, 15_000, 15_000, 30_000, 60_000);
        let connection = check(
            WinHttpConnect(session.0, host.as_ptr(), parts.nPort, 0),
            "connecting",
        )?;
        let get = wide("GET");
        let request = check(
            WinHttpOpenRequest(
                connection.0,
                get.as_ptr(),
                path.as_ptr(),
                null(),
                null(),
                null(),
                if secure { WINHTTP_FLAG_SECURE } else { 0 },
            ),
            "starting the request",
        )?;
        ok(
            WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0),
            "sending the request",
        )?;
        ok(
            WinHttpReceiveResponse(request.0, null_mut()),
            "receiving the answer",
        )?;
        let mut status: u32 = 0;
        let mut size = size_of::<u32>() as u32;
        ok(
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status as *mut u32).cast(),
                &mut size,
                null_mut(),
            ),
            "reading the answer",
        )?;
        if status != 200 {
            bail!("the server answered {status}");
        }
        let mut body = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut read: u32 = 0;
            ok(
                WinHttpReadData(
                    request.0,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut read,
                ),
                "downloading",
            )?;
            if read == 0 {
                break;
            }
            if body.len() + read as usize > max {
                bail!("the download is larger than {max} bytes");
            }
            body.extend_from_slice(&buf[..read as usize]);
        }
        Ok(body)
    }
}
