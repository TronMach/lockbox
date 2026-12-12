//! Lockbox tray app (`lockbox-tray.exe`). Starts with no console window.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    std::process::exit(lockbox_tray::win::start());

    #[cfg(not(windows))]
    {
        eprintln!(
            "lockbox-tray {} runs on Windows; use the lockbox command here",
            env!("CARGO_PKG_VERSION")
        );
        std::process::exit(1);
    }
}
