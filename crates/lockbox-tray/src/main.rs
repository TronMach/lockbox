//! Lockbox tray app. Milestone 7 adds the password window, vault list,
//! hotkey and auto-lock.

fn main() {
    println!(
        "lockbox-tray {} (vault format {}): not built yet",
        env!("CARGO_PKG_VERSION"),
        lockbox_mount::supported_format()
    );
}
