//! A step-by-step record of what Windows asked the mount to do, for
//! finding out why a test failed. Off unless `LOCKBOX_TRACE` names a file;
//! each line is appended to it as it happens (nothing is held in memory,
//! so a killed mount loses nothing it wrote). File names only: no contents.

use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

static TRACE: OnceLock<Option<(Instant, Mutex<File>)>> = OnceLock::new();

fn target() -> Option<&'static (Instant, Mutex<File>)> {
    TRACE
        .get_or_init(|| {
            let path = std::env::var_os("LOCKBOX_TRACE")?;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()?;
            Some((Instant::now(), Mutex::new(file)))
        })
        .as_ref()
}

/// Whether tracing is on (to skip building lines nobody reads).
pub fn on() -> bool {
    target().is_some()
}

/// Appends one line: milliseconds since the mount started, the thread, the line.
pub fn line(text: &str) {
    if let Some((start, file)) = target() {
        let ms = start.elapsed().as_millis();
        let thread = std::thread::current().id();
        let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(file, "{ms:>8} {thread:?} {text}");
    }
}

/// `trace!("open {}", path)`: a line in the trace, if tracing is on.
macro_rules! trace {
    ($($arg:tt)*) => {
        if $crate::trace::on() {
            $crate::trace::line(&format!($($arg)*));
        }
    };
}
pub(crate) use trace;
