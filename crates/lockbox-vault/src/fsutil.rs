//! File system helpers: durable writes, deletes and test crash points.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Stops the process here when a test asks for it.
///
/// Debug builds only. A test sets `LOCKBOX_TEST_CRASH_AT=n`, and the n-th
/// crash point reached exits at once with code [`CRASH_EXIT_CODE`], as if
/// the process had been killed: nothing is flushed or cleaned up. The kill
/// tests run a command with n = 1, 2, 3, ... until it finishes, so every
/// step that changes the disk is interrupted once.
pub fn crash_point() {
    #[cfg(debug_assertions)]
    {
        use std::sync::OnceLock;
        use std::sync::atomic::{AtomicU64, Ordering};

        static TARGET: OnceLock<Option<u64>> = OnceLock::new();
        static COUNT: AtomicU64 = AtomicU64::new(0);

        let target = TARGET.get_or_init(|| {
            std::env::var("LOCKBOX_TEST_CRASH_AT")
                .ok()
                .and_then(|v| v.parse().ok())
        });
        if let Some(target) = *target
            && COUNT.fetch_add(1, Ordering::SeqCst) + 1 == target
        {
            std::process::exit(CRASH_EXIT_CODE);
        }
    }
}

/// Exit code of a test crash (see [`crash_point`]).
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub const CRASH_EXIT_CODE: i32 = 77;

/// Makes a rename or delete in `dir` durable.
///
/// On Unix this flushes the folder itself. Windows can't flush a folder
/// handle; NTFS logs metadata changes in order, so a delete that reached
/// the disk implies the earlier rename did too.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// `path` with `suffix` added to its file name.
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Writes `bytes` to `path` so that it's either the old file or the whole
/// new one: write a temporary file, flush it, then rename it into place.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = with_suffix(path, ".tmp");
    let mut file = File::create(&tmp).with_context(|| format!("can't write {}", tmp.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    crash_point();
    replace(&tmp, path).with_context(|| format!("can't write {}", path.display()))?;
    crash_point();
    Ok(())
}

/// Renames `from` to `to`, replacing `to` if it exists, and makes the
/// rename durable before returning.
///
/// On Windows this is `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` and
/// `MOVEFILE_WRITE_THROUGH`, retried for a moment if another program (an
/// antivirus scanner, the search indexer) briefly holds either file. Both
/// files must be on the same volume. Elsewhere it's a rename and a flush of
/// the folders.
pub fn replace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let mut tries = 0;
        loop {
            match move_file_write_through(from, to) {
                Err(e) if held_by_another(&e) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(25 * tries));
                }
                other => return other,
            }
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to)?;
        if let Some(parent) = to.parent() {
            sync_dir(parent)?;
        }
        if let Some(parent) = from.parent()
            && to.parent() != Some(parent)
        {
            sync_dir(parent)?;
        }
        Ok(())
    }
}

/// Whether another program holding a file is why `e` happened. Windows says
/// "access denied" when it holds the file being replaced, but "sharing
/// violation" (which has no `ErrorKind` of its own) when it holds the new
/// one: an antivirus scanner opens a file just after it's written.
#[cfg(windows)]
fn held_by_another(e: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    e.kind() == io::ErrorKind::PermissionDenied
        || matches!(
            e.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
}

/// How long a path can be before a Win32 call needs it in `\\?\` form.
/// `MAX_PATH` is 260 counting the terminating null, and a folder needs room
/// for a name inside it, so Windows' own limit for a folder is 248; using
/// the smaller one keeps file and folder calls alike.
#[cfg(windows)]
const LEGACY_PATH_LIMIT: usize = 248;

/// Which `\\?\` prefix a path needs.
#[cfg(windows)]
enum Verbatim {
    /// `C:\…` becomes `\\?\C:\…`.
    Disk,
    /// `\\server\share\…` becomes `\\?\UNC\server\share\…`.
    Unc,
}

/// Which prefix `path` needs, or `None` if it must be left alone: it isn't
/// fully qualified, it has a `.` or `..` part (verbatim form stops
/// resolving those), or it's already verbatim or a device path.
#[cfg(windows)]
fn verbatim_prefix(path: &Path) -> Option<Verbatim> {
    use std::path::{Component, Prefix};

    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return None;
    };
    if parts.next() != Some(Component::RootDir) {
        return None;
    }
    if path
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return None;
    }
    match prefix.kind() {
        Prefix::Disk(_) => Some(Verbatim::Disk),
        Prefix::UNC(..) => Some(Verbatim::Unc),
        _ => None,
    }
}

/// A path as a null-terminated UTF-16 buffer for a Win32 call, in `\\?\`
/// ("verbatim") form once it's too long for the old `MAX_PATH` limit.
///
/// Win32 path arguments stop at `MAX_PATH` unless the path is verbatim.
/// `std::fs` converts them by itself, so everything that goes through it
/// already handles long paths; a raw call that doesn't fails with
/// `ERROR_PATH_NOT_FOUND` on a path `std::fs` has just written. A vault's
/// stored path is the vault's own path, two folders and an encrypted name
/// (longer than the name it stands for), and a draft adds a suffix on top,
/// so it passes 260 characters on quite ordinary vaults.
#[cfg(windows)]
pub fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.len() < LEGACY_PATH_LIMIT {
        wide.push(0);
        return wide;
    }
    let mut out: Vec<u16> = match verbatim_prefix(path) {
        Some(Verbatim::Disk) => r"\\?\".encode_utf16().collect(),
        Some(Verbatim::Unc) => {
            // One of the two leading separators makes way for the prefix.
            wide.remove(0);
            r"\\?\UNC".encode_utf16().collect()
        }
        None => {
            wide.push(0);
            return wide;
        }
    };
    out.append(&mut wide);
    out.push(0);
    out
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn move_file_write_through(from: &Path, to: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let (from, to) = (wide_path(from), wide_path(to));
    // SAFETY: both paths are null-terminated UTF-16 buffers that outlive
    // the call.
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Deletes a file, clearing Windows' read-only attribute if that's what
/// stands in the way. A file that's already gone counts as deleted.
pub fn remove_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        #[cfg(windows)]
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let mut perms = fs::metadata(path)?.permissions();
            if !perms.readonly() {
                return Err(e).with_context(|| format!("can't delete {}", path.display()));
            }
            // On Windows this only clears the read-only attribute.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
            fs::remove_file(path).with_context(|| format!("can't delete {}", path.display()))
        }
        Err(e) => Err(e).with_context(|| format!("can't delete {}", path.display())),
    }
}

/// Compares two paths the way the file system does: ignoring ASCII case on
/// Windows, exactly elsewhere.
pub fn same_path(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// `a` is `b` or inside it.
pub fn is_within(a: &Path, b: &Path) -> bool {
    let mut a_parts = a.components();
    for part in b.components() {
        match a_parts.next() {
            Some(p) if same_path(Path::new(p.as_os_str()), Path::new(part.as_os_str())) => {}
            _ => return false,
        }
    }
    true
}

/// Whether `a` is `b` or inside it on the disk, also when one of them is
/// named through a link, a `subst` drive or a short (8.3) name. Neither has
/// to exist yet.
pub fn is_really_within(a: &Path, b: &Path) -> bool {
    is_within(a, b) || is_within(&real_path(a), &real_path(b))
}

/// `path` with the part of it that exists resolved to its real name.
fn real_path(path: &Path) -> PathBuf {
    for existing in path.ancestors() {
        if let Ok(real) = fs::canonicalize(existing)
            && let Ok(rest) = path.strip_prefix(existing)
        {
            return real.join(rest).components().collect();
        }
    }
    path.to_path_buf()
}

/// The absolute form of `path`, with `.` parts and trailing separators gone.
pub fn absolute(path: &Path) -> Result<PathBuf> {
    let abs =
        std::path::absolute(path).with_context(|| format!("can't resolve {}", path.display()))?;
    Ok(abs.components().collect())
}

/// Turns a relative path with `/` separators into a path under `root`.
pub fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    if !rel.is_empty() {
        out.extend(rel.split('/'));
    }
    out
}
