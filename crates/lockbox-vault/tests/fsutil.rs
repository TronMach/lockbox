//! Long paths in the file system helpers.
//!
//! `fsutil::replace` calls `MoveFileExW` itself (for
//! `MOVEFILE_WRITE_THROUGH`, which `std::fs::rename` doesn't ask for), and
//! a Win32 path argument stops at `MAX_PATH` unless it's given in `\\?\`
//! form. `std::fs` converts long paths by itself, so a vault could create
//! and write a file whose stored path it then couldn't rename into place:
//! the entry stayed the empty file `create` had written and the contents
//! were lost. These tests pin the conversion down.

use std::fs;
use std::path::{Path, PathBuf};

use lockbox_vault::fsutil;

/// Longer than `MAX_PATH` (260, counting the terminating null).
const PAST_MAX_PATH: usize = 275;

/// A folder under `base` whose own path is at least `want` characters.
/// `std::fs` handles the long path, which is the point: the raw calls in
/// `fsutil` have to keep up with it.
fn deep_folder(base: &Path, want: usize) -> PathBuf {
    let mut dir = base.to_path_buf();
    while dir.as_os_str().len() < want {
        dir.push("d".repeat(40));
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn replace_moves_a_file_onto_a_path_past_max_path() {
    let temp = tempfile::tempdir().unwrap();
    let dir = deep_folder(temp.path(), PAST_MAX_PATH);
    let to = dir.join("target.bin");
    assert!(
        to.as_os_str().len() > 260,
        "this test needs a path past MAX_PATH, got {} characters",
        to.as_os_str().len()
    );
    let from = dir.join("source.bin");
    fs::write(&from, b"contents").unwrap();

    fsutil::replace(&from, &to).unwrap();

    assert_eq!(fs::read(&to).unwrap(), b"contents");
    assert!(!from.exists(), "the source should be gone after a rename");
}

#[test]
fn replace_overwrites_a_file_past_max_path() {
    let temp = tempfile::tempdir().unwrap();
    let dir = deep_folder(temp.path(), PAST_MAX_PATH);
    let to = dir.join("target.bin");
    fs::write(&to, b"old").unwrap();
    let from = dir.join("source.bin");
    fs::write(&from, b"new").unwrap();

    fsutil::replace(&from, &to).unwrap();

    assert_eq!(fs::read(&to).unwrap(), b"new");
}

#[test]
fn write_atomic_writes_a_file_past_max_path() {
    let temp = tempfile::tempdir().unwrap();
    let dir = deep_folder(temp.path(), PAST_MAX_PATH);
    // `write_atomic` renames `<path>.tmp` over `<path>`, so both are long.
    let path = dir.join("written.bin");

    fsutil::write_atomic(&path, b"whole or nothing").unwrap();

    assert_eq!(fs::read(&path).unwrap(), b"whole or nothing");
}

#[test]
fn replace_still_works_on_an_ordinary_short_path() {
    let temp = tempfile::tempdir().unwrap();
    let from = temp.path().join("from.bin");
    let to = temp.path().join("to.bin");
    fs::write(&from, b"short").unwrap();

    fsutil::replace(&from, &to).unwrap();

    assert_eq!(fs::read(&to).unwrap(), b"short");
}

/// What the conversion does, so a change to it is deliberate.
#[cfg(windows)]
mod wide {
    use super::*;

    /// The buffer as a string, without its terminating null.
    fn text(path: &Path) -> String {
        let wide = fsutil::wide_path(path);
        let (last, body) = wide.split_last().unwrap();
        assert_eq!(*last, 0, "the buffer must be null-terminated");
        String::from_utf16(body).unwrap()
    }

    #[test]
    fn a_short_path_is_left_alone() {
        assert_eq!(text(Path::new(r"C:\short\file.bin")), r"C:\short\file.bin");
    }

    #[test]
    fn a_long_disk_path_is_given_the_prefix() {
        let long = format!(r"C:\{}\file.bin", "d".repeat(250));
        assert_eq!(text(Path::new(&long)), format!(r"\\?\{long}"));
    }

    #[test]
    fn a_long_unc_path_is_given_the_unc_prefix() {
        let long = format!(r"\\server\share\{}\file.bin", "d".repeat(250));
        let want = format!(r"\\?\UNC\server\share\{}\file.bin", "d".repeat(250));
        assert_eq!(text(Path::new(&long)), want);
    }

    /// `\\?\` turns off path resolution, so a path that still needs it has
    /// to be left as it is even though it's long.
    #[test]
    fn a_long_path_with_dot_parts_is_left_alone() {
        let long = format!(r"C:\{}\..\file.bin", "d".repeat(250));
        assert_eq!(text(Path::new(&long)), long);
    }

    #[test]
    fn a_long_relative_path_is_left_alone() {
        let long = format!(r"{}\file.bin", "d".repeat(250));
        assert_eq!(text(Path::new(&long)), long);
    }

    #[test]
    fn an_already_verbatim_path_is_not_given_a_second_prefix() {
        let long = format!(r"\\?\C:\{}\file.bin", "d".repeat(250));
        assert_eq!(text(Path::new(&long)), long);
    }
}

/// An antivirus scanner opens a new file just after it's written and doesn't
/// let it be renamed until it's done. Either file can be the one it holds.
#[cfg(windows)]
#[test]
fn replace_waits_for_a_program_that_holds_either_file() {
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::Duration;
    const FILE_SHARE_READ: u32 = 1;
    let temp = tempfile::tempdir().unwrap();
    let (from, to) = (temp.path().join("new.tmp"), temp.path().join("entry"));
    for held in [&from, &to] {
        fs::write(&from, b"new").unwrap();
        fs::write(&to, b"old").unwrap();
        let scanner = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(held)
            .unwrap();
        let done = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(scanner);
        });
        fsutil::replace(&from, &to).unwrap();
        done.join().unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"new");
        assert!(!from.exists());
    }
}
