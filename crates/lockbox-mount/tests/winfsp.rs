//! A real WinFsp mount (Windows only): browse and read the drive through
//! ordinary file APIs, and check it refuses changes.
//!
//! Needs WinFsp installed. Without it these tests are skipped, unless
//! `LOCKBOX_REQUIRE_WINFSP` is set (CI sets it, so a missing driver fails).
#![cfg(windows)]

mod common;

use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lockbox_core::file::{ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN};
use lockbox_mount::Mount;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x2000;

/// Mounts pick the highest free drive letter, so tests take turns.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn winfsp_available() -> bool {
    if lockbox_mount::winfsp_install_dir().is_some() {
        return true;
    }
    assert!(
        std::env::var_os("LOCKBOX_REQUIRE_WINFSP").is_none(),
        "LOCKBOX_REQUIRE_WINFSP is set but WinFsp isn't installed"
    );
    eprintln!("WinFsp isn't installed; skipping the mount test");
    false
}

fn drive_path(mount_point: &str, rel: &str) -> PathBuf {
    let mut p = PathBuf::from(format!("{mount_point}\\"));
    p.extend(rel.split('/'));
    p
}

fn wait_until(what: &str, check: impl Fn() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn the_drive_shows_the_vault_read_only() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if !winfsp_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (view, reports) = common::open(&tv.root);
    let stored_big = common::stored_path(&view, "big.bin");
    let mount = Mount::new(view, None).unwrap();
    let point = mount.mount_point().to_string();
    let top = PathBuf::from(format!("{point}\\"));

    // Listing, sizes and contents through ordinary file APIs.
    let mut names: Vec<String> = fs::read_dir(&top)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert!(names.contains(&"hello.txt".to_string()), "{names:?}");
    assert!(names.contains(&"sub".to_string()), "{names:?}");
    assert_eq!(names.len(), 9, "{names:?}");
    for (rel, data) in &tv.files {
        let path = drive_path(&point, rel);
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            data.len() as u64,
            "{rel}"
        );
        assert_eq!(&fs::read(&path).unwrap(), data, "{rel}");
    }
    for rel in &tv.folders {
        assert!(drive_path(&point, rel).is_dir(), "{rel}");
    }

    // Windows ignores case in names.
    assert_eq!(
        fs::read(top.join("HELLO.TXT")).unwrap(),
        tv.files["hello.txt"]
    );

    // Read-only and not indexed.
    let meta = fs::metadata(top.join("hello.txt")).unwrap();
    assert!(meta.file_attributes() & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED != 0);
    assert!(meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0);
    let folder = fs::metadata(top.join("sub")).unwrap();
    assert!(folder.file_attributes() & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED != 0);

    // Every kind of change is refused, and the vault is untouched.
    let before = common_snapshot(&tv.root);
    assert!(fs::write(top.join("new.txt"), b"x").is_err());
    assert!(fs::write(top.join("hello.txt"), b"changed").is_err());
    assert!(fs::create_dir(top.join("new folder")).is_err());
    assert!(fs::remove_file(top.join("hello.txt")).is_err());
    assert!(fs::rename(top.join("hello.txt"), top.join("renamed.txt")).is_err());
    assert_eq!(common_snapshot(&tv.root), before);

    // A damaged chunk is a read error, never data.
    let mut f = fs::File::options().write(true).open(&stored_big).unwrap();
    use std::io::{Seek, SeekFrom, Write};
    f.seek(SeekFrom::Start(
        (FILE_HEADER_LEN + ENCRYPTED_CHUNK_SIZE + 7) as u64,
    ))
    .unwrap();
    f.write_all(b"!").unwrap();
    drop(f);
    assert!(fs::read(top.join("big.bin")).is_err());
    assert!(reports.lock().unwrap().is_empty());

    drop(mount);
    wait_until("the drive to go away", || !top.exists());
}

/// Names and bytes of everything in the vault folder.
fn common_snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    fn walk(p: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                walk(&e.path(), out);
            } else {
                out.push((e.path(), fs::read(e.path()).unwrap()));
            }
        }
    }
    walk(root, &mut out);
    out.sort();
    out
}

#[test]
fn another_process_can_close_the_mount() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if !winfsp_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (view, _) = common::open(&tv.root);
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        lockbox_mount::mount_and_wait(view, None, |point| tx.send(point.to_string()).unwrap())
    });
    let point = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(lockbox_mount::is_mounted(&tv.root));
    assert_eq!(
        fs::read(drive_path(&point, "hello.txt")).unwrap(),
        tv.files["hello.txt"]
    );

    // A second mount of the same vault is refused.
    let (again, _) = common::open(&tv.root);
    let err = lockbox_mount::mount_and_wait(again, None, |_| panic!("mounted twice"))
        .err()
        .unwrap();
    assert!(err.to_string().contains("already open"), "{err}");

    assert!(lockbox_mount::request_close(&tv.root).unwrap());
    handle.join().unwrap().unwrap();
    assert!(!lockbox_mount::is_mounted(&tv.root));
    assert!(!lockbox_mount::request_close(&tv.root).unwrap());
    wait_until("the drive to go away", || !drive_path(&point, "").exists());
}
