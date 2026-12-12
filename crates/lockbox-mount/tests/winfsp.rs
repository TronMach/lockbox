//! A real WinFsp mount (Windows only): browse, read and change the drive
//! through ordinary file APIs, on a drive letter and on a folder.
//!
//! Needs WinFsp installed. Without it these tests are skipped, unless
//! `LOCKBOX_REQUIRE_WINFSP` is set (CI sets it, so a missing driver fails).
#![cfg(windows)]

mod common;

use std::fs;
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lockbox_core::file::{ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN};
use lockbox_mount::{Mount, MountAt};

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
fn the_drive_shows_the_vault_and_keeps_changes() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if !winfsp_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (view, reports) = common::open(&tv.root);
    let stored_big = common::stored_path(&view, "big.bin");
    let mount = Mount::new(view, MountAt::Drive(None)).unwrap();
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

    // Writable now, and still not indexed.
    let meta = fs::metadata(top.join("hello.txt")).unwrap();
    assert!(meta.file_attributes() & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED != 0);
    assert!(meta.file_attributes() & FILE_ATTRIBUTE_READONLY == 0);
    let folder = fs::metadata(top.join("sub")).unwrap();
    assert!(folder.file_attributes() & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED != 0);

    // Every kind of change, kept in a plain model alongside.
    let mut model = tv.files.clone();
    let big = common::noise(3 * common::CHUNK + 4321, 50);
    fs::write(top.join("new.bin"), &big).unwrap();
    model.insert("new.bin".into(), big.clone());
    fs::write(top.join("hello.txt"), b"changed").unwrap();
    model.insert("hello.txt".into(), b"changed".to_vec());
    {
        let mut f = fs::File::options()
            .append(true)
            .open(top.join("Mixed Case.TXT"))
            .unwrap();
        f.write_all(b" and more").unwrap();
    }
    model
        .get_mut("Mixed Case.TXT")
        .unwrap()
        .extend_from_slice(b" and more");
    {
        let f = fs::File::options()
            .write(true)
            .open(top.join("chunk plus one.bin"))
            .unwrap();
        f.set_len(10).unwrap();
    }
    model.get_mut("chunk plus one.bin").unwrap().truncate(10);
    fs::create_dir_all(top.join("new folder").join("inner")).unwrap();
    fs::write(top.join("new folder").join("inner").join("x.txt"), b"x").unwrap();
    model.insert("new folder/inner/x.txt".into(), b"x".to_vec());
    fs::rename(
        top.join("new.bin"),
        top.join("new folder").join("moved.bin"),
    )
    .unwrap();
    let data = model.remove("new.bin").unwrap();
    model.insert("new folder/moved.bin".into(), data);
    fs::rename(top.join("empty.txt"), top.join("EMPTY.TXT")).unwrap();
    let data = model.remove("empty.txt").unwrap();
    model.insert("EMPTY.TXT".into(), data);
    // Replacing a file the way programs save: write a copy, rename over.
    fs::write(top.join("one chunk.bin.new"), b"saved over").unwrap();
    fs::rename(top.join("one chunk.bin.new"), top.join("one chunk.bin")).unwrap();
    model.insert("one chunk.bin".into(), b"saved over".to_vec());
    fs::remove_file(top.join("caf\u{e9} \u{fc}.txt")).unwrap();
    model.remove("caf\u{e9} \u{fc}.txt");
    fs::remove_dir(top.join("empty folder")).unwrap();
    // A folder with things in it isn't deleted.
    assert!(fs::remove_dir(top.join("sub")).is_err());
    assert!(top.join("sub").join("deeper").join("odd.bin").is_file());
    // What's shown matches the model before anything is closed down.
    for (rel, data) in &model {
        assert_eq!(&fs::read(drive_path(&point, rel)).unwrap(), data, "{rel}");
    }
    assert!(!top.join("empty folder").exists());

    // A damaged chunk is a read error, never data.
    let mut f = fs::File::options().write(true).open(&stored_big).unwrap();
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(
        (FILE_HEADER_LEN + ENCRYPTED_CHUNK_SIZE + 7) as u64,
    ))
    .unwrap();
    f.write_all(b"!").unwrap();
    drop(f);
    assert!(fs::read(top.join("big.bin")).is_err());
    assert!(reports.lock().unwrap().is_empty(), "{reports:?}");

    drop(mount);
    wait_until("the drive to go away", || !top.exists());

    // The vault holds exactly the changed files, and no temporary copies.
    model.remove("big.bin");
    let (fresh, _) = common::open(&tv.root);
    for (rel, data) in &model {
        let node = fresh.lookup(rel).unwrap();
        let mut buf = vec![0u8; data.len() + 1];
        let n = if data.is_empty() {
            0
        } else {
            fresh.open(&node).unwrap().read_at(0, &mut buf).unwrap()
        };
        assert_eq!(&buf[..n], &data[..], "{rel}");
    }
    assert!(fresh.lookup("empty folder").is_err());
    assert!(fresh.lookup("new.bin").is_err());
    let leftovers: Vec<_> = common_snapshot(&tv.root)
        .into_iter()
        .filter(|(p, _)| p.to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn a_folder_mount_replaces_stale_mount_points_only() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if !winfsp_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let at = dir.path().join("Private");

    // A junction to nowhere, as a killed mount can leave behind.
    let gone = dir.path().join("gone");
    fs::create_dir(&gone).unwrap();
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&at)
        .arg(&gone)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    fs::remove_dir(&gone).unwrap();
    assert!(lockbox_mount::remove_stale_mount_point(&at).unwrap());
    assert!(fs::symlink_metadata(&at).is_err());

    // A folder with files in it is never replaced.
    fs::create_dir(&at).unwrap();
    fs::write(at.join("mine.txt"), b"mine").unwrap();
    let (view, _) = common::open(&tv.root);
    let err = Mount::new(view, MountAt::Folder(at.clone()))
        .err()
        .expect("mounted over a folder with files");
    assert!(err.to_string().contains("--drive"), "{err}");
    assert_eq!(fs::read(at.join("mine.txt")).unwrap(), b"mine");
    fs::remove_file(at.join("mine.txt")).unwrap();

    // An empty folder is replaced by the mount, and the mount point goes
    // when it closes.
    let (view, _) = common::open(&tv.root);
    let mount = Mount::new(view, MountAt::Folder(at.clone())).unwrap();
    assert_eq!(
        fs::read(at.join("hello.txt")).unwrap(),
        tv.files["hello.txt"]
    );
    fs::write(at.join("added.txt"), b"added").unwrap();
    // Recorded, not checked: whether GetFinalPathNameByHandle (which cargo
    // and some other tools use) works on a folder mount.
    println!(
        "canonicalize on the folder mount: {:?}",
        fs::canonicalize(at.join("added.txt"))
    );
    drop(mount);
    wait_until("the mount point to go away", || {
        !at.join("added.txt").exists()
    });
    let (fresh, _) = common::open(&tv.root);
    assert!(fresh.lookup("added.txt").is_ok());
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
        lockbox_mount::mount_and_wait(view, MountAt::Drive(None), |point| {
            tx.send(point.to_string()).unwrap()
        })
    });
    let point = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(lockbox_mount::is_mounted(&tv.root));
    assert_eq!(
        fs::read(drive_path(&point, "hello.txt")).unwrap(),
        tv.files["hello.txt"]
    );

    // A second mount of the same vault is refused.
    let (again, _) = common::open(&tv.root);
    let err =
        lockbox_mount::mount_and_wait(again, MountAt::Drive(None), |_| panic!("mounted twice"))
            .err()
            .unwrap();
    assert!(err.to_string().contains("already open"), "{err}");

    assert!(lockbox_mount::request_close(&tv.root).unwrap());
    handle.join().unwrap().unwrap();
    assert!(!lockbox_mount::is_mounted(&tv.root));
    assert!(!lockbox_mount::request_close(&tv.root).unwrap());
    wait_until("the drive to go away", || !drive_path(&point, "").exists());
}
