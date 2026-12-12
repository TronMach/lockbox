//! Random-operation exerciser on a real mount (milestone 6, Windows only).
//!
//! The same random operations run through ordinary file APIs (`std::fs`) on
//! a plain NTFS folder and on a mounted vault: whole writes, appends, writes
//! at offsets, cuts and extensions, reads, renames (across folders, case
//! only, over an existing file), save-by-rename the way editors and git do,
//! deletes, new and removed folders, and up to three handles kept open
//! across steps (writing, reading, cutting and flushing through them while
//! other handles and whole-file operations touch the same files). After
//! every operation both sides must have succeeded or both failed, and give
//! the same bytes; every few steps the two trees are compared whole. At the
//! end the vault is closed and read back through a fresh view.
//!
//! A few operations are left out because NTFS and the mount are allowed to
//! differ on them (see `allowed` and `replaces_a_folder`): deleting or
//! replacing a file that still has an open handle, and renaming a folder
//! over an existing empty one (Rust's `fs::rename` asks for POSIX rename
//! semantics, which NTFS has and the mount doesn't: it never replaces a
//! folder); and moving or removing a folder with an open handle inside.
//!
//! `LOCKBOX_EXERCISE_STEPS` (default 400) and `LOCKBOX_EXERCISE_SEED`
//! (default fixed; `random` for a new one) set the run. The load job runs
//! many more steps with several seeds. A failure prints the seed and step,
//! so it can be repeated.
//!
//! Needs WinFsp; skipped without it unless `LOCKBOX_REQUIRE_WINFSP` is set.
#![cfg(windows)]

mod common;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lockbox_mount::{Mount, MountAt};

fn winfsp_available() -> bool {
    if lockbox_mount::winfsp_install_dir().is_some() {
        return true;
    }
    assert!(
        std::env::var_os("LOCKBOX_REQUIRE_WINFSP").is_none(),
        "LOCKBOX_REQUIRE_WINFSP is set but WinFsp isn't installed"
    );
    eprintln!("WinFsp isn't installed; skipping the exerciser");
    false
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

const CHUNK: u64 = common::CHUNK as u64;
/// File names, including two that differ only in case, a long one (stored
/// shortened) and a middling one (stored whole, so its stored path is the
/// longest of any of these).
const FILE_NAMES: &[&str] = &[
    "a.txt",
    "B.bin",
    "b.BIN",
    "c d.dat",
    "\u{dc}n\u{ef}.txt",
    "notes.md",
    "LONG",
    "MIDDLING",
];
const DIR_NAMES: &[&str] = &["", "", "dir1", "dir2", "dir1/inner"];
const HANDLES: usize = 3;

fn file_name(name: &str) -> String {
    match name {
        "LONG" => common::long_name(),
        "MIDDLING" => common::middling_name(),
        _ => name.to_string(),
    }
}

#[derive(Debug, Clone)]
enum Op {
    WriteWhole(String, u64, u64),
    Append(String, u64, u64),
    WriteAt(String, u64, u64, u64),
    SetLen(String, u64),
    Read(String),
    ReadRange(String, u64, u64),
    Rename(String, String),
    SaveByRename(String, u64, u64),
    Delete(String),
    MkDir(String),
    RmDir(String),
    RenameDir(String, String),
    Open(usize, String),
    HandleWrite(usize, u64, u64, u64),
    HandleRead(usize, u64, u64),
    HandleSetLen(usize, u64),
    HandleFlush(usize),
    Close(usize),
}

fn random_len(rng: &mut Rng) -> u64 {
    match rng.below(10) {
        0 => 0,
        1 => *rng.pick(&[1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK]),
        2 => rng.below(2 << 20),
        _ => rng.below(3 * CHUNK),
    }
}

fn random_file(rng: &mut Rng) -> String {
    let dir = rng.pick(DIR_NAMES);
    let name = file_name(rng.pick(FILE_NAMES));
    if dir.is_empty() {
        name
    } else {
        format!("{dir}/{name}")
    }
}

fn random_dir(rng: &mut Rng) -> String {
    rng.pick(&["dir1", "dir2", "dir1/inner", "dir2/inner", "dir3"])
        .to_string()
}

fn random_op(rng: &mut Rng) -> Op {
    let h = rng.below(HANDLES as u64) as usize;
    match rng.below(20) {
        0 | 1 => Op::WriteWhole(random_file(rng), rng.next(), random_len(rng)),
        2 => Op::Append(random_file(rng), rng.next(), random_len(rng) / 4),
        3 => Op::WriteAt(
            random_file(rng),
            random_len(rng),
            rng.next(),
            random_len(rng) / 2,
        ),
        4 => Op::SetLen(random_file(rng), random_len(rng)),
        5 => Op::Read(random_file(rng)),
        6 => Op::ReadRange(random_file(rng), random_len(rng), random_len(rng)),
        7 => Op::Rename(random_file(rng), random_file(rng)),
        8 => Op::SaveByRename(random_file(rng), rng.next(), random_len(rng)),
        9 => Op::Delete(random_file(rng)),
        10 => Op::MkDir(random_dir(rng)),
        11 => Op::RmDir(random_dir(rng)),
        12 => Op::RenameDir(random_dir(rng), random_dir(rng)),
        13 => Op::Open(h, random_file(rng)),
        14 | 15 => Op::HandleWrite(h, random_len(rng), rng.next(), random_len(rng) / 2),
        16 => Op::HandleRead(h, random_len(rng), random_len(rng)),
        17 => Op::HandleSetLen(h, random_len(rng)),
        18 => Op::HandleFlush(h),
        _ => Op::Close(h),
    }
}

/// The name as Windows compares it.
fn fold(path: &str) -> String {
    path.to_uppercase()
}

fn inside(path: &str, dir: &str) -> bool {
    let (p, d) = (fold(path), fold(dir));
    p == d || p.starts_with(&format!("{d}/"))
}

/// One side: a folder and the handles open on it.
struct Side {
    root: PathBuf,
    handles: Vec<Option<File>>,
}

impl Side {
    fn path(&self, rel: &str) -> PathBuf {
        let mut p = self.root.clone();
        p.extend(rel.split('/'));
        p
    }
}

/// What a step gave: success with any bytes read, or failure.
type Outcome = Result<Vec<u8>, String>;

fn run(side: &mut Side, op: &Op) -> Outcome {
    fn e(err: std::io::Error) -> String {
        err.to_string()
    }
    let data = |seed: u64, len: u64| common::noise(len as usize, seed);
    match op {
        Op::WriteWhole(p, seed, len) => fs::write(side.path(p), data(*seed, *len))
            .map(|_| vec![])
            .map_err(e),
        Op::Append(p, seed, len) => {
            let mut f = File::options().append(true).open(side.path(p)).map_err(e)?;
            f.write_all(&data(*seed, *len)).map_err(e)?;
            Ok(vec![])
        }
        Op::WriteAt(p, off, seed, len) => {
            let mut f = File::options().write(true).open(side.path(p)).map_err(e)?;
            f.seek(SeekFrom::Start(*off)).map_err(e)?;
            f.write_all(&data(*seed, *len)).map_err(e)?;
            Ok(vec![])
        }
        Op::SetLen(p, len) => {
            let f = File::options().write(true).open(side.path(p)).map_err(e)?;
            f.set_len(*len).map_err(e)?;
            Ok(vec![])
        }
        Op::Read(p) => fs::read(side.path(p)).map_err(e),
        Op::ReadRange(p, off, len) => {
            let mut f = File::open(side.path(p)).map_err(e)?;
            f.seek(SeekFrom::Start(*off)).map_err(e)?;
            let mut out = Vec::new();
            f.take(*len).read_to_end(&mut out).map_err(e)?;
            Ok(out)
        }
        Op::Rename(from, to) | Op::RenameDir(from, to) => {
            fs::rename(side.path(from), side.path(to))
                .map(|_| vec![])
                .map_err(e)
        }
        Op::SaveByRename(p, seed, len) => {
            let tmp = side.path(&format!("{p}.saving"));
            fs::write(&tmp, data(*seed, *len)).map_err(e)?;
            let renamed = fs::rename(&tmp, side.path(p));
            if renamed.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            renamed.map(|_| vec![]).map_err(e)
        }
        Op::Delete(p) => fs::remove_file(side.path(p)).map(|_| vec![]).map_err(e),
        Op::MkDir(p) => fs::create_dir(side.path(p)).map(|_| vec![]).map_err(e),
        Op::RmDir(p) => fs::remove_dir(side.path(p)).map(|_| vec![]).map_err(e),
        Op::Open(h, p) => {
            let f = File::options()
                .read(true)
                .write(true)
                .open(side.path(p))
                .map_err(e)?;
            side.handles[*h] = Some(f);
            Ok(vec![])
        }
        Op::HandleWrite(h, off, seed, len) => {
            let f = side.handles[*h].as_mut().ok_or("no handle")?;
            f.seek(SeekFrom::Start(*off)).map_err(e)?;
            f.write_all(&data(*seed, *len)).map_err(e)?;
            Ok(vec![])
        }
        Op::HandleRead(h, off, len) => {
            let f = side.handles[*h].as_mut().ok_or("no handle")?;
            f.seek(SeekFrom::Start(*off)).map_err(e)?;
            let mut out = Vec::new();
            (&mut *f).take(*len).read_to_end(&mut out).map_err(e)?;
            Ok(out)
        }
        Op::HandleSetLen(h, len) => {
            let f = side.handles[*h].as_ref().ok_or("no handle")?;
            f.set_len(*len).map_err(e)?;
            Ok(vec![])
        }
        Op::HandleFlush(h) => {
            let f = side.handles[*h].as_ref().ok_or("no handle")?;
            f.sync_all().map_err(e)?;
            Ok(vec![])
        }
        Op::Close(h) => {
            side.handles[*h].take().ok_or("no handle")?;
            Ok(vec![])
        }
    }
}

/// Where each open handle is, by `/` path, to keep ops NTFS and the mount
/// may disagree on out of the run.
struct Tracker {
    open: Vec<Option<String>>,
}

impl Tracker {
    fn any_open(&self, path: &str) -> bool {
        self.open.iter().flatten().any(|p| fold(p) == fold(path))
    }

    fn any_open_inside(&self, dir: &str) -> bool {
        self.open.iter().flatten().any(|p| inside(p, dir))
    }

    /// Whether `op` is one both sides must agree on.
    fn allowed(&self, op: &Op) -> bool {
        match op {
            Op::Delete(p) => !self.any_open(p),
            Op::Rename(from, to) => fold(from) == fold(to) || !self.any_open(to),
            Op::SaveByRename(p, ..) => !self.any_open(p),
            Op::RmDir(d) | Op::RenameDir(d, _) => !self.any_open_inside(d),
            // A second handle on a file another slot has open is fine; a
            // slot already in use is closed first by the run.
            _ => true,
        }
    }

    /// Follows a successful op.
    fn applied(&mut self, op: &Op) {
        match op {
            Op::Open(h, p) => self.open[*h] = Some(p.clone()),
            Op::Close(h) => self.open[*h] = None,
            Op::Rename(from, to) | Op::RenameDir(from, to) => {
                for slot in self.open.iter_mut().flatten() {
                    if inside(slot, from) {
                        *slot = format!("{to}{}", &slot[from.len()..]);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Whether `op` renames a folder over another existing folder (see the
/// module comment).
fn replaces_a_folder(plain: &Side, op: &Op) -> bool {
    match op {
        Op::RenameDir(from, to) => fold(from) != fold(to) && plain.path(to).is_dir(),
        _ => false,
    }
}

/// Every file and folder under `root`: `/` path to contents (`None` for a
/// folder).
fn snapshot(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(dir: &Path, rel: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for item in fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            let name = item.file_name().to_string_lossy().into_owned();
            let child = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if item.file_type().unwrap().is_dir() {
                out.insert(child.clone(), None);
                walk(&item.path(), &child, out);
            } else {
                out.insert(child, Some(fs::read(item.path()).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, "", &mut out);
    out
}

fn describe_difference(
    a: &BTreeMap<String, Option<Vec<u8>>>,
    b: &BTreeMap<String, Option<Vec<u8>>>,
) -> String {
    let mut out = Vec::new();
    for (k, v) in a {
        match b.get(k) {
            None => out.push(format!("only in plain: {k}")),
            Some(w) if w != v => out.push(format!(
                "{k}: plain {:?} bytes, vault {:?} bytes",
                v.as_ref().map(Vec::len),
                w.as_ref().map(Vec::len)
            )),
            _ => {}
        }
    }
    for k in b.keys() {
        if !a.contains_key(k) {
            out.push(format!("only in vault: {k}"));
        }
    }
    out.join("\n")
}

fn wait_until(what: &str, check: impl Fn() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn random_operations_match_a_plain_folder() {
    if !winfsp_available() {
        return;
    }
    let steps: u64 = std::env::var("LOCKBOX_EXERCISE_STEPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(400);
    let seed: u64 = match std::env::var("LOCKBOX_EXERCISE_SEED").ok().as_deref() {
        None => 0x5EED_0F10_C4B0_C5D1,
        Some("random") => {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
                | 1
        }
        Some(s) => s.parse().expect("LOCKBOX_EXERCISE_SEED is a number"),
    };
    println!("exerciser: seed {seed}, {steps} steps");

    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let plain_root = dir.path().join("plain");
    fs::create_dir(&plain_root).unwrap();
    for rel in &tv.folders {
        fs::create_dir_all(plain_root.join(rel)).unwrap();
    }
    for (rel, data) in &tv.files {
        fs::write(plain_root.join(rel), data).unwrap();
    }

    let (view, reports) = common::open(&tv.root);
    let mount = Mount::new(view, MountAt::Drive(None)).unwrap();
    let top = PathBuf::from(format!("{}\\", mount.mount_point()));
    let mut plain = Side {
        root: plain_root.clone(),
        handles: (0..HANDLES).map(|_| None).collect(),
    };
    let mut vault = Side {
        root: top.clone(),
        handles: (0..HANDLES).map(|_| None).collect(),
    };
    assert_eq!(snapshot(&plain.root), snapshot(&vault.root));
    // Some tools (cargo, for one) resolve paths with GetFinalPathNameByHandle;
    // record whether that works on a drive-letter mount.
    println!(
        "canonicalize on the drive: {:?}",
        fs::canonicalize(vault.path("hello.txt"))
    );

    let mut tracker = Tracker {
        open: vec![None; HANDLES],
    };
    let mut rng = Rng(seed | 1);
    let mut done = 0u64;
    let mut agreed_failures = 0u64;
    while done < steps {
        let op = random_op(&mut rng);
        if !tracker.allowed(&op) || replaces_a_folder(&plain, &op) {
            continue;
        }
        // Reusing a slot closes what it had open, on both sides alike.
        if let Op::Open(h, _) = op
            && tracker.open[h].is_some()
        {
            let close = Op::Close(h);
            run(&mut plain, &close).unwrap();
            run(&mut vault, &close).unwrap();
            tracker.applied(&close);
        }
        let a = run(&mut plain, &op);
        let b = run(&mut vault, &op);
        let context = format!("seed {seed}, step {done}: {op:?}");
        match (&a, &b) {
            (Ok(x), Ok(y)) => {
                assert!(
                    x == y,
                    "{context}: read {} vs {} bytes, or different",
                    x.len(),
                    y.len()
                );
                tracker.applied(&op);
            }
            (Err(_), Err(_)) => agreed_failures += 1,
            _ => panic!("{context}: plain gave {a:?}, the vault gave {b:?}"),
        }
        done += 1;
        if done.is_multiple_of(25) {
            let (sa, sb) = (snapshot(&plain.root), snapshot(&vault.root));
            assert!(
                sa == sb,
                "{context}: the trees differ\n{}",
                describe_difference(&sa, &sb)
            );
        }
    }
    println!("exerciser: {steps} steps, {agreed_failures} failed alike on both sides");

    // Close everything, compare, then close the vault and read it back.
    for h in 0..HANDLES {
        plain.handles[h] = None;
        vault.handles[h] = None;
    }
    let expected = snapshot(&plain.root);
    let shown = snapshot(&vault.root);
    assert!(
        expected == shown,
        "{}",
        describe_difference(&expected, &shown)
    );
    drop(mount);
    wait_until("the drive to go away", || !top.exists());
    assert!(reports.lock().unwrap().is_empty(), "{reports:?}");

    let (fresh, fresh_reports) = common::open(&tv.root);
    let mut stack = vec![(String::new(), fresh.root().clone())];
    let mut stored = BTreeMap::new();
    while let Some((prefix, node)) = stack.pop() {
        for child in fresh.list(&node).unwrap() {
            let rel = format!("{prefix}{}", child.name);
            if child.is_dir() {
                stored.insert(rel.clone(), None);
                stack.push((format!("{rel}/"), child));
            } else {
                let mut buf = vec![0u8; child.size as usize];
                let n = if child.size == 0 {
                    0
                } else {
                    fresh.open(&child).unwrap().read_at(0, &mut buf).unwrap()
                };
                assert_eq!(n as u64, child.size, "{rel}");
                stored.insert(rel, Some(buf));
            }
        }
    }
    assert!(
        expected == stored,
        "{}",
        describe_difference(&expected, &stored)
    );
    assert!(fresh_reports.lock().unwrap().is_empty());
    assert_eq!(
        fresh.remove_stray_temporary_files(),
        0,
        "temporary files were left behind"
    );
}
