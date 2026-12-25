//! The read-only view of a vault, without WinFsp: lookups, listings, reads
//! at any offset, and what happens with damaged data.

mod common;

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};

use lockbox_core::DirId;
use lockbox_core::file::{ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN};
use lockbox_mount::fs::FsError;
use lockbox_vault::vault::{self, Kind, Vault};
use proptest::prelude::*;

use common::{CHUNK, PASSWORD};

fn read_all(fs: &lockbox_mount::VaultFs, rel: &str) -> Vec<u8> {
    let node = fs.lookup(rel).unwrap();
    let file = fs.open(&node).unwrap();
    let mut out = vec![0u8; node.size as usize + 10];
    let mut done = 0;
    loop {
        // Odd-sized reads, so they cross chunk boundaries.
        let end = (done + 10_007).min(out.len());
        let n = file.read_at(done as u64, &mut out[done..end]).unwrap();
        if n == 0 {
            break;
        }
        done += n;
    }
    out.truncate(done);
    out
}

#[test]
fn every_file_reads_back_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, reports) = common::open(&tv.root);
    for (rel, data) in &tv.files {
        let node = fs.lookup(rel).unwrap();
        assert_eq!(node.kind, Kind::File, "{rel}");
        assert_eq!(node.size, data.len() as u64, "{rel}");
        assert_eq!(&read_all(&fs, rel), data, "{rel}");
    }
    for rel in &tv.folders {
        let node = fs.lookup(rel).unwrap();
        assert!(node.is_dir(), "{rel}");
    }
    assert!(reports.lock().unwrap().is_empty());
}

#[test]
fn listings_show_names_sizes_and_folders() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let top = fs.list(fs.root()).unwrap();
    let names: Vec<&str> = top.iter().map(|n| n.name.as_str()).collect();
    let mut expected = vec![
        "Mixed Case.TXT",
        "big.bin",
        "caf\u{e9} \u{fc}.txt",
        "chunk plus one.bin",
        "empty folder",
        "empty.txt",
        "hello.txt",
        "one chunk.bin",
        "sub",
    ];
    expected.sort();
    assert_eq!(names, expected);
    let sub = fs.lookup("sub").unwrap();
    let inside: Vec<String> = fs
        .list(&sub)
        .unwrap()
        .iter()
        .map(|n| n.name.clone())
        .collect();
    assert_eq!(inside, vec!["deeper".to_string(), common::long_name()]);
    let empty = fs.lookup("empty folder").unwrap();
    assert!(fs.list(&empty).unwrap().is_empty());
    let big = top.iter().find(|n| n.name == "big.bin").unwrap();
    assert_eq!(big.size, 3 * CHUNK as u64 + 123);
    assert!(fs.list(big).is_err(), "a file has no listing");
}

#[test]
fn lookups_ignore_case_and_either_separator() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    assert!(fs.lookup("").unwrap().is_dir());
    assert!(fs.lookup("\\").unwrap().is_dir());
    assert_eq!(fs.lookup("\\HELLO.TXT").unwrap().name, "hello.txt");
    assert_eq!(fs.lookup("mixed case.txt").unwrap().name, "Mixed Case.TXT");
    assert_eq!(fs.lookup("\\SUB\\Deeper\\ODD.bin").unwrap().name, "odd.bin");
    assert_eq!(fs.lookup("sub/deeper/odd.bin").unwrap().name, "odd.bin");
    assert_eq!(
        fs.lookup("CAF\u{c9} \u{dc}.TXT").unwrap().name,
        "caf\u{e9} \u{fc}.txt"
    );
    assert!(matches!(fs.lookup("nope.txt"), Err(FsError::NotFound)));
    assert!(matches!(
        fs.lookup("nope\\x.txt"),
        Err(FsError::PathNotFound)
    ));
    assert!(matches!(
        fs.lookup("hello.txt\\x"),
        Err(FsError::PathNotFound)
    ));
    assert!(matches!(
        fs.open(&fs.lookup("sub").unwrap()),
        Err(FsError::IsADirectory)
    ));
}

#[test]
fn reads_at_and_past_the_end() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let node = fs.lookup("chunk plus one.bin").unwrap();
    let file = fs.open(&node).unwrap();
    let data = &tv.files["chunk plus one.bin"];
    let mut buf = [0u8; 16];
    assert_eq!(file.read_at(CHUNK as u64 - 8, &mut buf).unwrap(), 9);
    assert_eq!(&buf[..9], &data[CHUNK - 8..]);
    assert_eq!(file.read_at(CHUNK as u64 + 1, &mut buf).unwrap(), 0);
    assert_eq!(file.read_at(u64::MAX, &mut buf).unwrap(), 0);
    let empty = fs.open(&fs.lookup("empty.txt").unwrap()).unwrap();
    assert_eq!(empty.size(), 0);
    assert_eq!(empty.read_at(0, &mut buf).unwrap(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn any_range_reads_the_right_bytes(ranges in prop::collection::vec((0u64..(3 * 65536 + 200), 0usize..140_000), 1..20)) {
        // One vault and one view for all cases: opening runs Argon2id.
        thread_local! {
            static VAULT: (tempfile::TempDir, common::TestVault, lockbox_mount::VaultFs) = {
                let dir = tempfile::tempdir().unwrap();
                let tv = common::build(dir.path());
                let (fs, _) = common::open(&tv.root);
                (dir, tv, fs)
            };
        }
        VAULT.with(|(_, tv, fs)| {
            let data = &tv.files["big.bin"];
            let file = fs.open(&fs.lookup("big.bin").unwrap()).unwrap();
            for (offset, len) in ranges {
                let mut buf = vec![0u8; len];
                let n = file.read_at(offset, &mut buf).unwrap();
                let start = (offset as usize).min(data.len());
                let end = (start + len).min(data.len());
                prop_assert_eq!(n, end - start);
                prop_assert_eq!(&buf[..n], &data[start..end]);
            }
            Ok(())
        })?;
    }
}

/// Flips one byte of a vault file.
fn flip(path: &std::path::Path, at: u64) {
    let mut f = fs::File::options()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(at)).unwrap();
    let mut b = [0u8];
    f.read_exact(&mut b).unwrap();
    f.seek(SeekFrom::Start(at)).unwrap();
    f.write_all(&[b[0] ^ 0x40]).unwrap();
}

#[test]
fn a_damaged_chunk_fails_only_the_reads_that_touch_it() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let stored = common::stored_path(&fs, "big.bin");
    // A byte inside chunk 1's ciphertext.
    flip(
        &stored,
        (FILE_HEADER_LEN + ENCRYPTED_CHUNK_SIZE + 500) as u64,
    );
    let data = &tv.files["big.bin"];
    let file = fs.open(&fs.lookup("big.bin").unwrap()).unwrap();
    let mut buf = vec![0u8; 1000];
    assert_eq!(file.read_at(0, &mut buf).unwrap(), 1000);
    assert_eq!(&buf[..], &data[..1000]);
    assert!(matches!(
        file.read_at(CHUNK as u64 + 10, &mut buf),
        Err(FsError::Damaged(_))
    ));
    // A read that starts in a good chunk and runs into the bad one fails
    // whole: none of it is returned as data.
    let mut across = vec![0u8; 200];
    assert!(matches!(
        file.read_at(CHUNK as u64 - 100, &mut across),
        Err(FsError::Damaged(_))
    ));
    assert_eq!(file.read_at(2 * CHUNK as u64, &mut buf).unwrap(), 1000);
    assert_eq!(&buf[..], &data[2 * CHUNK..2 * CHUNK + 1000]);
}

#[test]
fn a_file_cut_at_a_chunk_boundary_fails_at_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let stored = common::stored_path(&fs, "big.bin");
    let f = fs::File::options().write(true).open(&stored).unwrap();
    f.set_len((FILE_HEADER_LEN + 3 * ENCRYPTED_CHUNK_SIZE) as u64)
        .unwrap();
    drop(f);
    // A fresh view sees the new length (listings are kept per view).
    let (fs, _) = common::open(&tv.root);
    let node = fs.lookup("big.bin").unwrap();
    assert_eq!(node.size, 3 * CHUNK as u64);
    let file = fs.open(&node).unwrap();
    let mut buf = vec![0u8; 100];
    assert_eq!(file.read_at(0, &mut buf).unwrap(), 100);
    assert!(matches!(
        file.read_at(2 * CHUNK as u64, &mut buf),
        Err(FsError::Damaged(_))
    ));
}

#[test]
fn damaged_entries_are_left_out_and_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    {
        let mut v = Vault::open(&tv.root, PASSWORD).unwrap();
        let storage = v.storage_dir(&DirId::ROOT);
        // A name that isn't valid ciphertext.
        fs::write(storage.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), b"x").unwrap();
        // A file whose length no vault file can have.
        common::add_file(&mut v, &DirId::ROOT, "short.txt", b"");
        let short = v.target(&DirId::ROOT, "short.txt", Kind::File).path;
        fs::write(&short, b"0123456789").unwrap();
        // A name that decrypts but isn't allowed as a path part.
        common::add_file(&mut v, &DirId::ROOT, "..", b"dots");
        // A folder entry whose ID is damaged.
        let folder = v.target(&DirId::ROOT, "broken folder", Kind::Folder).path;
        fs::write(&folder, b"not an encrypted id").unwrap();
        // Leftovers of interrupted writes are ignored silently.
        fs::write(storage.join("whatever.tmp"), b"partial").unwrap();
    }
    let (fs, reports) = common::open(&tv.root);
    let names: Vec<String> = fs
        .list(fs.root())
        .unwrap()
        .iter()
        .map(|n| n.name.clone())
        .collect();
    assert_eq!(names.len(), 9, "{names:?}");
    assert!(
        !names
            .iter()
            .any(|n| n == "short.txt" || n == ".." || n == "broken folder")
    );
    fs.list(fs.root()).unwrap();
    let reports = reports.lock().unwrap().clone();
    assert_eq!(reports.len(), 4, "{reports:#?}");
    assert!(
        reports
            .iter()
            .any(|r| r.contains("short.txt") && r.contains("impossible"))
    );
    assert!(reports.iter().any(|r| r.contains("broken folder")));
    // Every good file still reads.
    for (rel, data) in &tv.files {
        assert_eq!(&read_all(&fs, rel), data, "{rel}");
    }
}

#[test]
fn a_vault_with_an_unfinished_lock_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    fs::write(tv.root.join(vault::JOURNAL_FILE), b"").unwrap();
    let v = Vault::open(&tv.root, PASSWORD).unwrap();
    let err = lockbox_mount::VaultFs::new(v, |_| {}).err().unwrap();
    assert!(err.to_string().contains("unfinished"), "{err}");
}

#[test]
fn nothing_plain_is_visible_in_the_vault_folder() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    fn walk(p: &std::path::Path, out: &mut Vec<String>) {
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            out.push(e.file_name().to_string_lossy().into_owned());
            if e.file_type().unwrap().is_dir() {
                walk(&e.path(), out);
            }
        }
    }
    let mut names = Vec::new();
    walk(&tv.root, &mut names);
    // Every name the vault holds, file or folder. Names on disk are random
    // lower-case base32, so a short word like "sub" can turn up inside one
    // by chance: compare whole names, not pieces of them.
    let plain: Vec<String> = tv
        .files
        .keys()
        .chain(&tv.folders)
        .flat_map(|rel| rel.split('/'))
        .map(str::to_lowercase)
        .collect();
    for name in &names {
        assert!(!plain.contains(&name.to_lowercase()), "{name}");
    }
}

/// Windows tells these apart (upper-casing \u{df} gives two letters, which NTFS
/// doesn't do), so an open vault has to show both, each with its own contents.
#[test]
fn names_that_only_look_alike_in_capitals_are_both_shown() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let mut v = Vault::open(&tv.root, PASSWORD).unwrap();
    let names = ["Stra\u{df}e.txt", "Strasse.txt", "\u{131}d.txt", "id.txt"];
    for name in names {
        common::add_file(&mut v, &DirId::ROOT, name, name.as_bytes());
    }
    drop(v);
    let (fs, reports) = common::open(&tv.root);
    for name in names {
        assert_eq!(read_all(&fs, name), name.as_bytes(), "{name}");
        assert_eq!(fs.lookup(&name.to_ascii_uppercase()).unwrap().name, name);
    }
    assert!(reports.lock().unwrap().is_empty());
}
