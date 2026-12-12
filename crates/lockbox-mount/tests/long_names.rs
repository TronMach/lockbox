//! Names whose stored path passes `MAX_PATH`.
//!
//! A vault stores an entry under its encrypted name (longer than the name
//! it stands for) in `<vault>/d/<2>/<30>/`, and a draft adds a
//! `.<16 hex>.tmp` suffix on top, so stored paths pass 260 characters on
//! quite ordinary vaults. The raw Win32 calls in `fsutil` used to stop
//! there while `std::fs` didn't, so a file could be created and written
//! and then fail to be saved: the entry stayed the empty file `create` had
//! written, and the program that wrote it saw an empty file rather than an
//! error (`docs/STATUS.md`, milestone 6).
//!
//! Why the other tests missed it: `common::long_name` is long enough that
//! its encrypted form passes `MAX_STORED_NAME_LEN` and is stored as a
//! 56-character hash, which is short again. Only the band in between
//! breaks, so this test walks the whole range.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use lockbox_core::{DirId, KdfParams, RecoveryKey, VaultHeader};
use lockbox_mount::{FileState, VaultFs};
use lockbox_vault::vault::{self, Kind, Vault};

use common::{PASSWORD, noise, open};

/// What a draft adds to an entry's path: `.`, 16 hex digits, `.tmp`.
const DRAFT_SUFFIX_LEN: usize = 21;

/// A folder under `base` whose own path is at least `want` characters.
fn deep_folder(base: &Path, want: usize) -> PathBuf {
    let mut dir = base.to_path_buf();
    while dir.as_os_str().len() < want {
        dir.push("d".repeat(40));
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// An empty vault at `root`.
fn make_vault(root: &Path) {
    fs::create_dir_all(root).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    let (header, key) = VaultHeader::create(PASSWORD, KdfParams::MINIMUM, &recovery).unwrap();
    vault::write_header(root, &header, PASSWORD).unwrap();
    let v = Vault::new(root.to_path_buf(), header, key);
    v.ensure_storage(&DirId::ROOT).unwrap();
}

/// Everything a handle reads.
fn read_all(fs: &VaultFs, state: &FileState) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        let n = fs.read(state, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// Names from short to past the length that gets them shortened, written
/// into a vault whose root is deep enough that their stored paths pass
/// `MAX_PATH`, then read back through a fresh view of the vault.
#[test]
fn names_across_the_length_range_keep_their_contents() {
    let temp = tempfile::tempdir().unwrap();
    let root = deep_folder(temp.path(), 150).join("test.lockbox");
    make_vault(&root);

    let (fs, reports) = open(&root);
    let mut written: Vec<(String, Vec<u8>)> = Vec::new();
    let mut longest = 0;
    for len in (12..=200).step_by(4) {
        let name = format!("{}.bin", "n".repeat(len - 4));
        let data = noise(500 + len, len as u64);
        let state = fs.create(&name, Kind::File).unwrap();
        assert_eq!(
            fs.write(&state, Some(0), &data, false).unwrap(),
            data.len(),
            "{name} ({len} characters) couldn't be written"
        );
        // The save has to succeed here, not be reported as a problem.
        fs.flush(&state)
            .unwrap_or_else(|e| panic!("{name} ({len} characters) couldn't be saved: {e}"));
        longest = longest.max(fs.lookup(&name).unwrap().path.as_os_str().len());
        fs.close(&state);
        written.push((name, data));
    }

    // Prove the test covers what it says it does, whatever the temporary
    // folder's own path turns out to be.
    assert!(
        longest + DRAFT_SUFFIX_LEN > 260,
        "this test needs stored draft paths past MAX_PATH, longest was {}",
        longest + DRAFT_SUFFIX_LEN
    );
    let said = reports.lock().unwrap().clone();
    assert!(said.is_empty(), "the mount reported problems: {said:?}");
    drop(fs);

    let (fs, reports) = open(&root);
    for (name, data) in &written {
        let state = fs
            .open_handle(name)
            .unwrap_or_else(|e| panic!("{name} ({} characters) is gone: {e}", name.len()));
        let read = read_all(&fs, &state);
        fs.close(&state);
        assert_eq!(
            read.len(),
            data.len(),
            "{name} ({} characters) came back the wrong length",
            name.len()
        );
        assert_eq!(
            &read,
            data,
            "{name} ({} characters) came back wrong",
            name.len()
        );
    }
    let said = reports.lock().unwrap().clone();
    assert!(said.is_empty(), "reading reported problems: {said:?}");
}

/// The same for a file written in two goes and cut, so the draft is saved
/// over an entry that already has contents.
#[test]
fn a_long_name_can_be_changed_and_cut() {
    let temp = tempfile::tempdir().unwrap();
    let root = deep_folder(temp.path(), 150).join("test.lockbox");
    make_vault(&root);

    // In the band that used to break: too short to be stored shortened.
    let name = format!("{}.bin", "n".repeat(86));
    let (fs, reports) = open(&root);
    let first = noise(3000, 7);
    let state = fs.create(&name, Kind::File).unwrap();
    fs.write(&state, Some(0), &first, false).unwrap();
    fs.flush(&state).unwrap();
    fs.close(&state);

    let state = fs.open_handle(&name).unwrap();
    fs.write(&state, Some(1000), &noise(500, 8), false).unwrap();
    fs.set_size(&state, 1200).unwrap();
    fs.flush(&state).unwrap();
    fs.close(&state);
    let said = reports.lock().unwrap().clone();
    assert!(said.is_empty(), "the mount reported problems: {said:?}");
    drop(fs);

    let (fs, _) = open(&root);
    let state = fs.open_handle(&name).unwrap();
    let read = read_all(&fs, &state);
    fs.close(&state);
    assert_eq!(read.len(), 1200);
    assert_eq!(&read[..1000], &first[..1000]);
    assert_eq!(&read[1000..], &noise(500, 8)[..200]);
}
