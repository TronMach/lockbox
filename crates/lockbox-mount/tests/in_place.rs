//! Big files saved in place: only the changed chunks are written into the
//! file, through a redo log that a crash can't leave half applied.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use lockbox_core::file::{ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN};
use lockbox_mount::fs::FsError;
use lockbox_mount::{FileState, VaultFs};
use lockbox_vault::vault::Kind;

use common::{CHUNK, noise};

fn read_handle(fs: &VaultFs, state: &FileState) -> Result<Vec<u8>, FsError> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 10_007];
    loop {
        let n = fs.read(state, out.len() as u64, &mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// The file read through a fresh view of the vault.
fn read_fresh(root: &Path, rel: &str) -> Vec<u8> {
    let (fs, reports) = common::open(root);
    let state = fs.open_handle(rel).unwrap();
    let data = read_handle(&fs, &state).unwrap();
    fs.close(&state);
    assert!(reports.lock().unwrap().is_empty(), "{reports:?}");
    data
}

/// A view that makes files of 2 chunks or more updatable.
fn open_small(root: &Path) -> VaultFs {
    let (fs, _) = common::open(root);
    fs.set_updatable_from(2 * CHUNK as u64);
    fs
}

fn create(fs: &VaultFs, rel: &str, data: &[u8]) {
    let state = fs.create(rel, Kind::File).unwrap();
    fs.write(&state, Some(0), data, false).unwrap();
    fs.close(&state);
}

/// Writes `data` at `at` without cutting the file first.
fn patch(fs: &VaultFs, rel: &str, at: usize, data: &[u8], model: &mut Vec<u8>) {
    let state = fs.open_handle(rel).unwrap();
    fs.write(&state, Some(at as u64), data, false).unwrap();
    fs.close(&state);
    if model.len() < at + data.len() {
        model.resize(at + data.len(), 0);
    }
    model[at..at + data.len()].copy_from_slice(data);
}

fn set_size(fs: &VaultFs, rel: &str, size: usize, model: &mut Vec<u8>) {
    let state = fs.open_handle(rel).unwrap();
    fs.set_size(&state, size as u64).unwrap();
    fs.close(&state);
    model.resize(size, 0);
}

/// Files in the vault's `t/` folder with this ending.
fn in_tables(root: &Path, ending: &str) -> Vec<PathBuf> {
    let Ok(items) = fs::read_dir(root.join("t")) else {
        return Vec::new();
    };
    items
        .map(|i| i.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(ending))
        .collect()
}

fn slot(index: usize) -> std::ops::Range<usize> {
    let at = FILE_HEADER_LEN + index * ENCRYPTED_CHUNK_SIZE;
    at..at + ENCRYPTED_CHUNK_SIZE
}

#[test]
fn a_change_rewrites_only_its_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    let mut model = noise(20 * CHUNK + 300, 1);
    create(&fs, "huge.bin", &model);
    assert_eq!(in_tables(&tv.root, ".lbt").len(), 1, "made updatable");
    let entry = fs.lookup("huge.bin").unwrap().path;
    let before = fs::read(&entry).unwrap();

    patch(&fs, "huge.bin", 5 * CHUNK + 10, b"changed", &mut model);
    let after = fs::read(&entry).unwrap();
    assert_eq!(after.len(), before.len());
    let differ: Vec<usize> = (0..21)
        .filter(|&i| {
            let r = slot(i);
            let end = r.end.min(after.len());
            after[r.start..end] != before[r.start..end]
        })
        .collect();
    assert_eq!(differ, vec![5]);
    assert_eq!(after[..FILE_HEADER_LEN], before[..FILE_HEADER_LEN]);
    drop(fs);

    assert_eq!(read_fresh(&tv.root, "huge.bin"), model);
    assert!(in_tables(&tv.root, ".redo").is_empty());
    assert!(in_tables(&tv.root, ".tmp").is_empty());
}

#[test]
fn growing_cutting_and_appending_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    let mut model = noise(8 * CHUNK + 5, 2);
    create(&fs, "huge.bin", &model);

    // Across a chunk edge, then appended past the end.
    patch(&fs, "huge.bin", 3 * CHUNK - 4, &noise(10, 3), &mut model);
    assert_eq!(read_fresh(&tv.root, "huge.bin"), model);
    let end = model.len();
    patch(&fs, "huge.bin", end, &noise(2 * CHUNK + 7, 4), &mut model);
    assert_eq!(read_fresh(&tv.root, "huge.bin"), model);
    // Cut inside a chunk, then grown back with a gap of zeros.
    set_size(&fs, "huge.bin", 4 * CHUNK + 1, &mut model);
    assert_eq!(read_fresh(&tv.root, "huge.bin"), model);
    patch(&fs, "huge.bin", 6 * CHUNK, b"after a gap", &mut model);
    assert_eq!(read_fresh(&tv.root, "huge.bin"), model);
    // Cut to an exact chunk edge, then cut and grown in one save.
    set_size(&fs, "huge.bin", 3 * CHUNK, &mut model);
    assert_eq!(read_fresh(&tv.root, "huge.bin"), model);
    let state = fs.open_handle("huge.bin").unwrap();
    fs.set_size(&state, (CHUNK + 3) as u64).unwrap();
    fs.set_size(&state, (5 * CHUNK) as u64).unwrap();
    fs.close(&state);
    model.truncate(CHUNK + 3);
    model.resize(5 * CHUNK, 0);
    assert_eq!(read_fresh(&tv.root, "huge.bin"), model);
    // The same view still reads it right.
    let state = fs.open_handle("huge.bin").unwrap();
    assert_eq!(read_handle(&fs, &state).unwrap(), model);
    fs.close(&state);
    assert!(in_tables(&tv.root, ".redo").is_empty());
    assert!(in_tables(&tv.root, ".tmp").is_empty());
}

#[test]
fn a_save_stopped_after_its_commit_is_finished() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    let mut model = noise(6 * CHUNK, 5);
    create(&fs, "a.bin", &model);
    create(&fs, "b.bin", &model);
    let entry = fs.lookup("a.bin").unwrap().path;
    let before = fs::read(&entry).unwrap();

    fs.stop_saves_after_commit(true);
    let mut model_b = model.clone();
    patch(&fs, "a.bin", 2 * CHUNK, b"new words", &mut model);
    patch(&fs, "b.bin", 4 * CHUNK, b"other words", &mut model_b);
    drop(fs);
    assert_eq!(in_tables(&tv.root, ".redo").len(), 2);
    assert_eq!(fs::read(&entry).unwrap(), before, "not written yet");

    // Opening the file finishes its save first.
    assert_eq!(read_fresh(&tv.root, "a.bin"), model);
    assert_eq!(in_tables(&tv.root, ".redo").len(), 1);
    // Mounting finishes the rest.
    let (fs, reports) = common::open(&tv.root);
    assert_eq!(fs.finish_interrupted_saves(), 1);
    assert_eq!(fs.finish_interrupted_saves(), 0);
    drop(fs);
    assert!(reports.lock().unwrap().is_empty(), "{reports:?}");
    assert!(in_tables(&tv.root, ".redo").is_empty());
    assert_eq!(read_fresh(&tv.root, "b.bin"), model_b);
}

#[test]
fn a_save_cut_off_before_its_commit_leaves_the_old_version() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    let model = noise(4 * CHUNK, 6);
    create(&fs, "a.bin", &model);
    // What a crash while writing the changes leaves: a scratch file.
    let id = in_tables(&tv.root, ".lbt")[0]
        .file_stem()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        tv.root.join("t").join(format!("{id}.0123456789abcdef.tmp")),
        noise(999, 7),
    )
    .unwrap();
    drop(fs);
    let (fs, _) = common::open(&tv.root);
    assert_eq!(fs.finish_interrupted_saves(), 0);
    drop(fs);
    assert!(in_tables(&tv.root, ".tmp").is_empty());
    assert_eq!(read_fresh(&tv.root, "a.bin"), model);
}

#[test]
fn growing_past_the_size_rewrites_nothing_until_the_save() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    let data = noise(5 * CHUNK + 9, 17);
    let state = fs.create("a.bin", Kind::File).unwrap();
    let draft = || {
        let items = fs::read_dir(state.node().path.parent().unwrap()).unwrap();
        let mut paths = items.map(|i| i.unwrap().path());
        let tmp = paths.find(|p| p.to_string_lossy().ends_with(".tmp"));
        fs::read(tmp.unwrap()).unwrap()
    };
    fs.write(&state, Some(0), &data[..CHUNK], false).unwrap();
    fs.write(&state, Some(CHUNK as u64), &data[CHUNK..CHUNK + 5], false)
        .unwrap();
    let before = draft();
    // This write takes it past the size. Chunks already written stay as
    // they are, so a disk error here can't leave them half changed.
    let at = CHUNK + 5;
    fs.write(&state, Some(at as u64), &data[at..], false)
        .unwrap();
    assert!(draft()[slot(0)] == before[slot(0)]);
    assert_eq!(read_handle(&fs, &state).unwrap(), data);
    fs.close(&state);
    drop(fs);
    assert_eq!(in_tables(&tv.root, ".lbt").len(), 1);
    assert_eq!(read_fresh(&tv.root, "a.bin"), data);
}

#[test]
fn an_old_chunk_put_back_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    let mut model = noise(5 * CHUNK, 8);
    create(&fs, "a.bin", &model);
    let entry = fs.lookup("a.bin").unwrap().path;
    let old = fs::read(&entry).unwrap();
    patch(&fs, "a.bin", CHUNK + 1, b"x", &mut model);
    drop(fs);

    // Someone with the vault folder puts the earlier chunk 1 back. It
    // decrypts fine on its own, but isn't the saved version.
    let mut now = fs::read(&entry).unwrap();
    now[slot(1)].copy_from_slice(&old[slot(1)]);
    fs::write(&entry, &now).unwrap();
    let (fs, _) = common::open(&tv.root);
    let state = fs.open_handle("a.bin").unwrap();
    assert!(matches!(read_handle(&fs, &state), Err(FsError::Damaged(_))));
    fs.close(&state);
}

#[test]
fn a_missing_table_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    create(&fs, "a.bin", &noise(3 * CHUNK, 9));
    drop(fs);
    for table in in_tables(&tv.root, ".lbt") {
        fs::remove_file(table).unwrap();
    }
    let (fs, _) = common::open(&tv.root);
    let read = fs
        .open_handle("a.bin")
        .and_then(|state| read_handle(&fs, &state));
    match read {
        Err(FsError::Damaged(why)) => assert!(why.contains("chunk table"), "{why}"),
        other => panic!("{:?}", other.map(|d| d.len())),
    }
}

#[test]
fn deleting_or_replacing_a_file_removes_its_table() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    create(&fs, "a.bin", &noise(3 * CHUNK, 10));
    create(&fs, "b.bin", &noise(3 * CHUNK, 11));
    create(&fs, "c.bin", &noise(3 * CHUNK, 12));
    assert_eq!(in_tables(&tv.root, ".lbt").len(), 3);

    let state = fs.open_handle("a.bin").unwrap();
    fs.delete(&state).unwrap();
    fs.close(&state);
    assert_eq!(in_tables(&tv.root, ".lbt").len(), 2);

    // b.bin replaces c.bin: c's table goes, b's stays with it.
    let state = fs.open_handle("b.bin").unwrap();
    fs.rename(&state, "c.bin", true).unwrap();
    fs.close(&state);
    assert_eq!(in_tables(&tv.root, ".lbt").len(), 1);
    drop(fs);
    assert_eq!(read_fresh(&tv.root, "c.bin"), noise(3 * CHUNK, 11));
}

#[test]
fn deleting_or_replacing_a_file_removes_its_unfinished_save() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    for rel in ["a.bin", "b.bin", "c.bin"] {
        create(&fs, rel, &noise(3 * CHUNK, 16));
    }
    fs.stop_saves_after_commit(true);
    let mut model = noise(3 * CHUNK, 16);
    for rel in ["a.bin", "b.bin", "c.bin"] {
        patch(&fs, rel, 5, b"changed", &mut model);
    }
    assert_eq!(in_tables(&tv.root, ".redo").len(), 3);
    let a = fs.open_handle("a.bin").unwrap();
    fs.delete(&a).unwrap();
    fs.close(&a);
    let b = fs.open_handle("b.bin").unwrap();
    fs.rename(&b, "c.bin", true).unwrap();
    fs.close(&b);
    drop(fs);
    // The next mount finishes the one that's left, and has nothing to say.
    let (fs, reports) = common::open(&tv.root);
    assert_eq!(fs.finish_interrupted_saves(), 1);
    drop(fs);
    assert!(reports.lock().unwrap().is_empty(), "{reports:?}");
    assert!(in_tables(&tv.root, ".redo").is_empty());
    assert_eq!(read_fresh(&tv.root, "c.bin"), model);
}

#[test]
fn small_files_stay_as_they_are_until_they_grow() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let fs = open_small(&tv.root);
    let mut model = noise(CHUNK, 13);
    create(&fs, "a.bin", &model);
    assert!(in_tables(&tv.root, ".lbt").is_empty());
    patch(&fs, "a.bin", 7, b"seven", &mut model);
    assert!(in_tables(&tv.root, ".lbt").is_empty());
    // The save that grows it past the size makes it updatable.
    let end = model.len();
    patch(&fs, "a.bin", end, &noise(2 * CHUNK, 14), &mut model);
    assert_eq!(in_tables(&tv.root, ".lbt").len(), 1);
    let entry = fs.lookup("a.bin").unwrap().path;
    let before = fs::read(&entry).unwrap();
    patch(&fs, "a.bin", 7, b"SEVEN", &mut model);
    assert_eq!(
        fs::read(&entry).unwrap()[slot(1)],
        before[slot(1)],
        "in place"
    );
    drop(fs);
    assert_eq!(read_fresh(&tv.root, "a.bin"), model);
}

#[test]
fn a_time_that_cant_be_set_doesnt_stop_a_save() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, reports) = common::open(&tv.root);
    fs.set_updatable_from(2 * CHUNK as u64);
    let mut big = noise(4 * CHUNK, 15);
    create(&fs, "huge.bin", &big);
    create(&fs, "small.txt", b"old");
    // As on a FAT32 or exFAT USB stick, which can't keep a time before 1980.
    fs.fail_times(true);
    for (rel, at, data) in [("huge.bin", CHUNK, b"one"), ("small.txt", 0, b"new")] {
        let state = fs.open_handle(rel).unwrap();
        fs.write(&state, Some(at as u64), data, false).unwrap();
        fs.set_modified(&state, std::time::UNIX_EPOCH).unwrap();
        fs.flush(&state).unwrap();
        fs.close(&state);
    }
    fs.fail_times(false);
    assert_eq!(reports.lock().unwrap().len(), 2, "{reports:?}");
    assert!(fs.unsaved_files().is_empty());
    big[CHUNK..CHUNK + 3].copy_from_slice(b"one");
    // Later changes to the same file are saved too.
    patch(&fs, "huge.bin", 5, b"two", &mut big);
    assert_eq!(fs.save_before_closing(), 0);
    drop(fs);
    assert_eq!(read_fresh(&tv.root, "huge.bin"), big);
    assert_eq!(read_fresh(&tv.root, "small.txt"), b"new");
}
