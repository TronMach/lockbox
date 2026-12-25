//! Changing a vault through the mount's file system, without WinFsp:
//! creating, writing, cutting, renaming and deleting, then reading the
//! result back through a fresh view of the vault.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use lockbox_mount::fs::FsError;
use lockbox_mount::{FileState, VaultFs};
use lockbox_vault::vault::Kind;
use proptest::prelude::*;

use common::{CHUNK, noise};

/// Everything a handle reads, in odd-sized pieces across chunk edges.
fn read_handle(fs: &VaultFs, state: &FileState) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 10_007];
    loop {
        let n = fs.read(state, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn read_file(fs: &VaultFs, rel: &str) -> Vec<u8> {
    let state = fs.open_handle(rel).unwrap();
    let data = read_handle(fs, &state);
    fs.close(&state);
    data
}

fn write_file(fs: &VaultFs, rel: &str, data: &[u8]) {
    let state = match fs.open_handle(rel) {
        Ok(s) => s,
        Err(FsError::NotFound) => fs.create(rel, Kind::File).unwrap(),
        Err(e) => panic!("{rel}: {e}"),
    };
    fs.set_size(&state, 0).unwrap();
    assert_eq!(fs.write(&state, Some(0), data, false).unwrap(), data.len());
    fs.close(&state);
}

/// Every file and folder of a vault, read through a fresh view.
fn contents(root: &Path) -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    let (fs, reports) = common::open(root);
    let mut files = BTreeMap::new();
    let mut folders = Vec::new();
    let mut stack = vec![(String::new(), fs.root().clone())];
    while let Some((prefix, dir)) = stack.pop() {
        for node in fs.list(&dir).unwrap() {
            let rel = format!("{prefix}{}", node.name);
            if node.is_dir() {
                folders.push(rel.clone());
                stack.push((format!("{rel}/"), node));
            } else {
                files.insert(rel.clone(), read_file(&fs, &rel));
            }
        }
    }
    folders.sort();
    assert!(reports.lock().unwrap().is_empty(), "{reports:?}");
    (files, folders)
}

/// Temporary files left in the vault folder.
fn leftovers(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for item in fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            if item.file_type().unwrap().is_dir() {
                stack.push(item.path());
            } else if item.file_name().to_string_lossy().ends_with(".tmp") {
                out.push(item.path().display().to_string());
            }
        }
    }
    out
}

#[test]
fn new_files_and_folders_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, reports) = common::open(&tv.root);

    let folder = fs.create("new folder", Kind::Folder).unwrap();
    fs.close(&folder);
    let inner = fs.create("new folder/inner", Kind::Folder).unwrap();
    fs.close(&inner);
    let sizes = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 777];
    let mut expected = tv.files.clone();
    for (i, size) in sizes.iter().enumerate() {
        let rel = format!("new folder/inner/file {i}.bin");
        let data = noise(*size, 100 + i as u64);
        write_file(&fs, &rel, &data);
        expected.insert(rel, data);
    }
    let long = format!("new folder/{}", common::long_name());
    write_file(&fs, &long, b"a long name");
    expected.insert(long, b"a long name".to_vec());

    // Names already used, in any case, are refused; so are bad names.
    assert!(matches!(
        fs.create("HELLO.txt", Kind::File),
        Err(FsError::Exists)
    ));
    assert!(matches!(
        fs.create("new folder", Kind::Folder),
        Err(FsError::Exists)
    ));
    for bad in ["a:b", "q?", "trailing.", "trailing ", "x*"] {
        assert!(
            matches!(fs.create(bad, Kind::File), Err(FsError::InvalidName)),
            "{bad}"
        );
    }
    assert!(matches!(
        fs.create("no such folder/x.txt", Kind::File),
        Err(FsError::PathNotFound)
    ));
    drop(fs);
    assert!(reports.lock().unwrap().is_empty());

    let (files, folders) = contents(&tv.root);
    assert_eq!(files, expected);
    for f in ["new folder", "new folder/inner"] {
        assert!(folders.contains(&f.to_string()), "{folders:?}");
    }
    assert!(leftovers(&tv.root).is_empty(), "{:?}", leftovers(&tv.root));
}

#[test]
fn writes_cuts_and_extends_land_where_they_should() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let mut model = tv.files["big.bin"].clone();

    let state = fs.open_handle("big.bin").unwrap();
    // Across a chunk edge.
    let patch = noise(5000, 9);
    let at = CHUNK - 2000;
    fs.write(&state, Some(at as u64), &patch, false).unwrap();
    model[at..at + patch.len()].copy_from_slice(&patch);
    // Another handle sees the change before it's saved.
    let other = fs.open_handle("BIG.BIN").unwrap();
    assert!(Arc::ptr_eq(&state, &other));
    assert_eq!(read_handle(&fs, &other), model);
    fs.close(&other);
    // Cut inside a chunk, then grow: the cut-off bytes come back as zeros.
    let cut = CHUNK + 100;
    fs.set_size(&state, cut as u64).unwrap();
    model.truncate(cut);
    fs.set_size(&state, (2 * CHUNK + 5) as u64).unwrap();
    model.resize(2 * CHUNK + 5, 0);
    assert_eq!(read_handle(&fs, &state), model);
    // Appending, and paging writes that mustn't grow the file.
    fs.write(&state, None, b"tail", false).unwrap();
    model.extend_from_slice(b"tail");
    let end = model.len() as u64;
    assert_eq!(fs.write(&state, Some(end - 2), b"XYZW", true).unwrap(), 2);
    let n = model.len();
    model[n - 2..].copy_from_slice(b"XY");
    assert_eq!(fs.write(&state, Some(end + 10), b"no", true).unwrap(), 0);
    // A write far past the end leaves a gap of zeros.
    let far = 5 * CHUNK as u64 + 3;
    fs.write(&state, Some(far), b"far", false).unwrap();
    model.resize(far as usize, 0);
    model.extend_from_slice(b"far");
    assert_eq!(fs.lookup("big.bin").unwrap().size, model.len() as u64);
    fs.flush(&state).unwrap();
    // Changes after a save start a new draft on top of it.
    fs.write(&state, Some(1), b"!", false).unwrap();
    model[1] = b'!';
    fs.close(&state);

    // Emptying a file.
    let state = fs.open_handle("one chunk.bin").unwrap();
    fs.set_size(&state, 0).unwrap();
    fs.close(&state);
    drop(fs);

    let (files, _) = contents(&tv.root);
    assert_eq!(files["big.bin"], model);
    assert!(files["one chunk.bin"].is_empty());
    assert_eq!(files["hello.txt"], tv.files["hello.txt"]);
    assert!(leftovers(&tv.root).is_empty());
}

#[test]
fn renames_move_and_replace() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let mut expected = tv.files.clone();
    let mv = |from: &str, to: &str, replace: bool| -> Result<(), FsError> {
        let state = fs.open_handle(from).unwrap();
        let result = fs.rename(&state, to, replace);
        fs.close(&state);
        result
    };

    // Case only.
    mv("hello.txt", "HELLO.txt", false).unwrap();
    let data = expected.remove("hello.txt").unwrap();
    expected.insert("HELLO.txt".into(), data);
    // Into a folder, under a long name, and back out.
    let long = format!("sub/deeper/{}", common::long_name());
    mv("Mixed Case.TXT", &long, false).unwrap();
    mv(&long, "moved.txt", false).unwrap();
    let data = expected.remove("Mixed Case.TXT").unwrap();
    expected.insert("moved.txt".into(), data);
    // Onto an existing file: only when asked to replace.
    assert!(matches!(
        mv("moved.txt", "empty.txt", false),
        Err(FsError::Exists)
    ));
    mv("moved.txt", "EMPTY.TXT", true).unwrap();
    let data = expected.remove("moved.txt").unwrap();
    expected.remove("empty.txt");
    expected.insert("EMPTY.TXT".into(), data);
    // A folder moves with everything in it, but not into itself.
    assert!(matches!(
        mv("sub", "sub/deeper/sub", false),
        Err(FsError::Denied)
    ));
    mv("sub", "empty folder/sub moved", false).unwrap();
    for (rel, data) in std::mem::take(&mut expected) {
        let rel = match rel.strip_prefix("sub/") {
            Some(rest) => format!("empty folder/sub moved/{rest}"),
            None => rel,
        };
        expected.insert(rel, data);
    }
    // A folder is never replaced, and nothing replaces an open file.
    assert!(matches!(
        mv("big.bin", "empty folder", true),
        Err(FsError::Denied)
    ));
    let held = fs.open_handle("one chunk.bin").unwrap();
    assert!(matches!(
        mv("big.bin", "one chunk.bin", true),
        Err(FsError::Denied)
    ));
    fs.close(&held);
    drop(fs);

    let (files, folders) = contents(&tv.root);
    assert_eq!(files, expected);
    assert!(folders.contains(&"empty folder/sub moved/deeper".to_string()));
    assert!(!folders.contains(&"sub".to_string()));
}

#[test]
fn an_open_file_can_be_renamed_while_it_has_changes() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let state = fs.open_handle("chunk plus one.bin").unwrap();
    fs.write(&state, Some(0), b"edited", false).unwrap();
    fs.rename(&state, "sub/renamed.bin", false).unwrap();
    fs.write(&state, None, b"end", false).unwrap();
    fs.close(&state);
    drop(fs);

    let mut want = tv.files["chunk plus one.bin"].clone();
    want[..6].copy_from_slice(b"edited");
    want.extend_from_slice(b"end");
    let (files, _) = contents(&tv.root);
    assert_eq!(files["sub/renamed.bin"], want);
    assert!(!files.contains_key("chunk plus one.bin"));
    assert!(leftovers(&tv.root).is_empty());
}

#[test]
fn changes_survive_their_first_folder() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, reports) = common::open(&tv.root);
    let folder = fs.create("downloads", Kind::Folder).unwrap();
    let state = fs.create("downloads/x.bin", Kind::File).unwrap();
    fs.write(&state, Some(0), b"one ", false).unwrap();
    // Moved while it's still being written, then its old folder goes.
    fs.rename(&state, "x.bin", false).unwrap();
    fs.delete(&folder).unwrap();
    fs.close(&folder);
    fs.write(&state, None, b"two", false).unwrap();
    fs.close(&state);
    drop(fs);
    assert!(reports.lock().unwrap().is_empty(), "{reports:?}");
    let (files, _) = contents(&tv.root);
    assert_eq!(files["x.bin"], b"one two");
}

#[test]
fn deletes_remove_files_and_empty_folders() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);

    let full = fs.open_handle("sub").unwrap();
    assert!(matches!(fs.can_delete(&full), Err(FsError::NotEmpty)));
    assert!(matches!(fs.delete(&full), Err(FsError::NotEmpty)));
    fs.close(&full);
    let root = fs.open_handle("").unwrap();
    assert!(matches!(fs.can_delete(&root), Err(FsError::Denied)));
    fs.close(&root);

    for rel in [
        "hello.txt",
        "empty folder",
        "sub/deeper/odd.bin",
        "sub/deeper",
    ] {
        let state = fs.open_handle(rel).unwrap();
        fs.can_delete(&state).unwrap();
        fs.delete(&state).unwrap();
        // The handle stays open until closed, but the entry is gone.
        assert!(matches!(fs.lookup(rel), Err(FsError::NotFound)), "{rel}");
        let mut buf = [0u8; 4];
        assert!(fs.read(&state, 0, &mut buf).is_err(), "{rel}");
        fs.close(&state);
    }
    // A deleted file's name can be used again at once.
    write_file(&fs, "hello.txt", b"second life");
    drop(fs);

    let (files, folders) = contents(&tv.root);
    assert_eq!(files["hello.txt"], b"second life");
    assert!(!files.contains_key("sub/deeper/odd.bin"));
    assert_eq!(folders, vec!["sub".to_string()]);
}

#[test]
fn a_folder_with_a_damaged_file_isnt_deleted_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let state = fs.create("box", Kind::Folder).unwrap();
    fs.close(&state);
    let rel = format!("box/{}", common::long_name());
    write_file(&fs, &rel, b"precious");
    let stored = common::stored_path(&fs, &rel);
    drop(fs);
    // Its long name is lost, so it can't be shown, but its contents are fine.
    let side = lockbox_vault::fsutil::with_suffix(&stored, ".name");
    let name = fs::read(&side).unwrap();
    fs::remove_file(&side).unwrap();
    let (fs, reports) = common::open(&tv.root);
    let state = fs.open_handle("box").unwrap();
    assert!(matches!(fs.can_delete(&state), Err(FsError::NotEmpty)));
    assert!(matches!(fs.delete(&state), Err(FsError::NotEmpty)));
    fs.close(&state);
    drop(fs);
    assert!(!reports.lock().unwrap().is_empty());
    fs::write(&side, name).unwrap();
    let (fs, _) = common::open(&tv.root);
    assert_eq!(read_file(&fs, &rel), b"precious");
}

#[test]
fn changes_never_saved_leave_the_old_version() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let state = fs.open_handle("big.bin").unwrap();
    fs.write(&state, Some(10), &noise(2 * CHUNK, 7), false)
        .unwrap();
    // The process stops here: no flush, no close.
    drop(fs);
    std::mem::forget(state);

    // The half-written copy is left behind, but it isn't an entry.
    assert_eq!(leftovers(&tv.root).len(), 1);
    let (files, _) = contents(&tv.root);
    assert_eq!(files, tv.files);
}

#[test]
fn a_saved_file_never_mixes_versions() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let stored = common::stored_path(&common::open(&tv.root).0, "big.bin");
    let before = fs::read(&stored).unwrap();
    {
        let (fs, _) = common::open(&tv.root);
        let state = fs.open_handle("big.bin").unwrap();
        fs.write(&state, Some(0), b"new", false).unwrap();
        fs.close(&state);
    }
    let after = fs::read(&stored).unwrap();
    // Every save gets a new file ID, so chunks of the two versions can't
    // be spliced together into a file that still reads.
    let header = lockbox_core::file::FILE_HEADER_LEN;
    assert_ne!(before[..header], after[..header]);
    let mut spliced = after.clone();
    let chunk = lockbox_core::file::ENCRYPTED_CHUNK_SIZE;
    spliced[header + chunk..header + 2 * chunk]
        .copy_from_slice(&before[header + chunk..header + 2 * chunk]);
    fs::write(&stored, &spliced).unwrap();
    let (fs, _) = common::open(&tv.root);
    let state = fs.open_handle("big.bin").unwrap();
    let mut buf = vec![0u8; 3 * CHUNK];
    let mut failed = false;
    let mut at = 0;
    while at < buf.len() {
        match fs.read(&state, at as u64, &mut buf[at..]) {
            Ok(0) => break,
            Ok(n) => at += n,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    fs.close(&state);
    assert!(failed, "a spliced file read without an error");
}

// Random operations, checked against a plain map of what each file holds.

const NAMES: [&str; 5] = ["a.txt", "B.bin", "d/c.txt", "d/E.dat", "d/f"];

#[derive(Debug, Clone)]
enum Op {
    Open(usize),
    Close(usize),
    Write {
        file: usize,
        at: usize,
        len: usize,
        seed: u64,
    },
    Append(usize, usize),
    SetSize(usize, usize),
    Flush(usize),
    Rename {
        from: usize,
        to: usize,
        replace: bool,
    },
    Delete(usize),
    Check(usize),
}

fn op() -> impl Strategy<Value = Op> {
    let file = 0..NAMES.len();
    let size = 0..3 * CHUNK + 50;
    prop_oneof![
        1 => file.clone().prop_map(Op::Open),
        1 => file.clone().prop_map(Op::Close),
        4 => (file.clone(), size.clone(), 0..CHUNK + 100, any::<u64>())
            .prop_map(|(file, at, len, seed)| Op::Write { file, at, len, seed }),
        1 => (file.clone(), 0..2000usize).prop_map(|(f, n)| Op::Append(f, n)),
        2 => (file.clone(), size).prop_map(|(f, s)| Op::SetSize(f, s)),
        1 => file.clone().prop_map(Op::Flush),
        1 => (file.clone(), file.clone(), any::<bool>())
            .prop_map(|(from, to, replace)| Op::Rename { from, to, replace }),
        1 => file.clone().prop_map(Op::Delete),
        1 => file.prop_map(Op::Check),
    ]
}

struct Run {
    fs: VaultFs,
    model: BTreeMap<usize, Vec<u8>>,
    held: BTreeMap<usize, Arc<FileState>>,
}

impl Run {
    /// A handle on file `i` (held or new), creating the file if needed.
    fn handle(&mut self, i: usize) -> (Arc<FileState>, bool) {
        if let Some(s) = self.held.get(&i) {
            return (s.clone(), false);
        }
        let state = if self.model.contains_key(&i) {
            self.fs.open_handle(NAMES[i]).unwrap()
        } else {
            let s = self.fs.create(NAMES[i], Kind::File).unwrap();
            self.model.insert(i, Vec::new());
            s
        };
        (state, true)
    }

    fn done(&mut self, state: Arc<FileState>, temporary: bool) {
        if temporary {
            self.fs.close(&state);
        }
    }

    fn apply(&mut self, op: &Op) {
        match *op {
            Op::Open(i) => {
                if !self.held.contains_key(&i) {
                    let (s, _) = self.handle(i);
                    self.held.insert(i, s);
                }
            }
            Op::Close(i) => {
                if let Some(s) = self.held.remove(&i) {
                    self.fs.close(&s);
                }
            }
            Op::Write {
                file,
                at,
                len,
                seed,
            } => {
                let (s, temp) = self.handle(file);
                let data = noise(len, seed);
                self.fs.write(&s, Some(at as u64), &data, false).unwrap();
                let m = self.model.get_mut(&file).unwrap();
                if len > 0 {
                    if m.len() < at + len {
                        m.resize(at + len, 0);
                    }
                    m[at..at + len].copy_from_slice(&data);
                }
                self.done(s, temp);
            }
            Op::Append(i, n) => {
                let (s, temp) = self.handle(i);
                let data = noise(n, i as u64 + 77);
                self.fs.write(&s, None, &data, false).unwrap();
                self.model.get_mut(&i).unwrap().extend_from_slice(&data);
                self.done(s, temp);
            }
            Op::SetSize(i, n) => {
                let (s, temp) = self.handle(i);
                self.fs.set_size(&s, n as u64).unwrap();
                self.model.get_mut(&i).unwrap().resize(n, 0);
                self.done(s, temp);
            }
            Op::Flush(i) => {
                if let Some(s) = self.held.get(&i) {
                    self.fs.flush(s).unwrap();
                }
            }
            Op::Rename { from, to, replace } => {
                if !self.model.contains_key(&from) || from == to {
                    return;
                }
                let (s, temp) = self.handle(from);
                let result = self.fs.rename(&s, NAMES[to], replace);
                let target_exists = self.model.contains_key(&to);
                match (target_exists, replace, self.held.contains_key(&to)) {
                    (false, _, _) | (true, true, false) => {
                        result.unwrap();
                        let data = self.model.remove(&from).unwrap();
                        self.model.insert(to, data);
                        if let Some(h) = self.held.remove(&from) {
                            self.held.insert(to, h);
                        }
                    }
                    (true, false, _) => assert!(matches!(result, Err(FsError::Exists))),
                    (true, true, true) => assert!(matches!(result, Err(FsError::Denied))),
                }
                self.done(s, temp);
            }
            Op::Delete(i) => {
                if !self.model.contains_key(&i) {
                    return;
                }
                let (s, temp) = self.handle(i);
                self.fs.can_delete(&s).unwrap();
                self.fs.delete(&s).unwrap();
                self.model.remove(&i);
                if let Some(h) = self.held.remove(&i) {
                    self.fs.close(&h);
                }
                self.done(s, temp);
            }
            Op::Check(i) => match self.model.get(&i) {
                Some(want) => {
                    assert_eq!(self.fs.lookup(NAMES[i]).unwrap().size, want.len() as u64);
                    assert_eq!(&read_file(&self.fs, NAMES[i]), want, "{}", NAMES[i]);
                }
                None => assert!(matches!(self.fs.lookup(NAMES[i]), Err(FsError::NotFound))),
            },
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn random_changes_match_a_plain_model(ops in prop::collection::vec(op(), 1..40)) {
        let dir = tempfile::tempdir().unwrap();
        let tv = common::build(dir.path());
        let (fs, reports) = common::open(&tv.root);
        let folder = fs.create("d", Kind::Folder).unwrap();
        fs.close(&folder);
        let mut run = Run { fs, model: BTreeMap::new(), held: BTreeMap::new() };
        for op in &ops {
            run.apply(op);
        }
        for (_, s) in std::mem::take(&mut run.held) {
            run.fs.close(&s);
        }
        let model = std::mem::take(&mut run.model);
        drop(run);
        prop_assert!(reports.lock().unwrap().is_empty(), "{:?}", reports);

        let (files, _) = contents(&tv.root);
        let mut want = tv.files.clone();
        for (i, data) in model {
            want.insert(NAMES[i].to_string(), data);
        }
        prop_assert_eq!(files, want);
        prop_assert!(leftovers(&tv.root).is_empty());
    }
}

#[test]
fn stray_temporary_files_are_removed_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let top = fs.root().path.clone();
    let deeper = fs
        .lookup("sub/deeper/odd.bin")
        .unwrap()
        .path
        .parent()
        .unwrap()
        .to_path_buf();
    // What a killed mount leaves: a draft beside its entry, and the
    // temporary file of an interrupted create.
    let entry = fs.lookup("big.bin").unwrap().path;
    let draft = lockbox_vault::fsutil::with_suffix(&entry, ".0123456789abcdef.tmp");
    fs::write(&draft, noise(1000, 5)).unwrap();
    fs::write(deeper.join("abc.tmp"), b"half a create").unwrap();
    assert_eq!(fs.remove_stray_temporary_files(), 2);
    assert!(!draft.exists());
    assert!(!deeper.join("abc.tmp").exists());
    assert_eq!(fs.remove_stray_temporary_files(), 0);
    drop(fs);
    let (files, _) = contents(&tv.root);
    assert_eq!(files, tv.files);
    assert!(top.is_dir());
}

#[test]
fn a_whole_draft_whose_file_is_gone_is_put_back() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let big = common::stored_path(&fs, "big.bin");
    let hello = common::stored_path(&fs, "hello.txt");
    drop(fs);
    // A USB drive pulled out between the two steps FAT makes of a rename
    // over an existing file: the old one is gone, the new one isn't named.
    let draft = |p| lockbox_vault::fsutil::with_suffix(p, ".0123456789abcdef.tmp");
    fs::rename(&big, draft(&big)).unwrap();
    // A draft that isn't whole is still thrown away.
    let half = fs::read(&hello).unwrap();
    fs::remove_file(&hello).unwrap();
    fs::write(draft(&hello), &half[..half.len() - 1]).unwrap();
    let (fs, reports) = common::open(&tv.root);
    assert_eq!(fs.remove_stray_temporary_files(), 1);
    assert_eq!(reports.lock().unwrap().len(), 1);
    assert_eq!(read_file(&fs, "big.bin"), tv.files["big.bin"]);
    assert!(matches!(fs.lookup("hello.txt"), Err(FsError::NotFound)));
    assert!(leftovers(&tv.root).is_empty());
}

#[test]
fn saving_a_file_of_many_chunks_keeps_every_byte() {
    // Saving re-encrypts in rounds of 64 chunks on several threads; a file
    // of 3 rounds with changes, a cut and a gap in different rounds checks
    // the pieces land in order.
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let mut model = noise(150 * CHUNK + 777, 31);
    write_file(&fs, "many.bin", &model);

    let state = fs.open_handle("many.bin").unwrap();
    for (chunk, seed) in [(3usize, 1u64), (70, 2), (129, 3)] {
        let at = chunk * CHUNK + 123;
        let patch = noise(CHUNK + 10, seed);
        fs.write(&state, Some(at as u64), &patch, false).unwrap();
        model[at..at + patch.len()].copy_from_slice(&patch);
    }
    let cut = 100 * CHUNK + 5;
    fs.set_size(&state, cut as u64).unwrap();
    model.truncate(cut);
    let far = 190 * CHUNK + 9;
    fs.write(&state, Some(far as u64), b"end", false).unwrap();
    model.resize(far, 0);
    model.extend_from_slice(b"end");
    fs.flush(&state).unwrap();
    assert_eq!(read_handle(&fs, &state), model);
    fs.close(&state);
    drop(fs);

    let (files, _) = contents(&tv.root);
    assert_eq!(files["many.bin"], model);
    assert!(leftovers(&tv.root).is_empty());
}

#[test]
fn full_names_come_back_in_the_case_they_were_made() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let made = fs.create("Sub/Deeper/New File.TXT", Kind::File).unwrap();
    fs.close(&made);
    assert_eq!(
        fs.stored_path("SUB\\deeper\\new file.txt").unwrap(),
        "\\sub\\deeper\\New File.TXT"
    );
    assert_eq!(fs.stored_path("").unwrap(), "\\");
    assert_eq!(fs.stored_path("\\").unwrap(), "\\");
    assert!(matches!(
        fs.stored_path("sub\\missing"),
        Err(FsError::NotFound)
    ));
}

#[test]
fn changes_that_fail_to_save_are_kept_and_block_a_replacing_rename() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, reports) = common::open(&tv.root);
    write_file(&fs, "doc.txt", b"first version");

    // A program edits the file in place; the save fails when it closes it.
    fs.fail_saves(true);
    write_file(&fs, "doc.txt", b"second version, not saved yet");
    assert_eq!(fs.unsaved_files(), vec!["doc.txt".to_string()]);
    assert!(
        reports
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("couldn't be saved")),
        "{reports:?}"
    );
    // The changes are kept: the listing and a new handle show them.
    assert_eq!(read_file(&fs, "doc.txt"), b"second version, not saved yet");
    let top = fs.lookup("").unwrap();
    let listed = fs.list(&top).unwrap();
    let doc = listed.iter().find(|n| n.name == "doc.txt").unwrap();
    assert_eq!(doc.size, 29);

    // A program that saves a new copy and renames it over the original:
    // the copy's save fails, so the rename is refused and the original
    // stays as it was in the vault.
    fs.fail_saves(false);
    write_file(&fs, "report.txt", b"report, saved");
    fs.fail_saves(true);
    let copy = fs.create("report.tmp", Kind::File).unwrap();
    fs.write(&copy, Some(0), b"report, new", false).unwrap();
    fs.close(&copy);
    let copy = fs.open_handle("report.tmp").unwrap();
    assert!(fs.rename(&copy, "report.txt", true).is_err());
    fs.close(&copy);
    assert_eq!(read_file(&fs, "report.txt"), b"report, saved");

    // Once saving works again, the next close saves, and the rename goes.
    fs.fail_saves(false);
    let state = fs.open_handle("doc.txt").unwrap();
    fs.close(&state);
    let copy = fs.open_handle("report.tmp").unwrap();
    fs.rename(&copy, "report.txt", true).unwrap();
    fs.close(&copy);
    assert!(fs.unsaved_files().is_empty());
    drop(fs);
    let (files, _) = contents(&tv.root);
    assert_eq!(files["doc.txt"], b"second version, not saved yet");
    assert_eq!(files["report.txt"], b"report, new");
    assert!(!files.contains_key("report.tmp"));
    assert!(leftovers(&tv.root).is_empty());
}

#[test]
fn changes_still_unsaved_when_the_vault_closes_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, reports) = common::open(&tv.root);
    write_file(&fs, "doc.txt", b"first version");
    fs.fail_saves(true);
    write_file(&fs, "doc.txt", b"second version");
    assert_eq!(fs.save_before_closing(), 1);
    assert!(
        reports
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("before the vault closed")),
        "{reports:?}"
    );
    fs.fail_saves(false);
    assert_eq!(fs.save_before_closing(), 0);
    drop(fs);
    let (files, _) = contents(&tv.root);
    assert_eq!(files["doc.txt"], b"second version");
}

#[test]
fn changes_survive_a_full_disk() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    // Small files (whole copies) and one saved in place.
    let old = noise(3 * CHUNK + 5, 50);
    let (fs, reports) = common::open(&tv.root);
    fs.set_updatable_from(2 * CHUNK as u64);
    write_file(&fs, "short.txt", b"the old text");
    write_file(&fs, "in place.bin", &old);

    // An editor empties the file and writes the new text. The disk is full
    // when the text is saved at the close.
    let short = fs.open_handle("short.txt").unwrap();
    fs.set_size(&short, 0).unwrap();
    fs.write(&short, Some(0), b"the new text!", false).unwrap();
    let big = fs.open_handle("in place.bin").unwrap();
    fs.write(&big, Some(CHUNK as u64), b"changed", false)
        .unwrap();
    fs.fail_writes(true);
    // The next chunk can't be started: that write fails, and the first
    // stays. A write past the end that fails doesn't make the file longer.
    assert!(fs.write(&big, Some(5), b"never", false).is_err());
    let end = old.len() as u64;
    assert!(fs.write(&big, None, &noise(CHUNK, 51), false).is_err());
    assert_eq!(big.node().size, end);
    // A cut that fails leaves the file as it was.
    fs.fail_writes(false);
    fs.write(&big, Some(3 * CHUNK as u64), b"tail", false)
        .unwrap();
    fs.write(&big, Some(CHUNK as u64 + 7), b" twice", false)
        .unwrap();
    fs.fail_writes(true);
    assert!(fs.set_size(&big, end - 1).is_err());
    let mut want = old.clone();
    want[CHUNK..CHUNK + 13].copy_from_slice(b"changed twice");
    want[3 * CHUNK..3 * CHUNK + 4].copy_from_slice(b"tail");
    assert_eq!(read_handle(&fs, &big), want);

    for state in [&short, &big] {
        fs.save_quietly(state);
        fs.close(state);
    }
    assert_eq!(fs.unsaved_files(), vec!["in place.bin", "short.txt"]);
    // Kept, as the message says: a new handle reads the changes.
    assert_eq!(read_file(&fs, "short.txt"), b"the new text!");
    assert_eq!(read_file(&fs, "in place.bin"), want);
    // Room again: they're saved when the vault is locked.
    fs.fail_writes(false);
    assert_eq!(fs.save_before_closing(), 0);
    drop(fs);
    assert!(!reports.lock().unwrap().is_empty());
    let (files, _) = contents(&tv.root);
    assert_eq!(files["short.txt"], b"the new text!");
    assert_eq!(files["in place.bin"], want);
}

#[test]
fn a_failed_write_past_the_end_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    let f = fs.create("log.txt", Kind::File).unwrap();
    fs.write(&f, Some(0), b"start", false).unwrap();
    // The first chunk goes to disk, the second doesn't fit.
    fs.fail_writes_after(Some(1));
    assert!(fs.write(&f, None, &[7; 3 * CHUNK], false).is_err());
    fs.fail_writes(false);
    // The program makes the file longer instead: zeros, not those bytes.
    fs.set_size(&f, 100).unwrap();
    let mut want = b"start".to_vec();
    want.resize(100, 0);
    assert_eq!(read_handle(&fs, &f), want);
    fs.close(&f);
    drop(fs);
    assert_eq!(contents(&tv.root).0["log.txt"], want);
}
