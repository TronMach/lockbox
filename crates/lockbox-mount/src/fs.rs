//! A vault opened for use: find entries by path, list folders, read any
//! byte range of a file by decrypting only the chunks it touches, and
//! change it (create, write, cut, rename, delete, new folders).
//!
//! Nothing here is Windows-specific, so it's tested on every platform. The
//! WinFsp layer (`winfsp_host`) only translates between this and Windows.
//!
//! **Listings.** Each folder is listed and its names decrypted once, then
//! kept and updated by every change made through this view. Entries that
//! can't be read (a name that doesn't decrypt, a file with an impossible
//! length, a folder whose ID is damaged) are left out and reported once
//! through the `report` callback. Nothing else may change the vault while
//! it's open.
//!
//! **Open files.** Every handle on one entry shares one [`FileState`], so a
//! handle reading a file sees what another just wrote. Writes go to a
//! [`Draft`], a new encrypted copy beside the entry, which replaces the
//! entry atomically when it's saved: when a handle that changed it is
//! cleaned up (the program closed it), on a flush, at the last close, and
//! when the drive closes. A crash leaves the old or the new version.
//!
//! **Order of changes on disk**, so a crash at any point loses nothing that
//! was saved and leaves nothing a reader trips over:
//! - new file: the long-name file (if any), then the empty entry, each
//!   written to a `.tmp` and renamed into place;
//! - new folder: its storage folder, the long-name file, then the entry;
//! - rename: the new long-name file, the rename (with write-through), then
//!   the old long-name file is removed;
//! - delete: the entry, then its long-name file and (for a folder) its
//!   empty storage folder. An orphaned long-name file or empty storage
//!   folder is harmless; `lockbox verify` notes it.
//!
//! **Locks**, always taken in this order: the tree (listings and the table
//! of open files), then a file's state, then the vault (names and key).
//! Reads and writes take only their file's lock, so different files are
//! read and written in parallel.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use lockbox_core::file::{
    ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN, FileCipher, FileHeader, plain_len,
};
use lockbox_core::table::ChunkTable;
use lockbox_core::{DirId, file};
use lockbox_vault::vault::{self, FOLDER_SUFFIX, Kind, LONG_NAME_SUFFIX, Vault};
use lockbox_vault::{fsutil, updates};
use zeroize::Zeroizing;

use crate::draft::Draft;

/// Why an operation on the mounted vault failed.
#[derive(Debug)]
pub enum FsError {
    /// No entry with that name.
    NotFound,
    /// A folder on the way to the entry doesn't exist (or is a file).
    PathNotFound,
    /// The entry is a file, but a folder was needed.
    NotADirectory,
    /// The entry is a folder, but a file was needed.
    IsADirectory,
    /// An entry with that name already exists.
    Exists,
    /// A folder that isn't empty can't be deleted.
    NotEmpty,
    /// The name can't be used on Windows.
    InvalidName,
    /// Not allowed: replacing a folder or an open file, moving a folder
    /// into itself.
    Denied,
    /// The entry was deleted.
    Deleted,
    /// The vault data failed authentication or has an impossible shape.
    /// Never returned as data: the read fails instead.
    Damaged(String),
    /// The vault's files couldn't be read or written.
    Io(io::Error),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsError::NotFound => write!(f, "not found"),
            FsError::PathNotFound => write!(f, "path not found"),
            FsError::NotADirectory => write!(f, "not a folder"),
            FsError::IsADirectory => write!(f, "is a folder"),
            FsError::Exists => write!(f, "already exists"),
            FsError::NotEmpty => write!(f, "folder isn't empty"),
            FsError::InvalidName => write!(f, "name not allowed"),
            FsError::Denied => write!(f, "not allowed"),
            FsError::Deleted => write!(f, "deleted"),
            FsError::Damaged(why) => write!(f, "damaged: {why}"),
            FsError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for FsError {}

impl From<io::Error> for FsError {
    fn from(e: io::Error) -> Self {
        FsError::Io(e)
    }
}

fn io_err(e: anyhow::Error) -> FsError {
    FsError::Io(io::Error::other(format!("{e:#}")))
}

/// One entry of a mounted folder.
#[derive(Debug, Clone)]
pub struct Node {
    /// The plain name.
    pub name: String,
    pub kind: Kind,
    /// Where the entry is stored in the vault.
    pub path: PathBuf,
    /// Plain size in bytes (0 for folders).
    pub size: u64,
    /// The vault file's modified time, which carries the original's.
    pub modified: SystemTime,
    /// For a folder, the ID its entries are stored under.
    pub dir: Option<DirId>,
    /// The folder holding this entry (the top folder holds itself).
    pub parent: DirId,
}

impl Node {
    pub fn is_dir(&self) -> bool {
        self.kind == Kind::Folder
    }

    /// A number that tells entries apart (Windows' file index), from where
    /// the entry is stored. It changes when the entry is renamed.
    pub fn index_number(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.path.hash(&mut h);
        h.finish() >> 1
    }
}

type Report = Box<dyn Fn(&str) + Send + Sync>;

/// A folder's entries, by folded name.
type Listing = BTreeMap<String, Node>;

struct Tree {
    listings: HashMap<[u8; 16], Listing>,
    /// Entries with open handles, by where they're stored.
    open: HashMap<PathBuf, Arc<FileState>>,
}

/// What every handle on one entry shares.
pub struct FileState {
    inner: Mutex<FileInner>,
}

struct FileInner {
    node: Node,
    opens: usize,
    deleted: bool,
    /// The saved contents, opened on the first read.
    reader: Option<OpenFile>,
    /// Unsaved changes.
    draft: Option<Draft>,
    /// Why the changes couldn't be saved when the program closed the file.
    /// They're kept (the file stays in [`Tree::open`]) and saved again at
    /// the next close, flush or rename; until then the file can't be
    /// renamed, so a program that saves by renaming a new copy over the old
    /// file gets an error instead of replacing it with what's in the vault.
    unsaved: Option<String>,
}

impl FileState {
    fn new(node: Node) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(FileInner {
                node,
                opens: 0,
                deleted: false,
                reader: None,
                draft: None,
                unsaved: None,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, FileInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The entry as it is now, unsaved changes included.
    pub fn node(&self) -> Node {
        self.lock().current()
    }
}

impl FileInner {
    fn current(&self) -> Node {
        let mut node = self.node.clone();
        if let Some(draft) = &self.draft {
            node.size = draft.size();
            node.modified = draft.set_modified.unwrap_or(draft.written);
        }
        node
    }

    fn live(&self) -> Result<(), FsError> {
        if self.deleted {
            Err(FsError::Deleted)
        } else {
            Ok(())
        }
    }
}

/// An open vault, as a file system.
pub struct VaultFs {
    vault: Mutex<Vault>,
    root: Node,
    tree: Mutex<Tree>,
    report: Report,
    /// Files at least this big are made updatable when saved.
    updatable_from: AtomicU64,
    /// Saves in place are written into the file at once (false only in
    /// tests, to leave what a crash after the commit would).
    apply_saves: AtomicBool,
    /// For tests: every save fails.
    fail_saves: AtomicBool,
}

/// The size from which files are made updatable: [`updates::UPDATABLE_FROM`],
/// or in a debug build `LOCKBOX_TEST_UPDATABLE_FROM` (for tests that run
/// the command-line tool).
fn updatable_from() -> u64 {
    #[cfg(debug_assertions)]
    if let Some(n) = std::env::var("LOCKBOX_TEST_UPDATABLE_FROM")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return n;
    }
    updates::UPDATABLE_FROM
}

/// The name kept for milestone 4's callers.
pub type ReadOnlyFs = VaultFs;

/// The entry named `name` in `listing`, ignoring case.
fn find<'a>(listing: &'a Listing, name: &str) -> Option<&'a Node> {
    listing.get(&fold(name))
}

/// Case folding for name comparison, as Windows does it.
fn fold(name: &str) -> String {
    vault::fold_name(name)
}

/// Splits `\a\b\c` into its parts.
fn parts(path: &str) -> Vec<&str> {
    path.split(['\\', '/']).filter(|p| !p.is_empty()).collect()
}

/// Whether Windows allows `name` as a file or folder name.
fn valid_name(name: &str) -> bool {
    vault::check_plain_name(name).is_ok()
        && !name
            .chars()
            .any(|c| (c as u32) < 0x20 || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        && !name.ends_with(['.', ' '])
}

/// The long-name file beside a stored entry, if its name is shortened.
fn long_name_file(entry: &Path) -> Option<PathBuf> {
    let name = entry.file_name()?.to_str()?;
    let base = name.strip_suffix(FOLDER_SUFFIX).unwrap_or(name);
    base.ends_with(lockbox_core::names::SHORTENED_SUFFIX)
        .then(|| entry.with_file_name(format!("{base}{LONG_NAME_SUFFIX}")))
}

fn modified_of(path: &Path) -> SystemTime {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or_else(|_| SystemTime::now())
}

impl VaultFs {
    /// Wraps an open vault. `report` is told about each damaged entry once,
    /// and about changes that couldn't be saved.
    ///
    /// Refuses a vault with an unfinished lock or unlock: its folders are
    /// half moved, so what a mount showed would be incomplete.
    pub fn new(
        vault: Vault,
        report: impl Fn(&str) + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        if vault.root.join(vault::JOURNAL_FILE).exists() {
            anyhow::bail!(
                "{} has an unfinished lock or unlock. Finish it first: run `lockbox lock` on \
                 the folder again, or `lockbox unlock --extract` on the vault",
                vault.root.display()
            );
        }
        let storage = vault.storage_dir(&DirId::ROOT);
        let meta = std::fs::metadata(&storage)
            .map_err(|e| anyhow::anyhow!("vault folder {} is missing: {e}", storage.display()))?;
        let root = Node {
            name: String::new(),
            kind: Kind::Folder,
            path: storage,
            size: 0,
            modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            dir: Some(DirId::ROOT),
            parent: DirId::ROOT,
        };
        Ok(Self {
            vault: Mutex::new(vault),
            root,
            tree: Mutex::new(Tree {
                listings: HashMap::new(),
                open: HashMap::new(),
            }),
            report: Box::new(report),
            updatable_from: AtomicU64::new(updatable_from()),
            apply_saves: AtomicBool::new(true),
            fail_saves: AtomicBool::new(false),
        })
    }

    /// For tests: files at least `bytes` big are made updatable.
    #[doc(hidden)]
    pub fn set_updatable_from(&self, bytes: u64) {
        self.updatable_from.store(bytes, Ordering::Relaxed);
    }

    /// For tests: every save fails while `on`.
    #[doc(hidden)]
    pub fn fail_saves(&self, on: bool) {
        self.fail_saves.store(on, Ordering::Relaxed);
    }

    /// For tests: writing changes to the vault's disk fails while `on`, as
    /// if it were full, for what this thread does.
    #[doc(hidden)]
    pub fn fail_writes(&self, on: bool) {
        self.fail_writes_after(on.then_some(0));
    }

    /// For tests: like [`VaultFs::fail_writes`], from the `n`-th write on.
    #[doc(hidden)]
    pub fn fail_writes_after(&self, n: Option<u32>) {
        crate::draft::FAIL_WRITES.set(n);
    }

    /// For tests: saves in place stop right after their commit, as a crash
    /// there would leave them.
    #[doc(hidden)]
    pub fn stop_saves_after_commit(&self, stop: bool) {
        self.apply_saves.store(!stop, Ordering::Relaxed);
    }

    /// For tests: modified times can't be set while `on`, for what this
    /// thread does.
    #[doc(hidden)]
    pub fn fail_times(&self, on: bool) {
        crate::draft::FAIL_TIMES.set(on);
    }

    /// Finishes the saves in place a crash stopped after their commit, and
    /// removes the ones it stopped before. Like
    /// [`VaultFs::remove_stray_temporary_files`], only while this view owns
    /// the vault and before any file is opened. Returns how many were
    /// finished.
    pub fn finish_interrupted_saves(&self) -> usize {
        let vault = self.lock_vault();
        let done = updates::recover(&vault.root, vault.key());
        drop(vault);
        for problem in &done.problems {
            (self.report)(problem);
        }
        done.finished
    }

    /// The vault's folder on disk.
    pub fn vault_root(&self) -> PathBuf {
        self.lock_vault().root.clone()
    }

    /// The vault's random ID (from its header; not secret).
    pub fn vault_id(&self) -> [u8; 16] {
        *self.lock_vault().header.vault_id()
    }

    /// The folder the vault was locked from, from its `info` file.
    pub fn original_path(&self) -> anyhow::Result<PathBuf> {
        self.lock_vault().read_info()
    }

    /// Puts the draft at `tmp` in place if the entry it was replacing is
    /// gone and it's whole. FAT32 and exFAT delete the old file before they
    /// rename the new one over it, so when a USB drive is pulled out right
    /// then, the draft is the only copy left.
    fn rescue(&self, tmp: &Path) -> bool {
        let entry = tmp.file_name().and_then(|n| n.to_str()).and_then(|n| {
            let (entry, random) = n.strip_suffix(vault::TMP_SUFFIX)?.rsplit_once('.')?;
            let ours = random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit());
            ours.then(|| tmp.with_file_name(entry))
        });
        let Some(entry) = entry.filter(|e| matches!(e.try_exists(), Ok(false))) else {
            return false;
        };
        vault::check_encrypted(self.lock_vault().key(), tmp).is_ok()
            && fsutil::replace(tmp, &entry).is_ok()
    }

    /// Removes the `*.tmp` files a killed mount (or an interrupted rename
    /// or create) left in the vault's storage folders, and returns how many.
    /// Readers already ignore them; this only stops them piling up. Call it
    /// only while this view owns the vault (after the mount claimed it, and
    /// before any file is opened), since an open file's unsaved changes are
    /// a `*.tmp` too.
    pub fn remove_stray_temporary_files(&self) -> usize {
        let dirs = match self.lock_vault().all_storage_dirs() {
            Ok(dirs) => dirs,
            Err(e) => {
                (self.report)(&format!(
                    "couldn't look for leftover temporary files: {e:#}"
                ));
                return 0;
            }
        };
        let mut removed = 0;
        for dir in dirs {
            let Ok(items) = std::fs::read_dir(&dir) else {
                continue;
            };
            for item in items.flatten() {
                let is_tmp = item
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.ends_with(vault::TMP_SUFFIX));
                if is_tmp && item.file_type().is_ok_and(|t| t.is_file()) {
                    if self.rescue(&item.path()) {
                        (self.report)("put back a file whose save was cut off as it was replaced");
                        continue;
                    }
                    match fsutil::remove_file(&item.path()) {
                        Ok(()) => removed += 1,
                        Err(e) => (self.report)(&format!(
                            "couldn't remove leftover {}: {e:#}",
                            item.path().display()
                        )),
                    }
                }
            }
        }
        removed
    }

    /// Passes a problem to the `report` callback.
    pub fn report_problem(&self, problem: &str) {
        (self.report)(problem);
    }

    /// The top folder.
    pub fn root(&self) -> &Node {
        &self.root
    }

    fn lock_vault(&self) -> MutexGuard<'_, Vault> {
        // The vault itself holds no state that a panic could leave half
        // changed: only the key and the name cipher.
        self.vault.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_tree(&self) -> MutexGuard<'_, Tree> {
        self.tree.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The entries of `dir`, which must be a folder, sorted by name.
    pub fn list(&self, dir: &Node) -> Result<Vec<Node>, FsError> {
        let id = dir.dir.ok_or(FsError::NotADirectory)?;
        let mut tree = self.lock_tree();
        self.ensure_listing(&mut tree, &id)?;
        let mut nodes: Vec<Node> = tree.listings[&id.0].values().cloned().collect();
        for node in &mut nodes {
            if let Some(state) = tree.open.get(&node.path) {
                *node = state.node();
            }
        }
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(nodes)
    }

    fn ensure_listing(&self, tree: &mut Tree, id: &DirId) -> Result<(), FsError> {
        if let std::collections::hash_map::Entry::Vacant(slot) = tree.listings.entry(id.0) {
            slot.insert(self.read_listing(id)?);
        }
        Ok(())
    }

    fn read_listing(&self, id: &DirId) -> Result<Listing, FsError> {
        let mut vault = self.lock_vault();
        let entries = vault
            .list(id)
            .map_err(|e| FsError::Damaged(format!("{e:#}")))?;
        let mut listing = Listing::new();
        for entry in entries {
            match self.node_for(&vault, entry, id) {
                Ok(node) => {
                    let key = fold(&node.name);
                    if let Some(other) = listing.get(&key) {
                        (self.report)(&format!(
                            "skipped {:?}: its name differs only in case from {:?}",
                            node.name, other.name
                        ));
                    } else {
                        listing.insert(key, node);
                    }
                }
                Err(why) => (self.report)(&why),
            }
        }
        Ok(listing)
    }

    fn node_for(&self, vault: &Vault, entry: vault::Entry, parent: &DirId) -> Result<Node, String> {
        let shown = entry.path.display().to_string();
        let name = entry
            .name
            .map_err(|why| format!("skipped {shown}: {why}"))?;
        vault::check_plain_name(&name).map_err(|e| format!("skipped {shown}: {e}"))?;
        let meta = std::fs::metadata(&entry.path)
            .map_err(|e| format!("skipped {name:?} ({shown}): {e}"))?;
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        match entry.kind {
            Kind::File => {
                let size = plain_len(meta.len()).ok_or_else(|| {
                    format!("skipped {name:?} ({shown}): its length is impossible for a vault file")
                })?;
                Ok(Node {
                    name,
                    kind: Kind::File,
                    path: entry.path,
                    size,
                    modified,
                    dir: None,
                    parent: *parent,
                })
            }
            Kind::Folder => {
                let dir = vault
                    .read_folder_id(&entry.path)
                    .map_err(|e| format!("skipped folder {name:?}: {e:#}"))?;
                // Show the folder's contents' time, which changes when they do.
                let storage = vault.storage_dir(&dir);
                let modified = std::fs::metadata(&storage)
                    .and_then(|m| m.modified())
                    .unwrap_or(modified);
                Ok(Node {
                    name,
                    kind: Kind::Folder,
                    path: entry.path,
                    size: 0,
                    modified,
                    dir: Some(dir),
                    parent: *parent,
                })
            }
        }
    }

    /// Finds the entry at `path`, whose parts are separated by `\` or `/`
    /// (a leading separator is allowed; empty means the top folder).
    /// Names are compared ignoring case, as Windows does.
    pub fn lookup(&self, path: &str) -> Result<Node, FsError> {
        let mut tree = self.lock_tree();
        let node = self.lookup_in(&mut tree, &parts(path))?;
        Ok(match tree.open.get(&node.path) {
            Some(state) => state.node(),
            None => node,
        })
    }

    fn lookup_in(&self, tree: &mut Tree, parts: &[&str]) -> Result<Node, FsError> {
        let mut current = self.root.clone();
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let Some(id) = current.dir else {
                return Err(FsError::PathNotFound);
            };
            self.ensure_listing(tree, &id)?;
            match find(&tree.listings[&id.0], part) {
                Some(node) => current = node.clone(),
                None if last => return Err(FsError::NotFound),
                None => return Err(FsError::PathNotFound),
            }
        }
        Ok(current)
    }

    /// The folder that would hold `path` (its listing loaded), and the new
    /// entry's name.
    fn parent_of<'p>(&self, tree: &mut Tree, path: &'p str) -> Result<(Node, &'p str), FsError> {
        let parts = parts(path);
        let (name, parents) = parts.split_last().ok_or(FsError::InvalidName)?;
        let parent = match self.lookup_in(tree, parents) {
            Ok(node) if node.is_dir() => node,
            Ok(_) | Err(FsError::NotFound) => return Err(FsError::PathNotFound),
            Err(e) => return Err(e),
        };
        if !valid_name(name) {
            return Err(FsError::InvalidName);
        }
        self.ensure_listing(tree, parent.dir.as_ref().expect("a folder"))?;
        Ok((parent, name))
    }

    /// Opens the saved contents of a file for reading.
    pub fn open(&self, node: &Node) -> Result<OpenFile, FsError> {
        if node.is_dir() {
            return Err(FsError::IsADirectory);
        }
        let vault = self.lock_vault();
        OpenFile::open(vault.key(), &vault.root, &node.path)
    }

    /// `path` with every name as the vault keeps it (the case it was
    /// created with), from the top folder: `\Folder\File.txt`, or `\`.
    /// Windows asks for this to report a file's full path.
    pub fn stored_path(&self, path: &str) -> Result<String, FsError> {
        let mut tree = self.lock_tree();
        let parts = parts(path);
        let mut out = String::new();
        for i in 1..=parts.len() {
            let node = self.lookup_in(&mut tree, &parts[..i])?;
            out.push('\\');
            out.push_str(&node.name);
        }
        if out.is_empty() {
            out.push('\\');
        }
        Ok(out)
    }

    /// Opens a handle on the entry at `path`. Every handle must be given
    /// back to [`VaultFs::close`].
    pub fn open_handle(&self, path: &str) -> Result<Arc<FileState>, FsError> {
        let mut tree = self.lock_tree();
        let node = self.lookup_in(&mut tree, &parts(path))?;
        Ok(Self::register(&mut tree, node))
    }

    fn register(tree: &mut Tree, node: Node) -> Arc<FileState> {
        let state = tree
            .open
            .entry(node.path.clone())
            .or_insert_with(|| FileState::new(node))
            .clone();
        state.lock().opens += 1;
        state
    }

    /// Creates a file or folder at `path` and opens a handle on it.
    pub fn create(&self, path: &str, kind: Kind) -> Result<Arc<FileState>, FsError> {
        let mut tree = self.lock_tree();
        let (parent, name) = self.parent_of(&mut tree, path)?;
        let parent_id = parent.dir.expect("a folder");
        if find(&tree.listings[&parent_id.0], name).is_some() {
            return Err(FsError::Exists);
        }
        let node = {
            let mut vault = self.lock_vault();
            let target = vault.target(&parent_id, name, kind);
            let side_exists = target.long_name.as_ref().is_some_and(|(p, _)| p.exists());
            if target.path.exists() {
                // An entry under that name that couldn't be listed (it was
                // reported as damaged): leave it for `lockbox verify`.
                return Err(FsError::Denied);
            }
            vault.ensure_storage(&parent_id).map_err(io_err)?;
            let dir = match kind {
                Kind::File => None,
                Kind::Folder => {
                    let id = DirId::generate().map_err(|e| FsError::Damaged(e.to_string()))?;
                    vault.ensure_storage(&id).map_err(io_err)?;
                    Some(id)
                }
            };
            if let Some((side, encrypted)) = &target.long_name
                && !side_exists
            {
                fsutil::write_atomic(side, encrypted.as_bytes()).map_err(io_err)?;
            }
            let contents = match &dir {
                None => file::encrypt_bytes(vault.key(), &[]),
                Some(id) => file::encrypt_bytes(vault.key(), &id.0),
            }
            .map_err(|e| FsError::Damaged(e.to_string()))?;
            fsutil::write_atomic(&target.path, &contents).map_err(io_err)?;
            Node {
                name: name.to_string(),
                kind,
                modified: modified_of(&target.path),
                path: target.path,
                size: 0,
                dir,
                parent: parent_id,
            }
        };
        if let Some(id) = node.dir {
            tree.listings.insert(id.0, Listing::new());
        }
        tree.listings
            .get_mut(&parent_id.0)
            .expect("listed above")
            .insert(fold(name), node.clone());
        Ok(Self::register(&mut tree, node))
    }

    /// Gives a handle back. At the last close, unsaved changes are saved.
    pub fn close(&self, state: &Arc<FileState>) {
        let mut tree = self.lock_tree();
        let mut inner = state.lock();
        inner.opens = inner.opens.saturating_sub(1);
        if inner.opens > 0 || inner.deleted {
            return;
        }
        if inner.draft.is_some()
            && let Err(e) = self.save(&mut inner)
        {
            // Keep the changes: the next open sees them, and the next
            // close, flush or rename tries the save again.
            (self.report)(&format!(
                "changes to {:?} couldn't be saved: {e}. They're kept while the vault is \
                 open, and saving is tried again when the file is next closed or the vault \
                 is locked",
                inner.node.name
            ));
            inner.unsaved = Some(e.to_string());
            inner.reader = None;
            return;
        }
        inner.reader = None;
        let node = inner.node.clone();
        drop(inner);
        if let Some(listing) = tree.listings.get_mut(&node.parent.0)
            && let Some(listed) = listing.get_mut(&fold(&node.name))
            && listed.path == node.path
        {
            *listed = node.clone();
        }
        if tree
            .open
            .get(&node.path)
            .is_some_and(|s| Arc::ptr_eq(s, state))
        {
            tree.open.remove(&node.path);
        }
    }

    fn save(&self, inner: &mut FileInner) -> Result<(), FsError> {
        let Some(draft) = inner.draft.as_mut() else {
            return Ok(());
        };
        if self.fail_saves.load(Ordering::Relaxed) {
            return Err(FsError::Io(io::Error::other(
                "saving is switched off for a test",
            )));
        }
        let vault = self.lock_vault();
        let apply = self.apply_saves.load(Ordering::Relaxed);
        let result = draft.commit(vault.key(), &vault.root, &inner.node.path, apply);
        drop(vault);
        crate::trace::trace!(
            "save {:?}: {:?}",
            inner.node.name,
            result.as_ref().map(|r| r.size).map_err(|e| e.to_string())
        );
        let saved = result?;
        if let Some(note) = &saved.note {
            (self.report)(&format!("{:?}: {note}", inner.node.name));
        }
        inner.draft = None;
        inner.reader = None;
        inner.unsaved = None;
        inner.node.size = saved.size;
        inner.node.modified = saved.modified;
        Ok(())
    }

    /// Saves a handle's unsaved changes (a flush, or the program closing
    /// it). The changes stay unsaved if this fails.
    pub fn flush(&self, state: &FileState) -> Result<(), FsError> {
        let mut inner = state.lock();
        if inner.deleted {
            return Ok(());
        }
        self.save(&mut inner)
    }

    /// Like [`VaultFs::flush`], but reports a failure instead of returning
    /// it (Windows' cleanup can't fail); the last close tries again.
    pub fn save_quietly(&self, state: &FileState) {
        if let Err(e) = self.flush(state) {
            (self.report)(&format!(
                "changes to {:?} couldn't be saved yet: {e}",
                state.lock().node.name
            ));
        }
    }

    /// Saves every open file's changes (when the drive closes).
    pub fn flush_all(&self) {
        let states: Vec<Arc<FileState>> = self.lock_tree().open.values().cloned().collect();
        for state in states {
            self.save_quietly(&state);
        }
    }

    /// Names of the files whose changes couldn't be saved when they were
    /// closed and are still kept unsaved.
    pub fn unsaved_files(&self) -> Vec<String> {
        let tree = self.lock_tree();
        let mut out: Vec<String> = tree
            .open
            .values()
            .filter_map(|s| {
                let inner = s.lock();
                inner.unsaved.as_ref().map(|_| inner.node.name.clone())
            })
            .collect();
        out.sort();
        out
    }

    /// Saves every open file's changes as the drive closes, including
    /// changes kept after a failed save, and reports the ones that can't
    /// be (they're lost with the drive). Returns how many couldn't be.
    pub fn save_before_closing(&self) -> usize {
        let states: Vec<Arc<FileState>> = self.lock_tree().open.values().cloned().collect();
        let mut lost = 0;
        for state in states {
            let mut inner = state.lock();
            if inner.deleted || inner.draft.is_none() {
                continue;
            }
            if let Err(e) = self.save(&mut inner) {
                lost += 1;
                (self.report)(&format!(
                    "changes to {:?} couldn't be saved before the vault closed: {e}",
                    inner.node.name
                ));
            }
        }
        lost
    }

    /// Reads plain bytes at `offset`; fewer than asked only at the end.
    pub fn read(&self, state: &FileState, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let mut inner = state.lock();
        inner.live()?;
        if inner.node.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if let Some(draft) = inner.draft.as_mut() {
            return draft.read_at(offset, buf);
        }
        if inner.reader.is_none() {
            let reader = self.open(&inner.node)?;
            inner.reader = Some(reader);
        }
        inner.reader.as_ref().expect("opened").read_at(offset, buf)
    }

    fn draft<'a>(&self, inner: &'a mut FileInner) -> Result<&'a mut Draft, FsError> {
        inner.live()?;
        if inner.node.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if inner.draft.is_none() {
            let vault = self.lock_vault();
            let source = match inner.reader.take() {
                Some(reader) => reader,
                None => OpenFile::open(vault.key(), &vault.root, &inner.node.path)?,
            };
            let size = source.size();
            let draft = Draft::new(
                vault.key(),
                &vault.root,
                &inner.node.path,
                Some(source),
                size,
                self.updatable_from.load(Ordering::Relaxed),
            )?;
            inner.draft = Some(draft);
        }
        Ok(inner.draft.as_mut().expect("made above"))
    }

    /// Writes `data` at `offset` (or at the end, if `offset` is `None`).
    /// With `no_grow` (Windows' paging writes), nothing past the end is
    /// written. Returns how many bytes were written.
    pub fn write(
        &self,
        state: &FileState,
        offset: Option<u64>,
        data: &[u8],
        no_grow: bool,
    ) -> Result<usize, FsError> {
        let mut inner = state.lock();
        let size = match &inner.draft {
            Some(d) => d.size(),
            None => inner.node.size,
        };
        let offset = offset.unwrap_or(size);
        let len = if no_grow {
            if offset >= size {
                return Ok(0);
            }
            (data.len() as u64).min(size - offset) as usize
        } else {
            data.len()
        };
        if len == 0 {
            inner.live()?;
            return Ok(0);
        }
        self.draft(&mut inner)?.write_at(offset, &data[..len])?;
        Ok(len)
    }

    /// Cuts or extends a file to `size` bytes.
    pub fn set_size(&self, state: &FileState, size: u64) -> Result<(), FsError> {
        let mut inner = state.lock();
        let current = match &inner.draft {
            Some(d) => d.size(),
            None => inner.node.size,
        };
        if current == size {
            return inner.live();
        }
        self.draft(&mut inner)?.set_size(size)
    }

    /// Sets the modified time shown for an entry.
    pub fn set_modified(&self, state: &FileState, time: SystemTime) -> Result<(), FsError> {
        let mut inner = state.lock();
        inner.live()?;
        if let Some(draft) = inner.draft.as_mut() {
            draft.set_modified = Some(time);
            return Ok(());
        }
        // A folder's time comes from its storage folder, which changes as
        // its contents do; a time set on it is only shown while mounted.
        if !inner.node.is_dir() {
            let file = File::options().write(true).open(&inner.node.path)?;
            file.set_modified(time)?;
        }
        inner.node.modified = time;
        Ok(())
    }

    /// Whether an entry may be deleted: a folder must be empty.
    pub fn can_delete(&self, state: &FileState) -> Result<(), FsError> {
        let node = state.node();
        if let Some(id) = node.dir {
            if node.parent == id && node.name.is_empty() {
                return Err(FsError::Denied);
            }
            self.check_empty(&mut self.lock_tree(), &id)?;
        }
        Ok(())
    }

    /// Fails unless nothing is stored in folder `id`. Entries that couldn't
    /// be read are left out of its listing but still count: deleting the
    /// folder would destroy contents that may be recoverable.
    fn check_empty(&self, tree: &mut Tree, id: &DirId) -> Result<(), FsError> {
        self.ensure_listing(tree, id)?;
        if !tree.listings[&id.0].is_empty() {
            return Err(FsError::NotEmpty);
        }
        let hidden = self.lock_vault().list(id).map_err(io_err)?.len();
        if hidden > 0 {
            (self.report)(&format!(
                "a folder that looks empty wasn't deleted: it holds {hidden} damaged entries \
                 that can't be shown. Run `lockbox verify`"
            ));
            return Err(FsError::NotEmpty);
        }
        Ok(())
    }

    /// Deletes the entry a handle is on (Windows' cleanup of its last
    /// handle, after it was marked for deletion).
    pub fn delete(&self, state: &Arc<FileState>) -> Result<(), FsError> {
        let mut tree = self.lock_tree();
        let mut inner = state.lock();
        if inner.deleted {
            return Ok(());
        }
        let node = inner.node.clone();
        if node.name.is_empty() {
            return Err(FsError::Denied);
        }
        if let Some(id) = node.dir {
            self.check_empty(&mut tree, &id)?;
        }
        inner.reader = None;
        if let Some(draft) = inner.draft.take() {
            draft.discard();
        }
        let table = updates::table_of_entry(&self.vault_root(), &node.path);
        fsutil::remove_file(&node.path).map_err(io_err)?;
        if let Some(side) = long_name_file(&node.path) {
            let _ = std::fs::remove_file(side);
        }
        if let Some(table) = table {
            updates::remove_table(&table);
        }
        if let Some(id) = node.dir {
            let storage = self.lock_vault().storage_dir(&id);
            // Only leftovers can be in it: temporary and long-name files.
            if let Ok(items) = std::fs::read_dir(&storage) {
                for item in items.flatten() {
                    let _ = std::fs::remove_file(item.path());
                }
            }
            let _ = std::fs::remove_dir(&storage);
            tree.listings.remove(&id.0);
        }
        inner.deleted = true;
        drop(inner);
        if let Some(listing) = tree.listings.get_mut(&node.parent.0) {
            let key = fold(&node.name);
            if listing.get(&key).is_some_and(|n| n.path == node.path) {
                listing.remove(&key);
            }
        }
        if tree
            .open
            .get(&node.path)
            .is_some_and(|s| Arc::ptr_eq(s, state))
        {
            tree.open.remove(&node.path);
        }
        Ok(())
    }

    /// Renames or moves the entry a handle is on to `new_path`. An existing
    /// file there is replaced only if `replace` is set and nobody has it
    /// open; a folder is never replaced.
    pub fn rename(
        &self,
        state: &Arc<FileState>,
        new_path: &str,
        replace: bool,
    ) -> Result<(), FsError> {
        let mut tree = self.lock_tree();
        let (new_parent, new_name) = self.parent_of(&mut tree, new_path)?;
        let new_parent_id = new_parent.dir.expect("a folder");
        let mut inner = state.lock();
        inner.live()?;
        // Changes the program thinks are saved must be, before the file
        // moves (it may be about to replace the file it was copied from).
        // A draft is kept in its file's folder, which can be deleted once
        // the file has moved out of it.
        let leaves = inner.draft.is_some() && inner.node.parent != new_parent_id;
        if inner.unsaved.is_some() || leaves {
            self.save(&mut inner)?;
        }
        let node = inner.node.clone();
        if node.name.is_empty() {
            return Err(FsError::Denied);
        }
        // A folder can't move into itself or anything inside it.
        if let Some(id) = node.dir {
            let mut walk = new_parent.clone();
            loop {
                if walk.dir == Some(id) {
                    return Err(FsError::Denied);
                }
                if walk.name.is_empty() {
                    break;
                }
                walk = self.parent_node(&mut tree, &walk)?;
            }
        }
        let existing = find(&tree.listings[&new_parent_id.0], new_name)
            .filter(|n| n.path != node.path)
            .cloned();
        if let Some(other) = &existing {
            if !replace {
                return Err(FsError::Exists);
            }
            if other.is_dir() || node.is_dir() {
                return Err(FsError::Denied);
            }
            if tree.open.contains_key(&other.path) {
                return Err(FsError::Denied);
            }
        }

        let target = self
            .lock_vault()
            .target(&new_parent_id, new_name, node.kind);
        if target.path != node.path {
            if let Some((side, encrypted)) = &target.long_name {
                fsutil::write_atomic(side, encrypted.as_bytes()).map_err(io_err)?;
            }
            // The saved version's reader holds the file open; let it go.
            inner.reader = None;
            let root = self.vault_root();
            let replaced_table = existing
                .as_ref()
                .and_then(|o| updates::table_of_entry(&root, &o.path));
            fsutil::replace(&node.path, &target.path)?;
            if let Some(other) = &existing
                && other.path != target.path
            {
                fsutil::remove_file(&other.path).map_err(io_err)?;
                if let Some(side) = long_name_file(&other.path) {
                    let _ = std::fs::remove_file(side);
                }
            }
            if let Some(table) = replaced_table {
                updates::remove_table(&table);
            }
            if let Some(old_side) = long_name_file(&node.path)
                && Some(&old_side) != target.long_name.as_ref().map(|(p, _)| p)
            {
                let _ = std::fs::remove_file(old_side);
            }
        }

        let mut moved = node.clone();
        moved.name = new_name.to_string();
        moved.path = target.path.clone();
        moved.parent = new_parent_id;
        inner.node = moved.clone();
        let current = inner.current();
        drop(inner);

        if let Some(listing) = tree.listings.get_mut(&node.parent.0) {
            listing.remove(&fold(&node.name));
        }
        let listing = tree
            .listings
            .get_mut(&new_parent_id.0)
            .expect("listed above");
        if let Some(other) = &existing {
            listing.remove(&fold(&other.name));
        }
        let mut listed = current;
        listed.path = moved.path.clone();
        listing.insert(fold(new_name), listed);
        if node.path != moved.path
            && let Some(s) = tree.open.remove(&node.path)
        {
            tree.open.insert(moved.path, s);
        }
        Ok(())
    }

    /// The folder holding `node`.
    fn parent_node(&self, tree: &mut Tree, node: &Node) -> Result<Node, FsError> {
        if node.parent == DirId::ROOT {
            return Ok(self.root.clone());
        }
        // Folders are few compared with files: find the one with that ID
        // among the listings already read (a folder's parent was listed
        // before the folder could be found).
        for listing in tree.listings.values() {
            if let Some(found) = listing.values().find(|n| n.dir == Some(node.parent)) {
                return Ok(found.clone());
            }
        }
        Err(FsError::PathNotFound)
    }
}
/// An open vault file. Reads decrypt only the chunks they touch; the last
/// chunk read is kept so small sequential reads don't decrypt it again.
pub struct OpenFile {
    file: Mutex<File>,
    header: FileHeader,
    /// An updatable file's chunk table.
    table: Option<ChunkTable>,
    cipher: FileCipher,
    encrypted_len: u64,
    size: u64,
    chunks: u64,
    cached: Mutex<Option<(u64, Zeroizing<Vec<u8>>)>>,
}

impl OpenFile {
    /// Opens the vault file at `path` in the vault at `root`, checking its
    /// header and length. A big file saved in place is read with its chunk
    /// table, after finishing a save of it that a crash stopped.
    pub fn open(key: &lockbox_core::VaultKey, root: &Path, path: &Path) -> Result<Self, FsError> {
        let mut file = File::open(path)?;
        let mut header = [0u8; FILE_HEADER_LEN];
        file.read_exact(&mut header)
            .map_err(|_| FsError::Damaged(format!("{} is too short", path.display())))?;
        let header = FileHeader::from_bytes(&header)
            .map_err(|e| FsError::Damaged(format!("{}: {e}", path.display())))?;
        let table = if header.updatable {
            updates::finish_pending(root, key, path, &header).map_err(|e| {
                FsError::Damaged(format!("{}: an earlier save of it: {e:#}", path.display()))
            })?;
            Some(
                updates::read_table(root, key, &header)
                    .map_err(|e| FsError::Damaged(format!("{}: {e:#}", path.display())))?,
            )
        } else {
            None
        };
        let encrypted_len = file.metadata()?.len();
        let size = plain_len(encrypted_len).ok_or_else(|| {
            FsError::Damaged(format!("{} has an impossible length", path.display()))
        })?;
        if table.as_ref().is_some_and(|t| t.size != size) {
            return Err(FsError::Damaged(format!(
                "{} doesn't have the length its chunk table says",
                path.display()
            )));
        }
        let body = encrypted_len - FILE_HEADER_LEN as u64;
        let chunks = body.div_ceil(ENCRYPTED_CHUNK_SIZE as u64).max(1);
        Ok(Self {
            file: Mutex::new(file),
            cipher: FileCipher::new(key, &header),
            header,
            table,
            encrypted_len,
            size,
            chunks,
            cached: Mutex::new(None),
        })
    }

    /// The plain size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The file's header.
    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    /// An updatable file's chunk table.
    pub fn table(&self) -> Option<&ChunkTable> {
        self.table.as_ref()
    }

    /// Reads plain bytes starting at `offset` into `buf`. Returns how many
    /// were read: fewer than asked only at the end of the file, 0 at or past
    /// it. Fails, returning nothing, if any chunk the range touches fails
    /// authentication.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        let chunk_size = lockbox_core::file::CHUNK_SIZE as u64;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let index = pos / chunk_size;
            let within = (pos % chunk_size) as usize;
            let n = self.with_chunk(index, |plain| {
                let available = plain.len().saturating_sub(within);
                let n = available.min(want - done);
                buf[done..done + n].copy_from_slice(&plain[within..within + n]);
                n
            })?;
            if n == 0 {
                // A chunk shorter than its place in the file implies: the
                // length check makes this impossible for an intact file.
                return Err(FsError::Damaged("a chunk is shorter than expected".into()));
            }
            done += n;
        }
        Ok(done)
    }

    fn with_chunk<T>(&self, index: u64, f: impl FnOnce(&[u8]) -> T) -> Result<T, FsError> {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((i, plain)) = cached.as_ref()
            && *i == index
        {
            return Ok(f(plain));
        }
        let plain = self.decrypt_chunk(index)?;
        let out = f(&plain);
        *cached = Some((index, plain));
        Ok(out)
    }

    fn decrypt_chunk(&self, index: u64) -> Result<Zeroizing<Vec<u8>>, FsError> {
        let (encrypted, last) = self.read_raw_chunk(index)?;
        self.decrypt_raw_chunk(index, last, &encrypted)
    }

    /// Chunk `index` as stored (still encrypted), and whether it's the last.
    pub(crate) fn read_raw_chunk(&self, index: u64) -> Result<(Vec<u8>, bool), FsError> {
        if index >= self.chunks {
            return Err(FsError::Damaged("read past the last chunk".into()));
        }
        let start = FILE_HEADER_LEN as u64 + index * ENCRYPTED_CHUNK_SIZE as u64;
        let len = (self.encrypted_len - start).min(ENCRYPTED_CHUNK_SIZE as u64) as usize;
        let mut encrypted = vec![0u8; len];
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut encrypted)?;
        Ok((encrypted, index + 1 == self.chunks))
    }

    /// Decrypts what [`OpenFile::read_raw_chunk`] gave. Needs no lock, so
    /// several threads can decrypt chunks of one file at once.
    pub(crate) fn decrypt_raw_chunk(
        &self,
        index: u64,
        last: bool,
        encrypted: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, FsError> {
        // A chunk of an updatable file must be the one its table holds, not
        // one from an earlier version.
        if self
            .table
            .as_ref()
            .is_some_and(|t| !t.holds(index, encrypted))
        {
            return Err(FsError::Damaged(format!(
                "chunk {index} isn't the saved version"
            )));
        }
        self.cipher
            .decrypt_chunk(index, last, encrypted)
            .map_err(|_| FsError::Damaged(format!("chunk {index} failed authentication")))
    }
}
