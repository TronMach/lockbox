//! A read-only view of an open vault: find entries by path, list folders,
//! and read any byte range of a file by decrypting only the chunks it
//! touches.
//!
//! Nothing here is Windows-specific, so it's tested on every platform. The
//! WinFsp layer (`winfsp_host`) only translates between this and Windows.
//!
//! A vault doesn't change while it's mounted read-only, so each folder is
//! listed and its names decrypted once, then kept. Entries that can't be
//! read (a name that doesn't decrypt, a file with an impossible length, a
//! folder whose ID is damaged) are left out of the listing and reported
//! once through the `report` callback.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use lockbox_core::DirId;
use lockbox_core::file::{
    ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN, FileCipher, FileHeader, plain_len,
};
use lockbox_vault::vault::{self, Kind, Vault};
use zeroize::Zeroizing;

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
    /// The vault data failed authentication or has an impossible shape.
    /// Never returned as data: the read fails instead.
    Damaged(String),
    /// The vault's files couldn't be read.
    Io(io::Error),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsError::NotFound => write!(f, "not found"),
            FsError::PathNotFound => write!(f, "path not found"),
            FsError::NotADirectory => write!(f, "not a folder"),
            FsError::IsADirectory => write!(f, "is a folder"),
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
}

impl Node {
    pub fn is_dir(&self) -> bool {
        self.kind == Kind::Folder
    }
}

type Report = Box<dyn Fn(&str) + Send + Sync>;

/// A read-only view of an open vault.
pub struct ReadOnlyFs {
    vault: Mutex<Vault>,
    root: Node,
    listings: Mutex<HashMap<[u8; 16], Arc<Vec<Node>>>>,
    report: Report,
}

impl ReadOnlyFs {
    /// Wraps an open vault. `report` is told about each damaged entry once.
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
        };
        Ok(Self {
            vault: Mutex::new(vault),
            root,
            listings: Mutex::new(HashMap::new()),
            report: Box::new(report),
        })
    }

    /// The vault's folder on disk.
    pub fn vault_root(&self) -> PathBuf {
        self.lock_vault().root.clone()
    }

    /// The vault's random ID (from its header; not secret).
    pub fn vault_id(&self) -> [u8; 16] {
        *self.lock_vault().header.vault_id()
    }

    /// The top folder.
    pub fn root(&self) -> &Node {
        &self.root
    }

    fn lock_vault(&self) -> std::sync::MutexGuard<'_, Vault> {
        // A panic while holding the lock leaves nothing half-changed: the
        // vault is only read.
        self.vault.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The entries of `dir`, which must be a folder.
    pub fn list(&self, dir: &Node) -> Result<Arc<Vec<Node>>, FsError> {
        let id = dir.dir.ok_or(FsError::NotADirectory)?;
        if let Some(found) = self
            .listings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id.0)
        {
            return Ok(found.clone());
        }
        let nodes = Arc::new(self.read_listing(&id)?);
        let mut listings = self.listings.lock().unwrap_or_else(|e| e.into_inner());
        Ok(listings.entry(id.0).or_insert(nodes).clone())
    }

    fn read_listing(&self, id: &DirId) -> Result<Vec<Node>, FsError> {
        let mut vault = self.lock_vault();
        let entries = vault
            .list(id)
            .map_err(|e| FsError::Damaged(format!("{e:#}")))?;
        let mut nodes = Vec::with_capacity(entries.len());
        for entry in entries {
            match self.node_for(&vault, entry) {
                Ok(node) => nodes.push(node),
                Err(why) => (self.report)(&why),
            }
        }
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(nodes)
    }

    fn node_for(&self, vault: &Vault, entry: vault::Entry) -> Result<Node, String> {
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
                })
            }
        }
    }

    /// Finds the entry at `path`, whose parts are separated by `\` or `/`
    /// (a leading separator is allowed; empty means the top folder).
    /// Names are compared ignoring case, as Windows does.
    pub fn lookup(&self, path: &str) -> Result<Node, FsError> {
        let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        let mut current = self.root.clone();
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            if !current.is_dir() {
                return Err(FsError::PathNotFound);
            }
            let listing = self.list(&current)?;
            match find(&listing, part) {
                Some(node) => current = node.clone(),
                None if last => return Err(FsError::NotFound),
                None => return Err(FsError::PathNotFound),
            }
        }
        Ok(current)
    }

    /// Opens a file for reading.
    pub fn open(&self, node: &Node) -> Result<OpenFile, FsError> {
        if node.is_dir() {
            return Err(FsError::IsADirectory);
        }
        let vault = self.lock_vault();
        OpenFile::open(vault.key(), &node.path)
    }
}

/// The entry named `name` (ignoring case), preferring an exact match.
fn find<'a>(listing: &'a [Node], name: &str) -> Option<&'a Node> {
    if let Some(exact) = listing.iter().find(|n| n.name == name) {
        return Some(exact);
    }
    let wanted = fold(name);
    listing.iter().find(|n| fold(&n.name) == wanted)
}

/// Case folding for name comparison. Windows compares names by upper-casing
/// each UTF-16 unit; Unicode upper-casing is the close equivalent here.
fn fold(name: &str) -> String {
    name.to_uppercase()
}

/// An open vault file. Reads decrypt only the chunks they touch; the last
/// chunk read is kept so small sequential reads don't decrypt it again.
pub struct OpenFile {
    file: Mutex<File>,
    cipher: FileCipher,
    encrypted_len: u64,
    size: u64,
    chunks: u64,
    cached: Mutex<Option<(u64, Zeroizing<Vec<u8>>)>>,
}

impl OpenFile {
    /// Opens the vault file at `path`, checking its header and length.
    pub fn open(key: &lockbox_core::VaultKey, path: &Path) -> Result<Self, FsError> {
        let mut file = File::open(path)?;
        let encrypted_len = file.metadata()?.len();
        let size = plain_len(encrypted_len).ok_or_else(|| {
            FsError::Damaged(format!("{} has an impossible length", path.display()))
        })?;
        let mut header = [0u8; FILE_HEADER_LEN];
        file.read_exact(&mut header)
            .map_err(|_| FsError::Damaged(format!("{} is too short", path.display())))?;
        let header = FileHeader::from_bytes(&header)
            .map_err(|e| FsError::Damaged(format!("{}: {e}", path.display())))?;
        let body = encrypted_len - FILE_HEADER_LEN as u64;
        let chunks = body.div_ceil(ENCRYPTED_CHUNK_SIZE as u64).max(1);
        Ok(Self {
            file: Mutex::new(file),
            cipher: FileCipher::new(key, &header),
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
        if index >= self.chunks {
            return Err(FsError::Damaged("read past the last chunk".into()));
        }
        let start = FILE_HEADER_LEN as u64 + index * ENCRYPTED_CHUNK_SIZE as u64;
        let len = (self.encrypted_len - start).min(ENCRYPTED_CHUNK_SIZE as u64) as usize;
        let mut encrypted = vec![0u8; len];
        {
            let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut encrypted)?;
        }
        let last = index + 1 == self.chunks;
        self.cipher
            .decrypt_chunk(index, last, &encrypted)
            .map_err(|_| FsError::Damaged(format!("chunk {index} failed authentication")))
    }
}
