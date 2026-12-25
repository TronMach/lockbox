//! A vault on disk: where the header, folders and files live.
//!
//! ```text
//! <vault>/
//!   vault.lockbox        header (lockbox_core::VaultHeader, 231 bytes)
//!   info                 encrypted: the folder's original path
//!   journal              only while a lock or unlock is unfinished
//!   d/<2>/<30>/          one folder per vault folder, named by
//!                        NameCipher::dir_storage_name split after 2 chars
//!     <name>             a file: its encrypted contents
//!     <name>.dir         a folder: its encrypted DirId
//!     <hash>.lbs         a file whose encrypted name is too long ...
//!     <hash>.lbs.dir     ... or such a folder
//!     <hash>.lbs.name    ... and that long encrypted name
//!     *.tmp              left by an interrupted write; ignored
//!   t/                   chunk tables of big files saved in place, and
//!                        their redo logs (see `updates`)
//! ```
//!
//! `<name>` is `NameCipher::encrypt` of the plain name within its folder.
//! Encrypted names are lower-case base32, which has no dots, so the
//! suffixes can't be confused with names. Every write goes to a `.tmp` file
//! that is flushed and then renamed into place.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use lockbox_core::names::{MAX_STORED_NAME_LEN, SHORTENED_SUFFIX, shortened_name};
use lockbox_core::{DirId, NameCipher, RecoveryKey, VaultHeader, VaultKey, file};

use crate::fsutil::{self, crash_point};

pub const HEADER_FILE: &str = "vault.lockbox";
pub const INFO_FILE: &str = "info";
pub const JOURNAL_FILE: &str = "journal";
pub const DIRS: &str = "d";
pub const FOLDER_SUFFIX: &str = ".dir";
pub const LONG_NAME_SUFFIX: &str = ".name";
pub const TMP_SUFFIX: &str = ".tmp";

const INFO_PREFIX: &str = "lockbox info 1\npath=";
/// The `info` of a vault that holds one locked file.
const FILE_INFO_PREFIX: &str = "lockbox info 1\nfile=";

/// What a vault was locked from, from its `info` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original {
    /// The folder's path, or the file's.
    pub path: PathBuf,
    /// The vault holds one file (`path`), not a folder's contents.
    pub is_file: bool,
}

/// The default vault for a folder: a sibling named `<folder>.lockbox`.
pub fn default_vault_for(folder: &Path) -> Result<PathBuf> {
    let name = folder
        .file_name()
        .ok_or_else(|| anyhow!("{} isn't a folder that can be locked", folder.display()))?;
    let mut vault_name = name.to_os_string();
    vault_name.push(".lockbox");
    Ok(folder.with_file_name(vault_name))
}

/// Finds the vault a command names: the vault folder itself, or the
/// original folder whose `<folder>.lockbox` sibling is the vault.
pub fn resolve(path: &Path) -> Result<PathBuf> {
    let path = fsutil::absolute(path)?;
    if path.join(HEADER_FILE).is_file() {
        return Ok(path);
    }
    if let Ok(sibling) = default_vault_for(&path)
        && sibling.join(HEADER_FILE).is_file()
    {
        return Ok(sibling);
    }
    bail!("no Lockbox vault at {}", path.display())
}

/// Reads and parses a vault's header.
pub fn read_header(root: &Path) -> Result<VaultHeader> {
    let path = root.join(HEADER_FILE);
    let bytes = fs::read(&path).with_context(|| format!("can't read {}", path.display()))?;
    VaultHeader::from_bytes(&bytes).with_context(|| format!("{} is damaged", path.display()))
}

/// Writes a header, checking first that it opens with `password` so a
/// mistake can never replace a working header.
pub fn write_header(root: &Path, header: &VaultHeader, password: &[u8]) -> Result<()> {
    let bytes = header.to_bytes();
    VaultHeader::from_bytes(&bytes)?
        .open_with_password(password)
        .context("the new header doesn't open; nothing was changed")?;
    fsutil::write_atomic(&root.join(HEADER_FILE), &bytes)
}

/// What kind of vault entry a stored name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
}

/// One entry of a vault folder, as found on disk.
pub struct Entry {
    /// The plain name, or why it couldn't be read.
    pub name: Result<String, String>,
    pub kind: Kind,
    /// The entry's path (contents for a file, DirId for a folder).
    pub path: PathBuf,
    /// The `.name` file beside a shortened entry.
    pub long_name: Option<PathBuf>,
}

/// Where a vault entry goes when it's written.
pub struct Target {
    pub path: PathBuf,
    /// For a shortened name: the `.name` file and the encrypted name.
    pub long_name: Option<(PathBuf, String)>,
}

/// An open vault: its key and name cipher.
pub struct Vault {
    pub root: PathBuf,
    pub header: VaultHeader,
    key: VaultKey,
    names: NameCipher,
}

impl Vault {
    pub fn new(root: PathBuf, header: VaultHeader, key: VaultKey) -> Self {
        let names = NameCipher::new(&key);
        Self {
            root,
            header,
            key,
            names,
        }
    }

    /// Opens the vault at `root` with its master password.
    pub fn open(root: &Path, password: &[u8]) -> Result<Self> {
        let header = read_header(root)?;
        let key = header
            .open_with_password(password)
            .map_err(|_| anyhow!("wrong password (or the vault header is damaged)"))?;
        Ok(Self::new(root.to_path_buf(), header, key))
    }

    /// Opens the vault at `root` with its recovery key.
    pub fn open_with_recovery(root: &Path, recovery: &RecoveryKey) -> Result<Self> {
        let header = read_header(root)?;
        let key = header
            .open_with_recovery_key(recovery)
            .map_err(|_| anyhow!("wrong recovery key (or the vault header is damaged)"))?;
        Ok(Self::new(root.to_path_buf(), header, key))
    }

    pub fn key(&self) -> &VaultKey {
        &self.key
    }

    /// Writes the encrypted `info` file holding the original folder's path,
    /// or with `is_file`, the path of the one file the vault holds.
    pub fn write_info(&self, original: &Path, is_file: bool) -> Result<()> {
        let path = original
            .to_str()
            .ok_or_else(|| anyhow!("the path {} isn't valid Unicode", original.display()))?;
        let prefix = if is_file {
            FILE_INFO_PREFIX
        } else {
            INFO_PREFIX
        };
        let plain = format!("{prefix}{path}\n");
        let encrypted = file::encrypt_bytes(&self.key, plain.as_bytes())?;
        fsutil::write_atomic(&self.root.join(INFO_FILE), &encrypted)
    }

    /// The original folder's path, or the locked file's, from the `info`
    /// file.
    pub fn read_info(&self) -> Result<PathBuf> {
        Ok(self.read_original()?.path)
    }

    /// What the vault was locked from: a folder, or one file.
    pub fn read_original(&self) -> Result<Original> {
        let path = self.root.join(INFO_FILE);
        let bytes = fs::read(&path).with_context(|| format!("can't read {}", path.display()))?;
        let plain = file::decrypt_bytes(&self.key, &bytes)
            .with_context(|| format!("{} is damaged", path.display()))?;
        parse_info(&plain).ok_or_else(|| anyhow!("info file is damaged"))
    }

    /// The folder holding the entries of vault folder `dir`.
    pub fn storage_dir(&self, dir: &DirId) -> PathBuf {
        let name = self.names.dir_storage_name(dir);
        let (a, b) = name.split_at(2);
        self.root.join(DIRS).join(a).join(b)
    }

    /// Where the entry `name` of folder `dir` is stored.
    pub fn target(&mut self, dir: &DirId, name: &str, kind: Kind) -> Target {
        let folder = self.storage_dir(dir);
        let encrypted = self.names.encrypt(dir, name);
        let (base, long_name) = if encrypted.len() > MAX_STORED_NAME_LEN {
            let base = shortened_name(&encrypted);
            let side = folder.join(format!("{base}{LONG_NAME_SUFFIX}"));
            (base, Some((side, encrypted)))
        } else {
            (encrypted, None)
        };
        let file_name = match kind {
            Kind::File => base,
            Kind::Folder => format!("{base}{FOLDER_SUFFIX}"),
        };
        Target {
            path: folder.join(file_name),
            long_name,
        }
    }

    /// Lists the entries of vault folder `dir`. Leftover temporary files
    /// and `.name` files are skipped; names that don't decrypt are
    /// returned with the reason, for `verify` to report.
    pub fn list(&mut self, dir: &DirId) -> Result<Vec<Entry>> {
        let folder = self.storage_dir(dir);
        let mut stored = Vec::new();
        for item in fs::read_dir(&folder)
            .with_context(|| format!("vault folder {} is missing", folder.display()))?
        {
            let item = item?;
            if item.file_type()?.is_file() {
                stored.push(item.file_name().to_string_lossy().into_owned());
            }
        }
        stored.sort();
        let mut out = Vec::new();
        for file_name in stored {
            if file_name.ends_with(TMP_SUFFIX) || file_name.ends_with(LONG_NAME_SUFFIX) {
                continue;
            }
            let (base, kind) = match file_name.strip_suffix(FOLDER_SUFFIX) {
                Some(base) => (base.to_string(), Kind::Folder),
                None => (file_name.clone(), Kind::File),
            };
            let mut long_name = None;
            let encrypted = if base.ends_with(SHORTENED_SUFFIX) {
                let side = folder.join(format!("{base}{LONG_NAME_SUFFIX}"));
                let read = fs::read_to_string(&side);
                long_name = Some(side);
                match read {
                    Ok(full) if shortened_name(&full) == base => Ok(full),
                    Ok(_) => Err("its long name file doesn't match".to_string()),
                    Err(e) => Err(format!("its long name file can't be read: {e}")),
                }
            } else {
                Ok(base)
            };
            let name = encrypted.and_then(|enc| {
                self.names
                    .decrypt(dir, &enc)
                    .map_err(|e| format!("its name doesn't decrypt: {e}"))
            });
            out.push(Entry {
                name,
                kind,
                path: folder.join(&file_name),
                long_name,
            });
        }
        Ok(out)
    }

    /// Reads the DirId a folder entry points to.
    pub fn read_folder_id(&self, entry: &Path) -> Result<DirId> {
        let bytes = fs::read(entry).with_context(|| format!("can't read {}", entry.display()))?;
        let plain = file::decrypt_bytes(&self.key, &bytes)
            .with_context(|| format!("{} is damaged", entry.display()))?;
        let id: [u8; 16] = plain
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("{} is damaged", entry.display()))?;
        Ok(DirId(id))
    }

    /// Makes sure folder `dir` has a storage folder on disk.
    pub fn ensure_storage(&self, dir: &DirId) -> Result<()> {
        let path = self.storage_dir(dir);
        if !path.is_dir() {
            fs::create_dir_all(&path)
                .with_context(|| format!("can't create {}", path.display()))?;
            crash_point();
        }
        Ok(())
    }

    /// Returns the folder `name` inside `parent`, creating it if needed.
    pub fn ensure_folder(&mut self, parent: &DirId, name: &str) -> Result<DirId> {
        let target = self.target(parent, name, Kind::Folder);
        let id = if target.path.is_file() {
            self.read_folder_id(&target.path)?
        } else {
            if let Some((side, encrypted)) = &target.long_name {
                fsutil::write_atomic(side, encrypted.as_bytes())?;
            }
            let id = DirId::generate()?;
            let encrypted = file::encrypt_bytes(&self.key, &id.0)?;
            fsutil::write_atomic(&target.path, &encrypted)?;
            id
        };
        self.ensure_storage(&id)?;
        Ok(id)
    }

    /// Every storage folder on disk (`d/<2>/<30>`).
    pub fn all_storage_dirs(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        let top = self.root.join(DIRS);
        if !top.is_dir() {
            return Ok(out);
        }
        for a in fs::read_dir(&top)? {
            let a = a?;
            if !a.file_type()?.is_dir() {
                continue;
            }
            for b in fs::read_dir(a.path())? {
                let b = b?;
                if b.file_type()?.is_dir() {
                    out.push(b.path());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Opens a vault file for decryption.
/// Reads an `info` file's plain text.
fn parse_info(plain: &[u8]) -> Option<Original> {
    let text = std::str::from_utf8(plain).ok()?;
    let (rest, is_file) = match text.strip_prefix(INFO_PREFIX) {
        Some(rest) => (rest, false),
        None => (text.strip_prefix(FILE_INFO_PREFIX)?, true),
    };
    let path = rest.strip_suffix('\n')?;
    if path.is_empty() || path.contains('\n') {
        return None;
    }
    Some(Original {
        path: PathBuf::from(path),
        is_file,
    })
}

/// Opens a vault file for reading. A big file saved in place is read with
/// its chunk table (from the vault that holds it).
pub fn open_encrypted(key: &VaultKey, path: &Path) -> Result<file::DecryptReader<File>> {
    use std::io::{Seek, SeekFrom};
    let mut f = File::open(path).with_context(|| format!("can't open {}", path.display()))?;
    let mut header = [0u8; file::FILE_HEADER_LEN];
    let got = f.read(&mut header).unwrap_or(0);
    let table = match file::FileHeader::from_bytes(&header[..got]) {
        Ok(h) if h.updatable => {
            let root = crate::updates::root_of(path)
                .ok_or_else(|| anyhow!("{} isn't in a vault", path.display()))?;
            Some(
                crate::updates::read_table(&root, key, &h)
                    .with_context(|| format!("{} is damaged", path.display()))?,
            )
        }
        _ => None,
    };
    f.seek(SeekFrom::Start(0))?;
    file::DecryptReader::with_table(key, f, table.as_ref())
        .with_context(|| format!("{} is damaged", path.display()))
}

impl Vault {
    /// The header and key, for changing the header.
    pub fn into_parts(self) -> (VaultHeader, VaultKey) {
        (self.header, self.key)
    }
}

/// Files a vault folder can hold before its header exists (an interrupted
/// lock that hadn't moved anything yet) or after its header is deleted (an
/// unlock that had already moved everything out).
const LEFTOVER_NAMES: &[&str] = &[JOURNAL_FILE, INFO_FILE, "info.tmp", "vault.lockbox.tmp"];

/// If `root` is what's left of a vault with no header, the files in it.
/// `None` if it doesn't exist, has a header, or holds anything else.
pub fn leftover(root: &Path) -> Result<Option<Vec<PathBuf>>> {
    if !root.is_dir() || root.join(HEADER_FILE).exists() {
        return Ok(None);
    }
    let mut files = Vec::new();
    for item in fs::read_dir(root)? {
        let item = item?;
        let name = item.file_name();
        let known = name.to_str().is_some_and(|n| LEFTOVER_NAMES.contains(&n));
        if !known || !item.file_type()?.is_file() || !looks_ours(&item.path())? {
            return Ok(None);
        }
        files.push(item.path());
    }
    // An empty folder is only taken for a vault's remains if it has a
    // vault's name, so an empty folder someone made is never removed.
    let named_like_a_vault = root
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".lockbox"));
    if files.is_empty() && !named_like_a_vault {
        return Ok(None);
    }
    Ok(Some(files))
}

/// What every encrypted file starts with, and every header.
const FILE_START: &[u8] = b"LBXF";
const HEADER_START: &[u8] = b"LBXVAULT";

/// Whether a file with one of [`LEFTOVER_NAMES`] could be Lockbox's own: what
/// it starts with. Someone's own file named `journal` or `info` isn't. A file
/// cut short by a crash (or filled with zeros by one) still counts.
fn looks_ours(path: &Path) -> Result<bool> {
    let mut start = Vec::new();
    File::open(path)
        .with_context(|| format!("can't read {}", path.display()))?
        .take(8)
        .read_to_end(&mut start)?;
    let magic: &[u8] = match path.file_name().and_then(|n| n.to_str()) {
        // Each record starts with its length.
        Some(JOURNAL_FILE) => {
            start.drain(..start.len().min(4));
            FILE_START
        }
        Some(INFO_FILE | "info.tmp") => FILE_START,
        _ => HEADER_START,
    };
    Ok(start.iter().all(|b| *b == 0) || start.iter().zip(magic).all(|(a, b)| a == b))
}

/// Deletes what [`leftover`] found, and the folder.
pub fn remove_leftover(root: &Path, files: &[PathBuf]) -> Result<()> {
    for f in files {
        fsutil::remove_file(f)?;
    }
    fs::remove_dir(root).with_context(|| format!("can't remove {}", root.display()))?;
    Ok(())
}

/// Checks a name read from a vault before it's used as a path part, so a
/// crafted vault can't write outside the folder being unlocked.
pub fn check_plain_name(name: &str) -> Result<()> {
    let bad = name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0'])
        || (cfg!(windows) && name.contains(':'));
    if bad {
        bail!("the vault holds a name that isn't allowed: {name:?}");
    }
    Ok(())
}

/// A name as Windows compares it, ignoring case: each character to its one
/// upper-case form. Those with a longer one (\u{df} to SS) or a plain letter
/// (\u{131} to I) stay as they are, as in NTFS's own table, so names Windows
/// tells apart are never taken for the same.
pub fn fold_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) if c.is_ascii() || !u.is_ascii() => u,
                _ => c,
            }
        })
        .collect()
}

/// Hashes a vault file's plain contents, reading it to the end so that
/// every chunk is authenticated. Returns the hash and the plain length.
pub fn hash_encrypted(key: &VaultKey, path: &Path) -> Result<([u8; 32], u64)> {
    use sha2::{Digest, Sha256};
    let mut reader = open_encrypted(key, path)?;
    let mut hasher = Sha256::new();
    let mut buf = zeroize::Zeroizing::new(vec![0u8; COPY_BUF]);
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("{} is damaged", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().into(), total))
}

/// Reads a vault file to the end so that every chunk is authenticated,
/// without hashing it. Returns the plain length. Cheaper than
/// [`hash_encrypted`] when only "does it all decrypt" matters (the mount's
/// check of each saved version).
pub fn check_encrypted(key: &VaultKey, path: &Path) -> Result<u64> {
    let mut reader = open_encrypted(key, path)?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; COPY_BUF]);
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("{} is damaged", path.display()))?;
        if n == 0 {
            return Ok(total);
        }
        total += n as u64;
    }
}

/// Hashes a plain file's contents.
pub fn hash_plain(path: &Path) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut f = File::open(path).with_context(|| format!("can't read {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = zeroize::Zeroizing::new(vec![0u8; COPY_BUF]);
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("can't read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Buffer size for copying file contents.
pub const COPY_BUF: usize = 256 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_says_whether_the_vault_holds_a_folder_or_one_file() {
        let folder = parse_info(b"lockbox info 1\npath=C:\\Taxes\n").unwrap();
        assert_eq!(folder.path, PathBuf::from("C:\\Taxes"));
        assert!(!folder.is_file);
        let file = parse_info(b"lockbox info 1\nfile=C:\\Docs\\report.pdf\n").unwrap();
        assert_eq!(file.path, PathBuf::from("C:\\Docs\\report.pdf"));
        assert!(file.is_file);
        for bad in [
            &b"lockbox info 1\npath=C:\\Taxes"[..],
            b"lockbox info 1\nfile=\n",
            b"lockbox info 2\npath=C:\\Taxes\n",
            b"lockbox info 1\npath=a\nb\n",
            b"\xff",
        ] {
            assert_eq!(parse_info(bad), None);
        }
    }
}
