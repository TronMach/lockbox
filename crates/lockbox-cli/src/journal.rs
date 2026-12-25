//! The journal: what an unfinished lock or unlock has done so far.
//!
//! It lives at `<vault>/journal` only while a lock or unlock runs, and is
//! deleted when it finishes. Each record is a 4-byte little-endian length
//! and the record's text encrypted with `file::encrypt_bytes`, so the
//! journal shows no file names. Records are appended and flushed one at a
//! time. A record cut short by a crash is dropped when the journal is read
//! again, and the file is cut back to the last whole record.
//!
//! Records:
//!
//! - `lock <path>`: a lock of the folder at `<path>` started.
//! - `extract <path>`: an unlock into `<path>` started. Written after a
//!   `lock` record when an unfinished lock is rolled back.
//! - `file <relative path>`: that file is done for the operation started
//!   last. For a lock, its encrypted copy was verified and is in place, so
//!   the original may be deleted. For an unlock, the plain copy was
//!   verified and is in place, so the vault's copy may be deleted.
//! - `cleanup`: every file of an unlock is out; the vault is being deleted.
//!   Or every file of a folder's lock is in; the folder is being deleted.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use lockbox_core::{VaultKey, file};

use crate::fsutil::{self, crash_point};
use crate::vault::JOURNAL_FILE;

/// Longest record this build writes or reads.
const MAX_RECORD: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Lock(PathBuf),
    Extract(PathBuf),
    File(String),
    Cleanup,
}

impl Record {
    fn encode(&self) -> Result<String> {
        let path_str = |p: &Path| {
            p.to_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("path isn't valid Unicode: {}", p.display()))
        };
        Ok(match self {
            Record::Lock(p) => format!("lock\t{}", path_str(p)?),
            Record::Extract(p) => format!("extract\t{}", path_str(p)?),
            Record::File(rel) => format!("file\t{rel}"),
            Record::Cleanup => "cleanup\t".to_string(),
        })
    }

    fn decode(text: &str) -> Option<Self> {
        let (kind, value) = text.split_once('\t')?;
        Some(match kind {
            "lock" => Record::Lock(PathBuf::from(value)),
            "extract" => Record::Extract(PathBuf::from(value)),
            "file" => Record::File(value.to_string()),
            "cleanup" if value.is_empty() => Record::Cleanup,
            _ => return None,
        })
    }
}

/// The operation a journal describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// Locking the folder at this path.
    Lock(PathBuf),
    /// Unlocking into this path.
    Extract(PathBuf),
}

/// What the records say: the operation started last and its done files.
#[derive(Debug, Default)]
pub struct State {
    pub operation: Option<Operation>,
    pub done: HashSet<String>,
    /// The unlock has finished and the vault is being deleted, or every file
    /// is locked and the plain folder is being deleted.
    pub cleanup: bool,
}

impl State {
    fn apply(&mut self, record: &Record) {
        match record {
            Record::Lock(p) => {
                self.operation = Some(Operation::Lock(p.clone()));
                self.done.clear();
                self.cleanup = false;
            }
            Record::Extract(p) => {
                self.operation = Some(Operation::Extract(p.clone()));
                self.done.clear();
                self.cleanup = false;
            }
            Record::File(rel) => {
                self.done.insert(rel.clone());
            }
            Record::Cleanup => self.cleanup = true,
        }
    }
}

/// An open journal, ready to append to.
pub struct Journal {
    file: File,
    key: VaultKey,
    pub state: State,
}

/// Parses records from the journal's bytes. Returns them and the length of
/// the whole records; anything after that is a record cut short.
fn parse(key: &VaultKey, bytes: &[u8]) -> Result<(Vec<Record>, usize)> {
    let mut records = Vec::new();
    let mut pos = 0;
    while bytes.len() - pos >= 4 {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4 bytes")) as usize;
        // No record is empty: this is space a power cut left at the end of
        // the file before the record's bytes reached the disk, which reads
        // as zeros.
        if len == 0 {
            break;
        }
        let end = pos + 4 + len;
        if len > MAX_RECORD + 1024 {
            bail!("the vault's journal is damaged");
        }
        if end > bytes.len() {
            break;
        }
        let plain = match file::decrypt_bytes(key, &bytes[pos + 4..end]) {
            Ok(plain) => plain,
            // Only the last record can be cut short by a crash; damage
            // anywhere earlier means the journal can't be trusted.
            Err(_) if end == bytes.len() => break,
            Err(_) => bail!("the vault's journal is damaged"),
        };
        let record = std::str::from_utf8(&plain)
            .ok()
            .and_then(Record::decode)
            .ok_or_else(|| anyhow!("the vault's journal is damaged"))?;
        records.push(record);
        pos = end;
    }
    Ok((records, pos))
}

/// Reads the journal of the vault at `root`, if it has one.
pub fn read(root: &Path, key: &VaultKey) -> Result<Option<State>> {
    let path = root.join(JOURNAL_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("can't read {}", path.display())),
    };
    let (records, _) = parse(key, &bytes)?;
    let mut state = State::default();
    for r in &records {
        state.apply(r);
    }
    Ok(Some(state))
}

impl Journal {
    /// Opens the vault's journal, creating an empty one if there's none.
    pub fn open(root: &Path, key: &VaultKey) -> Result<Self> {
        let path = root.join(JOURNAL_FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("can't open {}", path.display()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let (records, good) = parse(key, &bytes)?;
        if good < bytes.len() {
            file.set_len(good as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(good as u64))?;
        let mut state = State::default();
        for r in &records {
            state.apply(r);
        }
        if bytes.is_empty() {
            fsutil::sync_dir(root)?;
        }
        Ok(Self {
            file,
            key: key.clone(),
            state,
        })
    }

    /// Appends a record and flushes it to disk.
    pub fn append(&mut self, record: Record) -> Result<()> {
        let text = record.encode()?;
        if text.len() > MAX_RECORD {
            bail!("path too long for the journal");
        }
        let encrypted = file::encrypt_bytes(&self.key, text.as_bytes())?;
        let mut buf = Vec::with_capacity(4 + encrypted.len());
        buf.extend_from_slice(&(encrypted.len() as u32).to_le_bytes());
        buf.extend_from_slice(&encrypted);
        self.file
            .write_all(&buf)
            .context("can't write the journal")?;
        self.file.sync_data().context("can't write the journal")?;
        self.state.apply(&record);
        crash_point();
        Ok(())
    }

    /// Deletes the journal: the operation is finished.
    pub fn finish(self, root: &Path) -> Result<()> {
        drop(self.file);
        fsutil::remove_file(&root.join(JOURNAL_FILE))?;
        fsutil::sync_dir(root)?;
        crash_point();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_survive_reopening_and_a_torn_tail_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut j = Journal::open(dir.path(), &key).unwrap();
        j.append(Record::Lock(PathBuf::from("/a/b"))).unwrap();
        j.append(Record::File("x/y.txt".into())).unwrap();
        drop(j);

        // A crash midway through writing a third record.
        let path = dir.path().join(JOURNAL_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        let whole = bytes.len();
        bytes.extend_from_slice(&[200, 0, 0, 0, 1, 2, 3]);
        std::fs::write(&path, &bytes).unwrap();

        let state = read(dir.path(), &key).unwrap().unwrap();
        assert_eq!(
            state.operation,
            Some(Operation::Lock(PathBuf::from("/a/b")))
        );
        assert!(state.done.contains("x/y.txt"));

        let mut j = Journal::open(dir.path(), &key).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, whole);
        j.append(Record::Extract(PathBuf::from("/a/b"))).unwrap();
        drop(j);
        let state = read(dir.path(), &key).unwrap().unwrap();
        assert_eq!(
            state.operation,
            Some(Operation::Extract(PathBuf::from("/a/b")))
        );
        assert!(state.done.is_empty());
    }

    /// After a power cut a file can have its new length but not its new
    /// bytes: the last record then reads as zeros.
    #[test]
    fn a_tail_of_zeros_is_dropped() {
        for zeros in [1, 4, 5, 90] {
            let dir = tempfile::tempdir().unwrap();
            let key = VaultKey::generate().unwrap();
            let mut j = Journal::open(dir.path(), &key).unwrap();
            j.append(Record::Lock(PathBuf::from("/a"))).unwrap();
            j.append(Record::File("f".into())).unwrap();
            drop(j);
            let path = dir.path().join(JOURNAL_FILE);
            let mut bytes = std::fs::read(&path).unwrap();
            let whole = bytes.len() as u64;
            bytes.resize(bytes.len() + zeros, 0);
            std::fs::write(&path, &bytes).unwrap();

            let state = read(dir.path(), &key).unwrap().unwrap();
            assert!(state.done.contains("f"), "{zeros} zeros");
            let j = Journal::open(dir.path(), &key).unwrap();
            assert!(j.state.done.contains("f"), "{zeros} zeros");
            assert_eq!(std::fs::metadata(&path).unwrap().len(), whole);
        }
    }

    #[test]
    fn damage_before_the_end_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut j = Journal::open(dir.path(), &key).unwrap();
        j.append(Record::Lock(PathBuf::from("/a"))).unwrap();
        j.append(Record::File("f".into())).unwrap();
        drop(j);
        let path = dir.path().join(JOURNAL_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[10] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert!(read(dir.path(), &key).is_err());
    }

    #[test]
    fn another_vaults_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut j = Journal::open(dir.path(), &key).unwrap();
        j.append(Record::Lock(PathBuf::from("/a"))).unwrap();
        j.append(Record::File("f".into())).unwrap();
        drop(j);
        let other = VaultKey::generate().unwrap();
        assert!(read(dir.path(), &other).is_err());
    }
}
