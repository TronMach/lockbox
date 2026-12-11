//! A file being changed: the new version, written beside the old one and
//! swapped in whole when it's saved.
//!
//! A draft is a `<entry>.<random>.tmp` file in the same vault folder as the
//! entry it will replace, encrypted under a new random file ID. Changed
//! chunks are encrypted into it at their final positions as they're
//! written; unchanged chunks are still read from the old version. Saving
//! ([`Draft::commit`]) encrypts every chunk that isn't in its final form yet
//! (the unchanged ones, and the last chunk, which carries the "last" mark),
//! cuts the file to its exact length, flushes it, checks that the whole of
//! it decrypts, and renames it over the old version with write-through. So
//! after a crash the entry is the old version or the new one, never a mix,
//! and a leftover `*.tmp` is ignored by every reader.
//!
//! A new file ID per saved version means chunks from an old version can't
//! be spliced into a new one: they'd fail authentication.
//!
//! The one chunk being written is kept in memory and encrypted when writing
//! moves to another chunk, so a program writing small pieces in order
//! doesn't re-encrypt a chunk per piece. Nothing plain ever goes to disk.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lockbox_core::VaultKey;
use lockbox_core::file::{
    CHUNK_SIZE, ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN, FileCipher, FileHeader, encrypted_len,
};
use lockbox_vault::fsutil;
use lockbox_vault::vault::TMP_SUFFIX;
use zeroize::Zeroizing;

use crate::fs::{FsError, OpenFile};

const CHUNK: u64 = CHUNK_SIZE as u64;

/// How many chunks a file of `size` bytes has (an empty file has one).
fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK).max(1)
}

/// The plain length of chunk `index` in a file of `size` bytes.
fn chunk_len(index: u64, size: u64) -> usize {
    let start = index * CHUNK;
    if start >= size {
        0
    } else {
        (size - start).min(CHUNK) as usize
    }
}

/// Where chunk `index` starts in an encrypted file.
fn slot(index: u64) -> u64 {
    FILE_HEADER_LEN as u64 + index * ENCRYPTED_CHUNK_SIZE as u64
}

fn damaged(e: impl std::fmt::Display) -> FsError {
    FsError::Damaged(e.to_string())
}

/// A new version of a file, being written.
pub struct Draft {
    tmp_path: PathBuf,
    file: File,
    cipher: FileCipher,
    /// The saved version, for chunks that haven't changed.
    source: Option<OpenFile>,
    /// Bytes of the saved version still in use: past this (after a cut),
    /// the file reads as zeros unless written again.
    source_len: u64,
    size: u64,
    /// Chunks encrypted into the draft so far: plain length and whether it
    /// was sealed with the "last" mark. While writing, a chunk shorter than
    /// [`CHUNK_SIZE`] is sealed as last and a full one isn't; saving fixes
    /// whichever is wrong for the final size.
    stored: HashMap<u64, (usize, bool)>,
    /// The chunk being written, not yet encrypted.
    dirty: Option<(u64, Zeroizing<Vec<u8>>)>,
    /// When it was last written.
    pub written: SystemTime,
    /// A modified time a program set, applied when it's saved.
    pub set_modified: Option<SystemTime>,
}

impl Draft {
    /// Starts a new version of the entry at `target`, whose saved contents
    /// are `source` (`None` for a new or emptied file) of `size` bytes.
    pub fn new(
        key: &VaultKey,
        target: &Path,
        source: Option<OpenFile>,
        size: u64,
    ) -> Result<Self, FsError> {
        let header = FileHeader::generate().map_err(damaged)?;
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|e| FsError::Io(io::Error::other(e.to_string())))?;
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let tmp_path = fsutil::with_suffix(target, &format!(".{hex}{TMP_SUFFIX}"));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&header.to_bytes())?;
        let source_len = if source.is_some() { size } else { 0 };
        Ok(Self {
            tmp_path,
            file,
            cipher: FileCipher::new(key, &header),
            source,
            source_len,
            size,
            stored: HashMap::new(),
            dirty: None,
            written: SystemTime::now(),
            set_modified: None,
        })
    }

    /// The plain size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Reads chunk `index` as it is now, from the draft or the saved
    /// version, cut or padded with zeros to its length at the current size.
    fn load(&mut self, index: u64) -> Result<Zeroizing<Vec<u8>>, FsError> {
        let want = chunk_len(index, self.size);
        let mut buf = if let Some(&(len, last)) = self.stored.get(&index) {
            let mut encrypted = vec![0u8; len + lockbox_core::file::CHUNK_OVERHEAD];
            self.file.seek(SeekFrom::Start(slot(index)))?;
            self.file.read_exact(&mut encrypted)?;
            self.cipher
                .decrypt_chunk(index, last, &encrypted)
                .map_err(|_| {
                    FsError::Damaged(format!(
                        "chunk {index} of the unsaved copy {} failed authentication",
                        self.tmp_path.display()
                    ))
                })?
        } else if index * CHUNK < self.source_len {
            let len = (self.source_len - index * CHUNK).min(CHUNK) as usize;
            let mut plain = Zeroizing::new(vec![0u8; len]);
            let source = self
                .source
                .as_ref()
                .ok_or_else(|| FsError::Damaged("the saved version is gone".into()))?;
            let n = source.read_at(index * CHUNK, &mut plain)?;
            if n != len {
                return Err(FsError::Damaged(
                    "the saved version is shorter than expected".into(),
                ));
            }
            plain
        } else {
            Zeroizing::new(Vec::new())
        };
        buf.truncate(want);
        buf.resize(want, 0);
        Ok(buf)
    }

    /// Encrypts the chunk being written into the draft.
    fn flush_dirty(&mut self) -> Result<(), FsError> {
        if let Some((index, plain)) = self.dirty.take() {
            self.store(index, &plain, plain.len() < CHUNK_SIZE)?;
        }
        Ok(())
    }

    fn store(&mut self, index: u64, plain: &[u8], last: bool) -> Result<(), FsError> {
        let encrypted = self
            .cipher
            .encrypt_chunk(index, last, plain)
            .map_err(damaged)?;
        self.file.seek(SeekFrom::Start(slot(index)))?;
        self.file.write_all(&encrypted)?;
        self.stored.insert(index, (plain.len(), last));
        Ok(())
    }

    /// The chunk at `index`, in memory, to change.
    fn chunk_mut(&mut self, index: u64) -> Result<&mut Zeroizing<Vec<u8>>, FsError> {
        if self.dirty.as_ref().is_some_and(|(i, _)| *i != index) {
            self.flush_dirty()?;
        }
        if self.dirty.is_none() {
            let plain = self.load(index)?;
            self.dirty = Some((index, plain));
        }
        let want = chunk_len(index, self.size);
        let (_, plain) = self.dirty.as_mut().expect("just filled");
        plain.resize(want, 0);
        Ok(plain)
    }

    /// Reads plain bytes at `offset`; fewer than asked only at the end.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        let mut done = 0;
        while done < want {
            let pos = offset + done as u64;
            let index = pos / CHUNK;
            let within = (pos % CHUNK) as usize;
            let n = match &self.dirty {
                Some((i, plain)) if *i == index => {
                    let n = plain.len().saturating_sub(within).min(want - done);
                    buf[done..done + n].copy_from_slice(&plain[within..within + n]);
                    n
                }
                _ => {
                    let plain = self.load(index)?;
                    let n = plain.len().saturating_sub(within).min(want - done);
                    buf[done..done + n].copy_from_slice(&plain[within..within + n]);
                    n
                }
            };
            if n == 0 {
                return Err(FsError::Damaged("a chunk is shorter than expected".into()));
            }
            done += n;
        }
        Ok(done)
    }

    /// Writes `data` at `offset`, growing the file if it ends past the end
    /// (any gap reads as zeros).
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), FsError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| FsError::Io(io::Error::other("write past the largest file size")))?;
        if end > self.size {
            self.set_size(end)?;
        }
        let mut done = 0;
        while done < data.len() {
            let pos = offset + done as u64;
            let index = pos / CHUNK;
            let within = (pos % CHUNK) as usize;
            let plain = self.chunk_mut(index)?;
            let n = (plain.len() - within).min(data.len() - done);
            plain[within..within + n].copy_from_slice(&data[done..done + n]);
            done += n;
        }
        self.written = SystemTime::now();
        Ok(())
    }

    /// Makes the file `new` bytes long: cut, or extended with zeros.
    pub fn set_size(&mut self, new: u64) -> Result<(), FsError> {
        if new < self.size {
            self.source_len = self.source_len.min(new);
            self.stored.retain(|&i, _| i * CHUNK < new);
            if self.dirty.as_ref().is_some_and(|(i, _)| *i * CHUNK >= new) {
                self.dirty = None;
            }
            // A chunk the new end falls inside keeps only what's before it,
            // so growing the file again shows zeros, not the old bytes.
            let partial = new / CHUNK;
            if !new.is_multiple_of(CHUNK)
                && self.dirty.as_ref().is_none_or(|(i, _)| *i != partial)
                && self.stored.contains_key(&partial)
            {
                self.flush_dirty()?;
                self.size = new;
                let plain = self.load(partial)?;
                self.dirty = Some((partial, plain));
            }
        }
        self.size = new;
        let size = self.size;
        if let Some((i, plain)) = self.dirty.as_mut() {
            plain.resize(chunk_len(*i, size), 0);
        }
        self.written = SystemTime::now();
        Ok(())
    }

    /// Saves the draft over `target`: see the module comment. On success
    /// the draft is gone and the saved file's plain size and modified time
    /// are returned. On failure nothing replaced `target`, and the draft
    /// can be saved again.
    pub fn commit(&mut self, key: &VaultKey, target: &Path) -> Result<(u64, SystemTime), FsError> {
        self.flush_dirty()?;
        let count = chunk_count(self.size);
        let todo: Vec<u64> = (0..count)
            .filter(|&index| {
                let want = chunk_len(index, self.size);
                let last = index + 1 == count;
                self.stored.get(&index) != Some(&(want, last))
            })
            .collect();
        for batch in todo.chunks(BATCH_CHUNKS) {
            self.encrypt_batch(batch, count)?;
        }
        self.file.set_len(encrypted_len(self.size))?;
        if let Some(t) = self.set_modified {
            self.file.set_modified(t)?;
        }
        self.file.sync_all()?;

        // Never replace a good file with one that doesn't read back.
        let len = check_read_back(key, &self.tmp_path)
            .map_err(|e| FsError::Damaged(format!("the new version doesn't read back: {e}")))?;
        if len != self.size {
            return Err(FsError::Damaged(
                "the new version has the wrong length".into(),
            ));
        }

        // Windows can't replace a file that's open, so let the old version
        // go first; it's opened again if the rename fails.
        let source = self.source.take();
        drop(source);
        if let Err(e) = fsutil::replace(&self.tmp_path, target) {
            if self.source_len > 0 {
                self.source = Some(OpenFile::open(key, target)?);
            }
            return Err(e.into());
        }
        let modified = std::fs::metadata(target)
            .and_then(|m| m.modified())
            .unwrap_or_else(|_| SystemTime::now());
        Ok((self.size, self.set_modified.unwrap_or(modified)))
    }

    /// Brings the chunks in `batch` (ascending) into their final form:
    /// reads them one by one, decrypts and encrypts them on several
    /// threads at once, then writes them in order.
    fn encrypt_batch(&mut self, batch: &[u64], count: u64) -> Result<(), FsError> {
        // What each chunk starts from, read serially (one file handle).
        enum From {
            Draft(Vec<u8>, bool),
            Source(Vec<u8>, bool, usize),
            Zeros,
        }
        let mut inputs = Vec::with_capacity(batch.len());
        for &index in batch {
            let from = if let Some(&(len, last)) = self.stored.get(&index) {
                let mut encrypted = vec![0u8; len + lockbox_core::file::CHUNK_OVERHEAD];
                self.file.seek(SeekFrom::Start(slot(index)))?;
                self.file.read_exact(&mut encrypted)?;
                From::Draft(encrypted, last)
            } else if index * CHUNK < self.source_len {
                let len = (self.source_len - index * CHUNK).min(CHUNK) as usize;
                let source = self
                    .source
                    .as_ref()
                    .ok_or_else(|| FsError::Damaged("the saved version is gone".into()))?;
                let (encrypted, last) = source.read_raw_chunk(index)?;
                From::Source(encrypted, last, len)
            } else {
                From::Zeros
            };
            inputs.push((index, from));
        }

        let size = self.size;
        let cipher = &self.cipher;
        let source = self.source.as_ref();
        let tmp_path = &self.tmp_path;
        let work = |(index, from): &(u64, From)| -> Result<Vec<u8>, FsError> {
            let index = *index;
            let mut plain = match from {
                From::Draft(encrypted, last) => {
                    cipher.decrypt_chunk(index, *last, encrypted).map_err(|_| {
                        FsError::Damaged(format!(
                            "chunk {index} of the unsaved copy {} failed authentication",
                            tmp_path.display()
                        ))
                    })?
                }
                From::Source(encrypted, last, len) => {
                    let source = source
                        .ok_or_else(|| FsError::Damaged("the saved version is gone".into()))?;
                    let mut plain = source.decrypt_raw_chunk(index, *last, encrypted)?;
                    if plain.len() < *len {
                        return Err(FsError::Damaged(
                            "the saved version is shorter than expected".into(),
                        ));
                    }
                    plain.truncate(*len);
                    plain
                }
                From::Zeros => Zeroizing::new(Vec::new()),
            };
            let want = chunk_len(index, size);
            plain.truncate(want);
            plain.resize(want, 0);
            cipher
                .encrypt_chunk(index, index + 1 == count, &plain)
                .map_err(damaged)
        };
        let outputs = in_parallel(&inputs, work)?;

        for ((index, _), encrypted) in inputs.iter().zip(outputs) {
            self.file.seek(SeekFrom::Start(slot(*index)))?;
            self.file.write_all(&encrypted)?;
            self.stored
                .insert(*index, (chunk_len(*index, size), *index + 1 == count));
        }
        Ok(())
    }

    /// Throws the draft away.
    pub fn discard(self) {
        let Self { file, tmp_path, .. } = self;
        drop(file);
        let _ = std::fs::remove_file(tmp_path);
    }
}

/// Chunks re-encrypted or checked per round when saving: 4 MiB.
const BATCH_CHUNKS: usize = 64;

/// Runs `work` on every item on up to 8 threads, keeping the order of the
/// results. The first error wins.
fn in_parallel<T: Sync, R: Send>(
    items: &[T],
    work: impl Fn(&T) -> Result<R, FsError> + Sync,
) -> Result<Vec<R>, FsError> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 8)
        .min(items.len().max(1));
    if threads <= 1 {
        return items.iter().map(&work).collect();
    }
    let per = items.len().div_ceil(threads);
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(per)
            .map(|part| {
                let work = &work;
                scope.spawn(move || part.iter().map(work).collect::<Result<Vec<R>, FsError>>())
            })
            .collect();
        let mut out = Vec::with_capacity(items.len());
        for handle in handles {
            let part = handle
                .join()
                .map_err(|_| FsError::Damaged("a thread saving the file stopped".into()))??;
            out.extend(part);
        }
        Ok(out)
    })
}

/// Reads the saved draft back from disk and decrypts every chunk, several
/// at a time; returns its plain length. Same check as
/// `lockbox_vault::vault::check_encrypted`, only spread over threads.
fn check_read_back(key: &VaultKey, path: &Path) -> Result<u64, FsError> {
    let mut file = File::open(path)?;
    let encrypted = file.metadata()?.len();
    let size = lockbox_core::file::plain_len(encrypted)
        .ok_or_else(|| FsError::Damaged("it has an impossible length".into()))?;
    let mut header = [0u8; FILE_HEADER_LEN];
    file.read_exact(&mut header)?;
    let header = FileHeader::from_bytes(&header).map_err(damaged)?;
    let cipher = FileCipher::new(key, &header);
    let count = chunk_count(size);
    let mut index = 0;
    while index < count {
        let end = (index + BATCH_CHUNKS as u64).min(count);
        let mut raw = Vec::with_capacity((end - index) as usize);
        for i in index..end {
            let mut buf = vec![0u8; chunk_len(i, size) + lockbox_core::file::CHUNK_OVERHEAD];
            file.read_exact(&mut buf)?;
            raw.push((i, buf));
        }
        in_parallel(&raw, |(i, buf)| {
            cipher
                .decrypt_chunk(*i, *i + 1 == count, buf)
                .map(|_| ())
                .map_err(|_| FsError::Damaged(format!("chunk {i} failed authentication")))
        })?;
        index = end;
    }
    Ok(size)
}
