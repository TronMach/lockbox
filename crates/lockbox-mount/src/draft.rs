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
//!
//! **Big files are saved in place.** A file that is updatable (see
//! `lockbox_vault::updates`) keeps its file ID, and its draft is a scratch
//! file in the vault's `t` folder holding only the chunks that changed,
//! packed one after another. Saving encrypts the changed chunks in their
//! final form, reads them back, adds the list of them and the new chunk
//! table, flushes it, and renames it to the file's redo log: from then on
//! the new version is the saved one. The chunks are then written over the
//! old ones and the table replaced ([`lockbox_vault::updates::apply`]). A
//! save of a 1 GB file that changed one chunk writes about 64 KiB twice,
//! instead of a whole new gigabyte.
//!
//! A file that isn't updatable yet becomes one when a draft of it starts at
//! [`lockbox_vault::updates::UPDATABLE_FROM`] bytes or more: that save is a
//! whole new copy, as above, with an updatable header and a table.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lockbox_core::VaultKey;
use lockbox_core::file::{
    CHUNK_OVERHEAD, CHUNK_SIZE, ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN, FileCipher, FileHeader,
    TAG_LEN, encrypted_len, tag_of,
};
use lockbox_core::table::ChunkTable;
use lockbox_vault::fsutil;
use lockbox_vault::updates::{self, RedoChunk};
use lockbox_vault::vault::TMP_SUFFIX;
use zeroize::Zeroizing;

use crate::fs::{FsError, OpenFile};

const CHUNK: u64 = CHUNK_SIZE as u64;

use lockbox_core::file::chunk_count;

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

thread_local! {
    /// For tests: writing to a draft's file fails on this thread, as on a
    /// full disk, after this many more writes.
    pub static FAIL_WRITES: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Where a draft keeps its chunks.
enum Layout {
    /// A whole new file beside the entry, chunks at their final places.
    Whole,
    /// Only changed chunks, packed in a scratch file, for an updatable file.
    InPlace {
        /// The saved version's size and chunk tags.
        saved_size: u64,
        saved_tags: Vec<[u8; TAG_LEN]>,
        /// Where each stored chunk is in the scratch file.
        places: HashMap<u64, u64>,
        /// The end of the space given out so far.
        next: u64,
    },
}

/// What a save did.
pub struct Saved {
    /// The plain size.
    pub size: u64,
    /// The modified time.
    pub modified: SystemTime,
    /// A problem that didn't stop the save (it will be finished later).
    pub note: Option<String>,
}

thread_local! {
    /// For tests: setting a file's modified time fails on this thread.
    pub static FAIL_TIMES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Gives a saved file the modified time a program set. Not worth failing a
/// save over: FAT and exFAT drives refuse a time before 1980, and another
/// program can hold the file for a moment. Returns what to report.
fn set_time(file: io::Result<&File>, time: Option<SystemTime>) -> Option<String> {
    let time = time?;
    let set = if FAIL_TIMES.get() {
        Err(io::ErrorKind::InvalidInput.into())
    } else {
        file.and_then(|f| f.set_modified(time))
    };
    set.err()
        .map(|e| format!("saved, but its modified time couldn't be kept: {e}"))
}

/// A new version of a file, being written.
pub struct Draft {
    tmp_path: PathBuf,
    file: Option<File>,
    header: FileHeader,
    layout: Layout,
    /// A whole-copy draft of a file that isn't updatable becomes one when
    /// it grows to this size.
    updatable_from: u64,
    cipher: FileCipher,
    /// After a switch to an updatable header: the cipher before it, and the
    /// chunks still stored under it. Saving re-encrypts those.
    before_switch: Option<(FileCipher, HashSet<u64>)>,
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
    /// Starts a new version of the entry at `target` in the vault at `root`,
    /// whose saved contents are `source` (`None` for a new or emptied file)
    /// of `size` bytes. A file that isn't updatable becomes one if `size`
    /// is at least `updatable_from`.
    pub fn new(
        key: &VaultKey,
        root: &Path,
        target: &Path,
        source: Option<OpenFile>,
        size: u64,
        updatable_from: u64,
    ) -> Result<Self, FsError> {
        let in_place = source.as_ref().and_then(|s| s.table().cloned());
        let (header, layout, tmp_path, file) = if let Some(table) = in_place {
            let header = *source.as_ref().expect("has a table").header();
            let tmp_path = updates::new_scratch_path(root, &header.file_id).map_err(io_err)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            let layout = Layout::InPlace {
                saved_size: size,
                saved_tags: table.tags,
                places: HashMap::new(),
                next: 0,
            };
            (header, layout, tmp_path, file)
        } else {
            let header = if size >= updatable_from {
                FileHeader::generate_updatable()
            } else {
                FileHeader::generate()
            }
            .map_err(damaged)?;
            let mut random = [0u8; 8];
            getrandom::fill(&mut random)
                .map_err(|e| FsError::Io(io::Error::other(e.to_string())))?;
            let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let tmp_path = fsutil::with_suffix(target, &format!(".{hex}{TMP_SUFFIX}"));
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&header.to_bytes())?;
            (header, Layout::Whole, tmp_path, file)
        };
        let source_len = if source.is_some() { size } else { 0 };
        Ok(Self {
            tmp_path,
            file: Some(file),
            cipher: FileCipher::new(key, &header),
            before_switch: None,
            header,
            layout,
            updatable_from,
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

    fn file(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("this draft was already saved"))
    }

    /// The cipher stored chunk `index` is encrypted with.
    fn cipher_of(&self, index: u64) -> &FileCipher {
        match &self.before_switch {
            Some((old, chunks)) if chunks.contains(&index) => old,
            _ => &self.cipher,
        }
    }

    /// Notes that chunk `index` is now stored in the draft file.
    fn set_stored(&mut self, index: u64, len: usize, last: bool) {
        self.stored.insert(index, (len, last));
        if let Some((_, chunks)) = &mut self.before_switch {
            chunks.remove(&index);
        }
    }

    /// Where stored chunk `index` is in the draft file.
    fn place_of(&self, index: u64) -> u64 {
        match &self.layout {
            Layout::Whole => slot(index),
            Layout::InPlace { places, .. } => places[&index],
        }
    }

    /// Where chunk `index` goes in the draft file, giving it a place if it
    /// has none yet.
    fn place_for(&mut self, index: u64) -> u64 {
        match &mut self.layout {
            Layout::Whole => slot(index),
            Layout::InPlace { places, next, .. } => *places.entry(index).or_insert_with(|| {
                let at = *next;
                *next += ENCRYPTED_CHUNK_SIZE as u64;
                at
            }),
        }
    }

    /// Reads chunk `index` as it is now, from the draft or the saved
    /// version, cut or padded with zeros to its length at the current size.
    fn load(&mut self, index: u64) -> Result<Zeroizing<Vec<u8>>, FsError> {
        let want = chunk_len(index, self.size);
        let mut buf = if let Some(&(len, last)) = self.stored.get(&index) {
            let mut encrypted = vec![0u8; len + CHUNK_OVERHEAD];
            let at = self.place_of(index);
            let file = self.file()?;
            file.seek(SeekFrom::Start(at))?;
            file.read_exact(&mut encrypted)?;
            self.cipher_of(index)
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

    /// Encrypts the chunk being written into the draft. If that fails (a
    /// full disk), the chunk stays in memory: the program was told it's
    /// written, and nothing else has it.
    fn flush_dirty(&mut self) -> Result<(), FsError> {
        if let Some((index, plain)) = self.dirty.take()
            && let Err(e) = self.store(index, &plain, plain.len() < CHUNK_SIZE)
        {
            self.dirty = Some((index, plain));
            return Err(e);
        }
        Ok(())
    }

    fn store(&mut self, index: u64, plain: &[u8], last: bool) -> Result<(), FsError> {
        let encrypted = self
            .cipher
            .encrypt_chunk(index, last, plain)
            .map_err(damaged)?;
        self.put(index, &encrypted)?;
        self.set_stored(index, plain.len(), last);
        Ok(())
    }

    /// Writes encrypted chunk `index` to its place in the draft file.
    fn put(&mut self, index: u64, encrypted: &[u8]) -> Result<(), FsError> {
        match FAIL_WRITES.get() {
            Some(0) => return Err(FsError::Io(io::ErrorKind::StorageFull.into())),
            Some(n) => FAIL_WRITES.set(Some(n - 1)),
            None => {}
        }
        let at = self.place_for(index);
        let file = self.file()?;
        file.seek(SeekFrom::Start(at))?;
        file.write_all(encrypted)?;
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
        let before = self.size;
        if end > before {
            self.set_size(end)?;
        }
        if let Err(e) = self.write_chunks(offset, data) {
            // The program is told the write failed, so the file mustn't
            // keep the room made for it, which would read as zeros.
            if end > before {
                self.size = before;
                self.stored.retain(|&i, _| i * CHUNK < before);
                self.dirty = self.dirty.take().filter(|(i, _)| i * CHUNK < before);
                if let Some((i, plain)) = self.dirty.as_mut() {
                    plain.resize(chunk_len(*i, before), 0);
                }
                // A chunk already stored longer than that would show the
                // failed write's bytes if the file grew again.
                let partial = before / CHUNK;
                if self.dirty.is_none()
                    && self
                        .stored
                        .get(&partial)
                        .is_some_and(|&(len, _)| len > chunk_len(partial, before))
                {
                    self.dirty = self.load(partial).ok().map(|plain| (partial, plain));
                }
            }
            return Err(e);
        }
        self.written = SystemTime::now();
        Ok(())
    }

    fn write_chunks(&mut self, offset: u64, data: &[u8]) -> Result<(), FsError> {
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
        Ok(())
    }

    /// Makes the file `new` bytes long: cut, or extended with zeros.
    pub fn set_size(&mut self, new: u64) -> Result<(), FsError> {
        if new < self.size {
            // What can fail goes first, so a cut that fails cuts nothing.
            // A chunk the new end falls inside keeps only what's before it,
            // so growing the file again shows zeros, not the old bytes.
            let partial = new / CHUNK;
            let mut cut = None;
            if !new.is_multiple_of(CHUNK)
                && self.dirty.as_ref().is_none_or(|(i, _)| *i != partial)
                && self.stored.contains_key(&partial)
            {
                if self.dirty.as_ref().is_some_and(|(i, _)| *i < partial) {
                    self.flush_dirty()?;
                }
                cut = Some((partial, self.load(partial)?));
            }
            self.source_len = self.source_len.min(new);
            self.stored.retain(|&i, _| i * CHUNK < new);
            if self.dirty.as_ref().is_some_and(|(i, _)| *i * CHUNK >= new) {
                self.dirty = None;
            }
            if cut.is_some() {
                self.dirty = cut;
            }
        }
        self.size = new;
        let size = self.size;
        if let Some((i, plain)) = self.dirty.as_mut() {
            plain.resize(chunk_len(*i, size), 0);
        }
        if matches!(self.layout, Layout::Whole)
            && !self.header.updatable
            && size >= self.updatable_from
        {
            self.become_updatable()?;
        }
        self.written = SystemTime::now();
        Ok(())
    }

    /// Switches a whole-copy draft to an updatable header, as a new file
    /// written in one go grows big. Nothing is written yet, so it can't stop
    /// halfway: saving re-encrypts the chunks stored so far (less than the
    /// size it switches at) and writes the new header.
    fn become_updatable(&mut self) -> Result<(), FsError> {
        // The same file id, so the same key; the version in each chunk's
        // associated data keeps the two headers' chunks apart.
        let header = FileHeader {
            file_id: self.header.file_id,
            updatable: true,
        };
        let cipher = self.cipher.for_header(&header).map_err(damaged)?;
        let old = std::mem::replace(&mut self.cipher, cipher);
        self.before_switch = Some((old, self.stored.keys().copied().collect()));
        self.header = header;
        Ok(())
    }

    /// Saves the draft over `target`, the entry in the vault at `root`: see
    /// the module comment. On success the draft is spent. On failure before
    /// the new version was committed, nothing changed and the draft can be
    /// saved again. `apply` false stops a save in place right after its
    /// commit (for tests: the state a crash would leave).
    pub fn commit(
        &mut self,
        key: &VaultKey,
        root: &Path,
        target: &Path,
        apply: bool,
    ) -> Result<Saved, FsError> {
        self.flush_dirty()?;
        match self.layout {
            Layout::Whole => self.commit_whole(key, root, target),
            Layout::InPlace { .. } => self.commit_in_place(key, root, target, apply),
        }
    }

    /// Chunks of the final version not in their final form in the draft.
    fn not_final(&self, chunks: impl Iterator<Item = u64>, count: u64) -> Vec<u64> {
        chunks
            .filter(|&index| {
                let want = chunk_len(index, self.size);
                let last = index + 1 == count;
                let old = self.before_switch.as_ref();
                self.stored.get(&index) != Some(&(want, last))
                    || old.is_some_and(|(_, chunks)| chunks.contains(&index))
            })
            .collect()
    }

    fn commit_whole(
        &mut self,
        key: &VaultKey,
        root: &Path,
        target: &Path,
    ) -> Result<Saved, FsError> {
        let count = chunk_count(self.size);
        let todo = self.not_final(0..count, count);
        for batch in todo.chunks(BATCH_CHUNKS) {
            self.encrypt_batch(batch, count)?;
        }
        let size = self.size;
        let set_modified = self.set_modified;
        let header = self.header.to_bytes();
        let file = self.file()?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header)?;
        file.set_len(encrypted_len(size))?;
        let note = set_time(Ok(file), set_modified);
        file.sync_all()?;

        // Never replace a good file with one that doesn't read back.
        let (len, tags) = check_read_back(key, &self.tmp_path)
            .map_err(|e| FsError::Damaged(format!("the new version doesn't read back: {e}")))?;
        if len != self.size {
            return Err(FsError::Damaged(
                "the new version has the wrong length".into(),
            ));
        }
        // An updatable file's table goes first: the file is never there
        // without it.
        if self.header.updatable {
            let table = ChunkTable {
                file_id: self.header.file_id,
                size: self.size,
                tags,
            };
            updates::write_table(root, key, &table).map_err(io_err)?;
        }

        // Windows can't replace a file that's open, so let the old version
        // go first; it's opened again if the rename fails.
        let source = self.source.take();
        drop(source);
        if let Err(e) = fsutil::replace(&self.tmp_path, target) {
            if self.source_len > 0 {
                self.source = Some(OpenFile::open(key, root, target)?);
            }
            return Err(e.into());
        }
        let modified = std::fs::metadata(target)
            .and_then(|m| m.modified())
            .unwrap_or_else(|_| SystemTime::now());
        Ok(Saved {
            size: self.size,
            modified: self.set_modified.unwrap_or(modified),
            note,
        })
    }

    fn commit_in_place(
        &mut self,
        key: &VaultKey,
        root: &Path,
        target: &Path,
        apply: bool,
    ) -> Result<Saved, FsError> {
        let (saved_size, saved_tags) = match &self.layout {
            Layout::InPlace {
                saved_size,
                saved_tags,
                ..
            } => (*saved_size, saved_tags.clone()),
            Layout::Whole => unreachable!("only called in place"),
        };
        let size = self.size;
        let count = chunk_count(size);
        let saved_count = chunk_count(saved_size);
        // A chunk can stay as it is on disk if it wasn't written, has the
        // same length and "last" mark, and all of it is still the saved
        // version's (not cut away and grown back as zeros).
        let unchanged = |index: u64| {
            let len = chunk_len(index, size);
            !self.stored.contains_key(&index)
                && index < saved_count
                && len == chunk_len(index, saved_size)
                && (index + 1 == count) == (index + 1 == saved_count)
                && index * CHUNK + len as u64 <= self.source_len
        };
        let changed: Vec<u64> = (0..count).filter(|&i| !unchanged(i)).collect();
        let mut tags: Vec<[u8; TAG_LEN]> = (0..count)
            .map(|i| saved_tags.get(i as usize).copied().unwrap_or([0; TAG_LEN]))
            .collect();
        let todo = self.not_final(changed.iter().copied(), count);
        for batch in todo.chunks(BATCH_CHUNKS) {
            self.encrypt_batch(batch, count)?;
        }

        // Read the changed chunks back before they count.
        let list: Vec<RedoChunk> = changed
            .iter()
            .map(|&index| RedoChunk {
                index,
                pos: self.place_of(index),
                len: (chunk_len(index, size) + CHUNK_OVERHEAD) as u32,
            })
            .collect();
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("this draft was already saved"))?;
        file.sync_all()?;
        let checked = check_chunks(&self.cipher, file, &list, count)
            .map_err(|e| FsError::Damaged(format!("the changes don't read back: {e}")))?;
        for (c, tag) in list.iter().zip(checked) {
            tags[c.index as usize] = tag;
        }
        let table = ChunkTable {
            file_id: self.header.file_id,
            size,
            tags,
        };

        // The redo log: the chunks, then which is where and the new table.
        let entry = updates::path_in_vault(root, target).map_err(io_err)?;
        let trailer = updates::redo_trailer(&entry, &table.seal(key), &list);
        let Layout::InPlace { next, .. } = self.layout else {
            unreachable!()
        };
        let file = self.file()?;
        file.seek(SeekFrom::Start(next))?;
        file.write_all(&trailer)?;
        file.set_len(next + trailer.len() as u64)?;
        file.sync_all()?;
        // Committed once renamed: the scratch file is the redo log now.
        let redo = updates::redo_path(root, &self.header.file_id);
        if let Err(e) = fsutil::replace(&self.tmp_path, &redo) {
            // Not committed: the draft is as it was and can be saved again.
            return Err(e.into());
        }
        self.file = None;
        lockbox_vault::fsutil::crash_point();
        // The saved version's handle isn't needed any more, and on Windows
        // it's best closed before the file is written.
        self.source = None;

        let note = if apply {
            match updates::apply(root, key, Some(target), &redo) {
                // Committed: nothing from here on may fail the save.
                Ok(()) => self.set_modified.and_then(|t| {
                    let file = OpenOptions::new().write(true).open(target);
                    set_time(file.as_ref().map_err(|e| e.kind().into()), Some(t))
                }),
                // Saved all the same: the next read of the file finishes it.
                Err(e) => Some(format!("saved, but not finished writing yet: {e:#}")),
            }
        } else {
            Some("stopped after the commit".into())
        };
        let modified = std::fs::metadata(target)
            .and_then(|m| m.modified())
            .unwrap_or_else(|_| SystemTime::now());
        Ok(Saved {
            size,
            modified: self.set_modified.unwrap_or(modified),
            note,
        })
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
                let mut encrypted = vec![0u8; len + CHUNK_OVERHEAD];
                let at = self.place_of(index);
                let file = self.file()?;
                file.seek(SeekFrom::Start(at))?;
                file.read_exact(&mut encrypted)?;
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
        let this = &*self;
        let source = self.source.as_ref();
        let tmp_path = &self.tmp_path;
        let work = |(index, from): &(u64, From)| -> Result<Vec<u8>, FsError> {
            let index = *index;
            let mut plain = match from {
                From::Draft(encrypted, last) => {
                    let cipher = this.cipher_of(index);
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
            if let Err(e) = self.put(*index, &encrypted) {
                // What it was writing over may be half gone, and may have
                // been the only copy: keep the chunk in memory instead.
                let last = *index + 1 == count;
                let plain = self.cipher.decrypt_chunk(*index, last, &encrypted);
                self.dirty = plain.ok().map(|plain| (*index, plain));
                return Err(e);
            }
            self.set_stored(*index, chunk_len(*index, size), *index + 1 == count);
        }
        Ok(())
    }

    /// Throws the draft away.
    pub fn discard(self) {
        let Self { file, tmp_path, .. } = self;
        // Spent (`file` is `None`): the scratch file is a redo log now, or
        // gone; leave it.
        if let Some(file) = file {
            drop(file);
            let _ = std::fs::remove_file(tmp_path);
        }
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
/// at a time; returns its plain length and the chunks' tags. Same check as
/// `lockbox_vault::vault::check_encrypted`, only spread over threads.
fn check_read_back(key: &VaultKey, path: &Path) -> Result<(u64, Vec<[u8; TAG_LEN]>), FsError> {
    let mut file = File::open(path)?;
    let encrypted = file.metadata()?.len();
    let size = lockbox_core::file::plain_len(encrypted)
        .ok_or_else(|| FsError::Damaged("it has an impossible length".into()))?;
    let mut header = [0u8; FILE_HEADER_LEN];
    file.read_exact(&mut header)?;
    let header = FileHeader::from_bytes(&header).map_err(damaged)?;
    let cipher = FileCipher::new(key, &header);
    let count = chunk_count(size);
    let mut tags = Vec::with_capacity(count as usize);
    let mut index = 0;
    while index < count {
        let end = (index + BATCH_CHUNKS as u64).min(count);
        let mut raw = Vec::with_capacity((end - index) as usize);
        for i in index..end {
            let mut buf = vec![0u8; chunk_len(i, size) + CHUNK_OVERHEAD];
            file.read_exact(&mut buf)?;
            raw.push((i, buf));
        }
        in_parallel(&raw, |(i, buf)| {
            cipher
                .decrypt_chunk(*i, *i + 1 == count, buf)
                .map(|_| ())
                .map_err(|_| FsError::Damaged(format!("chunk {i} failed authentication")))
        })?;
        tags.extend(raw.iter().map(|(_, buf)| tag_of(buf)));
        index = end;
    }
    Ok((size, tags))
}

/// Reads the listed chunks of a draft back and decrypts them, several at a
/// time; returns their tags.
fn check_chunks(
    cipher: &FileCipher,
    file: &mut File,
    list: &[RedoChunk],
    count: u64,
) -> Result<Vec<[u8; TAG_LEN]>, FsError> {
    let mut tags = Vec::with_capacity(list.len());
    for batch in list.chunks(BATCH_CHUNKS) {
        let mut raw = Vec::with_capacity(batch.len());
        for c in batch {
            let mut buf = vec![0u8; c.len as usize];
            file.seek(SeekFrom::Start(c.pos))?;
            file.read_exact(&mut buf)?;
            raw.push((c.index, buf));
        }
        in_parallel(&raw, |(i, buf)| {
            cipher
                .decrypt_chunk(*i, *i + 1 == count, buf)
                .map(|_| ())
                .map_err(|_| FsError::Damaged(format!("chunk {i} failed authentication")))
        })?;
        tags.extend(raw.iter().map(|(_, buf)| tag_of(buf)));
    }
    Ok(tags)
}

fn io_err(e: anyhow::Error) -> FsError {
    FsError::Io(io::Error::other(format!("{e:#}")))
}
