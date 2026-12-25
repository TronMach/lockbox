//! Big files saved in place: their chunk tables and the redo logs that make
//! a save all-or-nothing.
//!
//! An updatable file (`lockbox_core::file`, header version 2) is changed by
//! writing only the chunks that changed over the old ones. Its
//! [`ChunkTable`] lives in the vault's `t` folder, named by the file ID, so
//! renaming the file doesn't move it:
//!
//! ```text
//! <vault>/t/<file ID, 32 hex>.lbt     the table (sealed with its HMAC)
//! <vault>/t/<file ID>.redo            a save that is committed but may not
//!                                     be written into the file yet
//! <vault>/t/*.tmp                     a save being prepared; ignored
//! ```
//!
//! A save first writes every changed chunk, encrypted in its final form, and
//! the new table into a `.tmp` file, flushes it, and renames it to
//! `<id>.redo`: that rename is the moment the new version exists. Then it
//! writes the chunks into the file, sets its length, flushes it, writes the
//! table, and deletes the redo log. If anything stops it in between, the
//! redo log is applied again ([`recover`], or before the file is next read):
//! applying it twice writes the same bytes. Before the rename, the file and
//! its table are still the old version, untouched.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use lockbox_core::file::{
    CHUNK_OVERHEAD, ENCRYPTED_CHUNK_SIZE, FILE_HEADER_LEN, FileCipher, FileHeader, encrypted_len,
};
use lockbox_core::table::ChunkTable;
use lockbox_core::{FileId, VaultKey};

use crate::fsutil::{self, crash_point};
use crate::vault::{DIRS, HEADER_FILE, TMP_SUFFIX};

/// The folder of chunk tables and redo logs, in the vault's folder.
pub const TABLES: &str = "t";
const TABLE_SUFFIX: &str = ".lbt";
const REDO_SUFFIX: &str = ".redo";
/// Added to the name of a redo log whose file is gone (see [`recover`]).
const ORPHAN_SUFFIX: &str = ".orphan";
const REDO_MAGIC: &[u8; 8] = b"LBXREDO1";

/// Files at least this big are made updatable when they're next saved.
pub const UPDATABLE_FROM: u64 = 64 * 1024 * 1024;

fn hex(id: &FileId) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `t` folder.
pub fn tables_dir(root: &Path) -> PathBuf {
    root.join(TABLES)
}

/// Where the table of the file with this ID is kept.
pub fn table_path(root: &Path, id: &FileId) -> PathBuf {
    tables_dir(root).join(format!("{}{TABLE_SUFFIX}", hex(id)))
}

/// Where a committed save of the file with this ID waits to be written.
pub fn redo_path(root: &Path, id: &FileId) -> PathBuf {
    tables_dir(root).join(format!("{}{REDO_SUFFIX}", hex(id)))
}

/// A new file in `t` for preparing a save of the file with this ID.
pub fn new_scratch_path(root: &Path, id: &FileId) -> Result<PathBuf> {
    // Eight random bytes, from lockbox-core's generator.
    let random = FileId::generate().map_err(|e| anyhow!("{e}"))?;
    let r: String = random.0[..8].iter().map(|b| format!("{b:02x}")).collect();
    let dir = tables_dir(root);
    fs::create_dir_all(&dir).with_context(|| format!("can't create {}", dir.display()))?;
    Ok(dir.join(format!("{}.{r}{TMP_SUFFIX}", hex(id))))
}

/// The vault folder that holds `path` (the nearest folder above it with a
/// vault header).
pub fn root_of(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .skip(1)
        .find(|a| a.join(HEADER_FILE).is_file())
        .map(Path::to_path_buf)
}

/// Reads the header of the encrypted file at `path`.
pub fn read_file_header(path: &Path) -> Result<FileHeader> {
    let mut f = File::open(path).with_context(|| format!("can't open {}", path.display()))?;
    read_header_from(&mut f).with_context(|| format!("{} is damaged", path.display()))
}

fn read_header_from(f: &mut File) -> Result<FileHeader> {
    let mut bytes = [0u8; FILE_HEADER_LEN];
    f.read_exact(&mut bytes)?;
    Ok(FileHeader::from_bytes(&bytes)?)
}

/// Reads and checks an updatable file's table.
pub fn read_table(root: &Path, key: &VaultKey, header: &FileHeader) -> Result<ChunkTable> {
    let path = table_path(root, &header.file_id);
    let bytes = fs::read(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            anyhow!("its chunk table {} is missing", path.display())
        } else {
            anyhow!("can't read its chunk table {}: {e}", path.display())
        }
    })?;
    ChunkTable::open(key, &header.file_id, &bytes)
        .map_err(|e| anyhow!("its chunk table {} is damaged: {e}", path.display()))
}

/// Writes a table, replacing the one before it in one step.
pub fn write_table(root: &Path, key: &VaultKey, table: &ChunkTable) -> Result<()> {
    let dir = tables_dir(root);
    fs::create_dir_all(&dir).with_context(|| format!("can't create {}", dir.display()))?;
    fsutil::write_atomic(&table_path(root, &table.file_id), &table.seal(key))
}

/// The table of the file at `entry`, if it's updatable: to delete once the
/// file itself is gone.
pub fn table_of_entry(root: &Path, entry: &Path) -> Option<PathBuf> {
    let header = read_file_header(entry).ok()?;
    header.updatable.then(|| table_path(root, &header.file_id))
}

/// One changed chunk in a redo log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedoChunk {
    /// Its number in the file.
    pub index: u64,
    /// Where its encrypted bytes are in the redo log.
    pub pos: u64,
    /// How many encrypted bytes.
    pub len: u32,
}

/// The end of a redo log, written after its chunks: which chunk is where,
/// the file's path in the vault (with `/`), and the new table.
///
/// ```text
/// count u64 | (index u64, pos u64, len u32) per chunk | path length u32
/// | path | table length u32 | sealed table | length of all this u64
/// | "LBXREDO1"
/// ```
pub fn redo_trailer(entry_in_vault: &str, sealed_table: &[u8], chunks: &[RedoChunk]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(chunks.len() as u64).to_le_bytes());
    for c in chunks {
        out.extend_from_slice(&c.index.to_le_bytes());
        out.extend_from_slice(&c.pos.to_le_bytes());
        out.extend_from_slice(&c.len.to_le_bytes());
    }
    out.extend_from_slice(&(entry_in_vault.len() as u32).to_le_bytes());
    out.extend_from_slice(entry_in_vault.as_bytes());
    out.extend_from_slice(&(sealed_table.len() as u32).to_le_bytes());
    out.extend_from_slice(sealed_table);
    let len = out.len() as u64;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(REDO_MAGIC);
    out
}

/// The path of `entry` inside the vault at `root`, with `/`, for a redo log.
pub fn path_in_vault(root: &Path, entry: &Path) -> Result<String> {
    let rel = entry
        .strip_prefix(root)
        .map_err(|_| anyhow!("{} isn't in the vault", entry.display()))?;
    let parts: Option<Vec<&str>> = rel
        .components()
        .map(|c| match c {
            Component::Normal(p) => p.to_str(),
            _ => None,
        })
        .collect();
    parts
        .map(|p| p.join("/"))
        .ok_or_else(|| anyhow!("{} has an unexpected path", entry.display()))
}

struct Redo {
    chunks: Vec<RedoChunk>,
    entry: String,
    table: ChunkTable,
}

fn read_u64(b: &[u8], at: &mut usize) -> Result<u64> {
    let v = b
        .get(*at..*at + 8)
        .ok_or_else(|| anyhow!("redo log is cut short"))?;
    *at += 8;
    Ok(u64::from_le_bytes(v.try_into().expect("8 bytes")))
}

fn read_u32(b: &[u8], at: &mut usize) -> Result<u32> {
    let v = b
        .get(*at..*at + 4)
        .ok_or_else(|| anyhow!("redo log is cut short"))?;
    *at += 4;
    Ok(u32::from_le_bytes(v.try_into().expect("4 bytes")))
}

fn read_redo(key: &VaultKey, file: &mut File) -> Result<Redo> {
    let total = file.metadata()?.len();
    if total < 16 {
        bail!("redo log is too short");
    }
    let mut end = [0u8; 16];
    file.seek(SeekFrom::Start(total - 16))?;
    file.read_exact(&mut end)?;
    if &end[8..] != REDO_MAGIC {
        bail!("not a redo log");
    }
    let len = u64::from_le_bytes(end[..8].try_into().expect("8 bytes"));
    let start = (total - 16)
        .checked_sub(len)
        .ok_or_else(|| anyhow!("redo log is cut short"))?;
    if len > 512 * 1024 * 1024 {
        bail!("redo log is too big");
    }
    let mut b = vec![0u8; len as usize];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut b)?;
    let mut at = 0;
    let count = read_u64(&b, &mut at)?;
    if count > (b.len() / 20) as u64 {
        bail!("redo log is damaged");
    }
    let mut chunks = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let index = read_u64(&b, &mut at)?;
        let pos = read_u64(&b, &mut at)?;
        let clen = read_u32(&b, &mut at)?;
        let fits = pos.checked_add(u64::from(clen)).is_some_and(|e| e <= start);
        if !fits || (clen as usize) < CHUNK_OVERHEAD || clen as usize > ENCRYPTED_CHUNK_SIZE {
            bail!("redo log is damaged");
        }
        chunks.push(RedoChunk {
            index,
            pos,
            len: clen,
        });
    }
    let plen = read_u32(&b, &mut at)? as usize;
    let entry = b
        .get(at..at + plen)
        .and_then(|p| std::str::from_utf8(p).ok())
        .ok_or_else(|| anyhow!("redo log is damaged"))?
        .to_string();
    at += plen;
    let tlen = read_u32(&b, &mut at)? as usize;
    let sealed = b
        .get(at..at + tlen)
        .ok_or_else(|| anyhow!("redo log is damaged"))?;
    // The ID is checked by the HMAC: a table sealed for another file fails.
    let id = sealed
        .get(6..22)
        .ok_or_else(|| anyhow!("redo log is damaged"))?;
    let id = FileId(id.try_into().expect("16 bytes"));
    let table = ChunkTable::open(key, &id, sealed)
        .map_err(|e| anyhow!("the redo log's table is damaged: {e}"))?;
    if at + tlen != b.len() {
        bail!("redo log is damaged");
    }
    Ok(Redo {
        chunks,
        entry,
        table,
    })
}

/// The file a redo log names, checked to be inside the vault's folders.
fn entry_of(root: &Path, entry: &str) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    let mut parts = entry.split('/');
    if parts.next() != Some(DIRS) {
        bail!("redo log names a file outside the vault's folders");
    }
    path.push(DIRS);
    for part in parts {
        if part.is_empty() || part == "." || part == ".." || part.contains(['\\', ':']) {
            bail!("redo log names a file outside the vault's folders");
        }
        path.push(part);
    }
    Ok(path)
}

/// Where the file with this ID is: at `logged`, or, if it was renamed or
/// moved since its save was committed, wherever its header is found.
fn find_entry(root: &Path, logged: PathBuf, id: &FileId) -> PathBuf {
    let has_id = |p: &PathBuf| read_file_header(p).is_ok_and(|h| h.updatable && h.file_id == *id);
    if has_id(&logged) {
        return logged;
    }
    let inside = |dir: PathBuf| fs::read_dir(dir).into_iter().flatten().flatten();
    inside(root.join(DIRS))
        .flat_map(|a| inside(a.path()))
        .flat_map(|b| inside(b.path()))
        .map(|item| item.path())
        .find(has_id)
        .unwrap_or(logged)
}

/// Whether the log at `redo` is whole but its file is nowhere in the vault:
/// earlier versions of Lockbox left it when they deleted or replaced a file
/// whose save wasn't finished. If any file can't be looked at, it might be
/// that one, so the answer is no.
fn has_no_file(root: &Path, key: &VaultKey, redo: &Path) -> bool {
    let search = || -> Result<bool> {
        let id = read_redo(key, &mut File::open(redo)?)?.table.file_id;
        for a in fs::read_dir(root.join(DIRS))? {
            for b in fs::read_dir(a?.path())? {
                for item in fs::read_dir(b?.path())? {
                    let mut start = Vec::new();
                    File::open(item?.path())?
                        .take(FILE_HEADER_LEN as u64)
                        .read_to_end(&mut start)?;
                    let header = <[u8; FILE_HEADER_LEN]>::try_from(start).ok();
                    let header = header.and_then(|h| FileHeader::from_bytes(&h).ok());
                    if header.is_some_and(|h| h.file_id == id) {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    };
    search().unwrap_or(false)
}

/// Removes an updatable file's table (see [`table_of_entry`]) and its
/// unfinished save, if any, once the file itself is gone.
pub fn remove_table(table: &Path) {
    let _ = fs::remove_file(table.with_extension(&REDO_SUFFIX[1..]));
    let _ = fs::remove_file(table);
}

/// Writes a committed save into its file: see the module comment. `entry`
/// is where the file is now, if the caller knows (a file can be renamed
/// after a save that didn't finish); otherwise the path in the log.
/// Afterwards the file and its table are the new version and the log is
/// gone. On failure the log stays, to be applied again.
pub fn apply(root: &Path, key: &VaultKey, entry: Option<&Path>, redo_path: &Path) -> Result<()> {
    let mut redo =
        File::open(redo_path).with_context(|| format!("can't read {}", redo_path.display()))?;
    let log = read_redo(key, &mut redo).with_context(|| format!("{}", redo_path.display()))?;
    let entry = match entry {
        Some(e) => e.to_path_buf(),
        None => find_entry(root, entry_of(root, &log.entry)?, &log.table.file_id),
    };
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&entry)
        .with_context(|| format!("can't open {} to finish saving it", entry.display()))?;
    let header =
        read_header_from(&mut file).with_context(|| format!("{} is damaged", entry.display()))?;
    if !header.updatable || header.file_id != log.table.file_id {
        bail!(
            "{} isn't the file {} was saving",
            entry.display(),
            redo_path.display()
        );
    }
    let count = log.table.tags.len() as u64;
    let cipher = FileCipher::new(key, &header);
    let mut buf = vec![0u8; ENCRYPTED_CHUNK_SIZE];
    // Check every chunk before the first is written: a log damaged further
    // on must leave the old version whole.
    for check in [true, false] {
        for c in &log.chunks {
            let bytes = &mut buf[..c.len as usize];
            redo.seek(SeekFrom::Start(c.pos))?;
            redo.read_exact(bytes)?;
            // Never write a chunk into the file that wouldn't read back.
            let last = c.index + 1 == count;
            let good = c.index < count
                && log.table.holds(c.index, bytes)
                && (!check || cipher.decrypt_chunk(c.index, last, bytes).is_ok());
            if !good {
                bail!("{} is damaged (chunk {})", redo_path.display(), c.index);
            }
            if !check {
                file.seek(SeekFrom::Start(slot(c.index)))?;
                file.write_all(bytes)?;
                crash_point();
            }
        }
    }
    file.set_len(encrypted_len(log.table.size))?;
    file.sync_all()?;
    drop(file);
    crash_point();
    write_table(root, key, &log.table)?;
    crash_point();
    drop(redo);
    fsutil::remove_file(redo_path)?;
    fsutil::sync_dir(&tables_dir(root))?;
    Ok(())
}

/// Where chunk `index` starts in an encrypted file.
fn slot(index: u64) -> u64 {
    FILE_HEADER_LEN as u64 + index * ENCRYPTED_CHUNK_SIZE as u64
}

/// Finishes the save of the file at `entry` (with this header) if one is
/// waiting, so it can be read.
pub fn finish_pending(
    root: &Path,
    key: &VaultKey,
    entry: &Path,
    header: &FileHeader,
) -> Result<()> {
    let redo = redo_path(root, &header.file_id);
    if header.updatable && redo.exists() {
        apply(root, key, Some(entry), &redo)?;
    }
    Ok(())
}

/// What [`recover`] did.
#[derive(Debug, Default)]
pub struct Recovered {
    /// Saves that were committed but not written into their file, now done.
    pub finished: usize,
    /// Unfinished saves thrown away (never committed).
    pub discarded: usize,
    /// Redo logs that couldn't be applied; they're kept.
    pub problems: Vec<String>,
}

/// Finishes every committed save in the vault and removes the leftovers of
/// saves that never were. Only while nothing else uses the vault (when it's
/// opened as a drive, or by `lockbox unlock --extract` and `verify`).
pub fn recover(root: &Path, key: &VaultKey) -> Recovered {
    let mut out = Recovered::default();
    let Ok(items) = fs::read_dir(tables_dir(root)) else {
        return out;
    };
    let mut redos = Vec::new();
    for item in items.flatten() {
        let path = item.path();
        let name = item.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(REDO_SUFFIX) {
            redos.push(path);
        } else if name.ends_with(TMP_SUFFIX) {
            match fsutil::remove_file(&path) {
                Ok(()) => out.discarded += 1,
                Err(e) => out.problems.push(format!("{e:#}")),
            }
        }
    }
    redos.sort();
    for redo in redos {
        match apply(root, key, None, &redo) {
            Ok(()) => out.finished += 1,
            // Nothing to finish: put it aside, so it isn't reported (and
            // doesn't stop an unlock) every time.
            Err(_)
                if has_no_file(root, key, &redo)
                    && fs::rename(&redo, fsutil::with_suffix(&redo, ORPHAN_SUFFIX)).is_ok() =>
            {
                out.discarded += 1;
            }
            Err(e) => out.problems.push(format!("couldn't finish saving: {e:#}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockbox_core::file::{CHUNK_SIZE, chunk_count, tag_of};

    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        entry: PathBuf,
        key: VaultKey,
        header: FileHeader,
    }

    /// A vault folder holding one updatable file of `size` bytes of 1.
    fn fixture(size: usize) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("v.lockbox");
        fs::create_dir_all(root.join("d/ab/cd")).unwrap();
        fs::write(root.join(HEADER_FILE), b"header").unwrap();
        let key = VaultKey::generate().unwrap();
        let header = FileHeader::generate_updatable().unwrap();
        let cipher = FileCipher::new(&key, &header);
        let count = chunk_count(size as u64);
        let mut bytes = header.to_bytes().to_vec();
        let mut tags = Vec::new();
        for i in 0..count {
            let len = chunk_len(i, size as u64);
            let c = cipher
                .encrypt_chunk(i, i + 1 == count, &vec![1; len])
                .unwrap();
            tags.push(tag_of(&c));
            bytes.extend_from_slice(&c);
        }
        let entry = root.join("d/ab/cd/name");
        fs::write(&entry, bytes).unwrap();
        let table = ChunkTable {
            file_id: header.file_id,
            size: size as u64,
            tags,
        };
        write_table(&root, &key, &table).unwrap();
        Fixture {
            _dir: dir,
            root,
            entry,
            key,
            header,
        }
    }

    fn chunk_len(i: u64, size: u64) -> usize {
        size.saturating_sub(i * CHUNK_SIZE as u64)
            .min(CHUNK_SIZE as u64) as usize
    }

    fn read(f: &Fixture) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        crate::vault::open_encrypted(&f.key, &f.entry)?.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Writes a redo log making the file `new` (byte per chunk index)
    /// bytes long, with chunks `changed` filled with 2.
    fn commit(f: &Fixture, new: usize, changed: &[u64]) -> PathBuf {
        let cipher = FileCipher::new(&f.key, &f.header);
        let mut table = read_table(&f.root, &f.key, &f.header).unwrap();
        let count = chunk_count(new as u64);
        table.size = new as u64;
        table.tags.resize(count as usize, [0; 16]);
        let scratch = new_scratch_path(&f.root, &f.header.file_id).unwrap();
        let mut out = File::create(&scratch).unwrap();
        let mut chunks = Vec::new();
        let mut pos = 0u64;
        for &i in changed {
            let c = cipher
                .encrypt_chunk(i, i + 1 == count, &vec![2; chunk_len(i, new as u64)])
                .unwrap();
            table.tags[i as usize] = tag_of(&c);
            out.write_all(&c).unwrap();
            chunks.push(RedoChunk {
                index: i,
                pos,
                len: c.len() as u32,
            });
            pos += c.len() as u64;
        }
        let rel = path_in_vault(&f.root, &f.entry).unwrap();
        out.write_all(&redo_trailer(&rel, &table.seal(&f.key), &chunks))
            .unwrap();
        drop(out);
        let redo = redo_path(&f.root, &f.header.file_id);
        fs::rename(&scratch, &redo).unwrap();
        redo
    }

    fn expected(size: usize, changed: &[u64]) -> Vec<u8> {
        let mut v = vec![1u8; size];
        for &i in changed {
            let s = i as usize * CHUNK_SIZE;
            let e = (s + CHUNK_SIZE).min(size);
            v[s..e].fill(2);
        }
        v
    }

    #[test]
    fn a_committed_save_is_written_in_place() {
        let f = fixture(CHUNK_SIZE * 4 + 9);
        let before = fs::read(&f.entry).unwrap();
        let redo = commit(&f, CHUNK_SIZE * 4 + 9, &[1]);
        // Before it's applied, the old table refuses nothing yet: the file
        // is still the old version.
        assert_eq!(read(&f).unwrap(), vec![1; CHUNK_SIZE * 4 + 9]);
        apply(&f.root, &f.key, Some(&f.entry), &redo).unwrap();
        assert!(!redo.exists());
        assert_eq!(read(&f).unwrap(), expected(CHUNK_SIZE * 4 + 9, &[1]));
        // Only chunk 1 was written.
        let after = fs::read(&f.entry).unwrap();
        let s1 = slot(1) as usize;
        let s2 = slot(2) as usize;
        assert_eq!(before[..s1], after[..s1]);
        assert_ne!(before[s1..s2], after[s1..s2]);
        assert_eq!(before[s2..], after[s2..]);
    }

    #[test]
    fn growing_and_cutting_in_place() {
        let f = fixture(CHUNK_SIZE * 2);
        // Grow to 3 chunks and a bit: chunk 1 is no longer last, 2 and 3 are new.
        let grown = CHUNK_SIZE * 3 + 100;
        let redo = commit(&f, grown, &[1, 2, 3]);
        apply(&f.root, &f.key, None, &redo).unwrap();
        let mut want = vec![1u8; grown];
        want[CHUNK_SIZE..].fill(2);
        assert_eq!(read(&f).unwrap(), want);
        // Cut to half a chunk.
        let redo = commit(&f, 10, &[0]);
        apply(&f.root, &f.key, None, &redo).unwrap();
        assert_eq!(read(&f).unwrap(), vec![2; 10]);
        assert_eq!(fs::metadata(&f.entry).unwrap().len(), encrypted_len(10));
    }

    #[test]
    fn a_save_stopped_at_any_point_is_finished_by_recover() {
        // Each stage of `apply`, cut short by hand: after some chunks, before
        // the table, before the log is removed.
        for stage in 0..4 {
            let f = fixture(CHUNK_SIZE * 5);
            let redo = commit(&f, CHUNK_SIZE * 5, &[0, 2, 4]);
            let log = read_redo(&f.key, &mut File::open(&redo).unwrap()).unwrap();
            let mut file = OpenOptions::new().write(true).open(&f.entry).unwrap();
            let mut src = File::open(&redo).unwrap();
            for c in log.chunks.iter().take(stage.min(3)) {
                let mut b = vec![0u8; c.len as usize];
                src.seek(SeekFrom::Start(c.pos)).unwrap();
                src.read_exact(&mut b).unwrap();
                file.seek(SeekFrom::Start(slot(c.index))).unwrap();
                file.write_all(&b).unwrap();
            }
            if stage == 3 {
                write_table(&f.root, &f.key, &log.table).unwrap();
            }
            drop(file);
            drop(src);
            if (1..3).contains(&stage) {
                // Half written: the old table refuses it.
                assert!(read(&f).is_err(), "stage {stage}");
            }
            // A stray prepared save, too.
            let stray = new_scratch_path(&f.root, &f.header.file_id).unwrap();
            fs::write(&stray, b"partial").unwrap();
            let done = recover(&f.root, &f.key);
            assert_eq!(done.finished, 1, "stage {stage}: {:?}", done.problems);
            assert_eq!(done.discarded, 1);
            assert!(!stray.exists() && !redo.exists());
            assert_eq!(read(&f).unwrap(), expected(CHUNK_SIZE * 5, &[0, 2, 4]));
        }
    }

    #[test]
    fn a_save_that_was_never_committed_leaves_the_old_version() {
        let f = fixture(CHUNK_SIZE * 2);
        let redo = commit(&f, CHUNK_SIZE * 2, &[0]);
        // Not yet renamed into place: still a .tmp.
        let scratch = new_scratch_path(&f.root, &f.header.file_id).unwrap();
        fs::rename(&redo, &scratch).unwrap();
        let done = recover(&f.root, &f.key);
        assert_eq!((done.finished, done.discarded), (0, 1));
        assert_eq!(read(&f).unwrap(), vec![1; CHUNK_SIZE * 2]);
    }

    #[test]
    fn a_redo_log_for_another_file_or_damaged_is_refused() {
        let f = fixture(CHUNK_SIZE * 2);
        let redo = commit(&f, CHUNK_SIZE * 2, &[1]);
        let g = fixture(CHUNK_SIZE * 2);
        let other_key = apply(&f.root, &g.key, Some(&f.entry), &redo);
        assert!(other_key.is_err());
        assert!(apply(&f.root, &f.key, Some(&g.entry), &redo).is_err());
        // A flipped byte in a chunk: its tag isn't the table's.
        let mut bytes = fs::read(&redo).unwrap();
        bytes[30] ^= 1;
        fs::write(&redo, &bytes).unwrap();
        assert!(apply(&f.root, &f.key, Some(&f.entry), &redo).is_err());
        assert!(redo.exists());
        // The file is untouched.
        assert_eq!(read(&f).unwrap(), vec![1; CHUNK_SIZE * 2]);
    }

    #[test]
    fn a_redo_log_damaged_near_its_end_leaves_the_old_version_whole() {
        let f = fixture(CHUNK_SIZE * 4);
        let redo = commit(&f, CHUNK_SIZE * 4, &[0, 1, 3]);
        // The third chunk in the log is damaged, the first two are fine.
        let mut bytes = fs::read(&redo).unwrap();
        bytes[2 * ENCRYPTED_CHUNK_SIZE + 30] ^= 1;
        fs::write(&redo, &bytes).unwrap();
        assert!(apply(&f.root, &f.key, Some(&f.entry), &redo).is_err());
        assert_eq!(read(&f).unwrap(), vec![1; CHUNK_SIZE * 4]);
    }

    /// Lockbox 0.2.0 left the log of an unfinished save behind when its file
    /// was deleted. It must not count as a problem for ever.
    #[test]
    fn a_redo_log_whose_file_is_gone_is_put_aside() {
        let f = fixture(CHUNK_SIZE * 2);
        let redo = commit(&f, CHUNK_SIZE * 2, &[1]);
        let elsewhere = f._dir.path().join("name");
        fs::rename(&f.entry, &elsewhere).unwrap();
        let done = recover(&f.root, &f.key);
        assert!(done.problems.is_empty(), "{:?}", done.problems);
        assert_eq!((done.finished, done.discarded), (0, 1));
        assert!(!redo.exists());
        assert_eq!(recover(&f.root, &f.key).discarded, 0);

        // A damaged log of a file that's there stays a problem.
        fs::rename(&elsewhere, &f.entry).unwrap();
        let redo = commit(&f, CHUNK_SIZE * 2, &[1]);
        let mut bytes = fs::read(&redo).unwrap();
        bytes[30] ^= 1;
        fs::write(&redo, &bytes).unwrap();
        assert_eq!(recover(&f.root, &f.key).problems.len(), 1);
        assert!(redo.exists());
    }

    #[test]
    fn a_redo_log_can_only_name_a_file_in_the_vaults_folders() {
        let root = Path::new("/v");
        assert!(entry_of(root, "d/ab/cd/name").is_ok());
        for bad in [
            "t/x",
            "d/../x",
            "d/ab/../../x",
            "d//x",
            "d/a\\b",
            "d/c:x",
            "info",
        ] {
            assert!(entry_of(root, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_missing_or_swapped_table_is_refused() {
        let f = fixture(CHUNK_SIZE + 1);
        let g = fixture(CHUNK_SIZE + 1);
        // g's table under f's name.
        fs::copy(
            table_path(&g.root, &g.header.file_id),
            table_path(&f.root, &f.header.file_id),
        )
        .unwrap();
        assert!(read(&f).is_err());
        fs::remove_file(table_path(&f.root, &f.header.file_id)).unwrap();
        let err = format!("{:#}", read(&f).unwrap_err());
        assert!(err.contains("missing"), "{err}");
    }

    #[test]
    fn a_file_is_found_in_its_vault() {
        let f = fixture(1);
        assert_eq!(root_of(&f.entry).unwrap(), f.root);
        assert_eq!(
            path_in_vault(&f.root, &f.entry).unwrap(),
            "d/ab/cd/name".to_string()
        );
        assert_eq!(
            table_of_entry(&f.root, &f.entry).unwrap(),
            table_path(&f.root, &f.header.file_id)
        );
    }
}
