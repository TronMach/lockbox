//! File contents: XChaCha20-Poly1305 in 64 KiB chunks.
//!
//! Layout (version 1):
//!
//! ```text
//! header:  magic "LBXF" (4) | format version u16 LE (2) | file ID (16)    = 22 bytes
//! chunk:   nonce (24) | ciphertext (up to 65536) | tag (16)
//! ```
//!
//! Every chunk but the last holds exactly [`CHUNK_SIZE`] plain bytes. The
//! last chunk holds the rest and is always present: an empty file is one
//! empty last chunk. Each file's key is HKDF-SHA256 of the vault key with the
//! file ID. Each chunk has its own random nonce (safe for 192-bit nonces even
//! when chunks are rewritten), and its associated data is the file header,
//! the chunk number (u64 LE) and a "last chunk" byte. So a chunk can't be
//! moved to another file or position, chunks can't be dropped from the end,
//! and anything changed is refused. Every chunk authenticates the header.
//!
//! A reader treats the chunk that ends the data as the last one. If the data
//! was cut at a chunk boundary, that chunk was written as "not last" and
//! fails authentication.
//!
//! **Updatable files** (header version 2, [`FileHeader::updatable`]) have the
//! same layout, but are changed in place: only the chunks that changed are
//! written again, under the same file ID. So that a chunk from an earlier
//! version can't be put back in its place (it would still authenticate),
//! such a file has a [`ChunkTable`](crate::table::ChunkTable) kept beside it:
//! the tag of every chunk, authenticated with a key of its own. A reader
//! refuses any chunk whose tag isn't the one in the table. The version byte
//! is part of every chunk's associated data, so a file can't be passed off
//! as the other kind.

use std::io::{self, Read, Write};

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::keys::{FileId, VaultKey};
use crate::{Error, FORMAT_VERSION, Result, random_array};

/// Plain bytes per chunk (64 KiB).
pub const CHUNK_SIZE: usize = 64 * 1024;
/// Bytes a chunk adds: a 24-byte nonce and a 16-byte tag.
pub const CHUNK_OVERHEAD: usize = NONCE_LEN + TAG_LEN;
/// Encrypted size of a full chunk.
pub const ENCRYPTED_CHUNK_SIZE: usize = CHUNK_SIZE + CHUNK_OVERHEAD;
/// Length of the file header.
pub const FILE_HEADER_LEN: usize = 22;
/// The header version of an updatable file (see the module comment).
pub const UPDATABLE_VERSION: u16 = 2;
/// Length of a chunk's authentication tag, its last bytes.
pub const TAG_LEN: usize = 16;

const MAGIC: &[u8; 4] = b"LBXF";
const NONCE_LEN: usize = 24;

/// The header at the start of an encrypted file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHeader {
    /// The file's random ID; its key is derived from it.
    pub file_id: FileId,
    /// Changed in place, with a chunk table (header version 2).
    pub updatable: bool,
}

impl FileHeader {
    /// A header with a new random file ID.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            file_id: FileId::generate()?,
            updatable: false,
        })
    }

    /// A header for an updatable file, with a new random file ID.
    pub fn generate_updatable() -> Result<Self> {
        Ok(Self {
            file_id: FileId::generate()?,
            updatable: true,
        })
    }

    /// The header as bytes.
    pub fn to_bytes(&self) -> [u8; FILE_HEADER_LEN] {
        let mut out = [0u8; FILE_HEADER_LEN];
        out[..4].copy_from_slice(MAGIC);
        let version = if self.updatable {
            UPDATABLE_VERSION
        } else {
            FORMAT_VERSION
        };
        out[4..6].copy_from_slice(&version.to_le_bytes());
        out[6..].copy_from_slice(&self.file_id.0);
        out
    }

    /// Reads a header from the first [`FILE_HEADER_LEN`] bytes of `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
            return Err(Error::NotAnEncryptedFile);
        }
        if bytes.len() < FILE_HEADER_LEN {
            return Err(Error::Malformed("encrypted file header is too short"));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        let updatable = match version {
            FORMAT_VERSION => false,
            UPDATABLE_VERSION => true,
            _ => return Err(Error::UnsupportedVersion(version)),
        };
        let mut id = [0u8; 16];
        id.copy_from_slice(&bytes[6..FILE_HEADER_LEN]);
        Ok(Self {
            file_id: FileId(id),
            updatable,
        })
    }
}

/// Encrypts and decrypts the chunks of one file. Holds the file's key, which
/// is wiped when this is dropped.
pub struct FileCipher {
    header: [u8; FILE_HEADER_LEN],
    cipher: XChaCha20Poly1305,
}

impl FileCipher {
    /// The cipher for the file with this header.
    pub fn new(key: &VaultKey, header: &FileHeader) -> Self {
        let file_key = key.file_key(&header.file_id);
        Self {
            header: header.to_bytes(),
            cipher: XChaCha20Poly1305::new_from_slice(file_key.as_ref()).expect("key is 32 bytes"),
        }
    }

    /// The cipher for the same file under `header`, which must have the
    /// same file id (the key comes from it): for a file switched to an
    /// updatable header while it's first written.
    pub fn for_header(&self, header: &FileHeader) -> Result<Self> {
        let now = FileHeader::from_bytes(&self.header)?;
        if now.file_id != header.file_id {
            return Err(Error::Malformed("a different file"));
        }
        Ok(Self {
            header: header.to_bytes(),
            cipher: self.cipher.clone(),
        })
    }

    /// Encrypts chunk number `index`. `plain` must be [`CHUNK_SIZE`] bytes
    /// unless `last` is true, when it may be shorter or empty.
    pub fn encrypt_chunk(&self, index: u64, last: bool, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() > CHUNK_SIZE || (!last && plain.len() != CHUNK_SIZE) {
            return Err(Error::Malformed("chunk has the wrong size"));
        }
        let nonce: [u8; NONCE_LEN] = random_array()?;
        Ok(self.seal(&nonce, index, last, plain))
    }

    /// Decrypts chunk number `index`. Returns [`Error::Tampered`] if it fails
    /// authentication, including when it's in the wrong place or belongs to
    /// another file.
    pub fn decrypt_chunk(
        &self,
        index: u64,
        last: bool,
        encrypted: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if encrypted.len() < CHUNK_OVERHEAD || encrypted.len() > ENCRYPTED_CHUNK_SIZE {
            return Err(Error::Tampered);
        }
        if !last && encrypted.len() != ENCRYPTED_CHUNK_SIZE {
            return Err(Error::Tampered);
        }
        let (nonce, body) = encrypted.split_at(NONCE_LEN);
        let nonce = XNonce::try_from(nonce).expect("24 bytes");
        let mut buf = Zeroizing::new(body.to_vec());
        self.cipher
            .decrypt_in_place(&nonce, &self.aad(index, last), &mut *buf)
            .map_err(|_| Error::Tampered)?;
        Ok(buf)
    }

    fn seal(&self, nonce: &[u8; NONCE_LEN], index: u64, last: bool, plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plain.len() + CHUNK_OVERHEAD);
        out.extend_from_slice(nonce);
        out.extend_from_slice(plain);
        let mut body = out.split_off(NONCE_LEN);
        self.cipher
            .encrypt_in_place(&XNonce::from(*nonce), &self.aad(index, last), &mut body)
            .expect("chunk is far below XChaCha20-Poly1305's length limit");
        out.append(&mut body);
        out
    }

    fn aad(&self, index: u64, last: bool) -> [u8; FILE_HEADER_LEN + 9] {
        let mut aad = [0u8; FILE_HEADER_LEN + 9];
        aad[..FILE_HEADER_LEN].copy_from_slice(&self.header);
        aad[FILE_HEADER_LEN..FILE_HEADER_LEN + 8].copy_from_slice(&index.to_le_bytes());
        aad[FILE_HEADER_LEN + 8] = u8::from(last);
        aad
    }

    #[cfg(test)]
    pub(crate) fn encrypt_chunk_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        index: u64,
        last: bool,
        plain: &[u8],
    ) -> Vec<u8> {
        self.seal(nonce, index, last, plain)
    }
}

/// How many chunks a file of `plain_len` bytes has (an empty file has one).
pub fn chunk_count(plain_len: u64) -> u64 {
    plain_len.div_ceil(CHUNK_SIZE as u64).max(1)
}

/// The authentication tag of an encrypted chunk: its last [`TAG_LEN`]
/// bytes (all zeros for something too short to be a chunk).
pub fn tag_of(encrypted_chunk: &[u8]) -> [u8; TAG_LEN] {
    let mut tag = [0u8; TAG_LEN];
    if encrypted_chunk.len() >= CHUNK_OVERHEAD {
        tag.copy_from_slice(&encrypted_chunk[encrypted_chunk.len() - TAG_LEN..]);
    }
    tag
}

/// Encrypted size of a file with `plain_len` plain bytes.
pub fn encrypted_len(plain_len: u64) -> u64 {
    let chunks = plain_len.div_ceil(CHUNK_SIZE as u64).max(1);
    FILE_HEADER_LEN as u64 + plain_len + chunks * CHUNK_OVERHEAD as u64
}

/// Plain size of an encrypted file of `encrypted_len` bytes, or `None` if no
/// file this module writes has that size.
pub fn plain_len(encrypted_len: u64) -> Option<u64> {
    let body = encrypted_len.checked_sub(FILE_HEADER_LEN as u64)?;
    let full = body / ENCRYPTED_CHUNK_SIZE as u64;
    let rest = body % ENCRYPTED_CHUNK_SIZE as u64;
    let plain = match (full, rest) {
        (0, r) if r >= CHUNK_OVERHEAD as u64 => r - CHUNK_OVERHEAD as u64,
        (f, 0) if f > 0 => f * CHUNK_SIZE as u64,
        // After full chunks, the last chunk is never empty.
        (f, r) if r > CHUNK_OVERHEAD as u64 => f * CHUNK_SIZE as u64 + r - CHUNK_OVERHEAD as u64,
        _ => return None,
    };
    Some(plain)
}

/// Encrypts `plain` as one whole file.
pub fn encrypt_bytes(key: &VaultKey, plain: &[u8]) -> Result<Vec<u8>> {
    let mut writer = EncryptWriter::new(key, Vec::new()).map_err(io_to_error)?;
    writer.write_all(plain).map_err(io_to_error)?;
    writer.finish().map_err(io_to_error)
}

/// Decrypts a whole file. Refuses it if any byte was changed or it was cut
/// short or extended.
pub fn decrypt_bytes(key: &VaultKey, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let header = FileHeader::from_bytes(encrypted)?;
    let cipher = FileCipher::new(key, &header);
    let body = &encrypted[FILE_HEADER_LEN..];
    if body.is_empty() {
        return Err(Error::Tampered);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
    let count = body.len().div_ceil(ENCRYPTED_CHUNK_SIZE);
    for (i, chunk) in body.chunks(ENCRYPTED_CHUNK_SIZE).enumerate() {
        let plain = cipher.decrypt_chunk(i as u64, i + 1 == count, chunk)?;
        out.extend_from_slice(&plain);
    }
    Ok(out)
}

fn io_to_error(err: io::Error) -> Error {
    match err.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(e) => e.clone(),
        // Writing to a Vec doesn't fail for any other reason.
        None => Error::Malformed("unexpected I/O error"),
    }
}

/// Encrypts a stream into `inner` as it's written.
///
/// Call [`EncryptWriter::finish`] at the end. Without it the last chunk is
/// never written and the result is refused as cut short, so a crash midway
/// can't leave a file that reads as complete.
pub struct EncryptWriter<W: Write> {
    inner: W,
    cipher: FileCipher,
    buf: Zeroizing<Vec<u8>>,
    index: u64,
}

impl<W: Write> EncryptWriter<W> {
    /// Starts a new encrypted file with a random file ID and writes its
    /// header to `inner`.
    pub fn new(key: &VaultKey, mut inner: W) -> io::Result<Self> {
        let header = FileHeader::generate()?;
        inner.write_all(&header.to_bytes())?;
        Ok(Self {
            inner,
            cipher: FileCipher::new(key, &header),
            buf: Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)),
            index: 0,
        })
    }

    /// Writes the last chunk, flushes, and returns the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        let chunk = self.cipher.encrypt_chunk(self.index, true, &self.buf)?;
        self.inner.write_all(&chunk)?;
        self.inner.flush()?;
        self.buf.clear();
        Ok(self.inner)
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        // A full buffer is only written once more data shows it isn't last.
        if self.buf.len() == CHUNK_SIZE {
            let chunk = self.cipher.encrypt_chunk(self.index, false, &self.buf)?;
            self.inner.write_all(&chunk)?;
            self.index += 1;
            self.buf.clear();
        }
        let n = data.len().min(CHUNK_SIZE - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    /// Flushes the inner writer. Buffered plain data stays buffered until
    /// a full chunk or [`EncryptWriter::finish`].
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Decrypts a stream as it's read.
///
/// Each chunk is authenticated before any of its bytes are returned. A
/// changed, moved or missing chunk gives an [`io::ErrorKind::InvalidData`]
/// error holding [`Error::Tampered`], and every read after that fails too.
/// Only reading until `Ok(0)` proves the whole file was intact.
pub struct DecryptReader<R: Read> {
    inner: R,
    cipher: FileCipher,
    /// Encrypted bytes read ahead: the current chunk plus one byte, to learn
    /// whether it's the last.
    pending: Vec<u8>,
    plain: Zeroizing<Vec<u8>>,
    pos: usize,
    index: u64,
    state: ReadState,
    /// An updatable file's chunk tags, from its table.
    tags: Option<Vec<[u8; TAG_LEN]>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadState {
    Reading,
    Done,
    Failed,
}

impl<R: Read> DecryptReader<R> {
    /// Reads the file header from `inner` and prepares to decrypt. Refuses
    /// an updatable file, which needs its table ([`DecryptReader::with_table`]).
    pub fn new(key: &VaultKey, inner: R) -> io::Result<Self> {
        Self::with_table(key, inner, None)
    }

    /// Like [`DecryptReader::new`], for a file that may be updatable: then
    /// `table` must be its table, and every chunk must have the tag the
    /// table holds.
    pub fn with_table(
        key: &VaultKey,
        mut inner: R,
        table: Option<&crate::table::ChunkTable>,
    ) -> io::Result<Self> {
        let mut header = [0u8; FILE_HEADER_LEN];
        let got = read_up_to(&mut inner, &mut header)?;
        let header = FileHeader::from_bytes(&header[..got])?;
        let tags = match (header.updatable, table) {
            (false, _) => None,
            (true, None) => {
                return Err(Error::Malformed("the file's chunk table is missing").into());
            }
            (true, Some(t)) if t.file_id != header.file_id => return Err(Error::Tampered.into()),
            (true, Some(t)) => Some(t.tags.clone()),
        };
        Ok(Self {
            inner,
            cipher: FileCipher::new(key, &header),
            pending: Vec::with_capacity(ENCRYPTED_CHUNK_SIZE + 1),
            plain: Zeroizing::new(Vec::new()),
            pos: 0,
            index: 0,
            state: ReadState::Reading,
            tags,
        })
    }

    /// Loads and authenticates the next chunk into `plain`.
    fn next_chunk(&mut self) -> io::Result<()> {
        // Fill `pending` to one full chunk plus one byte.
        let want = ENCRYPTED_CHUNK_SIZE + 1;
        let have = self.pending.len();
        self.pending.resize(want, 0);
        let got = read_up_to(&mut self.inner, &mut self.pending[have..])?;
        self.pending.truncate(have + got);

        let last = self.pending.len() <= ENCRYPTED_CHUNK_SIZE;
        if last && self.pending.is_empty() && self.index > 0 {
            // Nothing after a chunk that was written as "not last".
            return Err(Error::Tampered.into());
        }
        let take = self.pending.len().min(ENCRYPTED_CHUNK_SIZE);
        if let Some(tags) = &self.tags {
            let expected = usize::try_from(self.index)
                .ok()
                .and_then(|i| tags.get(i))
                .ok_or(Error::Tampered)?;
            let ends_here = usize::try_from(self.index + 1).is_ok_and(|n| n == tags.len());
            if !crate::table::same_tag(&tag_of(&self.pending[..take]), expected)
                || last != ends_here
            {
                return Err(Error::Tampered.into());
            }
        }
        let plain = self
            .cipher
            .decrypt_chunk(self.index, last, &self.pending[..take])?;
        self.pending.drain(..take);
        self.plain = plain;
        self.pos = 0;
        self.index += 1;
        if last {
            self.state = ReadState::Done;
        }
        Ok(())
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.state == ReadState::Failed {
                return Err(Error::Tampered.into());
            }
            if self.pos < self.plain.len() {
                let n = out.len().min(self.plain.len() - self.pos);
                out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.state == ReadState::Done || out.is_empty() {
                return Ok(0);
            }
            if let Err(e) = self.next_chunk() {
                if e.kind() == io::ErrorKind::InvalidData {
                    self.state = ReadState::Failed;
                }
                return Err(e);
            }
        }
    }
}

/// Reads until `buf` is full or the reader ends; returns how much was read.
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}
