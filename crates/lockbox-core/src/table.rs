//! The chunk table of an updatable file: the tag of each of its chunks.
//!
//! An updatable file is changed in place, so every version of it has the
//! same file ID, and a chunk from an earlier version would still
//! authenticate where it was. The table records which chunk belongs there
//! now: a reader refuses any chunk whose tag isn't the table's. Tags are
//! unforgeable without the file's key, so this is as strong as a hash of
//! each chunk.
//!
//! ```text
//! magic "LBXT" (4) | version u16 LE (2) | file ID (16) | plain size u64 LE (8)
//! | chunk count u64 LE (8) | tags (16 each) | HMAC-SHA256 (32)
//! ```
//!
//! The HMAC covers everything before it, keyed by HKDF-SHA256 of the vault
//! key with the file ID, under its own label. The chunk count must be the
//! one the size gives ([`chunk_count`]).

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::file::{TAG_LEN, chunk_count};
use crate::keys::{FileId, VaultKey, label};
use crate::{Error, Result};

const MAGIC: &[u8; 4] = b"LBXT";
const VERSION: u16 = 1;
const FIXED_LEN: usize = 4 + 2 + 16 + 8 + 8;
const MAC_LEN: usize = 32;

/// The tags of an updatable file's chunks, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkTable {
    /// The file it belongs to.
    pub file_id: FileId,
    /// The file's plain size.
    pub size: u64,
    /// One tag per chunk ([`chunk_count`] of `size`).
    pub tags: Vec<[u8; TAG_LEN]>,
}

impl ChunkTable {
    /// The table as stored, with its HMAC.
    pub fn seal(&self, key: &VaultKey) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + self.tags.len() * TAG_LEN + MAC_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.file_id.0);
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&(self.tags.len() as u64).to_le_bytes());
        for tag in &self.tags {
            out.extend_from_slice(tag);
        }
        let mac = mac(key, &self.file_id, &out).finalize().into_bytes();
        out.extend_from_slice(&mac);
        out
    }

    /// Reads a stored table, refusing it unless it authenticates, belongs
    /// to `file_id` and has one tag per chunk.
    pub fn open(key: &VaultKey, file_id: &FileId, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
            return Err(Error::Malformed("not a chunk table"));
        }
        if bytes.len() < FIXED_LEN + MAC_LEN {
            return Err(Error::Malformed("chunk table is too short"));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let (body, stored_mac) = bytes.split_at(bytes.len() - MAC_LEN);
        mac(key, file_id, body)
            .verify_slice(stored_mac)
            .map_err(|_| Error::Tampered)?;
        // Authentic from here, but still checked: a table of another file
        // ID was sealed with another key and failed above.
        let size = u64::from_le_bytes(body[22..30].try_into().expect("8 bytes"));
        let count = u64::from_le_bytes(body[30..38].try_into().expect("8 bytes"));
        let tags_len = body.len() - FIXED_LEN;
        if count != chunk_count(size) || tags_len as u64 != count.saturating_mul(TAG_LEN as u64) {
            return Err(Error::Tampered);
        }
        let tags = body[FIXED_LEN..]
            .chunks_exact(TAG_LEN)
            .map(|t| t.try_into().expect("16 bytes"))
            .collect();
        Ok(Self {
            file_id: *file_id,
            size,
            tags,
        })
    }

    /// Whether `encrypted_chunk` is the chunk the table holds at `index`.
    pub fn holds(&self, index: u64, encrypted_chunk: &[u8]) -> bool {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.tags.get(i))
            .is_some_and(|t| same_tag(t, &crate::file::tag_of(encrypted_chunk)))
    }
}

fn mac(key: &VaultKey, file_id: &FileId, body: &[u8]) -> Hmac<Sha256> {
    let mac_key = key.derive::<32>(&[label::CHUNK_TABLE, &file_id.0]);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key.as_ref())
        .expect("HMAC takes any key length");
    mac.update(body);
    mac
}

/// Compares two tags without stopping at the first difference.
pub(crate) fn same_tag(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::{CHUNK_SIZE, DecryptReader, FileCipher, FileHeader};
    use std::io::Read;

    fn key() -> VaultKey {
        VaultKey::generate().unwrap()
    }

    /// An updatable file of `size` bytes of `fill`, and its table.
    fn updatable(key: &VaultKey, size: usize, fill: u8) -> (FileHeader, Vec<u8>, ChunkTable) {
        let header = FileHeader::generate_updatable().unwrap();
        let cipher = FileCipher::new(key, &header);
        let plain = vec![fill; size];
        let count = chunk_count(size as u64) as usize;
        let mut file = header.to_bytes().to_vec();
        let mut tags = Vec::new();
        for i in 0..count {
            let part = &plain[(i * CHUNK_SIZE).min(size)..((i + 1) * CHUNK_SIZE).min(size)];
            let chunk = cipher
                .encrypt_chunk(i as u64, i + 1 == count, part)
                .unwrap();
            tags.push(crate::file::tag_of(&chunk));
            file.extend_from_slice(&chunk);
        }
        let table = ChunkTable {
            file_id: header.file_id,
            size: size as u64,
            tags,
        };
        (header, file, table)
    }

    fn read_all(
        key: &VaultKey,
        file: &[u8],
        table: Option<&ChunkTable>,
    ) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        DecryptReader::with_table(key, file, table)?.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn a_table_round_trips_and_refuses_any_change() {
        let key = key();
        let (header, _, table) = updatable(&key, CHUNK_SIZE * 2 + 5, 7);
        let sealed = table.seal(&key);
        assert_eq!(
            ChunkTable::open(&key, &header.file_id, &sealed).unwrap(),
            table
        );
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(
                ChunkTable::open(&key, &header.file_id, &bad).is_err(),
                "byte {i}"
            );
        }
        assert!(ChunkTable::open(&key, &header.file_id, &sealed[..sealed.len() - 1]).is_err());
        let other = FileId::generate().unwrap();
        assert!(ChunkTable::open(&key, &other, &sealed).is_err());
        assert!(
            ChunkTable::open(&VaultKey::generate().unwrap(), &header.file_id, &sealed).is_err()
        );
    }

    #[test]
    fn a_table_with_the_wrong_number_of_tags_is_refused_even_if_sealed() {
        let key = key();
        let (header, _, mut table) = updatable(&key, CHUNK_SIZE * 2, 1);
        table.tags.pop();
        assert!(ChunkTable::open(&key, &header.file_id, &table.seal(&key)).is_err());
    }

    #[test]
    fn an_updatable_file_reads_only_with_its_table() {
        let key = key();
        let (_, file, table) = updatable(&key, CHUNK_SIZE * 3 + 10, 9);
        assert_eq!(
            read_all(&key, &file, Some(&table)).unwrap(),
            vec![9; CHUNK_SIZE * 3 + 10]
        );
        assert!(read_all(&key, &file, None).is_err());
        assert!(DecryptReader::new(&key, &file[..]).is_err());
        // A table of another file isn't taken.
        let (_, _, other) = updatable(&key, CHUNK_SIZE * 3 + 10, 9);
        assert!(read_all(&key, &file, Some(&other)).is_err());
    }

    #[test]
    fn a_chunk_from_an_earlier_version_is_refused() {
        let key = key();
        let (header, old, _) = updatable(&key, CHUNK_SIZE * 3, 1);
        // The same file (same ID) with chunk 1 written again.
        let cipher = FileCipher::new(&key, &header);
        let mut new = old.clone();
        let start = crate::file::FILE_HEADER_LEN + crate::file::ENCRYPTED_CHUNK_SIZE;
        let end = start + crate::file::ENCRYPTED_CHUNK_SIZE;
        let chunk = cipher.encrypt_chunk(1, false, &[2; CHUNK_SIZE]).unwrap();
        new[start..end].copy_from_slice(&chunk);
        let mut tags: Vec<_> = (0..3)
            .map(|i| {
                let s = crate::file::FILE_HEADER_LEN + i * crate::file::ENCRYPTED_CHUNK_SIZE;
                crate::file::tag_of(&new[s..s + crate::file::ENCRYPTED_CHUNK_SIZE])
            })
            .collect();
        let table = ChunkTable {
            file_id: header.file_id,
            size: (CHUNK_SIZE * 3) as u64,
            tags: tags.clone(),
        };
        let mut want = vec![1; CHUNK_SIZE * 3];
        want[CHUNK_SIZE..CHUNK_SIZE * 2].fill(2);
        assert_eq!(read_all(&key, &new, Some(&table)).unwrap(), want);
        // The old chunk 1 put back: authenticates, but isn't the table's.
        let mut spliced = new.clone();
        spliced[start..end].copy_from_slice(&old[start..end]);
        assert!(read_all(&key, &spliced, Some(&table)).is_err());
        assert!(!table.holds(1, &old[start..end]));
        assert!(table.holds(1, &new[start..end]));
        // And the old table with the new file.
        tags[1] = crate::file::tag_of(&old[start..end]);
        let old_table = ChunkTable { tags, ..table };
        assert!(read_all(&key, &new, Some(&old_table)).is_err());
    }

    #[test]
    fn an_updatable_file_cut_or_grown_past_its_table_is_refused() {
        let key = key();
        let (_, file, table) = updatable(&key, CHUNK_SIZE * 2, 3);
        let cut = &file[..file.len() - crate::file::ENCRYPTED_CHUNK_SIZE];
        assert!(read_all(&key, cut, Some(&table)).is_err());
        let mut short_table = table.clone();
        short_table.tags.pop();
        assert!(read_all(&key, &file, Some(&short_table)).is_err());
    }

    #[test]
    fn the_version_byte_tells_the_kinds_apart() {
        let header = FileHeader::generate_updatable().unwrap();
        let bytes = header.to_bytes();
        assert_eq!(&bytes[4..6], &2u16.to_le_bytes());
        assert_eq!(FileHeader::from_bytes(&bytes).unwrap(), header);
        let plain = FileHeader::generate().unwrap();
        assert!(!FileHeader::from_bytes(&plain.to_bytes()).unwrap().updatable);
        let mut three = bytes;
        three[4] = 3;
        assert!(FileHeader::from_bytes(&three).is_err());
    }
}
