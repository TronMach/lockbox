//! The vault key and the keys derived from it.

use std::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Result, random_array};

/// Labels for HKDF, so each derived key has one purpose.
pub(crate) mod label {
    pub const HEADER_MAC: &[u8] = b"lockbox v1 header mac";
    pub const NAMES: &[u8] = b"lockbox v1 names";
    pub const DIR_PATHS: &[u8] = b"lockbox v1 dir paths";
    pub const FILE: &[u8] = b"lockbox v1 file";
    pub const CHUNK_TABLE: &[u8] = b"lockbox v1 chunk table";
    pub const RECOVERY_WRAP: &[u8] = b"lockbox v1 recovery wrap";
}

/// Length of keys in bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// A vault's random 256-bit key. Everything in the vault is encrypted with
/// keys derived from it.
///
/// It's wiped from memory when dropped and never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; KEY_LEN]);

impl VaultKey {
    /// Makes a new random vault key.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_array()?))
    }

    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw key bytes. Only the header needs them, to wrap the key.
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Derives `N` bytes of key material for one purpose with HKDF-SHA256.
    pub(crate) fn derive<const N: usize>(&self, info: &[&[u8]]) -> Zeroizing<[u8; N]> {
        derive_from(&self.0, None, info)
    }

    /// The key that encrypts one file's contents.
    pub(crate) fn file_key(&self, file_id: &FileId) -> Zeroizing<[u8; KEY_LEN]> {
        self.derive(&[label::FILE, &file_id.0])
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(..)")
    }
}

/// HKDF-SHA256 with `ikm` as the input key, `salt` as the salt and the parts
/// of `info` joined together as the info string.
pub(crate) fn derive_from<const N: usize>(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[&[u8]],
) -> Zeroizing<[u8; N]> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = Zeroizing::new([0u8; N]);
    let joined: Vec<u8> = info.concat();
    // N is at most 64 in this crate, far below HKDF-SHA256's limit of 8160.
    hk.expand(&joined, okm.as_mut())
        .expect("HKDF output length is within limits");
    okm
}

/// Random 128-bit ID of an encrypted file. Each file's key is derived from
/// the vault key and this ID, so no two files share a key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId(pub [u8; 16]);

impl FileId {
    /// Makes a new random file ID.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_array()?))
    }
}

impl fmt::Debug for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileId(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}
