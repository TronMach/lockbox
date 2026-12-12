//! File and folder names: AES-SIV, bound to the folder that holds them.
//!
//! As in Cryptomator, the folder tree is flattened: each folder gets a
//! random [`DirId`], its entries' names are encrypted with that ID as
//! associated data, and the folder's contents live at a path derived from
//! the ID ([`NameCipher::dir_storage_name`]). So the vault on disk shows
//! neither names nor nesting, and an encrypted name moved to another folder
//! no longer decrypts.
//!
//! AES-SIV is deterministic: the same name in the same folder always
//! encrypts to the same text, which is what lets a lookup find a file by
//! name. It reveals only whether two names in one folder are equal, which a
//! folder can't contain anyway.
//!
//! Encrypted names are lower-case base32. Windows limits a name to 255
//! characters, so callers store names longer than [`MAX_STORED_NAME_LEN`]
//! under [`shortened_name`] and keep the full encrypted name beside it.

use aes_siv::KeyInit;
use aes_siv::siv::Aes256Siv;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::keys::{KEY_LEN, VaultKey, label};
use crate::{Error, Result, base32, random_array};

/// Longest encrypted name to store as it is. Longer ones go through
/// [`shortened_name`]. Leaves room under Windows' 255-character limit for a
/// suffix the caller adds.
pub const MAX_STORED_NAME_LEN: usize = 220;

/// Suffix of a shortened name.
pub const SHORTENED_SUFFIX: &str = ".lbs";

/// Random 128-bit ID of a folder in a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirId(pub [u8; 16]);

impl DirId {
    /// The vault's top folder.
    pub const ROOT: Self = Self([0; 16]);

    /// A new random folder ID.
    pub fn generate() -> Result<Self> {
        let id: [u8; 16] = random_array()?;
        // Vanishingly unlikely, but the root's ID must stay unique.
        if id == Self::ROOT.0 {
            return Self::generate();
        }
        Ok(Self(id))
    }
}

/// Encrypts and decrypts names in one vault. Its keys are wiped on drop.
pub struct NameCipher {
    siv: Aes256Siv,
    dir_key: zeroize::Zeroizing<[u8; KEY_LEN]>,
}

impl NameCipher {
    /// The name cipher for the vault with this key.
    pub fn new(key: &VaultKey) -> Self {
        let siv_key = key.derive::<64>(&[label::NAMES]);
        Self {
            siv: Aes256Siv::new_from_slice(siv_key.as_ref()).expect("key is 64 bytes"),
            dir_key: key.derive(&[label::DIR_PATHS]),
        }
    }

    /// Encrypts `name`, an entry of the folder `dir`, to lower-case base32.
    pub fn encrypt(&mut self, dir: &DirId, name: &str) -> String {
        let sealed = self
            .siv
            .encrypt([dir.0.as_slice()], name.as_bytes())
            .expect("AES-SIV takes one header");
        base32::encode(&sealed)
    }

    /// Decrypts a name from the folder `dir`. Refuses it if it was changed
    /// or comes from another folder.
    pub fn decrypt(&mut self, dir: &DirId, encrypted: &str) -> Result<String> {
        let sealed = base32::decode(encrypted).ok_or(Error::Malformed("not an encrypted name"))?;
        let plain = self
            .siv
            .decrypt([dir.0.as_slice()], &sealed)
            .map_err(|_| Error::Tampered)?;
        String::from_utf8(plain).map_err(|_| Error::Malformed("name isn't UTF-8"))
    }

    /// Where the folder `dir` keeps its entries, as 32 lower-case base32
    /// characters: an HMAC of the ID, so the disk layout doesn't show which
    /// folder is inside which. Callers can split it into a two-level path.
    pub fn dir_storage_name(&self, dir: &DirId) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.dir_key.as_ref())
            .expect("HMAC takes any key length");
        mac.update(&dir.0);
        let digest = mac.finalize().into_bytes();
        // 20 bytes (160 bits) is 32 base32 characters.
        base32::encode(&digest[..20])
    }
}

/// The stored form of an encrypted name longer than
/// [`MAX_STORED_NAME_LEN`]: base32 of its SHA-256, plus [`SHORTENED_SUFFIX`].
pub fn shortened_name(encrypted: &str) -> String {
    let digest = Sha256::digest(encrypted.as_bytes());
    let mut out = base32::encode(&digest);
    out.push_str(SHORTENED_SUFFIX);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> NameCipher {
        NameCipher::new(&VaultKey::from_bytes([3; 32]))
    }

    #[test]
    fn round_trip() {
        let mut c = cipher();
        let dir = DirId::generate().unwrap();
        for name in [
            "a",
            "Report final (2).docx",
            "日本語のファイル.txt",
            "",
            "x".repeat(255).as_str(),
        ] {
            let enc = c.encrypt(&dir, name);
            assert!(
                enc.bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            );
            assert_eq!(c.decrypt(&dir, &enc).unwrap(), name);
        }
    }

    #[test]
    fn same_name_same_folder_is_stable() {
        let mut c = cipher();
        assert_eq!(
            c.encrypt(&DirId::ROOT, "notes.txt"),
            c.encrypt(&DirId::ROOT, "notes.txt")
        );
    }

    #[test]
    fn names_are_bound_to_their_folder() {
        let mut c = cipher();
        let other = DirId([1; 16]);
        let enc = c.encrypt(&DirId::ROOT, "notes.txt");
        assert_ne!(enc, c.encrypt(&other, "notes.txt"));
        assert_eq!(c.decrypt(&other, &enc).unwrap_err(), Error::Tampered);
    }

    #[test]
    fn another_vault_cannot_read_names() {
        let enc = cipher().encrypt(&DirId::ROOT, "notes.txt");
        let mut other = NameCipher::new(&VaultKey::from_bytes([4; 32]));
        assert_eq!(
            other.decrypt(&DirId::ROOT, &enc).unwrap_err(),
            Error::Tampered
        );
    }

    #[test]
    fn changed_names_are_refused() {
        let mut c = cipher();
        let enc = c.encrypt(&DirId::ROOT, "notes.txt");
        for i in 0..enc.len() {
            let mut bad = enc.clone().into_bytes();
            bad[i] = if bad[i] == b'a' { b'b' } else { b'a' };
            let bad = String::from_utf8(bad).unwrap();
            assert!(c.decrypt(&DirId::ROOT, &bad).is_err(), "position {i}");
        }
        assert!(c.decrypt(&DirId::ROOT, "").is_err());
        assert!(c.decrypt(&DirId::ROOT, &enc.to_uppercase()).is_err());
    }

    #[test]
    fn dir_storage_names() {
        let c = cipher();
        let a = c.dir_storage_name(&DirId::ROOT);
        assert_eq!(a.len(), 32);
        assert_eq!(a, c.dir_storage_name(&DirId::ROOT));
        assert_ne!(a, c.dir_storage_name(&DirId([1; 16])));
        let other = NameCipher::new(&VaultKey::from_bytes([4; 32]));
        assert_ne!(a, other.dir_storage_name(&DirId::ROOT));
    }

    #[test]
    fn long_names_shorten_to_a_safe_length() {
        let mut c = cipher();
        let enc = c.encrypt(&DirId::ROOT, &"x".repeat(255));
        assert!(enc.len() > MAX_STORED_NAME_LEN);
        let short = shortened_name(&enc);
        assert_eq!(short.len(), 52 + SHORTENED_SUFFIX.len());
        assert_ne!(
            short,
            shortened_name(&c.encrypt(&DirId::ROOT, &"y".repeat(255)))
        );
    }
}
