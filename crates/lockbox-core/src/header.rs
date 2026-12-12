//! The vault header: the vault key, wrapped twice, plus everything needed
//! to unwrap it.
//!
//! Layout (version 1, integers little-endian, 231 bytes in all):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 8 | magic `LBXVAULT` |
//! | 8 | 2 | format version (1) |
//! | 10 | 16 | vault ID (random) |
//! | 26 | 1 | key derivation algorithm (1 = Argon2id v1.3) |
//! | 27 | 4 | Argon2id memory in KiB |
//! | 31 | 4 | Argon2id passes |
//! | 35 | 4 | Argon2id lanes |
//! | 39 | 16 | Argon2id salt (random) |
//! | 55 | 24 | password slot nonce |
//! | 79 | 48 | vault key wrapped by the password key (32 + 16-byte tag) |
//! | 127 | 24 | recovery slot nonce |
//! | 151 | 48 | vault key wrapped by the recovery key (32 + 16-byte tag) |
//! | 199 | 32 | HMAC-SHA256 of bytes 0..199, keyed from the vault key |
//!
//! Each slot is XChaCha20-Poly1305 with a random nonce. The password slot's
//! associated data is a label and bytes 0..55, so the Argon2id settings and
//! salt can't be swapped without the unwrap failing. The recovery slot's is a
//! label and bytes 0..26, so changing the password doesn't touch it. After
//! either slot unwraps the vault key, the HMAC checks every other byte, so a
//! header with any changed byte is refused whichever secret opens it.

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::kdf::{SALT_LEN, derive_password_key};
use crate::keys::{KEY_LEN, VaultKey, label};
use crate::{Error, FORMAT_VERSION, KdfParams, RecoveryKey, Result, random_array};

/// Length of a vault header in bytes.
pub const HEADER_LEN: usize = 231;

const MAGIC: &[u8; 8] = b"LBXVAULT";
const KDF_ARGON2ID: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const WRAPPED_LEN: usize = KEY_LEN + TAG_LEN;
const MAC_LEN: usize = 32;

const PASSWORD_SLOT_LABEL: &[u8] = b"lockbox v1 password slot";
const RECOVERY_SLOT_LABEL: &[u8] = b"lockbox v1 recovery slot";

// Field offsets, matching the table above.
const OFF_VERSION: usize = 8;
const OFF_VAULT_ID: usize = 10;
const OFF_KDF: usize = 26;
const OFF_SALT: usize = 39;
const OFF_PW_NONCE: usize = 55;
const OFF_PW_WRAPPED: usize = 79;
const OFF_RC_NONCE: usize = 127;
const OFF_RC_WRAPPED: usize = 151;
const OFF_MAC: usize = 199;

/// One wrapped copy of the vault key.
#[derive(Clone, PartialEq, Eq)]
struct Slot {
    nonce: [u8; NONCE_LEN],
    wrapped: [u8; WRAPPED_LEN],
}

/// A parsed vault header.
///
/// Parsing checks only the shape and ranges. Nothing in it is trusted
/// until [`VaultHeader::open_with_password`] or
/// [`VaultHeader::open_with_recovery_key`] has unwrapped the vault key and
/// checked the HMAC.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultHeader {
    vault_id: [u8; 16],
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    password: Slot,
    recovery: Slot,
    mac: [u8; MAC_LEN],
}

impl std::fmt::Debug for VaultHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultHeader")
            .field("vault_id", &self.vault_id)
            .field("kdf", &self.kdf)
            .finish_non_exhaustive()
    }
}

impl VaultHeader {
    /// Makes a new vault: a random vault key, wrapped by `password` (with
    /// Argon2id `kdf` settings and a random salt) and by `recovery`.
    ///
    /// Returns the header to store and the vault key to use now.
    pub fn create(
        password: &[u8],
        kdf: KdfParams,
        recovery: &RecoveryKey,
    ) -> Result<(Self, VaultKey)> {
        kdf.validate()?;
        let key = VaultKey::generate()?;
        let vault_id: [u8; 16] = random_array()?;
        let mut header = Self {
            vault_id,
            kdf,
            salt: [0; SALT_LEN],
            password: Slot::empty(),
            recovery: Slot::empty(),
            mac: [0; MAC_LEN],
        };
        header.set_password(&key, password, kdf)?;
        header.set_recovery_key(&key, recovery)?;
        Ok((header, key))
    }

    /// The vault's random ID. It isn't secret.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// The Argon2id settings stored in the header.
    pub fn kdf_params(&self) -> KdfParams {
        self.kdf
    }

    /// Unwraps the vault key with the master password.
    ///
    /// This runs Argon2id with the header's settings, so it takes as long as
    /// those were calibrated for.
    pub fn open_with_password(&self, password: &[u8]) -> Result<VaultKey> {
        let kek = derive_password_key(password, &self.salt, &self.kdf)?;
        let aad = self.password_aad();
        let key = unwrap(&kek, &self.password, &aad)?;
        self.check_mac(&key)?;
        Ok(key)
    }

    /// Unwraps the vault key with the recovery key.
    pub fn open_with_recovery_key(&self, recovery: &RecoveryKey) -> Result<VaultKey> {
        let kek = recovery.wrapping_key(&self.vault_id);
        let aad = self.recovery_aad();
        let key = unwrap(&kek, &self.recovery, &aad)?;
        self.check_mac(&key)?;
        Ok(key)
    }

    /// Replaces the password (and optionally the Argon2id settings) without
    /// touching the vault key, so no file needs encrypting again.
    ///
    /// `key` must be this vault's key, from one of the `open_*` functions.
    /// The recovery key keeps working.
    pub fn set_password(&mut self, key: &VaultKey, password: &[u8], kdf: KdfParams) -> Result<()> {
        kdf.validate()?;
        self.kdf = kdf;
        self.salt = random_array()?;
        let kek = derive_password_key(password, &self.salt, &self.kdf)?;
        let aad = self.password_aad();
        self.password = wrap(&kek, key, &aad)?;
        self.mac = self.compute_mac(key);
        Ok(())
    }

    /// Replaces the recovery key without touching the vault key. The old
    /// recovery key stops working; the password keeps working.
    pub fn set_recovery_key(&mut self, key: &VaultKey, recovery: &RecoveryKey) -> Result<()> {
        let kek = recovery.wrapping_key(&self.vault_id);
        let aad = self.recovery_aad();
        self.recovery = wrap(&kek, key, &aad)?;
        self.mac = self.compute_mac(key);
        Ok(())
    }

    /// The header as bytes, to store in the vault.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..OFF_MAC].copy_from_slice(&self.authenticated_bytes());
        out[OFF_MAC..].copy_from_slice(&self.mac);
        out
    }

    /// Reads a header from bytes. Checks the magic, the version, the length
    /// and the Argon2id settings' range; nothing more until it's opened.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
            return Err(Error::NotAVault);
        }
        if bytes.len() < OFF_VAULT_ID {
            return Err(Error::Malformed("vault header is too short"));
        }
        let version = u16::from_le_bytes([bytes[OFF_VERSION], bytes[OFF_VERSION + 1]]);
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        if bytes.len() != HEADER_LEN {
            return Err(Error::Malformed("vault header has the wrong length"));
        }
        if bytes[OFF_KDF] != KDF_ARGON2ID {
            return Err(Error::Malformed("unknown key derivation algorithm"));
        }
        let kdf = KdfParams {
            memory_kib: read_u32(bytes, OFF_KDF + 1),
            iterations: read_u32(bytes, OFF_KDF + 5),
            parallelism: read_u32(bytes, OFF_KDF + 9),
        };
        kdf.validate()?;
        Ok(Self {
            vault_id: array(bytes, OFF_VAULT_ID),
            kdf,
            salt: array(bytes, OFF_SALT),
            password: Slot {
                nonce: array(bytes, OFF_PW_NONCE),
                wrapped: array(bytes, OFF_PW_WRAPPED),
            },
            recovery: Slot {
                nonce: array(bytes, OFF_RC_NONCE),
                wrapped: array(bytes, OFF_RC_WRAPPED),
            },
            mac: array(bytes, OFF_MAC),
        })
    }

    /// Bytes 0..199: everything but the HMAC.
    fn authenticated_bytes(&self) -> [u8; OFF_MAC] {
        let mut out = [0u8; OFF_MAC];
        out[..OFF_VERSION].copy_from_slice(MAGIC);
        out[OFF_VERSION..OFF_VAULT_ID].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[OFF_VAULT_ID..OFF_KDF].copy_from_slice(&self.vault_id);
        out[OFF_KDF] = KDF_ARGON2ID;
        out[OFF_KDF + 1..OFF_KDF + 5].copy_from_slice(&self.kdf.memory_kib.to_le_bytes());
        out[OFF_KDF + 5..OFF_KDF + 9].copy_from_slice(&self.kdf.iterations.to_le_bytes());
        out[OFF_KDF + 9..OFF_SALT].copy_from_slice(&self.kdf.parallelism.to_le_bytes());
        out[OFF_SALT..OFF_PW_NONCE].copy_from_slice(&self.salt);
        out[OFF_PW_NONCE..OFF_PW_WRAPPED].copy_from_slice(&self.password.nonce);
        out[OFF_PW_WRAPPED..OFF_RC_NONCE].copy_from_slice(&self.password.wrapped);
        out[OFF_RC_NONCE..OFF_RC_WRAPPED].copy_from_slice(&self.recovery.nonce);
        out[OFF_RC_WRAPPED..OFF_MAC].copy_from_slice(&self.recovery.wrapped);
        out
    }

    fn password_aad(&self) -> Vec<u8> {
        [
            PASSWORD_SLOT_LABEL,
            &self.authenticated_bytes()[..OFF_PW_NONCE],
        ]
        .concat()
    }

    fn recovery_aad(&self) -> Vec<u8> {
        [RECOVERY_SLOT_LABEL, &self.authenticated_bytes()[..OFF_KDF]].concat()
    }

    fn compute_mac(&self, key: &VaultKey) -> [u8; MAC_LEN] {
        let mac_key = key.derive::<KEY_LEN>(&[label::HEADER_MAC]);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key.as_ref())
            .expect("HMAC takes any key length");
        mac.update(&self.authenticated_bytes());
        mac.finalize().into_bytes().into()
    }

    fn check_mac(&self, key: &VaultKey) -> Result<()> {
        let mac_key = key.derive::<KEY_LEN>(&[label::HEADER_MAC]);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key.as_ref())
            .expect("HMAC takes any key length");
        mac.update(&self.authenticated_bytes());
        // Constant-time comparison.
        mac.verify_slice(&self.mac).map_err(|_| Error::Tampered)
    }
}

#[cfg(test)]
impl VaultHeader {
    /// Builds a header from fixed inputs, for known-answer tests.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_for_test(
        key: &VaultKey,
        vault_id: [u8; 16],
        salt: [u8; SALT_LEN],
        password_nonce: [u8; NONCE_LEN],
        recovery_nonce: [u8; NONCE_LEN],
        password: &[u8],
        kdf: KdfParams,
        recovery: &RecoveryKey,
    ) -> Self {
        let mut header = Self {
            vault_id,
            kdf,
            salt,
            password: Slot::empty(),
            recovery: Slot::empty(),
            mac: [0; MAC_LEN],
        };
        let kek = derive_password_key(password, &salt, &kdf).unwrap();
        header.password =
            wrap_with_nonce(&kek, key, &header.password_aad(), password_nonce).unwrap();
        let kek = recovery.wrapping_key(&vault_id);
        header.recovery =
            wrap_with_nonce(&kek, key, &header.recovery_aad(), recovery_nonce).unwrap();
        header.mac = header.compute_mac(key);
        header
    }
}

impl Slot {
    fn empty() -> Self {
        Self {
            nonce: [0; NONCE_LEN],
            wrapped: [0; WRAPPED_LEN],
        }
    }
}

fn wrap(kek: &[u8; KEY_LEN], key: &VaultKey, aad: &[u8]) -> Result<Slot> {
    wrap_with_nonce(kek, key, aad, random_array()?)
}

fn wrap_with_nonce(
    kek: &[u8; KEY_LEN],
    key: &VaultKey,
    aad: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Slot> {
    let cipher = XChaCha20Poly1305::new_from_slice(kek).expect("key is 32 bytes");
    let mut buf = Zeroizing::new(key.as_bytes().to_vec());
    cipher
        .encrypt_in_place(&XNonce::from(nonce), aad, &mut *buf)
        .map_err(|_| Error::Malformed("key wrap failed"))?;
    let mut wrapped = [0u8; WRAPPED_LEN];
    wrapped.copy_from_slice(&buf);
    Ok(Slot { nonce, wrapped })
}

fn unwrap(kek: &[u8; KEY_LEN], slot: &Slot, aad: &[u8]) -> Result<VaultKey> {
    let cipher = XChaCha20Poly1305::new_from_slice(kek).expect("key is 32 bytes");
    let mut buf = Zeroizing::new(slot.wrapped.to_vec());
    cipher
        .decrypt_in_place(&XNonce::from(slot.nonce), aad, &mut *buf)
        .map_err(|_| Error::WrongPasswordOrKey)?;
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&buf);
    Ok(VaultKey::from_bytes(key))
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(array(bytes, at))
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    bytes[at..at + N].try_into().expect("length checked")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recovery() -> RecoveryKey {
        RecoveryKey::from_bytes([7; 32])
    }

    #[test]
    fn layout_offsets_add_up() {
        assert_eq!(OFF_SALT, OFF_KDF + 1 + 12);
        assert_eq!(OFF_PW_NONCE, OFF_SALT + SALT_LEN);
        assert_eq!(OFF_PW_WRAPPED, OFF_PW_NONCE + NONCE_LEN);
        assert_eq!(OFF_RC_NONCE, OFF_PW_WRAPPED + WRAPPED_LEN);
        assert_eq!(OFF_RC_WRAPPED, OFF_RC_NONCE + NONCE_LEN);
        assert_eq!(OFF_MAC, OFF_RC_WRAPPED + WRAPPED_LEN);
        assert_eq!(HEADER_LEN, OFF_MAC + MAC_LEN);
    }

    #[test]
    fn create_then_open_both_ways() {
        let (header, key) =
            VaultHeader::create(b"correct horse", KdfParams::MINIMUM, &recovery()).unwrap();
        let bytes = header.to_bytes();
        let parsed = VaultHeader::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, header);
        let by_password = parsed.open_with_password(b"correct horse").unwrap();
        let by_recovery = parsed.open_with_recovery_key(&recovery()).unwrap();
        assert_eq!(by_password.as_bytes(), key.as_bytes());
        assert_eq!(by_recovery.as_bytes(), key.as_bytes());
    }

    #[test]
    fn wrong_secrets_are_refused() {
        let (header, _) =
            VaultHeader::create(b"correct horse", KdfParams::MINIMUM, &recovery()).unwrap();
        assert_eq!(
            header.open_with_password(b"correct hors").unwrap_err(),
            Error::WrongPasswordOrKey
        );
        assert_eq!(
            header
                .open_with_recovery_key(&RecoveryKey::from_bytes([8; 32]))
                .unwrap_err(),
            Error::WrongPasswordOrKey
        );
    }

    #[test]
    fn changing_the_password_keeps_the_key_and_recovery() {
        let (mut header, key) =
            VaultHeader::create(b"old", KdfParams::MINIMUM, &recovery()).unwrap();
        let old_bytes = header.to_bytes();
        let stronger = KdfParams {
            iterations: 4,
            ..KdfParams::MINIMUM
        };
        header.set_password(&key, b"new", stronger).unwrap();
        let header = VaultHeader::from_bytes(&header.to_bytes()).unwrap();
        assert_eq!(header.kdf_params(), stronger);
        assert_eq!(
            header.open_with_password(b"new").unwrap().as_bytes(),
            key.as_bytes()
        );
        assert_eq!(
            header.open_with_password(b"old").unwrap_err(),
            Error::WrongPasswordOrKey
        );
        assert_eq!(
            header
                .open_with_recovery_key(&recovery())
                .unwrap()
                .as_bytes(),
            key.as_bytes()
        );
        // The vault ID and the recovery slot are untouched.
        let new_bytes = header.to_bytes();
        assert_eq!(old_bytes[..OFF_KDF], new_bytes[..OFF_KDF]);
        assert_eq!(
            old_bytes[OFF_RC_NONCE..OFF_MAC],
            new_bytes[OFF_RC_NONCE..OFF_MAC]
        );
    }

    #[test]
    fn replacing_the_recovery_key() {
        let (mut header, key) =
            VaultHeader::create(b"pw", KdfParams::MINIMUM, &recovery()).unwrap();
        let new = RecoveryKey::from_bytes([9; 32]);
        header.set_recovery_key(&key, &new).unwrap();
        assert_eq!(
            header.open_with_recovery_key(&new).unwrap().as_bytes(),
            key.as_bytes()
        );
        assert_eq!(
            header.open_with_recovery_key(&recovery()).unwrap_err(),
            Error::WrongPasswordOrKey
        );
    }

    #[test]
    fn weak_settings_are_refused_when_creating() {
        let weak = KdfParams {
            iterations: 1,
            ..KdfParams::MINIMUM
        };
        assert_eq!(
            VaultHeader::create(b"pw", weak, &recovery()).unwrap_err(),
            Error::KdfParamsOutOfRange
        );
    }

    #[test]
    fn every_changed_byte_is_refused() {
        // Opening with the recovery key is quick (no Argon2id), so try every
        // byte. The HMAC covers the password slot too.
        let (header, _) = VaultHeader::create(b"pw", KdfParams::MINIMUM, &recovery()).unwrap();
        let bytes = header.to_bytes();
        for i in 0..HEADER_LEN {
            for bit in [0x01u8, 0x80] {
                let mut bad = bytes;
                bad[i] ^= bit;
                let opened = VaultHeader::from_bytes(&bad)
                    .and_then(|h| h.open_with_recovery_key(&recovery()));
                assert!(opened.is_err(), "byte {i} bit {bit:#x} was accepted");
            }
        }
    }

    #[test]
    fn changed_password_slot_is_refused_with_the_password() {
        let (header, _) = VaultHeader::create(b"pw", KdfParams::MINIMUM, &recovery()).unwrap();
        let bytes = header.to_bytes();
        // One byte in each field the password path reads.
        for i in [
            0,
            9,
            12,
            OFF_KDF + 2,
            OFF_SALT,
            OFF_PW_NONCE,
            OFF_PW_WRAPPED + 40,
            OFF_RC_WRAPPED,
            OFF_MAC + 5,
        ] {
            let mut bad = bytes;
            bad[i] ^= 0x01;
            let opened = VaultHeader::from_bytes(&bad).and_then(|h| h.open_with_password(b"pw"));
            assert!(opened.is_err(), "byte {i} was accepted");
        }
    }

    #[test]
    fn wrong_lengths_and_versions_are_refused() {
        let (header, _) = VaultHeader::create(b"pw", KdfParams::MINIMUM, &recovery()).unwrap();
        let bytes = header.to_bytes();
        assert_eq!(VaultHeader::from_bytes(&[]).unwrap_err(), Error::NotAVault);
        assert_eq!(
            VaultHeader::from_bytes(b"LBXVAULT").unwrap_err(),
            Error::Malformed("vault header is too short")
        );
        assert!(matches!(
            VaultHeader::from_bytes(&bytes[..HEADER_LEN - 1]),
            Err(Error::Malformed(_))
        ));
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(matches!(
            VaultHeader::from_bytes(&longer),
            Err(Error::Malformed(_))
        ));
        let mut v2 = bytes;
        v2[OFF_VERSION] = 2;
        assert_eq!(
            VaultHeader::from_bytes(&v2).unwrap_err(),
            Error::UnsupportedVersion(2)
        );
    }

    #[test]
    fn debug_hides_the_slots() {
        let (header, key) = VaultHeader::create(b"pw", KdfParams::MINIMUM, &recovery()).unwrap();
        let shown = format!("{header:?} {key:?}");
        assert!(
            !shown.contains("wrapped") && !shown.contains("mac"),
            "{shown}"
        );
    }
}
