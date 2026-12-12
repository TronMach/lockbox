//! The recovery key: 256 random bits, shown once as 24 words.

use std::fmt;

use bip39::{Language, Mnemonic};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{KEY_LEN, derive_from, label};
use crate::{Error, Result, random_array};

/// Number of words in a recovery key.
pub const RECOVERY_WORDS: usize = 24;

/// A recovery key: 256 random bits that open a vault without the password.
///
/// It's written as 24 words from the BIP-39 English list (the last word
/// carries a checksum, so most typing mistakes are caught). Lockbox shows it
/// once at vault creation and never stores it in plain form. Because it's
/// already 256 random bits, it needs no slow key derivation: HKDF turns it
/// into the key that wraps the vault key.
///
/// It's wiped from memory when dropped and never printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct RecoveryKey([u8; KEY_LEN]);

impl RecoveryKey {
    /// Makes a new random recovery key.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_array()?))
    }

    /// Reads a recovery key from its 24 words.
    ///
    /// Case and extra spaces or line breaks between words don't matter.
    pub fn from_words(words: &str) -> Result<Self> {
        let normalized = Zeroizing::new(
            words
                .split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
                .join(" "),
        );
        let mut mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
            .map_err(|_| Error::InvalidRecoveryWords)?;
        if mnemonic.word_count() != RECOVERY_WORDS {
            mnemonic.zeroize();
            return Err(Error::InvalidRecoveryWords);
        }
        let (mut entropy, len) = mnemonic.to_entropy_array();
        mnemonic.zeroize();
        debug_assert_eq!(len, KEY_LEN);
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&entropy[..KEY_LEN]);
        entropy.zeroize();
        Ok(Self(key))
    }

    /// The 24 words, separated by single spaces.
    pub fn to_words(&self) -> Zeroizing<String> {
        let mut mnemonic =
            Mnemonic::from_entropy_in(Language::English, &self.0).expect("32 bytes is valid");
        let mut out = Zeroizing::new(String::with_capacity(RECOVERY_WORDS * 9));
        for (i, word) in mnemonic.words().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(word);
        }
        mnemonic.zeroize();
        out
    }

    /// The key that wraps a vault key in the header of the vault with this ID.
    pub(crate) fn wrapping_key(&self, vault_id: &[u8; 16]) -> Zeroizing<[u8; KEY_LEN]> {
        derive_from(&self.0, Some(vault_id), &[label::RECOVERY_WRAP])
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from the BIP-39 reference test set (trezor/python-mnemonic
    // vectors.json), the 24-word English entries.
    const VECTORS: &[([u8; 32], &str)] = &[
        (
            [0x00; 32],
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon art",
        ),
        (
            [0x7f; 32],
            "legal winner thank year wave sausage worth useful legal winner thank year wave \
             sausage worth useful legal winner thank year wave sausage worth title",
        ),
        (
            [0x80; 32],
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd \
             amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
        ),
        (
            [0xff; 32],
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo \
             zoo zoo vote",
        ),
    ];

    #[test]
    fn known_answers() {
        for (entropy, words) in VECTORS {
            let key = RecoveryKey::from_bytes(*entropy);
            assert_eq!(key.to_words().as_str(), *words);
            assert_eq!(RecoveryKey::from_words(words).unwrap(), key);
        }
    }

    #[test]
    fn round_trip() {
        let key = RecoveryKey::generate().unwrap();
        let words = key.to_words();
        assert_eq!(words.split(' ').count(), RECOVERY_WORDS);
        assert_eq!(RecoveryKey::from_words(&words).unwrap(), key);
    }

    #[test]
    fn case_and_spacing_are_ignored() {
        let key = RecoveryKey::from_bytes([0x7f; 32]);
        let messy = key.to_words().to_uppercase().replace(' ', " \n\t ");
        assert_eq!(
            RecoveryKey::from_words(&format!("  {messy}  ")).unwrap(),
            key
        );
    }

    #[test]
    fn bad_words_are_refused() {
        let good = RecoveryKey::from_bytes([0x7f; 32]).to_words();
        // Wrong checksum word.
        let bad_checksum = good.replace("title", "trouble");
        // A word not on the list.
        let unknown = good.replacen("legal", "legall", 1);
        // Twelve words is a valid BIP-39 phrase but not a Lockbox key.
        let twelve = good.split(' ').take(12).collect::<Vec<_>>().join(" ");
        for words in [bad_checksum, unknown, twelve, String::new()] {
            assert_eq!(
                RecoveryKey::from_words(&words),
                Err(Error::InvalidRecoveryWords),
                "{words}"
            );
        }
    }

    #[test]
    fn debug_hides_the_key() {
        assert_eq!(
            format!("{:?}", RecoveryKey::from_bytes([1; 32])),
            "RecoveryKey(..)"
        );
    }
}
