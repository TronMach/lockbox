//! Vault format and encryption for Lockbox.
//!
//! This crate holds everything that turns a password and plain bytes into
//! encrypted vault data and back. It has no Windows code and no file system
//! code: callers (the command-line tool and the mount) decide where bytes go.
//!
//! The pieces, from the outside in:
//!
//! - [`VaultHeader`]: a small self-contained header per vault. It stores the
//!   random 256-bit [`VaultKey`] twice: wrapped by a key derived from the
//!   master password with Argon2id ([`KdfParams`]), and wrapped by a
//!   [`RecoveryKey`] (24 words). An HMAC over the whole header, keyed from the
//!   vault key, refuses a header with any changed byte.
//! - [`file`](mod@file): file contents in 64 KiB chunks of XChaCha20-Poly1305, each with
//!   a random nonce and bound to the file ID, its chunk number and a "last
//!   chunk" flag. Per-file keys come from the vault key through HKDF.
//! - [`table`](mod@table): for files changed in place, the tag of every
//!   chunk, so a chunk from an earlier version can't be put back.
//! - [`names`](mod@names): file and folder names, encrypted with AES-SIV and bound to the
//!   ID of the folder that holds them.
//!
//! Anything that fails authentication is refused with an [`Error`], never
//! returned as plain data.

#![forbid(unsafe_code)]

mod base32;
mod error;
pub mod file;
mod header;
mod kdf;
mod keys;
pub mod names;
mod recovery;
pub mod table;

#[cfg(test)]
mod kat;

pub use error::{Error, Result};
pub use header::{HEADER_LEN, VaultHeader};
pub use kdf::KdfParams;
pub use keys::{FileId, VaultKey};
pub use names::{DirId, NameCipher};
pub use recovery::RecoveryKey;

/// Version of the on-disk vault format this build writes and reads.
///
/// It's stored in every vault header and every encrypted file. A build
/// refuses data with any other version rather than guessing at it.
pub const FORMAT_VERSION: u16 = 1;

/// Fills `buf` from the operating system's random number generator.
pub(crate) fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// Returns an array of random bytes from the operating system.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    random_bytes(&mut out)?;
    Ok(out)
}
