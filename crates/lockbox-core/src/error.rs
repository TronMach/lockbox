use std::fmt;

/// Result type of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Why an operation failed.
///
/// Errors never carry key material or decrypted data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The bytes don't start like a Lockbox vault header.
    NotAVault,
    /// The bytes don't start like a file encrypted by Lockbox.
    NotAnEncryptedFile,
    /// The data was written by a format version this build doesn't read.
    UnsupportedVersion(u16),
    /// The data has the wrong length or shape to be read at all.
    Malformed(&'static str),
    /// Argon2id settings are below the minimum or above the maximum this
    /// build accepts (see [`crate::KdfParams`]).
    KdfParamsOutOfRange,
    /// The password or recovery key is wrong, or the part of the header
    /// it unlocks was changed or damaged.
    WrongPasswordOrKey,
    /// Data failed authentication: it was changed, cut short, reordered or
    /// damaged. Nothing from it is returned.
    Tampered,
    /// The recovery words aren't 24 valid recovery words.
    InvalidRecoveryWords,
    /// Argon2id couldn't run (for example, not enough memory).
    Kdf,
    /// The operating system's random number generator failed.
    Random,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotAVault => f.write_str("not a Lockbox vault header"),
            Error::NotAnEncryptedFile => f.write_str("not a file encrypted by Lockbox"),
            Error::UnsupportedVersion(v) => {
                write!(f, "format version {v} isn't supported by this build")
            }
            Error::Malformed(what) => write!(f, "malformed data: {what}"),
            Error::KdfParamsOutOfRange => {
                f.write_str("password key settings are outside the allowed range")
            }
            Error::WrongPasswordOrKey => f.write_str(
                "wrong password or recovery key, or the vault header was changed or damaged",
            ),
            Error::Tampered => {
                f.write_str("data failed authentication: it was changed, cut short or damaged")
            }
            Error::InvalidRecoveryWords => f.write_str("the recovery words aren't valid"),
            Error::Kdf => f.write_str("password key derivation failed"),
            Error::Random => f.write_str("the system random number generator failed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for std::io::Error {
    fn from(err: Error) -> Self {
        let kind = match err {
            Error::Random | Error::Kdf => std::io::ErrorKind::Other,
            _ => std::io::ErrorKind::InvalidData,
        };
        std::io::Error::new(kind, err)
    }
}
