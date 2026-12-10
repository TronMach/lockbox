//! Vault format and encryption for Lockbox.
//!
//! Milestone 2 fills this in: vault header, Argon2id, key wrapping,
//! recovery key, chunked file encryption and name encryption.
//! This crate stays free of Windows code.

/// Version of the on-disk vault format this build writes.
pub const FORMAT_VERSION: u16 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_version_is_set() {
        assert_eq!(FORMAT_VERSION, 1);
    }
}
