//! Shows an unlocked Lockbox vault as a folder through WinFsp.
//!
//! Milestones 4 (read-only) and 5 (read-write) fill this in.

/// Vault format version this mount layer understands.
pub fn supported_format() -> u16 {
    lockbox_core::FORMAT_VERSION
}

#[cfg(test)]
mod tests {
    #[test]
    fn supports_core_format() {
        assert_eq!(super::supported_format(), lockbox_core::FORMAT_VERSION);
    }
}
