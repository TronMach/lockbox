//! Any bytes given to the vault header reader: no panic, and anything it
//! accepts writes back out as the same bytes. Opening uses the recovery key
//! (no Argon2id), so a hostile header can't make the fuzzer run out of memory.
#![no_main]

use libfuzzer_sys::fuzz_target;
use lockbox_core::{RecoveryKey, VaultHeader};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = VaultHeader::from_bytes(data) {
        assert_eq!(&header.to_bytes()[..], data);
        let recovery = RecoveryKey::from_words(
            "legal winner thank year wave sausage worth useful legal winner thank year \
             wave sausage worth useful legal winner thank year wave sausage worth title",
        )
        .unwrap();
        // Random bytes must never unwrap: the slot and the HMAC refuse them.
        assert!(header.open_with_recovery_key(&recovery).is_err());
    }
});
