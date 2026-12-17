//! Any bytes given as a chunk table: no panic, never accepted (they'd need
//! the key's HMAC).
#![no_main]

use libfuzzer_sys::fuzz_target;
use lockbox_core::table::ChunkTable;
use lockbox_core::{FileId, VaultKey};
use std::sync::OnceLock;

static KEY: OnceLock<VaultKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let key = KEY.get_or_init(|| VaultKey::generate().unwrap());
    assert!(ChunkTable::open(key, &FileId([7; 16]), data).is_err());
});
