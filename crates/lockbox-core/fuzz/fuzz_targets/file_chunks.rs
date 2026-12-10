//! Any bytes given to the file and chunk readers: no panic, never accepted
//! (random bytes can't authenticate), and the whole-file and streaming
//! readers agree.
#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;
use lockbox_core::VaultKey;
use lockbox_core::file::{DecryptReader, decrypt_bytes};
use std::sync::OnceLock;

static KEY: OnceLock<VaultKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let key = KEY.get_or_init(|| VaultKey::generate().unwrap());
    let whole = decrypt_bytes(key, data);
    let streamed = DecryptReader::new(key, data).and_then(|mut r| {
        let mut out = Vec::new();
        r.read_to_end(&mut out).map(|_| out)
    });
    assert!(whole.is_err());
    assert!(streamed.is_err());
});
