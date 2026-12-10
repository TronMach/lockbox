//! Any text given to the name decryptor: no panic, never accepted.
#![no_main]

use libfuzzer_sys::fuzz_target;
use lockbox_core::{DirId, NameCipher, VaultKey};
use std::sync::{Mutex, OnceLock};

static NAMES: OnceLock<Mutex<NameCipher>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let names = NAMES.get_or_init(|| Mutex::new(NameCipher::new(&VaultKey::generate().unwrap())));
    if let Ok(text) = std::str::from_utf8(data) {
        assert!(names.lock().unwrap().decrypt(&DirId::ROOT, text).is_err());
    }
});
