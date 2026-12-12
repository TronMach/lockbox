//! Starts from a real encrypted file and changes it as the input says:
//! a plain length, a cut, and a list of byte edits. Unchanged files must
//! read back exactly; any change must be refused by both readers.
#![no_main]

use std::io::Read;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use lockbox_core::VaultKey;
use lockbox_core::file::{CHUNK_SIZE, DecryptReader, decrypt_bytes, encrypt_bytes};

static KEY: OnceLock<VaultKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let key = KEY.get_or_init(|| VaultKey::generate().unwrap());
    let len = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize % (3 * CHUNK_SIZE + 7);
    let cut = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let plain: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
    let mut enc = encrypt_bytes(key, &plain).unwrap();
    let original = enc.clone();

    for edit in data[8..].chunks_exact(5) {
        let pos = u32::from_le_bytes(edit[0..4].try_into().unwrap()) as usize % enc.len();
        enc[pos] ^= edit[4];
    }
    // A cut value below the length shortens the file; others leave it.
    if cut < enc.len() {
        enc.truncate(cut);
    }

    let whole = decrypt_bytes(key, &enc);
    let streamed = DecryptReader::new(key, &enc[..]).and_then(|mut r| {
        let mut out = Vec::new();
        r.read_to_end(&mut out).map(|_| out)
    });
    if enc == original {
        assert_eq!(&**whole.unwrap(), &plain[..]);
        assert_eq!(streamed.unwrap(), plain);
    } else {
        assert!(whole.is_err());
        assert!(streamed.is_err());
    }
});
