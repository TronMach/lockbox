//! Property tests: encrypt then decrypt gives the same bytes, and any change
//! to encrypted data is refused.

use std::io::{Read, Write};

use lockbox_core::file::{
    CHUNK_SIZE, DecryptReader, ENCRYPTED_CHUNK_SIZE, EncryptWriter, FILE_HEADER_LEN, decrypt_bytes,
    encrypt_bytes, encrypted_len, plain_len,
};
use lockbox_core::names::DirId;
use lockbox_core::{Error, NameCipher, VaultKey};
use proptest::prelude::*;

/// Plain lengths, weighted toward chunk boundaries.
fn lengths() -> impl Strategy<Value = usize> {
    prop_oneof![
        0usize..300,
        (CHUNK_SIZE - 2)..=(CHUNK_SIZE + 2),
        (2 * CHUNK_SIZE - 2)..=(2 * CHUNK_SIZE + 2),
        0usize..(3 * CHUNK_SIZE + 100),
    ]
}

/// Deterministic bytes from a seed, so cases stay small to describe.
fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn key() -> VaultKey {
    VaultKey::generate().unwrap()
}

/// Decrypts through the streaming reader in `step`-byte reads.
fn stream_decrypt(key: &VaultKey, enc: &[u8], step: usize) -> std::io::Result<Vec<u8>> {
    let mut reader = DecryptReader::new(key, enc)?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; step];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn refused_both_ways(key: &VaultKey, enc: &[u8]) -> bool {
    decrypt_bytes(key, enc).is_err() && stream_decrypt(key, enc, 4096).is_err()
}

proptest! {

    #[test]
    fn round_trip(len in lengths(), seed: u64) {
        let key = key();
        let plain = data(len, seed);
        let enc = encrypt_bytes(&key, &plain).unwrap();
        prop_assert_eq!(enc.len() as u64, encrypted_len(len as u64));
        prop_assert_eq!(plain_len(enc.len() as u64), Some(len as u64));
        prop_assert_eq!(&**decrypt_bytes(&key, &enc).unwrap(), &plain[..]);
    }

    #[test]
    fn streaming_round_trip(
        len in lengths(),
        seed: u64,
        write_step in 1usize..100_000,
        read_step in 1usize..100_000,
    ) {
        let key = key();
        let plain = data(len, seed);
        let mut writer = EncryptWriter::new(&key, Vec::new()).unwrap();
        for part in plain.chunks(write_step) {
            writer.write_all(part).unwrap();
        }
        let enc = writer.finish().unwrap();
        prop_assert_eq!(enc.len() as u64, encrypted_len(len as u64));
        prop_assert_eq!(stream_decrypt(&key, &enc, read_step).unwrap(), plain.clone());
        prop_assert_eq!(&**decrypt_bytes(&key, &enc).unwrap(), &plain[..]);
    }

    #[test]
    fn any_flipped_byte_is_refused(len in lengths(), seed: u64, pos: prop::sample::Index, bit in 0u8..8) {
        let key = key();
        let mut enc = encrypt_bytes(&key, &data(len, seed)).unwrap();
        let i = pos.index(enc.len());
        enc[i] ^= 1 << bit;
        prop_assert!(refused_both_ways(&key, &enc), "flip at {} of {}", i, enc.len());
    }

    #[test]
    fn cut_short_is_refused(len in lengths(), seed: u64, cut: prop::sample::Index) {
        let key = key();
        let enc = encrypt_bytes(&key, &data(len, seed)).unwrap();
        let keep = cut.index(enc.len());
        prop_assert!(refused_both_ways(&key, &enc[..keep]), "kept {} of {}", keep, enc.len());
    }

    #[test]
    fn extended_is_refused(len in lengths(), seed: u64, extra in prop::collection::vec(any::<u8>(), 1..100)) {
        let key = key();
        let mut enc = encrypt_bytes(&key, &data(len, seed)).unwrap();
        enc.extend_from_slice(&extra);
        prop_assert!(refused_both_ways(&key, &enc));
    }

    #[test]
    fn wrong_key_is_refused(len in lengths(), seed: u64) {
        let enc = encrypt_bytes(&key(), &data(len, seed)).unwrap();
        prop_assert!(refused_both_ways(&key(), &enc));
    }

    #[test]
    fn swapped_chunks_are_refused(chunks in 2usize..4, seed: u64) {
        let key = key();
        let mut enc = encrypt_bytes(&key, &data(chunks * CHUNK_SIZE + 10, seed)).unwrap();
        let a = FILE_HEADER_LEN;
        let b = FILE_HEADER_LEN + ENCRYPTED_CHUNK_SIZE;
        let first: Vec<u8> = enc[a..b].to_vec();
        let second: Vec<u8> = enc[b..b + ENCRYPTED_CHUNK_SIZE].to_vec();
        enc[a..b].copy_from_slice(&second);
        enc[b..b + ENCRYPTED_CHUNK_SIZE].copy_from_slice(&first);
        prop_assert!(refused_both_ways(&key, &enc));
    }

    #[test]
    fn chunks_from_another_file_are_refused(seed: u64) {
        // Same vault key and same plain text, but each file has its own ID.
        let key = key();
        let plain = data(2 * CHUNK_SIZE + 10, seed);
        let mut one = encrypt_bytes(&key, &plain).unwrap();
        let two = encrypt_bytes(&key, &plain).unwrap();
        let a = FILE_HEADER_LEN;
        let b = FILE_HEADER_LEN + ENCRYPTED_CHUNK_SIZE;
        one[a..b].copy_from_slice(&two[a..b]);
        prop_assert!(refused_both_ways(&key, &one));
    }

    #[test]
    fn names_round_trip(name in "\\PC{0,120}", dir: [u8; 16]) {
        let mut names = NameCipher::new(&key());
        let dir = DirId(dir);
        let enc = names.encrypt(&dir, &name);
        prop_assert_eq!(names.decrypt(&dir, &enc).unwrap(), name);
    }

    #[test]
    fn changed_names_are_refused(name in "\\PC{0,60}", pos: prop::sample::Index, sub in 0usize..32) {
        let mut names = NameCipher::new(&key());
        let enc = names.encrypt(&DirId::ROOT, &name);
        let mut bytes = enc.clone().into_bytes();
        let i = pos.index(bytes.len());
        let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
        let replacement = alphabet[sub];
        prop_assume!(bytes[i] != replacement);
        bytes[i] = replacement;
        let bad = String::from_utf8(bytes).unwrap();
        prop_assert!(names.decrypt(&DirId::ROOT, &bad).is_err());
    }
}

#[test]
fn empty_file_is_one_chunk() {
    let key = key();
    let enc = encrypt_bytes(&key, b"").unwrap();
    assert_eq!(enc.len(), FILE_HEADER_LEN + 40);
    assert!(decrypt_bytes(&key, &enc).unwrap().is_empty());
    // The header alone is not an empty file.
    assert_eq!(
        decrypt_bytes(&key, &enc[..FILE_HEADER_LEN]).unwrap_err(),
        Error::Tampered
    );
}

#[test]
fn unfinished_writer_is_refused() {
    // A crash before `finish` must not leave a file that reads as complete.
    let key = key();
    let mut out = Vec::new();
    {
        let mut writer = EncryptWriter::new(&key, &mut out).unwrap();
        writer.write_all(&data(3 * CHUNK_SIZE, 1)).unwrap();
        // Dropped without finish().
    }
    assert!(refused_both_ways(&key, &out));
}

#[test]
fn reader_stays_failed_after_tampering() {
    let key = key();
    let mut enc = encrypt_bytes(&key, &data(3 * CHUNK_SIZE, 2)).unwrap();
    // Damage the second chunk: the first still reads, then every read fails.
    enc[FILE_HEADER_LEN + ENCRYPTED_CHUNK_SIZE + 100] ^= 1;
    let mut reader = DecryptReader::new(&key, &enc[..]).unwrap();
    let mut first = vec![0u8; CHUNK_SIZE];
    reader.read_exact(&mut first).unwrap();
    let mut buf = [0u8; 10];
    for _ in 0..3 {
        let err = reader.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            err.get_ref().unwrap().downcast_ref::<Error>(),
            Some(&Error::Tampered)
        );
    }
}

#[test]
fn not_an_encrypted_file() {
    let key = key();
    assert_eq!(
        decrypt_bytes(&key, b"hello").unwrap_err(),
        Error::NotAnEncryptedFile
    );
    assert_eq!(
        decrypt_bytes(&key, b"LBXF").unwrap_err(),
        Error::Malformed("encrypted file header is too short")
    );
    let mut enc = encrypt_bytes(&key, b"x").unwrap();
    enc[4] = 9;
    assert_eq!(
        decrypt_bytes(&key, &enc).unwrap_err(),
        Error::UnsupportedVersion(9)
    );
}

#[test]
fn plain_len_refuses_impossible_sizes() {
    assert_eq!(plain_len(0), None);
    assert_eq!(plain_len(FILE_HEADER_LEN as u64), None);
    assert_eq!(plain_len(FILE_HEADER_LEN as u64 + 39), None);
    assert_eq!(plain_len(FILE_HEADER_LEN as u64 + 40), Some(0));
    // A full chunk followed by an empty last chunk is never written.
    assert_eq!(
        plain_len((FILE_HEADER_LEN + ENCRYPTED_CHUNK_SIZE + 40) as u64),
        None
    );
}
