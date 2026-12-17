//! Known-answer tests.
//!
//! The expected values come from `tests/kat/generate.py`, which builds the
//! same format from its written description with Python's `cryptography`
//! package and shares no code with this crate. If a value here changes, the
//! on-disk format changed: that needs a new `FORMAT_VERSION`, not a new value.

use crate::file::{FileCipher, FileHeader};
use crate::kdf::derive_password_key;
use crate::keys::{FileId, VaultKey};
use crate::names::{DirId, NameCipher};
use crate::{KdfParams, RecoveryKey, VaultHeader};
use sha2::{Digest, Sha256};

fn seq<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn vault_key() -> VaultKey {
    VaultKey::from_bytes(seq(0x00))
}

const PASSWORD: &[u8] = b"correct horse battery staple";

#[test]
fn argon2id_rfc_9106() {
    // RFC 9106 section 5.3, through the argon2 crate directly (it uses a
    // secret and associated data, which Lockbox doesn't).
    use argon2::{Algorithm, Argon2, Version};
    let params = argon2::ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(argon2::AssociatedData::new(&[4; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let a = Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a.hash_password_into(&[1; 32], &[2; 16], &mut out).unwrap();
    assert_eq!(
        hex::encode(out),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );
}

#[test]
fn password_key() {
    let key = derive_password_key(PASSWORD, &seq(0xa0), &KdfParams::MINIMUM).unwrap();
    assert_eq!(
        hex::encode(*key),
        "a5c018c64ca4a709c5efa5b79d9a277befaee6d7fa15d98d82f337c8cfd20be1"
    );
}

#[test]
fn vault_header() {
    let recovery = RecoveryKey::from_bytes([0x7f; 32]);
    let header = VaultHeader::build_for_test(
        &vault_key(),
        seq(0x30),
        seq(0xa0),
        seq(0x50),
        seq(0x70),
        PASSWORD,
        KdfParams::MINIMUM,
        &recovery,
    );
    let expected = "4c42585641554c540100303132333435363738393a3b3c3d3e3f010000010003000000\
        04000000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf505152535455565758595a5b5c5d5e5f6061626364\
        656667f8804d904cb40e1a36ae239e6d7c5f12e9448b61a87c758aa4b1735f16adb91f5cf94c7ee369\
        6c6dbae1ee51f77085bd707172737475767778797a7b7c7d7e7f80818283848586871bd5825ed1f6da\
        9d11da30e8e934606f6b0ba9950170152316e26440d7e26784cff03b90280dbabb67349f5a60999ed4\
        492693346bff2304a1611ab2ef9dc54b69edfcf739a49f90dcdafb93318135ad";
    let expected = expected.replace(char::is_whitespace, "");
    assert_eq!(hex::encode(header.to_bytes()), expected);

    // And the pinned bytes open with both secrets.
    let parsed = VaultHeader::from_bytes(&hex::decode(&expected).unwrap()).unwrap();
    assert_eq!(
        parsed.open_with_password(PASSWORD).unwrap().as_bytes(),
        vault_key().as_bytes()
    );
    assert_eq!(
        parsed.open_with_recovery_key(&recovery).unwrap().as_bytes(),
        vault_key().as_bytes()
    );
}

fn file_cipher() -> FileCipher {
    FileCipher::new(
        &vault_key(),
        &FileHeader {
            file_id: FileId(seq(0x90)),
            updatable: false,
        },
    )
}

#[test]
fn file_key() {
    assert_eq!(
        hex::encode(*vault_key().file_key(&FileId(seq(0x90)))),
        "5a86bf9b139abc3070f586be25ae644a94a880359c62ae0c8b7e8766a78da06f"
    );
}

#[test]
fn last_chunk() {
    let chunk =
        file_cipher().encrypt_chunk_with_nonce(&seq(0xb0), 0, true, b"Lockbox known-answer test");
    assert_eq!(
        hex::encode(&chunk),
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c738acfdb59634ce278c4bff85e498a8634a\
         6e8d4521b295bfaefb8086d8e960fdf8d876eabb8c389381"
    );
    assert_eq!(
        &**file_cipher().decrypt_chunk(0, true, &chunk).unwrap(),
        b"Lockbox known-answer test"
    );
}

#[test]
fn full_chunk() {
    let plain: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let chunk = file_cipher().encrypt_chunk_with_nonce(&seq(0xb0), 5, false, &plain);
    assert_eq!(
        hex::encode(Sha256::digest(&chunk)),
        "9beb092c98ecd6ad3d12a10608a17f13760477fe3afde75d74aee2420615f60d"
    );
}

#[test]
fn names() {
    let mut names = NameCipher::new(&vault_key());
    let dir = DirId([0x22; 16]);
    let enc = names.encrypt(&dir, "Taxes 2026.pdf");
    assert_eq!(enc, "62e6g2jmkuq6ib72yztz3hdpo2ucqumeffwmniodiqemur35");
    assert_eq!(names.decrypt(&dir, &enc).unwrap(), "Taxes 2026.pdf");
    assert_eq!(
        names.dir_storage_name(&DirId::ROOT),
        "nrzrjavqp2gb252hjay54ahownlups52"
    );
    assert_eq!(
        names.dir_storage_name(&dir),
        "k6drmvfhsg2v5ll722fb2azo4wfwcenj"
    );
}
