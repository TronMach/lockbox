//! Builds small vaults for the mount tests, straight through the library
//! (no command-line tool), so the tests control every byte.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use lockbox_core::{DirId, KdfParams, RecoveryKey, VaultHeader, file};
use lockbox_mount::VaultFs;
use lockbox_vault::vault::{self, Kind, Vault};

pub const PASSWORD: &[u8] = b"mount test password";

/// Size of a plain chunk.
pub const CHUNK: usize = file::CHUNK_SIZE;

/// Pseudo-random bytes.
pub fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A name whose encrypted form is stored shortened.
pub fn long_name() -> String {
    format!("{}.txt", "long name ".repeat(18))
}

/// A name in the band between the two safe ones: long enough that its
/// stored path is long, short enough that its encrypted form is stored
/// whole instead of shortened to a hash. That band is what used to be lost
/// when a stored path passed `MAX_PATH` (see `tests/long_names.rs`).
pub fn middling_name() -> String {
    format!("{}.txt", "middling name ".repeat(6))
}

/// A vault on disk and what's in it.
pub struct TestVault {
    pub root: PathBuf,
    /// `/`-separated path to contents.
    pub files: BTreeMap<String, Vec<u8>>,
    pub folders: Vec<String>,
}

/// Adds a file to folder `dir` of an open vault.
pub fn add_file(vault: &mut Vault, dir: &DirId, name: &str, data: &[u8]) -> PathBuf {
    let target = vault.target(dir, name, Kind::File);
    if let Some((side, encrypted)) = &target.long_name {
        fs::write(side, encrypted).unwrap();
    }
    fs::write(
        &target.path,
        file::encrypt_bytes(vault.key(), data).unwrap(),
    )
    .unwrap();
    target.path
}

/// Makes a vault at `<dir>/test.lockbox` holding nested and empty folders,
/// an empty file, files around the chunk size, a long name, a non-ASCII
/// name and a mixed-case name.
pub fn build(dir: &Path) -> TestVault {
    let root = dir.join("test.lockbox");
    fs::create_dir(&root).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    let (header, key) = VaultHeader::create(PASSWORD, KdfParams::MINIMUM, &recovery).unwrap();
    vault::write_header(&root, &header, PASSWORD).unwrap();
    let mut v = Vault::new(root.clone(), header, key);
    v.ensure_storage(&DirId::ROOT).unwrap();

    let mut files = BTreeMap::new();
    let mut folders = Vec::new();
    let mut put = |v: &mut Vault, dir: &DirId, rel: &str, data: Vec<u8>| {
        let name = rel.rsplit('/').next().unwrap();
        add_file(v, dir, name, &data);
        files.insert(rel.to_string(), data);
    };

    let root_id = DirId::ROOT;
    put(&mut v, &root_id, "empty.txt", Vec::new());
    put(
        &mut v,
        &root_id,
        "hello.txt",
        b"hello lockbox secret marker\n".to_vec(),
    );
    put(&mut v, &root_id, "Mixed Case.TXT", b"case".to_vec());
    put(&mut v, &root_id, "one chunk.bin", noise(CHUNK, 1));
    put(&mut v, &root_id, "chunk plus one.bin", noise(CHUNK + 1, 2));
    put(&mut v, &root_id, "big.bin", noise(3 * CHUNK + 123, 3));
    put(
        &mut v,
        &root_id,
        "caf\u{e9} \u{fc}.txt",
        b"unicode".to_vec(),
    );

    let sub = v.ensure_folder(&root_id, "sub").unwrap();
    folders.push("sub".to_string());
    let deeper = v.ensure_folder(&sub, "deeper").unwrap();
    folders.push("sub/deeper".to_string());
    v.ensure_folder(&root_id, "empty folder").unwrap();
    folders.push("empty folder".to_string());
    put(
        &mut v,
        &sub,
        &format!("sub/{}", long_name()),
        b"long".to_vec(),
    );
    put(&mut v, &deeper, "sub/deeper/odd.bin", noise(150_001, 4));

    TestVault {
        root,
        files,
        folders,
    }
}

/// Opens a test vault read-only, collecting what it reports as damaged.
pub fn open(root: &Path) -> (VaultFs, Arc<Mutex<Vec<String>>>) {
    let reports = Arc::new(Mutex::new(Vec::new()));
    let sink = reports.clone();
    let vault = Vault::open(root, PASSWORD).unwrap();
    let fs = VaultFs::new(vault, move |r| sink.lock().unwrap().push(r.to_string())).unwrap();
    (fs, reports)
}

/// The vault file that stores `rel`'s contents.
pub fn stored_path(fs: &VaultFs, rel: &str) -> PathBuf {
    fs.lookup(rel).unwrap().path
}
