//! Helpers for running the `lockbox` binary in tests.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime};

pub const PASSWORD: &str = "correct horse battery staple";
/// Exit code of a test crash (`fsutil::CRASH_EXIT_CODE`).
pub const CRASH: i32 = 77;

/// A scratch folder with its own settings file (minimum Argon2id settings,
/// so tests don't calibrate).
pub struct Env {
    pub dir: tempfile::TempDir,
}

impl Env {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        fs::create_dir(&config).unwrap();
        fs::write(
            config.join("settings.txt"),
            "kdf_memory_kib=65536\nkdf_iterations=3\nkdf_parallelism=4\n",
        )
        .unwrap();
        Self { dir }
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lockbox"));
        cmd.env("LOCKBOX_CONFIG_DIR", self.path("config"))
            .env_remove("LOCKBOX_TEST_CRASH_AT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// Runs `lockbox` with `args`, giving it `input` on standard input.
    pub fn run(&self, args: &[&str], input: &str) -> Output {
        self.run_crashing(args, input, None)
    }

    /// Runs `lockbox`, stopping it at crash point `crash_at`.
    pub fn run_crashing(&self, args: &[&str], input: &str, crash_at: Option<u64>) -> Output {
        let mut cmd = self.command();
        cmd.args(args);
        if let Some(n) = crash_at {
            cmd.env("LOCKBOX_TEST_CRASH_AT", n.to_string());
        }
        let mut child = cmd.spawn().unwrap();
        // The process may stop before reading it all.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    /// Locks `folder`, writing the recovery key to `<env>/<key_file>`.
    pub fn lock(&self, folder: &Path, key_file: &str) -> Output {
        let out = self.path(key_file);
        self.run(
            &[
                "lock",
                folder.to_str().unwrap(),
                "--recovery-key-out",
                out.to_str().unwrap(),
            ],
            &format!("{PASSWORD}\n{PASSWORD}\n"),
        )
    }

    /// The 24 words from a recovery key file.
    pub fn recovery_words(&self, key_file: &str) -> String {
        let text = fs::read_to_string(self.path(key_file)).unwrap();
        text.lines()
            .find(|l| l.split_whitespace().count() == 24)
            .expect("24 words in the key file")
            .to_string()
    }
}

pub fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "lockbox failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn failed(out: &Output) -> String {
    assert!(
        !out.status.success(),
        "lockbox should have failed\nstdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A long file name: its encrypted form is over 220 characters, so the
/// vault stores it shortened.
pub fn long_name() -> String {
    format!("{}.txt", "long name ".repeat(18))
}

/// Pseudo-random bytes (no `rand` needed).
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

/// Builds a folder with the cases that matter: nested and empty folders,
/// an empty file, files at and across the 64 KiB chunk size, a long name
/// and a non-ASCII name.
pub fn make_tree(root: &Path) {
    fs::create_dir_all(root.join("sub").join("deeper")).unwrap();
    fs::create_dir_all(root.join("empty folder")).unwrap();
    fs::write(root.join("hello.txt"), b"hello lockbox secret marker\n").unwrap();
    fs::write(root.join("empty.txt"), b"").unwrap();
    fs::write(root.join("sub").join("two chunks.bin"), noise(65536 * 2, 1)).unwrap();
    fs::write(
        root.join("sub").join("deeper").join("odd.bin"),
        noise(150_001, 2),
    )
    .unwrap();
    fs::write(root.join("sub").join(long_name()), b"long").unwrap();
    fs::write(root.join("r\u{e9}sum\u{e9} \u{fc}.txt"), b"unicode").unwrap();
    let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000);
    fs::File::options()
        .write(true)
        .open(root.join("hello.txt"))
        .unwrap()
        .set_modified(when)
        .unwrap();
}

/// Everything under `root`: relative path to contents (`None` for folders).
pub fn snapshot(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    fn walk(dir: &Path, rel: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for item in fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            let name = item.file_name().to_string_lossy().into_owned();
            let child = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if item.file_type().unwrap().is_dir() {
                out.insert(child.clone(), None);
                walk(&item.path(), &child, out);
            } else {
                out.insert(child, Some(fs::read(item.path()).unwrap()));
            }
        }
    }
    walk(root, "", &mut out);
    out
}

pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for item in fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let dest = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            copy_dir(&item.path(), &dest);
        } else {
            fs::copy(item.path(), &dest).unwrap();
        }
    }
}

/// Every file name and file under `root`, for checking nothing plain shows.
pub fn all_names_and_bytes(root: &Path) -> (Vec<String>, Vec<u8>) {
    let mut names = Vec::new();
    let mut bytes = Vec::new();
    fn walk(dir: &Path, names: &mut Vec<String>, bytes: &mut Vec<u8>) {
        for item in fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            names.push(item.file_name().to_string_lossy().into_owned());
            if item.file_type().unwrap().is_dir() {
                walk(&item.path(), names, bytes);
            } else {
                bytes.extend(fs::read(item.path()).unwrap());
            }
        }
    }
    walk(root, &mut names, &mut bytes);
    (names, bytes)
}
