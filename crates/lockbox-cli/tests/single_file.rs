//! Locking one file: `lockbox lock <file>` makes `<file>.lockbox` holding
//! just that file, and `lockbox unlock --extract` puts it back as a file.
//! Stopping either at any step loses nothing.

mod common;

use std::fs;
use std::path::Path;

use common::*;

fn pw2() -> String {
    format!("{PASSWORD}\n{PASSWORD}\n")
}

fn pw() -> String {
    format!("{PASSWORD}\n")
}

fn lock_args<'a>(file: &'a Path, key: &'a Path) -> [&'a str; 4] {
    [
        "lock",
        file.to_str().unwrap(),
        "--recovery-key-out",
        key.to_str().unwrap(),
    ]
}

fn extract(env: &Env, path: &Path) -> std::process::Output {
    env.run(&["unlock", "--extract", path.to_str().unwrap()], &pw())
}

#[test]
fn a_file_locks_into_its_own_vault_and_comes_back_as_a_file() {
    let env = Env::new();
    let file = env.path("Taxes 2026.pdf");
    let contents = noise(200_000, 7);
    let mut marked = contents.clone();
    marked.extend_from_slice(b"secret marker");
    fs::write(&file, &marked).unwrap();
    let time = fs::metadata(&file).unwrap().modified().unwrap();
    let beside = env.path("other.txt");
    fs::write(&beside, b"not locked").unwrap();

    let out = env.lock(&file, "key.txt");
    ok(&out);
    let vault = env.path("Taxes 2026.pdf.lockbox");
    assert!(!file.exists(), "the plain file is removed");
    assert!(vault.join("vault.lockbox").is_file());
    assert!(!vault.join("journal").exists());
    assert!(stdout(&out).contains("Locked "), "{}", stdout(&out));
    assert_eq!(
        fs::read(&beside).unwrap(),
        b"not locked",
        "nothing else moves"
    );

    let (names, bytes) = all_names_and_bytes(&vault);
    assert!(names.iter().all(|n| !n.contains("Taxes")), "{names:?}");
    assert!(!bytes.windows(13).any(|w| w == b"secret marker"));

    let out = env.run(&["verify", vault.to_str().unwrap()], &pw());
    ok(&out);
    assert!(stdout(&out).contains("Checked 1 files"), "{}", stdout(&out));

    // Locking it again says it's locked.
    let msg = failed(&env.run(&["lock", file.to_str().unwrap()], &pw2()));
    assert!(msg.contains("already locked"), "{msg}");

    // The file's own path finds the vault.
    let out = extract(&env, &file);
    ok(&out);
    assert!(!vault.exists(), "the vault is removed");
    assert!(file.is_file());
    assert_eq!(fs::read(&file).unwrap(), marked);
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), time);
    assert!(
        stdout(&out).contains(&format!("Unlocked {}", file.display())),
        "{}",
        stdout(&out)
    );
}

#[test]
fn a_locked_file_can_come_back_elsewhere_but_never_over_another() {
    let env = Env::new();
    let file = env.path("notes.txt");
    fs::write(&file, b"my notes").unwrap();
    ok(&env.lock(&file, "key.txt"));
    let vault = env.path("notes.txt.lockbox");

    // Something new took its place: nothing is overwritten.
    fs::write(&file, b"a different file").unwrap();
    let msg = failed(&extract(&env, &vault));
    assert!(msg.contains("already exists"), "{msg}");
    assert_eq!(fs::read(&file).unwrap(), b"a different file");
    assert!(vault.join("vault.lockbox").is_file());

    // --to names the file's new path, in a folder that's made for it.
    let elsewhere = env.path("Restored").join("my notes.txt");
    ok(&env.run(
        &[
            "unlock",
            "--extract",
            vault.to_str().unwrap(),
            "--to",
            elsewhere.to_str().unwrap(),
        ],
        &pw(),
    ));
    assert_eq!(fs::read(&elsewhere).unwrap(), b"my notes");
    assert!(!vault.exists());
}

#[test]
fn an_empty_file_and_a_folder_beside_it_lock_on_their_own() {
    let env = Env::new();
    let empty = env.path("empty.dat");
    fs::write(&empty, b"").unwrap();
    ok(&env.lock(&empty, "key1.txt"));
    let folder = env.path("Photos");
    make_tree(&folder);
    let original = snapshot(&folder);
    ok(&env.lock(&folder, "key2.txt"));

    ok(&extract(&env, &env.path("empty.dat.lockbox")));
    assert_eq!(fs::read(&empty).unwrap(), b"");
    ok(&extract(&env, &env.path("Photos.lockbox")));
    assert_eq!(snapshot(&folder), original);
}

#[test]
fn a_file_lock_or_unlock_stopped_at_any_step_loses_nothing() {
    if !cfg!(debug_assertions) {
        eprintln!("crash points exist only in debug builds; skipped");
        return;
    }
    let env = Env::new();
    let contents = noise(150_001, 3);
    let mut n = 1;
    loop {
        let run = env.path(&format!("lock{n}"));
        fs::create_dir_all(&run).unwrap();
        let file = run.join("report.pdf");
        fs::write(&file, &contents).unwrap();
        let key = run.join("key.txt");
        let vault = run.join("report.pdf.lockbox");

        let out = env.run_crashing(&lock_args(&file, &key), &pw2(), Some(n));
        if out.status.success() {
            assert!(n > 5, "only {n} crash points in a file lock?");
            break;
        }
        assert_eq!(out.status.code(), Some(CRASH), "step {n}: {}", failed(&out));
        if file.exists() {
            assert_eq!(fs::read(&file).unwrap(), contents, "step {n}: file changed");
        }
        let has_header = vault.join("vault.lockbox").exists();
        if !has_header {
            // Nothing moved yet: locking again starts over.
            assert_eq!(fs::read(&file).unwrap(), contents, "step {n}");
            let _ = fs::remove_file(&key);
            ok(&env.run(&lock_args(&file, &key), &pw2()));
        } else if vault.join("journal").exists() {
            if n % 2 == 0 {
                // Finish the lock.
                ok(&env.run(&lock_args(&file, &key), &pw()));
            } else {
                // Roll it back.
                ok(&extract(&env, &vault));
                assert_eq!(fs::read(&file).unwrap(), contents, "step {n}: rollback");
                n += 1;
                continue;
            }
        }
        assert!(
            !file.exists(),
            "step {n}: locked, but the file is still there"
        );
        ok(&extract(&env, &vault));
        assert_eq!(fs::read(&file).unwrap(), contents, "step {n}");
        assert!(!vault.exists(), "step {n}");
        n += 1;
    }

    // And an unlock stopped at every step.
    let mut n = 1;
    loop {
        let run = env.path(&format!("unlock{n}"));
        fs::create_dir_all(&run).unwrap();
        let file = run.join("report.pdf");
        fs::write(&file, &contents).unwrap();
        let key = run.join("key.txt");
        let vault = run.join("report.pdf.lockbox");
        ok(&env.run(&lock_args(&file, &key), &pw2()));

        let unlock = ["unlock", "--extract", vault.to_str().unwrap()];
        let out = env.run_crashing(&unlock, &pw(), Some(n));
        if out.status.success() {
            assert!(n > 5, "only {n} crash points in a file unlock?");
            assert_eq!(fs::read(&file).unwrap(), contents);
            break;
        }
        assert_eq!(out.status.code(), Some(CRASH), "step {n}: {}", failed(&out));
        if file.exists() {
            assert_eq!(fs::read(&file).unwrap(), contents, "step {n}: half a file");
        }
        // Running it again finishes.
        ok(&env.run(&unlock, &pw()));
        assert_eq!(fs::read(&file).unwrap(), contents, "step {n}");
        assert!(!vault.exists(), "step {n}");
        n += 1;
    }
}

/// The one file is gone from its vault (deleted by something else): `verify`
/// says so, and extract doesn't claim to have unlocked it.
#[test]
fn a_file_missing_from_its_vault_is_reported() {
    let env = Env::new();
    let file = env.path("report.pdf");
    fs::write(&file, b"contents").unwrap();
    ok(&env.lock(&file, "key.txt"));
    let vault = env.path("report.pdf.lockbox");
    let mut stack = vec![vault.join("d")];
    while let Some(dir) = stack.pop() {
        for item in fs::read_dir(dir).unwrap() {
            let path = item.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                fs::remove_file(path).unwrap();
            }
        }
    }
    let v = vault.to_str().unwrap();
    let msg = failed(&env.run(&["verify", v], &format!("{PASSWORD}\n")));
    assert!(msg.contains("missing"), "{msg}");
    let msg = failed(&env.run(&["unlock", "--extract", v], &format!("{PASSWORD}\n")));
    assert!(msg.contains("missing"), "{msg}");
    assert!(vault.join("vault.lockbox").exists());
}
