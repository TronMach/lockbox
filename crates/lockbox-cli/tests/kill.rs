//! Kill tests: stop `lockbox` at every step of a lock and an unlock, and
//! at random moments, then check that nothing is lost.
//!
//! The step-by-step tests use the debug build's crash points
//! (`LOCKBOX_TEST_CRASH_AT=n` exits at the n-th step that changes the
//! disk, like a kill). They run n = 1, 2, 3, ... until the command
//! finishes, so every step is interrupted once.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::*;

/// The folder these tests lock: every case in `make_tree`.
fn template(env: &Env) -> std::collections::BTreeMap<String, Option<Vec<u8>>> {
    let t = env.path("template");
    make_tree(&t);
    snapshot(&t)
}

fn pw() -> String {
    format!("{PASSWORD}\n{PASSWORD}\n")
}

fn lock_args(folder: &Path, key: &Path) -> Vec<String> {
    vec![
        "lock".into(),
        folder.to_str().unwrap().into(),
        "--recovery-key-out".into(),
        key.to_str().unwrap().into(),
    ]
}

fn args(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// After a crash during a lock, every file must still be in the folder
/// unchanged, or (if gone from the folder) the lock must finish and give
/// it back.
fn check_folder_is_a_subset(
    folder: &Path,
    original: &std::collections::BTreeMap<String, Option<Vec<u8>>>,
) {
    if !folder.exists() {
        return;
    }
    for (rel, contents) in snapshot(folder) {
        let expected = original
            .get(&rel)
            .unwrap_or_else(|| panic!("unexpected {rel} in the folder"));
        assert_eq!(&contents, expected, "{rel} changed in the folder");
    }
}

#[test]
fn a_lock_stopped_at_any_step_loses_nothing() {
    if !cfg!(debug_assertions) {
        eprintln!("crash points exist only in debug builds; skipped");
        return;
    }
    let env = Env::new();
    let original = template(&env);
    let mut n = 1;
    loop {
        let run = env.path(&format!("run{n}"));
        let folder = run.join("Private");
        copy_dir(&env.path("template"), &folder);
        let key = run.join("key.txt");
        let lock = lock_args(&folder, &key);

        let out = env.run_crashing(&args(&lock), &pw(), Some(n));
        if out.status.success() {
            assert!(n > 40, "only {n} crash points in a lock?");
            break;
        }
        assert_eq!(out.status.code(), Some(CRASH), "step {n}: {}", failed(&out));
        check_folder_is_a_subset(&folder, &original);

        let vault = run.join("Private.lockbox");
        let has_header = vault.join("vault.lockbox").exists();
        if has_header && !vault.join("journal").exists() {
            // Stopped after the very last step: the lock is complete.
            let msg = failed(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
            assert!(msg.contains("already locked"), "{msg}");
            assert!(!folder.exists());
            ok(&env.run(
                &["unlock", "--extract", vault.to_str().unwrap()],
                &format!("{PASSWORD}\n"),
            ));
            assert_eq!(snapshot(&folder), original, "step {n}: files differ");
            fs::remove_dir_all(&run).unwrap();
            n += 1;
            continue;
        }
        match n % 3 {
            // Finish the lock, then unlock.
            0 if has_header => {
                // Sometimes stop the second run too.
                let again =
                    env.run_crashing(&args(&lock), &format!("{PASSWORD}\n"), Some(n % 5 + 1));
                assert!(again.status.code() == Some(CRASH) || again.status.success());
                if vault.join("journal").exists() {
                    ok(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
                }
                assert!(!folder.exists());
                ok(&env.run(
                    &["verify", vault.to_str().unwrap()],
                    &format!("{PASSWORD}\n"),
                ));
                ok(&env.run(
                    &["unlock", "--extract", vault.to_str().unwrap()],
                    &format!("{PASSWORD}\n"),
                ));
            }
            1 if has_header => {
                ok(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
                ok(&env.run(
                    &["unlock", "--extract", vault.to_str().unwrap()],
                    &format!("{PASSWORD}\n"),
                ));
            }
            // Roll the lock back.
            2 if has_header => {
                let out = env.run(
                    &["unlock", "--extract", vault.to_str().unwrap()],
                    &format!("{PASSWORD}\n"),
                );
                ok(&out);
            }
            // Stopped before the vault existed: nothing moved; locking
            // again starts over (with a new recovery key).
            _ => {
                assert_eq!(snapshot(&folder), original, "step {n}");
                let _ = fs::remove_file(&key);
                ok(&env.run(&args(&lock), &pw()));
                ok(&env.run(
                    &["unlock", "--extract", vault.to_str().unwrap()],
                    &format!("{PASSWORD}\n"),
                ));
            }
        }
        assert_eq!(snapshot(&folder), original, "step {n}: files differ");
        assert!(!vault.exists(), "step {n}: vault left behind");
        fs::remove_dir_all(&run).unwrap();
        n += 1;
    }
}

#[test]
fn an_unlock_stopped_at_any_step_loses_nothing() {
    if !cfg!(debug_assertions) {
        eprintln!("crash points exist only in debug builds; skipped");
        return;
    }
    let env = Env::new();
    let original = template(&env);
    let locked = env.path("locked");
    ok(&env.lock(&env.path("template"), "key.txt"));
    fs::rename(env.path("template.lockbox"), &locked).unwrap();

    let mut n = 1;
    loop {
        let run = env.path(&format!("run{n}"));
        let vault = run.join("vault.lockbox");
        copy_dir(&locked, &vault);
        let out_dir = run.join("out");
        let unlock = [
            "unlock",
            "--extract",
            vault.to_str().unwrap(),
            "--to",
            out_dir.to_str().unwrap(),
        ];

        let out = env.run_crashing(&unlock, &format!("{PASSWORD}\n"), Some(n));
        if out.status.success() {
            assert!(n > 30, "only {n} crash points in an unlock?");
            break;
        }
        assert_eq!(out.status.code(), Some(CRASH), "step {n}: {}", failed(&out));

        if n % 4 == 0 && vault.join("vault.lockbox").exists() {
            let again = env.run_crashing(&unlock, &format!("{PASSWORD}\n"), Some(n % 7 + 1));
            assert!(again.status.code() == Some(CRASH) || again.status.success());
        }
        let out = env.run(&unlock, &format!("{PASSWORD}\n"));
        ok(&out);
        assert_eq!(snapshot(&out_dir), original, "step {n}: files differ");
        assert!(!vault.exists(), "step {n}: vault left behind");
        fs::remove_dir_all(&run).unwrap();
        n += 1;
    }
}

/// Real kills at random moments while locking and unlocking bigger files.
#[test]
fn random_kills_lose_nothing() {
    let env = Env::new();
    let folder = env.path("Big");
    fs::create_dir_all(folder.join("inner")).unwrap();
    for i in 0..6 {
        let dir = if i % 2 == 0 {
            folder.clone()
        } else {
            folder.join("inner")
        };
        fs::write(
            dir.join(format!("file{i}.bin")),
            noise(1_500_000 + i * 70_000, i as u64),
        )
        .unwrap();
    }
    let original = snapshot(&folder);
    let vault = env.path("Big.lockbox");
    let key = env.path("key.txt");
    let lock = lock_args(&folder, &key);
    let unlock = ["unlock", "--extract", vault.to_str().unwrap()];

    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos() as u64
        | 1;
    let mut next_delay = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        Duration::from_millis(150 + seed % 900)
    };

    for round in 0..4 {
        // Lock, killed partway.
        let mut child = env.command().args(args(&lock)).spawn().unwrap();
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(pw().as_bytes());
        }
        std::thread::sleep(next_delay());
        let _ = child.kill();
        let _ = child.wait();
        check_folder_is_a_subset(&folder, &original);

        if vault.join("journal").exists() && vault.join("vault.lockbox").exists() {
            ok(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
        } else if !vault.join("vault.lockbox").exists() {
            // Stopped before the header: nothing moved, and a new lock
            // clears the leftovers away.
            assert_eq!(snapshot(&folder), original, "round {round}");
            let _ = fs::remove_file(&key);
            ok(&env.run(&args(&lock), &pw()));
        }
        let _ = fs::remove_file(&key);
        assert!(!folder.exists(), "round {round}");

        // Unlock, killed partway.
        let mut child = env.command().args(unlock).spawn().unwrap();
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(format!("{PASSWORD}\n").as_bytes());
        }
        std::thread::sleep(next_delay());
        let _ = child.kill();
        let _ = child.wait();
        if vault.exists() {
            ok(&env.run(&unlock, &format!("{PASSWORD}\n")));
        }
        assert_eq!(snapshot(&folder), original, "round {round}");
        assert!(!vault.exists(), "round {round}");
    }
}
