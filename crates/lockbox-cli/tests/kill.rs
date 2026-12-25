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

/// The encrypted copies under `vault` (finished or `.tmp`), with their sizes.
fn copies(vault: &Path) -> Vec<(std::path::PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![vault.join("d")];
    while let Some(dir) = stack.pop() {
        for item in fs::read_dir(&dir).into_iter().flatten().flatten() {
            match item.metadata() {
                Ok(m) if m.is_dir() => stack.push(item.path()),
                Ok(m) => out.push((item.path(), m.len())),
                Err(_) => {}
            }
        }
    }
    out
}

/// A lock stops after a file's copy was verified but before the original was
/// deleted (a crash, or a program holding the file). The file is saved again
/// before the lock is finished: the new version has to be the one locked.
#[test]
fn a_file_saved_again_after_an_interrupted_lock_is_kept() {
    if !cfg!(debug_assertions) {
        eprintln!("crash points exist only in debug builds; skipped");
        return;
    }
    let env = Env::new();
    let mut both = 0;
    for n in 1.. {
        let run = env.path(&format!("run{n}"));
        let folder = run.join("Private");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("report.txt"), b"first version").unwrap();
        let lock = lock_args(&folder, &run.join("key.txt"));
        let out = env.run_crashing(&args(&lock), &pw(), Some(n));
        if out.status.success() {
            break;
        }
        let vault = run.join("Private.lockbox");
        if !vault.join("vault.lockbox").exists() || !folder.join("report.txt").exists() {
            continue;
        }
        both += usize::from(copies(&vault).iter().any(|(p, _)| p.extension().is_none()));
        fs::write(folder.join("report.txt"), b"saved again, much later").unwrap();
        ok(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
        ok(&env.run(
            &["unlock", "--extract", vault.to_str().unwrap()],
            &format!("{PASSWORD}\n"),
        ));
        assert_eq!(
            fs::read(folder.join("report.txt")).unwrap(),
            b"saved again, much later",
            "step {n}: the last save was lost"
        );
    }
    assert!(both > 0, "never stopped between the copy and the delete");
}

/// A program saves a file while Lockbox is checking its copy: the save must
/// not be deleted with the original.
#[test]
fn a_file_saved_while_it_is_being_locked_is_kept() {
    let env = Env::new();
    let folder = env.path("Private");
    fs::create_dir(&folder).unwrap();
    let file = folder.join("big.bin");
    fs::write(&file, noise(16 << 20, 7)).unwrap();
    let size = fs::metadata(&file).unwrap().len();
    let vault = env.path("Private.lockbox");
    let lock = lock_args(&folder, &env.path("key.txt"));

    let mut child = env.command().args(args(&lock)).spawn().unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(pw().as_bytes()).unwrap();
    }
    // The whole copy is written: Lockbox now reads it back.
    while !copies(&vault).iter().any(|(_, len)| *len > size) {
        assert!(child.try_wait().unwrap().is_none(), "the lock ended early");
        std::thread::sleep(Duration::from_millis(1));
    }
    let saved = fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"LAST SAVE"));
    let out = child.wait_with_output().unwrap();
    if saved.is_err() {
        // Windows: Lockbox holds the file, so the program is told.
        return ok(&out);
    }
    if !out.status.success() {
        ok(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
    }
    ok(&env.run(
        &["unlock", "--extract", vault.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    ));
    assert!(
        fs::read(&file).unwrap().ends_with(b"LAST SAVE"),
        "the save made while locking was lost"
    );
}

/// Files under `root`, as paths.
fn files_under(root: &Path) -> Vec<std::path::PathBuf> {
    snapshot(root)
        .into_iter()
        .filter_map(|(rel, contents)| contents.map(|_| root.join(rel)))
        .collect()
}

/// The vault is on a USB drive that's pulled out just after a file's original
/// was deleted: the rename that finished its copy never reached the drive, so
/// the copy is there under its temporary name. Finishing the lock keeps it, and
/// so does rolling it back.
#[test]
fn a_copy_whose_rename_was_lost_is_kept() {
    if !cfg!(debug_assertions) {
        eprintln!("crash points exist only in debug builds; skipped");
        return;
    }
    let env = Env::new();
    let mut tried = 0;
    for n in 1.. {
        let run = env.path(&format!("run{n}"));
        let folder = run.join("Private");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.txt"), b"first").unwrap();
        fs::write(folder.join(long_name()), b"second").unwrap();
        let original = snapshot(&folder);
        let lock = lock_args(&folder, &run.join("key.txt"));
        let out = env.run_crashing(&args(&lock), &pw(), Some(n));
        if out.status.success() {
            break;
        }
        let vault = run.join("Private.lockbox");
        if !vault.join("journal").exists() || (folder.exists() && files_under(&folder).len() == 2) {
            continue;
        }
        tried += 1;
        for entry in files_under(&vault.join("d")) {
            if matches!(
                entry.extension().and_then(|e| e.to_str()),
                None | Some("lbs")
            ) {
                let mut tmp = entry.clone().into_os_string();
                tmp.push(".tmp");
                fs::rename(&entry, tmp).unwrap();
            }
        }
        // Every other time, roll it back without finishing it.
        if tried % 2 == 1 {
            ok(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
        }
        ok(&env.run(
            &["unlock", "--extract", vault.to_str().unwrap()],
            &format!("{PASSWORD}\n"),
        ));
        assert_eq!(snapshot(&folder), original, "step {n}");
    }
    assert!(tried > 2, "hardly stopped after a delete");
}

/// The same for an unlock onto a USB drive: a file the journal says is out,
/// but that the drive lost, is written again from the vault while the vault
/// still has it.
#[test]
fn an_unlocked_file_the_drive_lost_is_written_again() {
    if !cfg!(debug_assertions) {
        eprintln!("crash points exist only in debug builds; skipped");
        return;
    }
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let original = snapshot(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let locked = env.path("Private.lockbox");
    let mut tried = 0;
    for n in 1.. {
        let run = env.path(&format!("run{n}"));
        let vault = run.join("vault.lockbox");
        copy_dir(&locked, &vault);
        let files = || {
            files_under(&vault.join("d"))
                .iter()
                .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), None | Some("lbs")))
                .count()
        };
        let before = files();
        let to = run.join("out");
        let unlock = [
            "unlock",
            "--extract",
            vault.to_str().unwrap(),
            "--to",
            to.to_str().unwrap(),
        ];
        let out = env.run_crashing(&unlock, &format!("{PASSWORD}\n"), Some(n));
        if out.status.success() {
            break;
        }
        // Stopped with the first file written out but still in the vault.
        if vault.join("d").exists()
            && files() == before
            && to.exists()
            && !files_under(&to).is_empty()
        {
            tried += 1;
            // The drive kept the file's name but not its contents: the
            // vault's copy mustn't go.
            let out = files_under(&to);
            if out.iter().all(|p| !p.to_string_lossy().ends_with("-tmp")) {
                for half in out {
                    fs::write(half, b"not it").unwrap();
                }
                env.run(&unlock, &format!("{PASSWORD}\n"));
                assert!(
                    vault.join("d").exists() && files() == before,
                    "step {n}: the vault's copy was deleted"
                );
            }
            for lost in files_under(&to) {
                fs::remove_file(lost).unwrap();
            }
            ok(&env.run(&unlock, &format!("{PASSWORD}\n")));
            assert_eq!(snapshot(&to), original, "step {n}");
        }
    }
    assert!(
        tried > 0,
        "never stopped between writing a file and deleting it"
    );
}

/// An interrupted lock whose folder is out of reach (a drive that isn't
/// plugged in, a renamed folder) isn't finished without it: its files would
/// stay plain while the vault says they're locked.
#[test]
fn a_lock_is_not_finished_without_its_folder() {
    if !cfg!(debug_assertions) {
        eprintln!("crash points exist only in debug builds; skipped");
        return;
    }
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let original = snapshot(&folder);
    let lock = lock_args(&folder, &env.path("key.txt"));
    let out = env.run_crashing(&args(&lock), &pw(), Some(30));
    assert_eq!(out.status.code(), Some(CRASH), "{}", failed(&out));
    let away = env.path("Renamed");
    fs::rename(&folder, &away).unwrap();
    assert!(snapshot(&away).values().any(Option::is_some));

    let msg = failed(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
    assert!(msg.contains("isn't there"), "{msg}");

    fs::rename(&away, &folder).unwrap();
    ok(&env.run(&args(&lock), &format!("{PASSWORD}\n")));
    assert!(!folder.exists());
    ok(&env.run(
        &[
            "unlock",
            "--extract",
            env.path("Private.lockbox").to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    ));
    assert_eq!(snapshot(&folder), original);
}
