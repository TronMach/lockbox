//! End-to-end tests of the `lockbox` commands.

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;

#[test]
fn lock_verify_and_extract_give_back_the_same_folder() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let original = snapshot(&folder);
    let original_time = fs::metadata(folder.join("hello.txt"))
        .unwrap()
        .modified()
        .unwrap();

    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Private.lockbox");
    assert!(!folder.exists(), "the plain folder is removed");
    assert!(vault.join("vault.lockbox").is_file());
    assert!(!vault.join("journal").exists(), "no journal once finished");

    // Nothing plain shows in the vault: no names, no contents.
    // Stored names are random-looking lower-case base32, so a short plain
    // word like "sum" can turn up in one by chance (it did once in CI):
    // look for longer parts, and for "sub" as a whole name.
    let (names, bytes) = all_names_and_bytes(&vault);
    for plain in [
        "hello",
        "deeper",
        "empty",
        "long name",
        "two chunks",
        "odd.bin",
        "r\u{e9}sum",
        "Private",
    ] {
        assert!(
            names.iter().all(|n| !n.contains(plain)),
            "{plain:?} shows in the vault's names: {names:?}"
        );
    }
    assert!(
        names.iter().all(|n| n != "sub"),
        "\"sub\" shows in the vault's names: {names:?}"
    );
    let marker = b"secret marker";
    assert!(!bytes.windows(marker.len()).any(|w| w == marker));
    assert!(
        names.iter().any(|n| n.ends_with(".lbs")),
        "a shortened name"
    );

    let out = env.run(
        &["verify", vault.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    );
    ok(&out);
    assert!(stdout(&out).contains("Checked 6 files"), "{}", stdout(&out));

    // The original folder's path finds the vault too.
    let out = env.run(
        &["unlock", "--extract", folder.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    );
    ok(&out);
    assert!(!vault.exists(), "the vault is removed");
    assert_eq!(snapshot(&folder), original);
    let time = fs::metadata(folder.join("hello.txt"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(time, original_time, "modified time is kept");
}

#[test]
fn a_wrong_password_changes_nothing() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Private.lockbox");
    let before = snapshot(&vault);

    for args in [
        vec!["verify", vault.to_str().unwrap()],
        vec!["unlock", "--extract", vault.to_str().unwrap()],
        vec!["passwd", vault.to_str().unwrap()],
    ] {
        let msg = failed(&env.run(&args, "wrong\nnew\nnew\n"));
        assert!(msg.contains("wrong password"), "{msg}");
    }
    assert_eq!(snapshot(&vault), before);
    assert!(!folder.exists());
}

#[test]
fn passwd_and_recover() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Private.lockbox");
    let v = vault.to_str().unwrap();
    let words = env.recovery_words("key.txt");

    // New passwords must match.
    failed(&env.run(&["passwd", v], &format!("{PASSWORD}\nnew one\nnew two\n")));
    ok(&env.run(&["passwd", v], &format!("{PASSWORD}\nsecond\nsecond\n")));
    failed(&env.run(&["verify", v], &format!("{PASSWORD}\n")));
    ok(&env.run(&["verify", v], "second\n"));

    // The recovery key survives a password change and sets a new one.
    failed(&env.run(&["recover", v], "abandon ability able\nx\nx\n"));
    ok(&env.run(&["recover", v], &format!("{words}\nthird\nthird\n")));
    failed(&env.run(&["verify", v], "second\n"));
    ok(&env.run(&["verify", v], "third\n"));

    // Replacing the recovery key retires the old one.
    let key2 = env.path("key2.txt");
    ok(&env.run(
        &[
            "recover",
            v,
            "--new-recovery-key",
            "--recovery-key-out",
            key2.to_str().unwrap(),
        ],
        &format!("{}\nfourth\nfourth\n", words.to_uppercase()),
    ));
    let words2 = env.recovery_words("key2.txt");
    assert_ne!(words, words2);
    let msg = failed(&env.run(&["recover", v], &format!("{words}\nx\nx\n")));
    assert!(msg.contains("wrong recovery key"), "{msg}");
    ok(&env.run(&["recover", v], &format!("{words2}\nfifth\nfifth\n")));

    // The files are all still there.
    ok(&env.run(&["unlock", "--extract", v], "fifth\n"));
    let fresh = env.path("again");
    make_tree(&fresh);
    assert_eq!(snapshot(&folder), snapshot(&fresh));
}

#[test]
fn one_recovery_key_can_open_several_vaults() {
    let env = Env::new();
    let a = env.path("A");
    let b = env.path("B");
    make_tree(&a);
    make_tree(&b);
    ok(&env.lock(&a, "key.txt"));
    let words = env.recovery_words("key.txt");
    ok(&env.run(
        &["lock", b.to_str().unwrap(), "--use-recovery-key"],
        &format!("{PASSWORD}\n{PASSWORD}\n{words}\n"),
    ));
    ok(&env.run(
        &["recover", env.path("B.lockbox").to_str().unwrap()],
        &format!("{words}\nnew\nnew\n"),
    ));
}

#[test]
fn verify_and_extract_refuse_damage() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Private.lockbox");

    // Flip one byte in the middle of the biggest file in the vault.
    let mut biggest = None;
    let mut size = 0;
    let mut stack = vec![vault.join("d")];
    while let Some(dir) = stack.pop() {
        for item in fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            let len = item.metadata().unwrap().len();
            if item.file_type().unwrap().is_dir() {
                stack.push(item.path());
            } else if len > size {
                size = len;
                biggest = Some(item.path());
            }
        }
    }
    let biggest = biggest.unwrap();
    let mut bytes = fs::read(&biggest).unwrap();
    bytes[70_000] ^= 0x01;
    fs::write(&biggest, &bytes).unwrap();

    let out = env.run(
        &["verify", vault.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    );
    let msg = failed(&out);
    assert!(msg.contains("Damaged: sub/deeper/odd.bin"), "{msg}");
    assert!(msg.contains("1 problems found"), "{msg}");

    let msg = failed(&env.run(
        &["unlock", "--extract", vault.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    ));
    assert!(msg.contains("damaged"), "{msg}");
    assert!(biggest.exists(), "the damaged file stays in the vault");
    assert!(!folder.join("sub/deeper/odd.bin").exists());
    assert!(!folder.join("sub/deeper/odd.bin.lockbox-tmp").exists());
}

#[test]
fn verify_reports_a_missing_folder_entry() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Private.lockbox");
    // Every folder entry goes, so folders holding files can't be reached.
    // (An unreachable empty folder is only a note: deleting a folder can
    // leave one when the PC stops at the wrong moment.)
    let mut removed = 0;
    let mut stack = vec![vault.join("d")];
    while let Some(dir) = stack.pop() {
        for item in fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            if item.file_type().unwrap().is_dir() {
                stack.push(item.path());
            } else if item.file_name().to_string_lossy().ends_with(".dir") {
                fs::remove_file(item.path()).unwrap();
                removed += 1;
            }
        }
    }
    assert_eq!(removed, 3);
    let msg = failed(&env.run(
        &["verify", vault.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    ));
    assert!(msg.contains("aren't reachable"), "{msg}");
}

#[test]
fn refuses_what_it_should() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let f = folder.to_str().unwrap().to_string();

    // The vault can't go inside the folder.
    let inside = folder.join("v");
    let msg = failed(&env.run(
        &["lock", &f, "--vault", inside.to_str().unwrap()],
        &format!("{PASSWORD}\n{PASSWORD}\n"),
    ));
    assert!(msg.contains("inside"), "{msg}");

    // A typo in the second password changes nothing.
    let msg = failed(&env.run(&["lock", &f], &format!("{PASSWORD}\nother\n")));
    assert!(msg.contains("don't match"), "{msg}");
    assert!(!env.path("Private.lockbox").exists());

    ok(&env.lock(&folder, "key.txt"));
    // Locking again: the folder is gone, the vault exists.
    fs::create_dir(&folder).unwrap();
    let msg = failed(&env.run(&["lock", &f], ""));
    assert!(msg.contains("already locked"), "{msg}");
    fs::remove_dir(&folder).unwrap();

    let vault = env.path("Private.lockbox");
    let v = vault.to_str().unwrap();
    // Naming the vault itself: it isn't open, so there's nothing to close.
    let msg = failed(&env.run(&["lock", v], ""));
    assert!(msg.contains("already locked"), "{msg}");
    assert!(vault.join("vault.lockbox").exists());

    // Opening as a drive needs Windows (mount.rs tests it there); without
    // a password it stops before anything happens.
    let msg = failed(&env.run(&["unlock", v], ""));
    if cfg!(windows) {
        assert!(msg.contains("no answer"), "{msg}");
    } else {
        assert!(msg.contains("--extract"), "{msg}");
    }
    let msg = failed(&env.run(&["unlock", v, "--drive", "12"], ""));
    assert!(msg.contains("drive letter"), "{msg}");
    let msg = failed(&env.run(&["unlock", v, "--drive", "Z", "--extract"], ""));
    assert!(msg.contains("cannot be used with"), "{msg}");

    let busy = env.path("busy");
    fs::create_dir(&busy).unwrap();
    fs::write(busy.join("x"), b"x").unwrap();
    let msg = failed(&env.run(
        &["unlock", "--extract", v, "--to", busy.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    ));
    assert!(msg.contains("isn't empty"), "{msg}");
    assert!(vault.join("vault.lockbox").exists());

    let msg = failed(&env.run(&["verify", env.path("nothing").to_str().unwrap()], ""));
    assert!(msg.contains("no Lockbox vault"), "{msg}");

    // Extracting somewhere else works and leaves the original path alone.
    let elsewhere = env.path("elsewhere");
    ok(&env.run(
        &[
            "unlock",
            "--extract",
            v,
            "--to",
            elsewhere.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n"),
    ));
    assert!(!folder.exists());
    assert!(elsewhere.join("hello.txt").is_file());
}

#[cfg(unix)]
#[test]
fn links_are_refused_before_anything_changes() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    std::os::unix::fs::symlink("/etc", folder.join("link")).unwrap();
    let before = snapshot(&env.path("Private/sub"));
    let msg = failed(&env.lock(&folder, "key.txt"));
    assert!(msg.contains("link or junction"), "{msg}");
    assert!(!env.path("Private.lockbox").exists());
    assert!(!env.path("key.txt").exists());
    assert_eq!(snapshot(&env.path("Private/sub")), before);
}

/// Without `--recovery-key-out`, the words are shown and two of them must
/// be typed back. Drives the prompts through pipes.
#[test]
fn the_recovery_key_must_be_confirmed() {
    for type_correctly in [true, false] {
        let env = Env::new();
        let folder = env.path("Private");
        make_tree(&folder);
        let mut child = env
            .command()
            .args(["lock", folder.to_str().unwrap()])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(format!("{PASSWORD}\n{PASSWORD}\n").as_bytes())
            .unwrap();

        // Read the 24 words from standard output.
        let mut words = vec![String::new(); 24];
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut found = 0;
        while found < 24 {
            let mut line = String::new();
            assert!(out.read_line(&mut line).unwrap() > 0, "words not shown");
            let parts: Vec<&str> = line.split_whitespace().collect();
            for pair in parts.chunks(2) {
                if let [num, word] = pair
                    && let Some(n) = num.strip_suffix('.').and_then(|n| n.parse::<usize>().ok())
                {
                    words[n - 1] = word.to_string();
                    found += 1;
                }
            }
        }

        // Answer the two "type word number N" prompts from standard error.
        let err_text = Arc::new(Mutex::new(String::new()));
        let mut err = child.stderr.take().unwrap();
        let sink = err_text.clone();
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            loop {
                match err.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sink
                        .lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&buf[..n])),
                }
            }
        });
        let mut answered = 0;
        let start = Instant::now();
        while answered < 2 && start.elapsed() < Duration::from_secs(60) {
            let text = err_text.lock().unwrap().clone();
            let prompts: Vec<usize> = text
                .split("type word number ")
                .skip(1)
                .filter_map(|s| s.split(':').next()?.parse().ok())
                .collect();
            if prompts.len() > answered {
                let n = prompts[answered];
                let answer = if type_correctly {
                    words[n - 1].clone()
                } else {
                    "wrong".to_string()
                };
                if stdin.write_all(format!("{answer}\n").as_bytes()).is_err() {
                    break;
                }
                answered += 1;
                if !type_correctly {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(stdin);
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        let stderr = err_text.lock().unwrap().clone();
        if type_correctly {
            assert!(status.success(), "{stderr}");
            assert!(!folder.exists());
            ok(&env.run(
                &["recover", env.path("Private.lockbox").to_str().unwrap()],
                &format!("{}\nnew\nnew\n", words.join(" ")),
            ));
        } else {
            assert!(!status.success());
            assert!(stderr.contains("nothing was changed"), "{stderr}");
            assert!(folder.join("hello.txt").exists());
            assert!(!env.path("Private.lockbox").exists());
        }
    }
}

#[test]
fn the_vault_list_keeps_itself_and_can_be_edited() {
    let env = Env::new();
    let one = env.path("One");
    let two = env.path("Two");
    make_tree(&one);
    fs::create_dir(&two).unwrap();
    fs::write(two.join("a.txt"), b"a").unwrap();
    ok(&env.lock(&one, "key1.txt"));
    ok(&env.lock(&two, "key2.txt"));
    let v1 = env.path("One.lockbox");
    let v2 = env.path("Two.lockbox");

    // `lock` listed both, in order, opening on a drive letter.
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 2, "{listed}");
    assert!(
        lines[0].starts_with("One\tlocked\topens at: drive\t"),
        "{listed}"
    );
    assert!(lines[1].starts_with("Two\tlocked\t"), "{listed}");
    // Only vault paths are kept, never the folder they were locked from.
    let text = fs::read_to_string(env.path("config").join("vaults.txt")).unwrap();
    assert!(text.contains("One.lockbox"), "{text}");
    assert!(
        !text
            .lines()
            .any(|l| l.trim_end() == format!("path={}", one.display())),
        "{text}"
    );

    // Where each opens; naming the original folder finds the vault too.
    ok(&env.run(&["vaults", "open-at", one.to_str().unwrap(), "folder"], ""));
    ok(&env.run(&["vaults", "open-at", v2.to_str().unwrap(), "v:"], ""));
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    assert!(listed.contains("One\tlocked\topens at: folder"), "{listed}");
    assert!(
        listed.contains("Two\tlocked\topens at: drive V"),
        "{listed}"
    );
    let msg = failed(&env.run(&["vaults", "open-at", v2.to_str().unwrap(), "moon"], ""));
    assert!(msg.contains("isn't `drive`"), "{msg}");

    // Taking one off the list leaves the vault alone; adding it back works
    // once, and a folder that isn't a vault can't be added.
    ok(&env.run(&["vaults", "remove", v2.to_str().unwrap()], ""));
    assert!(v2.join("vault.lockbox").is_file());
    assert!(!stdout(&env.run(&["vaults", "list"], "")).contains("Two"));
    failed(&env.run(&["vaults", "remove", v2.to_str().unwrap()], ""));
    ok(&env.run(&["vaults", "add", v2.to_str().unwrap()], ""));
    let out = env.run(&["vaults", "add", v2.to_str().unwrap()], "");
    ok(&out);
    assert!(String::from_utf8_lossy(&out.stderr).contains("already"));
    let msg = failed(&env.run(&["vaults", "add", env.path("config").to_str().unwrap()], ""));
    assert!(msg.contains("no Lockbox vault"), "{msg}");

    // Unlocking for good takes it off the list; a vault that's gone shows
    // as missing.
    ok(&env.run(
        &["unlock", "--extract", v1.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    ));
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    assert!(!listed.contains("One"), "{listed}");
    fs::rename(&v2, env.path("Moved.lockbox")).unwrap();
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    assert!(listed.contains("Two\tmissing\t"), "{listed}");
}

/// A big file's save was committed but couldn't be written into the file
/// (another program held it, or the disk was full), then the file was
/// renamed and the vault closed.
#[test]
fn extract_keeps_the_newest_version_of_a_big_file() {
    use lockbox_mount::VaultFs;
    use lockbox_vault::vault::Vault;
    let env = Env::new();
    let folder = env.path("Private");
    fs::create_dir(&folder).unwrap();
    let mut data = noise(300_000, 90);
    fs::write(folder.join("big.bin"), &data).unwrap();
    ok(&env.lock(&folder, "key.txt"));
    let root = env.path("Private.lockbox");
    {
        let vault = Vault::open(&root, PASSWORD.as_bytes()).unwrap();
        let fs = VaultFs::new(vault, |_| {}).unwrap();
        fs.set_updatable_from(100_000);
        // The first save makes it updatable, the second stops early.
        for (stop, at) in [(false, 9), (true, 70_000)] {
            fs.stop_saves_after_commit(stop);
            let big = fs.open_handle("big.bin").unwrap();
            fs.write(&big, Some(at), b"changed", false).unwrap();
            fs.close(&big);
            data[at as usize..at as usize + 7].copy_from_slice(b"changed");
        }
        let big = fs.open_handle("big.bin").unwrap();
        fs.rename(&big, "renamed.bin", false).unwrap();
        fs.close(&big);
    }
    let out = env.run(
        &["unlock", "--extract", root.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    );
    ok(&out);
    assert!(!root.exists());
    assert!(
        fs::read(folder.join("renamed.bin")).unwrap() == data,
        "the newest version came out"
    );
}

/// An unlock whose target can't be made (the drive it was locked from isn't
/// on this PC) changes nothing, and one that stopped partway can go on
/// somewhere else, so its vault is never stuck.
#[test]
fn an_unlock_that_cant_finish_there_can_finish_elsewhere() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let original = snapshot(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Private.lockbox");
    let v = vault.to_str().unwrap();
    let before = snapshot(&vault);
    let pw = format!("{PASSWORD}\n");

    // A folder can't be made inside a file.
    fs::write(env.path("file"), b"").unwrap();
    let nowhere = env.path("file").join("out");
    let msg = failed(&env.run(
        &["unlock", "--extract", v, "--to", nowhere.to_str().unwrap()],
        &pw,
    ));
    assert!(msg.contains("nothing was changed"), "{msg}");
    assert_eq!(snapshot(&vault), before, "the vault was changed");

    // Stopped partway: finish it in another place.
    let first = env.path("first");
    let second = env.path("second");
    if cfg!(debug_assertions) {
        let out = env.run_crashing(
            &["unlock", "--extract", v, "--to", first.to_str().unwrap()],
            &pw,
            Some(20),
        );
        assert_eq!(out.status.code(), Some(CRASH), "{}", failed(&out));
    }
    ok(&env.run(
        &["unlock", "--extract", v, "--to", second.to_str().unwrap()],
        &pw,
    ));
    assert!(!vault.exists());
    let mut both = snapshot(&second);
    if first.exists() {
        both.extend(
            snapshot(&first)
                .into_iter()
                .filter(|(rel, _)| !rel.ends_with(".lockbox-tmp")),
        );
    }
    assert_eq!(both, original);
}

/// Places that would destroy what they're given: files unlocked into the
/// vault that's then deleted, a vault inside the folder it locks (by another
/// name for that folder), and the recovery key locked into its own vault.
#[test]
fn refuses_places_that_would_be_deleted() {
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let original = snapshot(&folder);
    let pw = format!("{PASSWORD}\n");
    let twice = format!("{PASSWORD}\n{PASSWORD}\n");
    let f = folder.to_str().unwrap();

    let key = folder.join("key.txt");
    let msg = failed(&env.run(
        &["lock", f, "--recovery-key-out", key.to_str().unwrap()],
        &twice,
    ));
    assert!(msg.contains("nothing was changed"), "{msg}");
    assert_eq!(snapshot(&folder), original);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(env.dir.path(), env.path("alias")).unwrap();
        let inside = env.path("alias").join("Private").join("vault");
        let msg = failed(&env.run(
            &[
                "lock",
                f,
                "--vault",
                inside.to_str().unwrap(),
                "--recovery-key-out",
                env.path("key.txt").to_str().unwrap(),
            ],
            &twice,
        ));
        assert!(msg.contains("can't be inside"), "{msg}");
        assert_eq!(snapshot(&folder), original);
    }

    ok(&env.lock(&folder, "key2.txt"));
    let vault = env.path("Private.lockbox");
    let before = snapshot(&vault);
    for inside in ["t", "plain"] {
        let to = vault.join(inside);
        let msg = failed(&env.run(
            &[
                "unlock",
                "--extract",
                vault.to_str().unwrap(),
                "--to",
                to.to_str().unwrap(),
            ],
            &pw,
        ));
        assert!(msg.contains("inside the vault"), "{msg}");
        assert_eq!(snapshot(&vault), before);
    }
}

/// Someone's own folder that happens to hold only files named like a vault's
/// (`journal`, `info`) isn't what's left of a vault, and is never cleared away.
#[test]
fn a_folder_with_a_file_named_journal_is_not_a_leftover_vault() {
    let env = Env::new();
    let diary = env.path("diary");
    fs::create_dir(&diary).unwrap();
    fs::write(diary.join("journal"), b"Dear diary").unwrap();
    fs::write(diary.join("info"), b"about me").unwrap();
    let mine = snapshot(&diary);

    failed(&env.run(&["unlock", "--extract", diary.to_str().unwrap()], ""));
    assert_eq!(snapshot(&diary), mine);

    let folder = env.path("Private");
    make_tree(&folder);
    failed(&env.run(
        &[
            "lock",
            folder.to_str().unwrap(),
            "--vault",
            diary.to_str().unwrap(),
            "--recovery-key-out",
            env.path("key.txt").to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n{PASSWORD}\n"),
    ));
    assert_eq!(snapshot(&diary), mine);
}

/// An open vault shows on a drive letter, so a program can make the folder
/// again where it was. Locking then mustn't say those plain files are locked.
#[test]
fn a_plain_folder_made_again_is_not_called_locked() {
    let env = Env::new();
    let folder = env.path("Taxes");
    make_tree(&folder);
    ok(&env.lock(&folder, "key.txt"));
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("2026.txt"), b"new plain file").unwrap();

    let msg = failed(&env.run(&["lock", folder.to_str().unwrap()], ""));
    assert!(msg.contains("NOT locked"), "{msg}");
    assert!(folder.join("2026.txt").exists());

    fs::remove_dir_all(&folder).unwrap();
    let msg = failed(&env.run(&["lock", folder.to_str().unwrap()], ""));
    assert!(msg.contains("already locked"), "{msg}");
}

/// Names an open vault couldn't show, or Windows couldn't unlock, are refused
/// while the files are still in their folder (folders made by WSL can hold
/// them).
#[cfg(unix)]
#[test]
fn names_windows_cant_tell_apart_are_refused() {
    let env = Env::new();
    for (n, names) in [
        ["Foo.txt", "foo.txt"],
        ["\u{c9}t\u{e9}", "\u{e9}t\u{e9}"],
        ["a", "b."],
    ]
    .iter()
    .enumerate()
    {
        let folder = env.path(&format!("f{n}"));
        fs::create_dir(&folder).unwrap();
        for name in names {
            fs::write(folder.join(name), name).unwrap();
        }
        let before = snapshot(&folder);
        let msg = failed(&env.lock(&folder, &format!("key{n}.txt")));
        assert!(msg.contains("nothing was changed"), "{msg}");
        assert_eq!(snapshot(&folder), before);
    }
}
