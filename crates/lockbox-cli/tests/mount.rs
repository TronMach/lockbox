//! `lockbox unlock <vault>` opening the vault on a drive letter (or where
//! its folder was) for editing, and `lockbox lock` closing it, end to end
//! through the binary (Windows with WinFsp only).
//!
//! Skipped without WinFsp unless `LOCKBOX_REQUIRE_WINFSP` is set (CI sets it).
#![cfg(windows)]

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::*;

fn winfsp_available() -> bool {
    if lockbox_mount::winfsp_install_dir().is_some() {
        return true;
    }
    assert!(
        std::env::var_os("LOCKBOX_REQUIRE_WINFSP").is_none(),
        "LOCKBOX_REQUIRE_WINFSP is set but WinFsp isn't installed"
    );
    eprintln!("WinFsp isn't installed; skipping the mount test");
    false
}

/// Starts `lockbox unlock` with `extra` arguments and waits until it prints
/// where the vault opened.
fn unlock(env: &Env, vault: &str, extra: &[&str]) -> (std::process::Child, PathBuf) {
    let mut child = env
        .command()
        .args(["unlock", vault])
        .args(extra)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    if line.is_empty() {
        let out = child.wait_with_output().unwrap();
        panic!(
            "unlock exited without mounting: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    (child, PathBuf::from(line.trim()))
}

fn wait_for_exit(child: &mut std::process::Child) -> std::process::ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "unlock didn't exit"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_until_gone(path: &Path) {
    let start = Instant::now();
    while path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{} is still there",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn unlock_opens_on_a_drive_letter_or_at_the_folder_and_lock_closes_it() {
    if !winfsp_available() {
        return;
    }
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let expected = snapshot(&folder);
    ok(&env.lock(&folder, "key.txt"));
    assert!(!folder.exists());
    let vault = env.path("Private.lockbox");
    let v = vault.to_str().unwrap().to_string();
    let f = folder.to_str().unwrap().to_string();

    // `lockbox lock` put it on the list; by default it opens on a drive
    // letter, showing exactly what was locked, and the folder stays away.
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    assert!(
        listed.contains("Private\tlocked\topens at: drive"),
        "{listed}"
    );
    let (mut child, shown) = unlock(&env, &v, &[]);
    let shown_text = shown.to_str().unwrap().to_string();
    assert!(
        shown_text.len() == 3 && shown_text.ends_with(":\\"),
        "opened at {shown_text}, not a drive letter"
    );
    assert_eq!(snapshot(&shown), expected);
    assert!(!folder.exists());
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    assert!(listed.contains("Private\topen\t"), "{listed}");
    ok(&env.run(&["lock", &v], ""));
    assert!(wait_for_exit(&mut child).success());
    wait_until_gone(&shown);

    // --at-folder opens it where the folder was.
    let (mut child, shown) = unlock(&env, &v, &["--at-folder"]);
    assert_eq!(shown, folder);
    assert_eq!(snapshot(&folder), expected);

    // Changes, the way programs make them.
    fs::write(folder.join("new.txt"), b"new file").unwrap();
    fs::write(folder.join("hello.txt"), b"edited").unwrap();
    fs::create_dir(folder.join("new folder")).unwrap();
    fs::write(folder.join("new folder").join("big.bin"), noise(300_000, 9)).unwrap();
    fs::rename(
        folder.join("sub").join("two chunks.bin"),
        folder.join("moved.bin"),
    )
    .unwrap();
    fs::remove_file(folder.join("empty.txt")).unwrap();
    fs::remove_dir(folder.join("empty folder")).unwrap();
    let edited = snapshot(&folder);
    assert_eq!(edited["hello.txt"].as_deref(), Some(&b"edited"[..]));
    assert!(!edited.contains_key("empty.txt"));

    // While it's open: no second mount, no extract, no locking it again
    // into another vault.
    let msg = failed(&env.run(&["unlock", &v], &format!("{PASSWORD}\n")));
    assert!(msg.contains("already open"), "{msg}");
    let msg = failed(&env.run(&["unlock", &v, "--at-folder", "--drive", "Q"], ""));
    assert!(msg.contains("cannot be used with"), "{msg}");
    let msg = failed(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    assert!(msg.contains("open as a drive"), "{msg}");
    let other = env.path("Other.lockbox");
    let msg = failed(&env.run(
        &["lock", &f, "--vault", other.to_str().unwrap()],
        &format!("{PASSWORD}\n{PASSWORD}\n"),
    ));
    assert!(msg.contains("open vault"), "{msg}");

    // `lockbox lock` on the original folder's path closes it.
    let out = env.run(&["lock", &f], "");
    ok(&out);
    assert!(String::from_utf8_lossy(&out.stderr).contains("closed"));
    assert!(wait_for_exit(&mut child).success());
    wait_until_gone(&folder);
    let msg = failed(&env.run(&["lock", &f], ""));
    assert!(msg.contains("already locked"), "{msg}");
    ok(&env.run(&["verify", &v], &format!("{PASSWORD}\n")));

    // On a chosen letter, the changes are there; closing by naming the vault.
    let letter = ('D'..='Z')
        .rev()
        .find(|c| !PathBuf::from(format!("{c}:\\")).exists())
        .unwrap();
    let (mut child, drive) = unlock(&env, &v, &["--drive", &format!("{letter}:")]);
    assert_eq!(drive, PathBuf::from(format!("{letter}:\\")));
    assert_eq!(snapshot(&drive), edited);
    ok(&env.run(&["lock", &v], ""));
    assert!(wait_for_exit(&mut child).success());
    wait_until_gone(&drive);

    // The list's setting: open where the folder was, without a flag.
    ok(&env.run(&["vaults", "open-at", &v, "folder"], ""));
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    assert!(listed.contains("opens at: folder"), "{listed}");
    let (mut child, shown) = unlock(&env, &v, &[]);
    assert_eq!(shown, folder);
    assert_eq!(snapshot(&folder), edited);
    ok(&env.run(&["lock", &f], ""));
    assert!(wait_for_exit(&mut child).success());
    wait_until_gone(&folder);
    // A flag still wins over the list.
    let (mut child, drive) = unlock(&env, &v, &["--drive", &format!("{letter}:")]);
    assert_eq!(drive, PathBuf::from(format!("{letter}:\\")));
    ok(&env.run(&["lock", &v], ""));
    assert!(wait_for_exit(&mut child).success());

    // Extracting gives back the edited folder and takes it off the list.
    ok(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    assert_eq!(snapshot(&folder), edited);
    let listed = stdout(&env.run(&["vaults", "list"], ""));
    assert!(!listed.contains("Private"), "{listed}");
}

#[test]
fn a_killed_mount_keeps_the_old_or_new_version() {
    if !winfsp_available() {
        return;
    }
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let v = env.path("Private.lockbox").to_str().unwrap().to_string();
    // What `make_tree` put there.
    let old = noise(150_001, 2);

    let (mut child, shown) = unlock(&env, &v, &["--at-folder"]);
    assert_eq!(shown, folder);
    let target = folder.join("sub").join("deeper").join("odd.bin");
    assert_eq!(fs::read(&target).unwrap(), old);
    let new = noise(600_000, 77);
    let mut file = fs::File::options().write(true).open(&target).unwrap();
    file.write_all(&new[..250_000]).unwrap();
    // Stopped partway through the write, without closing the file.
    child.kill().unwrap();
    child.wait().unwrap();
    drop(file);

    // The vault checks out, and opens again where it was.
    ok(&env.run(&["verify", &v], &format!("{PASSWORD}\n")));
    let (mut child, shown) = unlock(&env, &v, &["--at-folder"]);
    assert_eq!(shown, folder);
    let now = fs::read(&target).unwrap();
    assert!(now == old || now == new[..250_000], "a mix of versions");
    ok(&env.run(&["lock", &v], ""));
    assert!(wait_for_exit(&mut child).success());
    wait_until_gone(&folder);

    // Killed again: extract still works on the folder's path.
    let (mut child, _) = unlock(&env, &v, &["--at-folder"]);
    child.kill().unwrap();
    child.wait().unwrap();
    ok(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    assert!(folder.join("hello.txt").is_file());
}

#[test]
fn a_locked_file_opens_on_a_drive_letter_and_saves_back() {
    if !winfsp_available() {
        return;
    }
    let env = Env::new();
    let file = env.path("notes.txt");
    fs::write(&file, b"first draft").unwrap();
    ok(&env.lock(&file, "key.txt"));
    assert!(!file.exists());
    let vault = env.path("notes.txt.lockbox");
    let v = vault.to_str().unwrap().to_string();

    // It prints the file's path on the drive, and --at-folder can't put a
    // folder where the file was, so it opens on a drive letter too.
    let rounds: [(&[&str], &[u8], &[u8]); 2] = [
        (&[], b"first draft", b"second draft"),
        (&["--at-folder"], b"second draft", b"third draft"),
    ];
    for (extra, before, after) in rounds {
        let (mut child, shown) = unlock(&env, &v, extra);
        let text = shown.to_str().unwrap().to_string();
        assert!(
            text.len() == 12 && text.ends_with(":\\notes.txt"),
            "opened at {text}"
        );
        assert_eq!(fs::read(&shown).unwrap(), before);
        assert!(!file.exists(), "nothing appears where the file was");
        fs::write(&shown, after).unwrap();
        // Locking the file's own path closes it.
        ok(&env.run(&["lock", file.to_str().unwrap()], ""));
        assert!(wait_for_exit(&mut child).success());
        wait_until_gone(&shown);
    }

    ok(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    assert_eq!(fs::read(&file).unwrap(), b"third draft");
}

#[test]
fn a_vault_whose_drive_goes_away_closes_itself() {
    if !winfsp_available() {
        return;
    }
    let env = Env::new();
    let folder = env.path("Taxes");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("a.txt"), b"saved").unwrap();
    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Taxes.lockbox");
    let v = vault.to_str().unwrap().to_string();
    let (mut child, at) = unlock(&env, &v, &[]);
    fs::write(at.join("b.txt"), b"also saved").unwrap();

    // As if the USB drive holding the vault were pulled out: its header is
    // gone, and the mount closes itself instead of showing a drive with
    // nothing behind it.
    let header = vault.join("vault.lockbox");
    let away = env.path("header-away");
    fs::rename(&header, &away).unwrap();
    let status = wait_for_exit(&mut child);
    assert!(!status.success());
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(err.contains("isn't at"), "{err}");
    wait_until_gone(&at);

    // Plugged back in: what was saved is there.
    fs::rename(&away, &header).unwrap();
    ok(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    assert_eq!(fs::read(folder.join("b.txt")).unwrap(), b"also saved");
}
