//! `lockbox unlock <vault>` as a drive and `lockbox lock` closing it, end
//! to end through the binary (Windows with WinFsp only).
//!
//! Skipped without WinFsp unless `LOCKBOX_REQUIRE_WINFSP` is set (CI sets it).
#![cfg(windows)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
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

#[test]
fn unlock_opens_a_drive_and_lock_closes_it() {
    if !winfsp_available() {
        return;
    }
    let env = Env::new();
    let folder = env.path("Private");
    make_tree(&folder);
    let expected = snapshot(&folder);
    ok(&env.lock(&folder, "key.txt"));
    let vault = env.path("Private.lockbox");
    let v = vault.to_str().unwrap().to_string();
    let f = folder.to_str().unwrap().to_string();

    let mut child = env.command().args(["unlock", &v]).spawn().unwrap();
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
    let drive = PathBuf::from(line.trim());
    assert!(drive.to_string_lossy().ends_with(":\\"), "{line:?}");

    // The drive shows exactly the folder that was locked.
    assert_eq!(snapshot(&drive), expected);
    assert!(std::fs::write(drive.join("new.txt"), b"x").is_err());

    // While it's open: no second mount, no extract.
    let msg = failed(&env.run(&["unlock", &v], &format!("{PASSWORD}\n")));
    assert!(msg.contains("already open"), "{msg}");
    let msg = failed(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    assert!(msg.contains("open as a drive"), "{msg}");

    // `lockbox lock` on the original folder's path closes it.
    let out = env.run(&["lock", &f], "");
    ok(&out);
    assert!(String::from_utf8_lossy(&out.stderr).contains("closed"));
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "unlock didn't exit"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success());
    let start = Instant::now();
    while drive.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "the drive is still there"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let msg = failed(&env.run(&["lock", &f], ""));
    assert!(msg.contains("already locked"), "{msg}");

    // Opening on a chosen letter, and closing by naming the vault.
    let letter = ('D'..='Z')
        .rev()
        .find(|c| !PathBuf::from(format!("{c}:\\")).exists())
        .unwrap();
    let mut child = env
        .command()
        .args(["unlock", &v, "--drive", &format!("{letter}:")])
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
    assert_eq!(line.trim(), format!("{letter}:\\"));
    ok(&env.run(&["lock", &v], ""));
    assert!(child.wait().unwrap().success());

    // The vault is unchanged: extracting gives back the folder.
    ok(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    assert_eq!(snapshot(&folder), expected);
}
