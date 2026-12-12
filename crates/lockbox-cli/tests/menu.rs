//! `lockbox menu add | status | remove` and `lock --wait-at-end`, the
//! right-click menu's command (Windows only). The menu goes under a test
//! root in `HKEY_CURRENT_USER\Software\LockboxTest`, never the real one.
#![cfg(windows)]

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::*;
use lockbox_vault::shell::{self, Registry};

/// A registry root of its own, removed when dropped.
struct TestRoot(String);

impl TestRoot {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        TestRoot(format!(
            r"Software\LockboxTest\menu-{}-{nanos}",
            std::process::id()
        ))
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = Registry::remove_test_root(&self.0);
    }
}

fn menu(exe: &Path, root: &TestRoot, what: &str) -> Output {
    Command::new(exe)
        .args(["menu", what])
        .env(shell::ROOT_ENV, &root.0)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn the_menu_is_added_checked_and_removed() {
    let env = Env::new();
    let root = TestRoot::new();
    // An "installed" copy: lockbox.exe with lockbox-tray.exe beside it.
    let dir = env.path("Programs").join("Lockbox");
    fs::create_dir_all(&dir).unwrap();
    let lockbox = dir.join("lockbox.exe");
    fs::copy(env!("CARGO_BIN_EXE_lockbox"), &lockbox).unwrap();

    // Without the tray beside it, nothing is added.
    let out = menu(&lockbox, &root, "add");
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("lockbox-tray.exe"), "{}", text(&out));
    assert_eq!(text(&menu(&lockbox, &root, "status")).trim(), "off");

    let tray = dir.join("lockbox-tray.exe");
    fs::write(&tray, b"stand-in").unwrap();
    let out = menu(&lockbox, &root, "add");
    assert!(out.status.success(), "{}", text(&out));
    let registry = Registry::under(&root.0);
    for value in shell::menu_values(&lockbox, &tray) {
        assert_eq!(
            registry.read(&value).as_deref(),
            Some(value.data.as_str()),
            "{}\\{:?}",
            value.key,
            value.name
        );
    }
    let status = text(&menu(&lockbox, &root, "status"));
    assert!(status.starts_with("on: "), "{status}");

    // Another copy (this build) sees that the menu runs the other one.
    let other = text(&menu(
        Path::new(env!("CARGO_BIN_EXE_lockbox")),
        &root,
        "status",
    ));
    assert!(other.starts_with("on, for another copy"), "{other}");
    assert!(other.contains("lockbox.exe"), "{other}");

    // Adding again replaces it; removing takes it all away, twice is fine.
    assert!(menu(&lockbox, &root, "add").status.success());
    for _ in 0..2 {
        let out = menu(&lockbox, &root, "remove");
        assert!(out.status.success(), "{}", text(&out));
    }
    assert_eq!(text(&menu(&lockbox, &root, "status")).trim(), "off");
    for value in shell::menu_values(&lockbox, &tray) {
        assert_eq!(registry.read(&value), None);
    }
}

#[test]
fn lock_from_the_menu_waits_for_enter_before_closing() {
    let env = Env::new();
    // A failed lock (the folder isn't there) still waits, so its window
    // doesn't vanish before the message can be read.
    let missing = env.path("Not here");
    let out = env.run(&["lock", "--wait-at-end", missing.to_str().unwrap()], "\n");
    assert!(!out.status.success());
    let shown = text(&out);
    assert!(
        shown.contains("Press Enter to close this window."),
        "{shown}"
    );

    // A real lock: passwords, then the recovery key's two words, then Enter.
    let folder = env.path("Taxes");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("return.txt"), b"owed nothing").unwrap();
    let key = env.path("key.txt");
    let out = env.run(
        &[
            "lock",
            "--wait-at-end",
            folder.to_str().unwrap(),
            "--recovery-key-out",
            key.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n{PASSWORD}\n\n"),
    );
    ok(&out);
    assert!(text(&out).contains("Press Enter to close this window."));
    assert!(env.path("Taxes.lockbox").join("vault.lockbox").is_file());
}
