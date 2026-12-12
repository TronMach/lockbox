//! The tray app end to end: its password window, and the tray opening a
//! real vault through this package's `lockbox` binary and locking it from
//! the menu, the shortcut, a screen lock and sleep (Windows only; the vault
//! parts need WinFsp).
//!
//! Windows' own messages are posted to the tray's window, as Windows would
//! send them; the questions are answered by a stand-in for the windows.
#![cfg(windows)]

mod common;

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use lockbox_tray::app::{Command, VaultState};
use lockbox_tray::opener::Opener;
use lockbox_tray::win::{self, Handle, Options, Prompter, Snapshot, dialog};
use lockbox_vault::config::VaultList;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(60);

#[test]
fn the_password_window_gives_back_what_was_typed() {
    let ask = dialog::Ask {
        title: "Unlock Taxes",
        prompt: "Password:",
        problem: Some("That password didn't open it. Try again."),
        secret: true,
    };
    let mut problem = String::new();
    let answer = dialog::ask_with(&ask, |shown| {
        problem = shown.problem_text();
        shown.type_text("pässword 1");
        shown.ok();
    });
    assert_eq!(answer.as_deref().map(String::as_str), Some("pässword 1"));
    assert_eq!(problem, "That password didn't open it. Try again.");

    let answer = dialog::ask_with(&ask, |shown| {
        shown.type_text("not this");
        shown.cancel();
    });
    assert!(answer.is_none());

    // One after another on the same thread works too (the tray asks again
    // after a wrong password).
    let plain = dialog::Ask {
        title: "Add a vault",
        prompt: "The vault's folder:",
        problem: None,
        secret: false,
    };
    let answer = dialog::ask_with(&plain, |shown| {
        assert_eq!(shown.problem_text(), "");
        shown.type_text(r"C:\Taxes.lockbox");
        shown.ok();
    });
    assert_eq!(
        answer.as_deref().map(String::as_str),
        Some(r"C:\Taxes.lockbox")
    );
}

fn winfsp_available() -> bool {
    if lockbox_mount::winfsp_install_dir().is_some() {
        return true;
    }
    assert!(
        std::env::var_os("LOCKBOX_REQUIRE_WINFSP").is_none(),
        "LOCKBOX_REQUIRE_WINFSP is set but WinFsp isn't installed"
    );
    eprintln!("WinFsp isn't installed; skipping the tray test");
    false
}

/// Each question's title and the problem it showed.
type Asked = Vec<(String, Option<String>)>;

/// Answers the tray's questions from a list, and records them.
#[derive(Clone, Default)]
struct Answers {
    passwords: Arc<Mutex<VecDeque<String>>>,
    asked: Arc<Mutex<Asked>>,
    shown: Arc<Mutex<Vec<String>>>,
}

impl Prompter for Answers {
    fn password(&mut self, title: &str, problem: Option<&str>) -> Option<Zeroizing<String>> {
        self.asked
            .lock()
            .unwrap()
            .push((title.to_string(), problem.map(str::to_string)));
        self.passwords
            .lock()
            .unwrap()
            .pop_front()
            .map(Zeroizing::new)
    }

    fn vault_path(&mut self, _problem: Option<&str>) -> Option<String> {
        None
    }

    fn show_folder(&mut self, path: &str) {
        self.shown.lock().unwrap().push(path.to_string());
    }
}

fn state(s: &Snapshot) -> &VaultState {
    &s.vaults[0].1
}

fn wait_open(tray: &Handle) -> String {
    let s = tray
        .wait_for(WAIT, |s| matches!(state(s), VaultState::Open(_)))
        .unwrap_or_else(|| panic!("the vault didn't open: {:?}", tray.snapshot()));
    match state(&s) {
        VaultState::Open(Some(at)) => at.clone(),
        other => panic!("opened without a place: {other:?}"),
    }
}

fn wait_locked(tray: &Handle, vault: &Path) {
    tray.wait_for(WAIT, |s| *state(s) == VaultState::Locked)
        .unwrap_or_else(|| panic!("the vault didn't lock: {:?}", tray.snapshot()));
    assert!(!lockbox_mount::is_mounted(vault));
}

#[test]
fn the_tray_unlocks_a_vault_and_every_trigger_locks_it() {
    if !winfsp_available() {
        return;
    }
    let env = Env::new();
    let folder = env.path("Taxes");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("return.txt"), b"owed nothing").unwrap();
    ok(&env.lock(&folder, "key.txt"));
    let config = env.path("config");
    let vault = VaultList::load_from(&config).unwrap().entries[0]
        .path
        .clone();

    let answers = Answers::default();
    answers
        .passwords
        .lock()
        .unwrap()
        .extend(["not it", PASSWORD, PASSWORD, PASSWORD, PASSWORD].map(str::to_string));
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = {
        let (config, answers) = (config.clone(), answers.clone());
        std::thread::spawn(move || {
            let options = Options {
                config_dir: config.clone(),
                opener: Opener {
                    exe: PathBuf::from(env!("CARGO_BIN_EXE_lockbox")),
                    config_dir: config,
                },
                prompter: Box::new(answers),
            };
            win::run(options, move |h| tx.send(h).unwrap())
        })
    };
    let tray = rx.recv_timeout(WAIT).expect("the tray started");
    let first = tray.snapshot();
    assert_eq!(first.vaults.len(), 1);
    assert_eq!(*state(&first), VaultState::Locked);
    assert_eq!(first.tooltip, "Lockbox: all vaults locked");

    // A wrong password asks again, saying so; then it opens on a drive
    // letter (the default).
    tray.choose(Command::Unlock(0));
    let at = wait_open(&tray);
    assert_eq!(at.len(), 3, "a drive letter: {at}");
    assert!(at.ends_with(":\\"), "{at}");
    let asked = answers.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_eq!(asked[0], ("Unlock Taxes".to_string(), None));
    assert!(asked[1].1.as_deref().unwrap().contains("didn't open"));
    assert_eq!(
        fs::read(Path::new(&at).join("return.txt")).unwrap(),
        b"owed nothing"
    );
    assert_eq!(tray.snapshot().tooltip, "Lockbox: 1 vault open");
    tray.choose(Command::Show(0));
    tray.wait_for(WAIT, |_| !answers.shown.lock().unwrap().is_empty())
        .unwrap();
    assert_eq!(answers.shown.lock().unwrap()[0], at);

    // The shortcut.
    fs::write(Path::new(&at).join("added.txt"), b"saved").unwrap();
    tray.press_hotkey();
    wait_locked(&tray, &vault);

    // The screen locking.
    tray.choose(Command::Unlock(0));
    let at = wait_open(&tray);
    assert_eq!(
        fs::read(Path::new(&at).join("added.txt")).unwrap(),
        b"saved"
    );
    tray.screen_locked();
    wait_locked(&tray, &vault);

    // Sleep: locked before the message returns, as far as it can.
    tray.choose(Command::Unlock(0));
    wait_open(&tray);
    tray.suspend();
    wait_locked(&tray, &vault);

    // Opened from the command line: the tray sees it and can lock it.
    let mut child = env
        .command()
        .args(["unlock", vault.to_str().unwrap(), "--at-folder"])
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(!line.trim().is_empty(), "the command line didn't open it");
    tray.tick();
    tray.wait_for(WAIT, |s| *state(s) == VaultState::Open(None))
        .unwrap_or_else(|| panic!("the tray didn't see it open: {:?}", tray.snapshot()));
    tray.choose(Command::Lock(0));
    wait_locked(&tray, &vault);
    assert!(child.wait().unwrap().success());

    // "Lock all and exit" with a vault open.
    tray.choose(Command::Unlock(0));
    wait_open(&tray);
    tray.choose(Command::Exit);
    thread.join().unwrap().unwrap();
    assert!(!lockbox_mount::is_mounted(&vault));
    assert!(
        tray.snapshot().notices.is_empty(),
        "{:?}",
        tray.snapshot().notices
    );
}
