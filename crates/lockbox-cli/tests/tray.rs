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
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use lockbox_tray::app::{Command, VaultState};
use lockbox_tray::opener::Opener;
use lockbox_tray::win::{self, Handle, Options, Prompter, Snapshot, dialog};
use lockbox_vault::config::VaultList;
use lockbox_vault::shell::{self, Registry};
use zeroize::Zeroizing;

/// Settings that keep a test's tray to itself: no idle lock (a machine
/// nobody has touched for 30 minutes would lock its vault at the first
/// tick), and no shortcut (another test's tray may hold it; posted presses
/// still arrive).
fn quiet_settings(config: &Path) {
    fs::create_dir_all(config).unwrap();
    fs::write(
        config.join("tray.txt"),
        "idle_minutes=0\nhotkey=off\nupdate_automatically=no\n",
    )
    .unwrap();
}

const WAIT: Duration = Duration::from_secs(60);

/// Held by the tests that open vaults: each opens on the highest free
/// drive letter, so two at once could both pick the same one.
static MOUNTS: Mutex<()> = Mutex::new(());

fn one_mount_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    MOUNTS.lock().unwrap_or_else(|e| e.into_inner())
}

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
        // The list may still be empty (a vault handed over by the
        // right-click menu is added first).
        .wait_for(WAIT, |s| {
            matches!(s.vaults.first(), Some((_, VaultState::Open(_))))
        })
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
    let _mounts = one_mount_at_a_time();
    let env = Env::new();
    let folder = env.path("Taxes");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("return.txt"), b"owed nothing").unwrap();
    ok(&env.lock(&folder, "key.txt"));
    let config = env.path("config");
    quiet_settings(&config);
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
                startup: None,
                updates: None,
            };
            win::run(options, move |h| tx.send(h).unwrap())
        })
    };
    let tray = rx.recv_timeout(WAIT).expect("the tray started");
    let first = tray.snapshot();
    assert_eq!(first.vaults.len(), 1);
    assert_eq!(*state(&first), VaultState::Locked);
    assert_eq!(
        first.tooltip,
        format!("Lockbox {}: all vaults locked", env!("CARGO_PKG_VERSION"))
    );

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
    assert_eq!(
        tray.snapshot().tooltip,
        format!("Lockbox {}: 1 vault open", env!("CARGO_PKG_VERSION"))
    );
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

#[test]
fn the_tray_reads_its_arguments() {
    use std::ffi::OsString;
    use win::Start;
    let args = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
    assert_eq!(win::parse_args(&args(&[])), Ok(Start::Tray));
    assert_eq!(
        win::parse_args(&args(&["--unlock", r"C:\Taxes.lockbox"])),
        Ok(Start::Unlock(PathBuf::from(r"C:\Taxes.lockbox")))
    );
    assert!(win::parse_args(&args(&["--unlock"])).is_err());
    assert!(win::parse_args(&args(&["--unlock", ""])).is_err());
    assert!(win::parse_args(&args(&["Taxes"])).is_err());
}

/// A registry key of its own under `HKCU\Software\LockboxTest`, removed
/// when dropped, so the tests never touch the real menu or Run key.
struct TestRegistry(String);

impl TestRegistry {
    fn new(name: &str) -> Self {
        let root = format!(
            r"Software\LockboxTest\{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        TestRegistry(root)
    }

    fn registry(&self) -> Registry {
        Registry::under(&self.0)
    }
}

impl Drop for TestRegistry {
    fn drop(&mut self) {
        let _ = Registry::remove_test_root(&self.0);
    }
}

/// Starts a tray on its own thread with `startup` set.
fn start_tray(
    config: &Path,
    answers: &Answers,
    startup: Option<win::Startup>,
) -> (Handle, std::thread::JoinHandle<anyhow::Result<()>>) {
    start_tray_with(config, answers, startup, None)
}

/// Starts a tray on its own thread with `startup` and `updates` set.
fn start_tray_with(
    config: &Path,
    answers: &Answers,
    startup: Option<win::Startup>,
    updates: Option<win::Updates>,
) -> (Handle, std::thread::JoinHandle<anyhow::Result<()>>) {
    quiet_settings(config);
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = {
        let (config, answers) = (config.to_path_buf(), answers.clone());
        std::thread::spawn(move || {
            let options = Options {
                config_dir: config.clone(),
                opener: Opener {
                    exe: PathBuf::from(env!("CARGO_BIN_EXE_lockbox")),
                    config_dir: config,
                },
                prompter: Box::new(answers),
                startup,
                updates,
            };
            win::run(options, move |h| tx.send(h).unwrap())
        })
    };
    (rx.recv_timeout(WAIT).expect("the tray started"), thread)
}

#[test]
fn start_when_i_sign_in_writes_the_run_value() {
    let env = Env::new();
    let config = env.path("config");
    fs::create_dir_all(&config).unwrap();
    let test = TestRegistry::new("startup");
    let tray_exe = env.path(r"Lockbox\lockbox-tray.exe");
    let (tray, thread) = start_tray(
        &config,
        &Answers::default(),
        Some(win::Startup {
            registry: test.registry(),
            tray: tray_exe.clone(),
        }),
    );
    assert_eq!(tray.snapshot().start_at_sign_in, Some(false));
    assert_eq!(test.registry().start_at_sign_in(), None);

    tray.choose(Command::ToggleStartAtSignIn);
    tray.wait_for(WAIT, |s| s.start_at_sign_in == Some(true))
        .unwrap_or_else(|| panic!("not turned on: {:?}", tray.snapshot()));
    assert_eq!(
        test.registry().start_at_sign_in(),
        Some(shell::run_value(&tray_exe))
    );

    tray.choose(Command::ToggleStartAtSignIn);
    tray.wait_for(WAIT, |s| s.start_at_sign_in == Some(false))
        .unwrap_or_else(|| panic!("not turned off: {:?}", tray.snapshot()));
    assert_eq!(test.registry().start_at_sign_in(), None);

    tray.choose(Command::Exit);
    thread.join().unwrap().unwrap();
    assert!(
        tray.snapshot().notices.is_empty(),
        "{:?}",
        tray.snapshot().notices
    );
}

#[test]
fn unlock_with_lockbox_asks_the_running_tray() {
    if !winfsp_available() {
        return;
    }
    let _mounts = one_mount_at_a_time();
    let env = Env::new();
    let folder = env.path("Letters");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("note.txt"), b"dear").unwrap();
    ok(&env.lock(&folder, "key.txt"));
    let config = env.path("config");
    let vault = VaultList::load_from(&config).unwrap().entries[0]
        .path
        .clone();
    // As if the vault had been made elsewhere: the right-click menu adds
    // it to the list.
    VaultList::default().save_to(&config).unwrap();

    let answers = Answers::default();
    answers
        .passwords
        .lock()
        .unwrap()
        .push_back(PASSWORD.to_string());
    let (tray, thread) = start_tray(&config, &answers, None);
    assert!(tray.snapshot().vaults.is_empty());

    // What a second `lockbox-tray --unlock <vault>` sends.
    assert!(tray.send_unlock(&vault), "the tray didn't take the path");
    let at = wait_open(&tray);
    assert_eq!(fs::read(Path::new(&at).join("note.txt")).unwrap(), b"dear");
    assert_eq!(
        answers.asked.lock().unwrap()[0],
        ("Unlock Letters".to_string(), None)
    );
    assert_eq!(VaultList::load_from(&config).unwrap().entries.len(), 1);

    // Again while it's open: its folder is shown, nothing asked.
    tray.unlock(&vault);
    tray.wait_for(WAIT, |_| !answers.shown.lock().unwrap().is_empty())
        .unwrap();
    assert_eq!(answers.shown.lock().unwrap()[0], at);
    assert_eq!(answers.asked.lock().unwrap().len(), 1);

    // Something that isn't a vault: said so, nothing opened.
    tray.unlock(&env.path("Nothing here"));
    tray.wait_for(WAIT, |s| !s.notices.is_empty())
        .unwrap_or_else(|| panic!("no notice: {:?}", tray.snapshot()));

    tray.choose(Command::Exit);
    thread.join().unwrap().unwrap();
    assert!(!lockbox_mount::is_mounted(&vault));
}

/// A tiny web server on 127.0.0.1 standing in for GitHub's releases: it
/// answers each path in `files` with 200 and its body, anything else with
/// 404, and counts the requests.
struct Releases {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Releases {
    fn serve(files: Vec<(String, Vec<u8>)>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/releases", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                seen.lock().unwrap().push(path.clone());
                let found = files.iter().find(|(p, _)| *p == path);
                let (status, body): (&str, &[u8]) = match found {
                    Some((_, body)) => ("200 OK", body),
                    None => ("404 Not Found", b"not here"),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(body);
            }
        });
        Self { url, requests }
    }
}

#[test]
fn the_tray_checks_for_and_downloads_an_update() {
    use lockbox_tray::update::{self, Release, UpdateState, Version};

    let env = Env::new();
    let config = env.path("config");
    fs::create_dir_all(&config).unwrap();
    // Updating automatically is off, so only the menu starts things.
    fs::write(config.join("tray.txt"), "update_automatically=no\n").unwrap();
    let this = Version::this();
    let newer = Version {
        patch: this.patch + 1,
        ..this
    };
    let setup = b"a stand-in for the setup".repeat(10_000);
    let release = Release {
        version: newer,
        setup: update::setup_name(newer),
        sha256: update::sha256(&setup),
    };
    let tampered = Release {
        sha256: update::sha256(b"something else"),
        ..release.clone()
    };
    let latest = "/releases/latest/download/latest.txt".to_string();
    let setup_path = format!("/releases/download/v{newer}/{}", release.setup);
    let server = Releases::serve(vec![
        (latest.clone(), release.to_text().into_bytes()),
        (setup_path.clone(), setup.clone()),
    ]);
    // A second server whose latest.txt doesn't match its setup.
    let bad = Releases::serve(vec![
        (latest.clone(), tampered.to_text().into_bytes()),
        (setup_path.clone(), setup.clone()),
    ]);
    // And one with no releases at all.
    let none = Releases::serve(vec![]);

    let dir = env.path("updates");
    let answers = Answers::default();
    for (releases, expect) in [(&none, "none"), (&bad, "bad"), (&server, "good")] {
        let (tray, thread) = start_tray_with(
            &config,
            &answers,
            None,
            Some(win::Updates {
                releases: releases.url.clone(),
                dir: dir.clone(),
                first_check: Duration::from_secs(3600),
            }),
        );
        assert_eq!(tray.snapshot().update, UpdateState::NotChecked);
        tray.choose(Command::CheckForUpdates);
        let s = tray
            .wait_for(WAIT, |s| {
                !matches!(s.update, UpdateState::NotChecked | UpdateState::Checking)
            })
            .unwrap();
        match expect {
            "none" => {
                assert!(
                    matches!(&s.update, UpdateState::Failed(e) if e.contains("404")),
                    "{s:?}"
                );
                assert!(
                    s.notices
                        .iter()
                        .any(|(t, _)| t == "Couldn't check for updates")
                );
            }
            _ => {
                assert!(
                    matches!(&s.update, UpdateState::Available(r) if r.version == newer),
                    "{s:?}"
                );
                // Update now downloads, checks and (for the good one) gets
                // as far as starting the setup, which isn't a real one, so
                // that fails and says so.
                tray.choose(Command::UpdateNow);
                let s = tray
                    .wait_for(WAIT, |s| matches!(s.update, UpdateState::Failed(_)))
                    .unwrap_or_else(|| panic!("{:?}", tray.snapshot()));
                let UpdateState::Failed(problem) = &s.update else {
                    unreachable!()
                };
                if expect == "bad" {
                    assert!(problem.contains("SHA-256"), "{problem}");
                    assert!(!dir.join(&release.setup).exists());
                } else {
                    assert!(problem.contains("can't start the setup"), "{problem}");
                    assert_eq!(fs::read(dir.join(&release.setup)).unwrap(), setup);
                }
            }
        }
        tray.choose(Command::Exit);
        thread.join().unwrap().unwrap();
    }
    assert!(server.requests.lock().unwrap().contains(&setup_path));
}

#[test]
fn unlock_all_opens_each_vault_on_its_own_drive_letter() {
    if !winfsp_available() {
        return;
    }
    let _mounts = one_mount_at_a_time();
    let env = Env::new();
    for (name, key) in [("Taxes", "taxes-key.txt"), ("Photos", "photos-key.txt")] {
        let folder = env.path(name);
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join(format!("{name}.txt")), name.as_bytes()).unwrap();
        ok(&env.lock(&folder, key));
    }
    let config = env.path("config");
    let answers = Answers::default();
    answers
        .passwords
        .lock()
        .unwrap()
        .push_back(PASSWORD.to_string());
    let (tray, thread) = start_tray(&config, &answers, None);
    assert_eq!(tray.snapshot().vaults.len(), 2);

    // One password for both; they open at the same moment.
    tray.choose(Command::UnlockAll);
    let s = tray
        .wait_for(WAIT, |s| {
            s.vaults
                .iter()
                .all(|(_, st)| matches!(st, VaultState::Open(Some(_))))
        })
        .unwrap_or_else(|| panic!("both didn't open: {:?}", tray.snapshot()));
    let at: Vec<String> = s
        .vaults
        .iter()
        .map(|(_, st)| match st {
            VaultState::Open(Some(at)) => at.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_ne!(at[0], at[1], "two vaults on one drive letter");
    // Each letter shows its own vault's files.
    for (path, st) in &s.vaults {
        let VaultState::Open(Some(at)) = st else {
            unreachable!()
        };
        let name = lockbox_vault::config::display_name(path);
        assert_eq!(
            fs::read(Path::new(at).join(format!("{name}.txt"))).unwrap(),
            name.as_bytes()
        );
    }
    let asked = answers.asked.lock().unwrap().clone();
    assert_eq!(asked, [("Unlock 2 vaults".to_string(), None)]);

    tray.choose(Command::LockAll);
    tray.wait_for(WAIT, |s| {
        s.vaults.iter().all(|(_, st)| *st == VaultState::Locked)
    })
    .unwrap_or_else(|| panic!("both didn't lock: {:?}", tray.snapshot()));
    tray.choose(Command::Exit);
    thread.join().unwrap().unwrap();
}

#[test]
fn unlocking_a_locked_file_opens_the_file() {
    if !winfsp_available() {
        return;
    }
    let _mounts = one_mount_at_a_time();
    let env = Env::new();
    let file = env.path("budget.txt");
    fs::write(&file, b"rent, food").unwrap();
    ok(&env.lock(&file, "key.txt"));
    let config = env.path("config");
    let vault = env.path("budget.txt.lockbox");

    let answers = Answers::default();
    answers
        .passwords
        .lock()
        .unwrap()
        .push_back(PASSWORD.to_string());
    let (tray, thread) = start_tray(&config, &answers, None);
    // The right-click menu on the vault.
    assert!(tray.send_unlock(&vault), "the tray didn't take the path");
    let at = wait_open(&tray);
    assert!(at.ends_with(":\\budget.txt"), "opened at {at}");
    assert_eq!(fs::read(&at).unwrap(), b"rent, food");
    // The file itself is opened, as double-clicking it would.
    tray.wait_for(WAIT, |_| !answers.shown.lock().unwrap().is_empty())
        .unwrap_or_else(|| panic!("nothing was opened: {:?}", tray.snapshot()));
    assert_eq!(*answers.shown.lock().unwrap(), vec![at.clone()]);

    tray.choose(Command::Exit);
    thread.join().unwrap().unwrap();
    assert!(!lockbox_mount::is_mounted(&vault));
}

/// A drive letter for a folder (`subst`), removed when dropped: stands in
/// for a USB drive.
struct Subst(char);

impl Subst {
    fn new(letter: char, target: &Path) -> Self {
        let status = std::process::Command::new("subst")
            .arg(format!("{letter}:"))
            .arg(target)
            .status()
            .unwrap();
        assert!(status.success(), "subst {letter}: failed");
        Self(letter)
    }
}

impl Drop for Subst {
    fn drop(&mut self) {
        let _ = std::process::Command::new("subst")
            .arg(format!("{}:", self.0))
            .arg("/D")
            .status();
    }
}

fn mask(letter: char) -> u32 {
    1 << (letter as u8 - b'A')
}

#[test]
fn a_drive_with_a_vault_on_it_shows_in_the_tray_under_any_letter() {
    if !winfsp_available() {
        return;
    }
    let _mounts = one_mount_at_a_time();
    let env = Env::new();
    let usb = env.path("usb");
    let folder = usb.join("Taxes");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), b"on the stick").unwrap();
    ok(&env.lock(&folder, "key.txt"));
    // Low letters: open vaults take the highest free ones.
    let letters: Vec<char> = ('M'..='T')
        .filter(|c| !Path::new(&format!("{c}:\\")).exists())
        .take(2)
        .collect();
    let (first, second) = (letters[0], letters[1]);
    let drive = Subst::new(first, &usb);

    // Another PC: its own, empty list.
    let config = env.path("other-pc");
    let answers = Answers::default();
    answers
        .passwords
        .lock()
        .unwrap()
        .push_back(PASSWORD.to_string());
    let (tray, thread) = start_tray(&config, &answers, None);
    assert!(tray.snapshot().vaults.is_empty());

    tray.drives_arrived(mask(first));
    let on_first = PathBuf::from(format!("{first}:\\Taxes.lockbox"));
    let s = tray
        .wait_for(WAIT, |s| s.vaults.len() == 1)
        .unwrap_or_else(|| panic!("the vault wasn't added: {:?}", tray.snapshot()));
    assert!(
        lockbox_vault::fsutil::same_path(&s.vaults[0].0, &on_first),
        "{:?}",
        s.vaults
    );
    let found = format!("Found Taxes on drive {first}:");
    assert!(
        s.notices.iter().any(|(t, _)| *t == found),
        "{:?}",
        s.notices
    );

    tray.choose(Command::Unlock(0));
    let at = wait_open(&tray);
    assert_eq!(
        fs::read(Path::new(&at).join("a.txt")).unwrap(),
        b"on the stick"
    );
    tray.choose(Command::LockAll);
    wait_locked(&tray, &on_first);

    // The same drive back under another letter: the same entry follows it.
    drop(drive);
    let _drive = Subst::new(second, &usb);
    tray.drives_arrived(mask(second));
    let on_second = PathBuf::from(format!("{second}:\\Taxes.lockbox"));
    tray.wait_for(WAIT, |s| {
        s.vaults.len() == 1
            && lockbox_vault::fsutil::same_path(&s.vaults[0].0, &on_second)
            && s.vaults[0].1 == VaultState::Locked
    })
    .unwrap_or_else(|| panic!("the vault didn't move: {:?}", tray.snapshot()));

    tray.choose(Command::Exit);
    thread.join().unwrap().unwrap();
}
