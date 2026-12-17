//! `lockbox lock --windows`, the right-click menu's Lock with Lockbox: the
//! password, recovery key and outcome windows, found from this test and
//! filled in as a person would (Windows only).
#![cfg(windows)]

mod common;

use std::process::Child;
use std::time::{Duration, Instant};

use common::*;
use lockbox_ui::password::ID_AGAIN;
use lockbox_ui::recovery::{self, ID_CHOICE, ID_QUESTION, ID_WORD};
use lockbox_ui::remote::{self, Remote};
use lockbox_ui::{ID_EDIT, notice};

const WAIT: Duration = Duration::from_secs(60);

fn start(env: &Env, folder: &std::path::Path) -> Child {
    let mut cmd = env.command();
    cmd.args(["lock", "--windows", folder.to_str().unwrap()]);
    cmd.spawn().unwrap()
}

fn window(title: &str) -> Remote {
    remote::wait_for(title, WAIT).unwrap_or_else(|| panic!("no window {title:?}"))
}

/// Waits for the red line to say something containing `part`.
fn wait_problem(w: &Remote, part: &str) {
    let start = Instant::now();
    loop {
        let text = w.problem_text();
        if text.contains(part) {
            return;
        }
        assert!(start.elapsed() < WAIT, "red line {text:?}, wanted {part:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn finished(child: Child) -> std::process::Output {
    child.wait_with_output().unwrap()
}

#[test]
fn lock_in_windows_then_open_with_the_password_and_the_key() {
    let env = Env::new();
    let folder = env.path("Windowed");
    make_tree(&folder);
    let before = snapshot(&folder);
    let child = start(&env, &folder);

    // The new password: empty and different passwords are refused.
    let w = window("Lockbox: Windowed");
    w.ok();
    wait_problem(&w, "both boxes");
    w.set_text(ID_EDIT, "one");
    w.set_text(ID_AGAIN, "two");
    w.ok();
    wait_problem(&w, "don't match");
    w.set_text(ID_EDIT, PASSWORD);
    w.set_text(ID_AGAIN, PASSWORD);
    w.ok();
    assert!(w.wait_closed(WAIT));

    // The recovery key: 24 numbered words.
    let w = window(&recovery::key_title("Windowed"));
    let words: Vec<String> = (0..24)
        .map(|i| {
            let shown = w.text(ID_WORD + i);
            let (n, word) = shown.split_once(". ").expect("numbered word");
            assert_eq!(n, (i + 1).to_string());
            word.to_string()
        })
        .collect();
    w.ok();
    assert!(w.wait_closed(WAIT));

    // Two checks: a wrong word is refused, the right one goes on.
    for check in 0..2 {
        let w = window(&recovery::check_title("Windowed"));
        let question = w.text(ID_QUESTION);
        let n: usize = question
            .split_whitespace()
            .find_map(|x| x.parse().ok())
            .unwrap_or_else(|| panic!("no number in {question:?}"));
        let right = &words[n - 1];
        let ids: Vec<i32> = (0..4).map(|i| ID_CHOICE + i).collect();
        let right_id = *ids.iter().find(|&&id| w.text(id) == *right).unwrap();
        if check == 0 {
            let wrong_id = *ids.iter().find(|&&id| id != right_id).unwrap();
            w.click(wrong_id);
            wait_problem(&w, &format!("isn't word number {n}"));
        }
        w.click(right_id);
        assert!(w.wait_closed(WAIT));
    }

    // The outcome stays until OK.
    let w = window("Lockbox: Windowed");
    let text = w.text(notice::ID_TEXT);
    assert!(text.contains("files and"), "{text}");
    assert!(text.contains("Unlock with Lockbox"), "{text}");
    w.ok();
    let out = finished(child);
    ok(&out);
    assert!(!folder.exists());

    // Both the password and the recovery key open it.
    let vault = env.path("Windowed.lockbox");
    ok(&env.run(
        &["verify", vault.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    ));
    ok(&env.run(
        &["recover", vault.to_str().unwrap()],
        &format!("{}\nnew one\nnew one\n", words.join(" ")),
    ));
    ok(&env.run(
        &["unlock", "--extract", vault.to_str().unwrap()],
        "new one\n",
    ));
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn cancelling_changes_nothing_and_shows_nothing_more() {
    let env = Env::new();
    let folder = env.path("Cancelled");
    make_tree(&folder);
    let before = snapshot(&folder);

    // At the password.
    let child = start(&env, &folder);
    let w = window("Lockbox: Cancelled");
    w.set_text(ID_EDIT, PASSWORD);
    w.cancel();
    let out = finished(child);
    assert!(failed(&out).contains("cancelled; nothing was changed"));

    // At the recovery key.
    let child = start(&env, &folder);
    let w = window("Lockbox: Cancelled");
    w.set_text(ID_EDIT, PASSWORD);
    w.set_text(ID_AGAIN, PASSWORD);
    w.ok();
    let w = window(&recovery::key_title("Cancelled"));
    w.cancel();
    let out = finished(child);
    assert!(failed(&out).contains("cancelled; nothing was changed"));

    assert_eq!(snapshot(&folder), before);
    assert!(!env.path("Cancelled.lockbox").exists());
}

#[test]
fn a_problem_is_shown_in_a_window() {
    let env = Env::new();
    let missing = env.path("Not there");
    let child = start(&env, &missing);
    let w = window("Lockbox: Not there");
    assert_eq!(w.text(notice::ID_HEADING), "Lockbox couldn't finish");
    let text = w.text(notice::ID_TEXT);
    assert!(text.contains("no file or folder at"), "{text}");
    w.ok();
    failed(&finished(child));
}
