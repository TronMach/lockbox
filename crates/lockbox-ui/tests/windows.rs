//! The windows, shown for real and filled in as a person would (Windows
//! only). Clicks are posted when a window comes up and take effect in
//! order once it runs.
#![cfg(windows)]

use std::path::Path;

use lockbox_ui::password::{self, ID_AGAIN, NewPassword};
use lockbox_ui::recovery::{self, ID_BACK, ID_CHOICE, ID_QUESTION, ID_WORD, NewKey};
use lockbox_ui::{ID_EDIT, ID_SHOW, Shown, ask, notice};

const WORDS: [&str; 24] = [
    "apple", "brave", "cloud", "delta", "eagle", "fancy", "grape", "hotel", "ivory", "joker",
    "karma", "lemon", "mango", "noble", "ocean", "piano", "quiet", "radio", "solar", "tiger",
    "ultra", "vivid", "waltz", "young",
];

fn random() -> impl FnMut(usize) -> usize {
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    move |below| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % below as u64) as usize
    }
}

#[test]
fn show_password_still_gives_back_what_was_typed() {
    let what = ask::Ask {
        title: "Unlock Show",
        prompt: "Password:",
        problem: None,
        secret: true,
    };
    let answer = ask::ask_with(&what, |shown| {
        shown.type_text("seen now");
        shown.tick(ID_SHOW, true);
        shown.tick(ID_SHOW, false);
        shown.tick(ID_SHOW, true);
        shown.ok();
    });
    assert_eq!(answer.as_deref().map(String::as_str), Some("seen now"));
}

#[test]
fn a_new_password_needs_both_boxes_to_match() {
    let what = NewPassword {
        title: "Lockbox: New",
        intro: "Choose a password.",
    };
    // Text set here is in the boxes before the posted clicks run, so the
    // red lines for empty and different passwords are checked from another
    // process, in lockbox-cli's `lock_windows` tests.
    let answer = password::new_password_with(&what, |shown| {
        shown.set_text(ID_EDIT, "one");
        shown.set_text(ID_AGAIN, "one");
        shown.tick(ID_SHOW, true);
        shown.ok();
    });
    assert_eq!(answer.as_deref().map(String::as_str), Some("one"));

    let answer = password::new_password_with(&what, |shown| {
        shown.set_text(ID_EDIT, "one");
        shown.set_text(ID_AGAIN, "one");
        shown.cancel();
    });
    assert!(answer.is_none());
}

/// Which word the check window asks for (0-based), and which button has it.
fn right_choice(shown: &Shown) -> (usize, i32) {
    let question = shown.text(ID_QUESTION);
    let n: usize = question
        .split_whitespace()
        .find_map(|w| w.parse().ok())
        .unwrap_or_else(|| panic!("no number in {question:?}"));
    let word = WORDS[n - 1];
    let id = (0..4)
        .map(|i| ID_CHOICE + i)
        .find(|&id| shown.text(id) == word)
        .unwrap_or_else(|| panic!("{word} isn't offered"));
    (n - 1, id)
}

#[test]
fn the_recovery_key_is_shown_then_two_words_are_clicked() {
    let no_place = |_: &Path| Ok(());
    let key = NewKey {
        name: "Taxes",
        words: &WORDS,
        file_name: "Taxes recovery key.txt",
        file_text: "words",
        can_save_at: &no_place,
    };
    let mut seen = Vec::new();
    let mut asked = Vec::new();
    let mut checks = 0;
    let done = recovery::show_and_check_with(&key, &mut random(), &mut |shown| {
        seen.push(shown.title());
        if shown.title() == recovery::key_title("Taxes") {
            // Every word is shown with its number.
            for (i, word) in WORDS.iter().enumerate() {
                assert_eq!(shown.text(ID_WORD + i as i32), format!("{}. {word}", i + 1));
            }
            shown.ok();
        } else {
            checks += 1;
            let (n, id) = right_choice(shown);
            asked.push(n);
            if checks == 1 {
                // Go back to the words once.
                shown.click(ID_BACK);
            } else {
                shown.click(id);
            }
        }
    });
    assert!(done);
    let key_title = recovery::key_title("Taxes");
    let check_title = recovery::check_title("Taxes");
    assert_eq!(
        seen,
        vec![
            key_title.clone(),
            check_title.clone(),
            key_title,
            check_title.clone(),
            check_title
        ]
    );
    // The same word is asked again after going back; the second differs.
    assert_eq!(asked[0], asked[1]);
    assert_ne!(asked[1], asked[2]);
}

#[test]
fn cancelling_the_recovery_key_says_so() {
    let no_place = |_: &Path| Ok(());
    let key = NewKey {
        name: "Gone",
        words: &WORDS,
        file_name: "x.txt",
        file_text: "x",
        can_save_at: &no_place,
    };
    let done = recovery::show_and_check_with(&key, &mut random(), &mut |shown| shown.cancel());
    assert!(!done);
    // Cancel at a check too.
    let mut n = 0;
    let done = recovery::show_and_check_with(&key, &mut random(), &mut |shown| {
        n += 1;
        if n == 1 { shown.ok() } else { shown.cancel() }
    });
    assert!(!done);
}

#[test]
fn a_notice_closes_on_ok() {
    let mut text = String::new();
    notice::notice_with("Lockbox: Notice", "Locked", "line one\nline two", |shown| {
        text = shown.text(notice::ID_TEXT);
        shown.ok();
    });
    assert_eq!(text, "line one\r\nline two");
}
