//! The tray's opener against this package's real `lockbox` binary: it must
//! read `lockbox`'s errors as `lockbox` writes them (after the password
//! prompt, on the same line), since that's how the tray knows to ask for
//! the password again. Needs no WinFsp: the password is checked first.

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::time::Duration;

use common::*;
use lockbox_tray::opener::Opener;
use lockbox_vault::config::{OpenAt, VaultList};

#[test]
fn the_opener_reports_lockbox_errors_as_lockbox_writes_them() {
    let env = Env::new();
    let folder = env.path("Taxes");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("return.txt"), b"owed nothing").unwrap();
    ok(&env.lock(&folder, "key.txt"));
    let config = env.path("config");
    let vault = VaultList::load_from(&config).unwrap().entries[0]
        .path
        .clone();
    let opener = Opener {
        exe: PathBuf::from(env!("CARGO_BIN_EXE_lockbox")),
        config_dir: config,
    };

    let (tx, rx) = channel();
    let err = opener
        .open(&vault, OpenAt::Drive(None), "not the password", move || {
            tx.send(()).unwrap()
        })
        .unwrap_err();
    rx.recv_timeout(Duration::from_secs(30))
        .expect("told when lockbox ended");
    if cfg!(windows) {
        assert!(err.wrong_password, "{err:?}");
        assert!(err.message.starts_with("wrong password"), "{err:?}");
    } else {
        assert!(!err.wrong_password, "{err:?}");
        assert!(err.message.contains("needs Windows"), "{err:?}");
    }
    // Its messages are kept in the settings folder's logs.
    let log = fs::read_to_string(opener.log_file(&vault)).unwrap();
    assert!(log.contains(&err.message), "{log}");

    // A vault that isn't there (only Windows gets that far).
    if cfg!(windows) {
        let err = opener
            .open(&env.path("nothing"), OpenAt::Folder, "pw", || {})
            .unwrap_err();
        assert!(err.message.contains("no Lockbox vault"), "{err:?}");
    }
}
