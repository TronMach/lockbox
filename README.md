# Lockbox

A Windows folder locker that encrypts each locked folder into a vault and shows it back at its original path only while it's unlocked. It runs in user mode (through [WinFsp](https://winfsp.dev/)), so a bug crashes Lockbox, not Windows.

**Status:** milestone 7 of 9 (tray app and auto-lock) built. `lockbox` locks a folder into a vault, opens it on a drive letter (or where the folder was) through WinFsp, and the tray app unlocks and locks vaults and locks them by itself on a shortcut, screen lock, sleep or idle. There's no installer yet, and real files wait for milestone 9. Where things stand and what comes next: [docs/STATUS.md](docs/STATUS.md). The full design: [docs/plan.md](docs/plan.md).

## Using the command-line tool

```
lockbox lock <folder>                 encrypt a folder into <folder>.lockbox and remove the plain folder
lockbox unlock <vault>                open it on a free drive letter until it's locked (needs WinFsp)
lockbox unlock <vault> --at-folder    open it where its folder was instead
lockbox lock <vault>                  close an open vault (saves everything first)
lockbox unlock --extract <vault>      decrypt it back to where it was and remove the vault
lockbox passwd <vault>                change the password (no file is encrypted again)
lockbox recover <vault>               set a new password with the 24-word recovery key
lockbox verify <vault>                check every name and chunk and report damage
lockbox vaults list                   the vaults the tray shows; also add, remove, open-at
```

`<vault>` can be the vault folder or the folder it was locked from. `lockbox-tray.exe` (beside `lockbox.exe`) puts a shield in the notification area with the same vaults: Unlock, Lock, Unlock all, Lock all, and locking by itself on Ctrl+Alt+L, screen lock, sleep or idle (settings in its menu and in `tray.txt`). `lockbox help <command>` lists the options (`--vault`, `--to`, `--use-recovery-key`, `--recovery-key-out`, `--new-recovery-key`). If a lock or unlock is interrupted (crash, power cut, a file in use), run the same command again to finish it; `unlock --extract` also rolls back an unfinished lock. Without the password or the recovery key, the files can't be recovered: there is no back door.

## Layout

| Crate | What it holds | Milestone |
|---|---|---|
| `crates/lockbox-core` | Vault format and encryption, no Windows code | 2 |
| `crates/lockbox-cli` | The `lockbox` command-line tool | 3 |
| `crates/lockbox-vault` | Vault layout on disk, the crash-safe journal, settings and the vault list | 3, 7 |
| `crates/lockbox-mount` | WinFsp mount of an unlocked vault | 4, 5 |
| `crates/lockbox-tray` | Tray app, password window, auto-lock | 7 |

## Building

Needs stable Rust 1.88 or later (edition 2024).

```
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

Dependency licences and security advisories are checked with [cargo-deny](https://github.com/EmbarkStudios/cargo-deny), using `deny.toml`:

```
cargo install cargo-deny --locked
cargo deny check advisories licenses bans sources
```

CI runs all of this on `windows-latest` for every push and pull request.

The readers of untrusted bytes in `lockbox-core` (vault header, file chunks, names) have fuzz targets. They need nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz); CI runs each for a minute on Linux:

```
cargo install cargo-fuzz --locked
cd crates/lockbox-core
cargo +nightly fuzz run vault_header   # or file_chunks, file_tamper, names
```

The known-answer values in `crates/lockbox-core/src/kat.rs` come from an independent Python version of the format, `crates/lockbox-core/tests/kat/generate.py` (needs the `cryptography` package).

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE). Dependencies must have GPL-3.0-compatible licences; `deny.toml` holds the allowed list.
