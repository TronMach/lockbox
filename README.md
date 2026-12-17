# Lockbox

A Windows folder and file locker that encrypts each locked folder (or file) into a vault and shows it back at its original path only while it's unlocked. It runs in user mode (through [WinFsp](https://winfsp.dev/)), so a bug crashes Lockbox, not Windows.

**Status:** milestone 8 of 9 (right-click menu and installer) built. `lockbox` locks a folder into a vault, opens it on a drive letter (or where the folder was) through WinFsp, and the tray app unlocks and locks vaults and locks them by itself on a shortcut, screen lock, sleep or idle. Files' and folders' right-click menu has Lock with Lockbox, vaults' has Unlock with Lockbox, and `Lockbox-Setup-<version>.exe` installs it all, with WinFsp if it's missing. Real files wait for milestone 9. Where things stand and what comes next: [docs/STATUS.md](docs/STATUS.md). The full design: [docs/plan.md](docs/plan.md).

## Using the command-line tool

```
lockbox lock <folder>                 encrypt a folder into <folder>.lockbox and remove the plain folder
lockbox lock <file>                   the same for one file: <file>.lockbox; unlocking opens the file
lockbox unlock <vault>                open it on a free drive letter until it's locked (needs WinFsp)
lockbox unlock <vault> --at-folder    open it where its folder was instead
lockbox lock <vault>                  close an open vault (saves everything first)
lockbox unlock --extract <vault>      decrypt it back to where it was and remove the vault
lockbox passwd <vault>                change the password (no file is encrypted again)
lockbox recover <vault>               set a new password with the 24-word recovery key
lockbox verify <vault>                check every name and chunk and report damage
lockbox vaults list                   the vaults the tray shows; also add, remove, open-at
lockbox menu add                      Lock / Unlock with Lockbox on the right-click menu; also remove, status
```

`<vault>` can be the vault folder or the folder (or file) it was locked from. `lockbox-tray.exe` (beside `lockbox.exe`) puts a shield in the notification area with the same vaults: Unlock, Lock, Unlock all, Lock all, and locking by itself on Ctrl+Alt+L, screen lock, sleep or idle (settings in its menu and in `tray.txt`). Its menu shows the version, checks GitHub's releases for a newer one, and updates Lockbox (Update now, or by itself when no vault is open). Vaults on USB drives work on any PC with Lockbox: a drive plugged in with a vault at its top is added to the tray, a drive that comes back under another letter is found again, and ejecting the drive locks its vaults first. Saving a change to a big file (64 MiB or more) writes only the parts that changed, so a database or a disk image stays quick to save. `lockbox help <command>` lists the options (`--vault`, `--to`, `--use-recovery-key`, `--recovery-key-out`, `--new-recovery-key`). If a lock or unlock is interrupted (crash, power cut, a file in use), run the same command again to finish it; `unlock --extract` also rolls back an unfinished lock. Without the password or the recovery key, the files can't be recovered: there is no back door.

## Installing

`powershell -File tools/package.ps1` builds `target\installer\Lockbox-Setup-<version>.exe` (needs [Inno Setup 6](https://jrsoftware.org/isdl.php) besides the build tools, and the Windows SDK for Windows 11's first right-click menu). It installs for the current user into `%LOCALAPPDATA%\Programs\Lockbox` without administrator rights, adds the right-click menu (on Windows 11 also on the first menu, after one Windows permission prompt the first time), starts the tray at sign-in (both can be unticked), and runs WinFsp's own installer when WinFsp is missing, which asks for an administrator once. Uninstalling leaves WinFsp, the vaults and the settings.

## Layout

| Crate | What it holds | Milestone |
|---|---|---|
| `crates/lockbox-core` | Vault format and encryption, no Windows code | 2 |
| `crates/lockbox-cli` | The `lockbox` command-line tool | 3 |
| `crates/lockbox-vault` | Vault layout on disk, the crash-safe journal, settings, the vault list and the right-click menu's registry values | 3, 7, 8 |
| `crates/lockbox-mount` | WinFsp mount of an unlocked vault | 4, 5 |
| `crates/lockbox-tray` | Tray app, auto-lock, Unlock with Lockbox | 7, 8 |
| `crates/lockbox-ui` | The windows: passwords (with Show password), a new vault's recovery key, outcomes | 7, 8 |
| `crates/lockbox-menu` | Lock and Unlock on Windows 11's first right-click menu (`lockbox_menu.dll`, through a sparse package) | 8 |
| `packaging/windows`, `tools/package.ps1` | The installer (Inno Setup) | 8 |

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
