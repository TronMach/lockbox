# Lockbox

A Windows folder locker that encrypts each locked folder into a vault and shows it back at its original path only while it's unlocked. It runs in user mode (through [WinFsp](https://winfsp.dev/) once mounting lands), so a bug crashes Lockbox, not Windows.

**Status:** milestone 2 of 9 (crypto core) done. The encryption library is in place, but nothing here locks folders yet. Where things stand and what comes next: [docs/STATUS.md](docs/STATUS.md). The full design: [docs/plan.md](docs/plan.md).

## Layout

| Crate | What it holds | Milestone |
|---|---|---|
| `crates/lockbox-core` | Vault format and encryption, no Windows code | 2 |
| `crates/lockbox-cli` | The `lockbox` command-line tool | 3 |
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
