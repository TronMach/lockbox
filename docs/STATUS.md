# Status

Read this first. The design is in [plan.md](plan.md) (section 5 lists the milestones); read only the sections the current milestone needs.

## Done

### Milestone 1: setup (2026-12-10)

- Cargo workspace with four crates under `crates/`: `lockbox-core` (lib), `lockbox-cli` (bin named `lockbox`), `lockbox-mount` (lib), `lockbox-tray` (bin). Each is a stub that builds and has at most one placeholder test.
- Licence GPL-3.0-or-later (`LICENSE`, and `license` in every crate through `[workspace.package]`).
- CI (`.github/workflows/ci.yml`) on `windows-latest`: fmt, clippy, build and test with `--locked` and warnings as errors, plus a `cargo deny` job (advisories, licences, bans, sources).
- `deny.toml`: permissive licences, CC0 and GPL-3.0 allowed; yanked crates and unknown registries or git sources denied.

## Decisions

- Licence: GPL-3.0-or-later, so the `winfsp` crate (GPL-3.0) can be used in milestone 4. The plan's open choice of MIT through `winfsp_wrs` is closed unless JohnMark reopens it.
- Edition 2024, resolver 3, `rust-version = "1.85"`. `Cargo.lock` is committed (the workspace ships binaries).
- Workspace lints: `unsafe_code = "deny"` and clippy `all` as warnings (CI turns warnings into errors). `lockbox-core` should stay free of `unsafe`. `lockbox-mount` and `lockbox-tray` will need `unsafe` for Windows APIs: allow it in that crate's own code where needed, with a `// SAFETY:` comment.
- Dependencies are added per crate, not in `[workspace.dependencies]`, until two crates share one.
- Vault format version starts at 1 (`lockbox_core::FORMAT_VERSION`).
- Commits and pull requests carry no Claude attribution lines. Merging into `main` is JohnMark's call.

## Next: milestone 2, crypto core (`lockbox-core`)

Start in `crates/lockbox-core`. Read plan.md section 2 (security model: keys, encryption, lost password, crash safety) and the crate table in section 3. Scope from section 5:

- Vault header, Argon2id key derivation, key wrapping, recovery key, chunked file encryption, name encryption. No Windows code.
- Crates from section 3: `argon2`, `chacha20poly1305` (XChaCha20-Poly1305), `aes-siv`, `hkdf`, `zeroize`, `getrandom`, `bip39`. Re-check versions on crates.io when adding them, then run `cargo deny check` locally.
- Tests: known-answer tests, property tests with `proptest` (encrypt then decrypt gives the same bytes; any flipped byte is refused), and fuzz targets for the header and chunk readers (`cargo-fuzz` needs nightly, so keep fuzz targets out of the stable CI job or give them their own job).
- Replace the placeholder test in `lockbox-core`. Update this file when done.

Milestone 3 (CLI) follows in `crates/lockbox-cli`.
